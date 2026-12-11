import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';

import env from '../config/env.js';
import { AppError } from '../utils/apiResponse.js';
import { signAccessToken } from '../utils/jwt.js';
import {
  generateRefreshToken,
  hashToken,
  refreshExpiryDate,
} from '../utils/tokens.js';
import { writeAudit } from '../utils/audit.js';
import { passwordPolicyError } from '../utils/passwordPolicy.js';
import { PHONE_SHAPE_PATTERN, phoneKey } from '../utils/phone.js';
import { normalizeLoginId } from '../utils/loginId.js';
import { encryptSecret } from '../utils/mailCrypto.js';
import { verifySsoToken } from '../utils/ssoClient.js';
import { verifyMailAccount } from './email.service.js';
import User from '../models/User.js';
import RefreshToken from '../models/RefreshToken.js';

/**
 * Derive request context (ip + userAgent) used for storing refresh-token metadata.
 */
function reqContext(req) {
  const ip =
    req?.headers?.['x-forwarded-for']?.split(',')[0]?.trim() ||
    req?.ip ||
    req?.socket?.remoteAddress ||
    '';
  const userAgent = req?.headers?.['user-agent'] || '';
  return { ip, userAgent };
}

/**
 * Mint an access token for a user document.
 */
function issueAccessToken(user) {
  return signAccessToken({ sub: String(user._id), role: user.role });
}

/**
 * Persist a brand-new refresh token (new family) for the given user and return
 * the raw token (to be set as a cookie) plus the stored document.
 */
async function createRefreshTokenRecord({ user, family, req }) {
  const { token, tokenHash } = generateRefreshToken();
  const { ip, userAgent } = reqContext(req);

  const doc = await RefreshToken.create({
    user: user._id,
    tokenHash,
    family,
    expiresAt: refreshExpiryDate(),
    userAgent,
    ip,
  });

  return { token, doc };
}

/**
 * What kind of login identifier this is: 'email' (contains "@"), 'phone'
 * (digits and phone formatting only) or 'loginId' (anything else; login IDs
 * always start with a letter).
 */
function identifierKind(identifier) {
  if (identifier.includes('@')) return 'email';
  return PHONE_SHAPE_PATTERN.test(identifier) ? 'phone' : 'loginId';
}

/**
 * Resolve the account a login identifier refers to.
 *  - Contains "@": treated as an email; matches any user (existing behavior).
 *  - Phone-shaped: treated as a phone number and matched ONLY against admin
 *    accounts, comparing the last 10 digits so formatting and country codes
 *    are tolerated. Other roles must sign in with their email or login ID.
 *  - Otherwise: a login ID set by an admin; matched lowercase on any user.
 */
async function findUserForLogin(identifier) {
  const kind = identifierKind(identifier);
  if (kind === 'email') {
    return User.findOne({ email: identifier });
  }
  if (kind === 'loginId') {
    return User.findOne({ loginId: normalizeLoginId(identifier) });
  }

  const key = phoneKey(identifier);
  if (!key) return null;

  const admins = await User.find({ role: 'admin', phone: { $ne: null } });
  return admins.find((admin) => phoneKey(admin.phone) === key) || null;
}

/**
 * Open a session for an already-authenticated user: stamp lastLoginAt, mint an
 * access token + a fresh refresh-token family and audit the login. Shared by
 * password login and central sign-on so both issue identical sessions.
 * Returns { user, accessToken, refreshToken } where refreshToken is the RAW value.
 */
async function startSession({ user, req, meta }) {
  user.lastLoginAt = new Date();
  await user.save();

  const family = crypto.randomUUID();
  const { token: refreshToken } = await createRefreshTokenRecord({
    user,
    family,
    req,
  });
  const accessToken = issueAccessToken(user);

  await writeAudit({
    req,
    actor: user,
    action: 'login_success',
    entityType: 'User',
    entityId: user._id,
    summary: `${user.email} logged in`,
    meta,
  });

  return { user, accessToken, refreshToken };
}

// Wrong-try lockout: this many wrong PINs/passwords in a row lock the account
// for LOCK_MINUTES. Stored on the user record so it works on any host.
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES = 5;

/**
 * Authenticate a user with identifier (email, login ID, or phone for admins) +
 * PIN or password. On success: reset the wrong-try counter, update lastLoginAt,
 * mint access token + a fresh refresh-token family.
 * Returns { user, accessToken, refreshToken } where refreshToken is the RAW value
 * the controller must place in the cph_rt cookie.
 */
export async function login({ identifier, password, req }) {
  const method = identifierKind(identifier);
  const user = await findUserForLogin(identifier);

  if (!user || !user.isActive) {
    await writeAudit({
      req,
      actor: user || null,
      action: 'login_failed',
      entityType: 'User',
      entityId: user?._id,
      summary: `Failed login attempt for ${identifier}`,
      meta: { identifier, method, reason: !user ? 'no_such_user' : 'inactive' },
    });
    throw new AppError('Invalid credentials', 401, 'INVALID_CREDENTIALS');
  }

  if (user.lockedUntil && user.lockedUntil.getTime() > Date.now()) {
    const minutes = Math.ceil((user.lockedUntil.getTime() - Date.now()) / 60000);
    await writeAudit({
      req,
      actor: user,
      action: 'login_failed',
      entityType: 'User',
      entityId: user._id,
      summary: `Failed login attempt for ${identifier}`,
      meta: { identifier, method, reason: 'locked' },
    });
    throw new AppError(
      `Too many attempts. Try again in ${minutes} minute(s)`,
      423,
      'ACCOUNT_LOCKED'
    );
  }

  const passwordOk = await user.comparePassword(password);
  if (!passwordOk) {
    user.failedAttempts = (user.failedAttempts || 0) + 1;
    const lockedNow = user.failedAttempts >= MAX_FAILED_ATTEMPTS;
    if (lockedNow) {
      user.failedAttempts = 0;
      user.lockedUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000);
    }
    await user.save();

    await writeAudit({
      req,
      actor: user,
      action: 'login_failed',
      entityType: 'User',
      entityId: user._id,
      summary: `Failed login attempt for ${identifier}`,
      meta: { identifier, method, reason: 'bad_password', locked: lockedNow },
    });
    throw new AppError('Invalid credentials', 401, 'INVALID_CREDENTIALS');
  }

  // startSession saves the user, which persists the reset counter too.
  user.failedAttempts = 0;
  user.lockedUntil = null;
  return startSession({ user, req });
}

/**
 * Central sign-on: exchange a portal hand-off token for a session. The auth
 * service confirms the token and tells us which local user (Mongo _id) it
 * belongs to; the session issued is identical to a password login's.
 * Always fails (401) unless AUTH_SERVICE_URL is configured.
 */
export async function ssoLogin({ token, req }) {
  const verified = await verifySsoToken(token);
  if (!verified) {
    throw new AppError('SSO sign-in failed', 401, 'SSO_FAILED');
  }

  const user = mongoose.isValidObjectId(verified.localUserId)
    ? await User.findById(verified.localUserId)
    : null;
  if (!user || !user.isActive) {
    throw new AppError('No account linked', 404, 'NO_ACCOUNT_LINKED');
  }

  return startSession({ user, req, meta: { method: 'sso' } });
}

/**
 * Rotate a refresh token. Implements reuse detection:
 *  - No cookie / unknown token -> 401.
 *  - Token already rotated or revoked -> REUSE: revoke entire family, audit, 401.
 *  - Token expired -> revoke it, 401.
 *  - Valid -> rotate (mark rotatedAt + replacedByHash), mint a new token in the
 *    same family, return new access token + new raw refresh token.
 *
 * Returns { accessToken, refreshToken } on success. On any failure the controller
 * is expected to clear the cookie (it does so on the thrown AppError).
 */
export async function refresh({ refreshToken: rawToken, req }) {
  if (!rawToken) {
    throw new AppError('Refresh token missing', 401, 'REFRESH_INVALID');
  }

  const tokenHash = hashToken(rawToken);
  const existing = await RefreshToken.findOne({ tokenHash });

  if (!existing) {
    throw new AppError('Invalid refresh token', 401, 'REFRESH_INVALID');
  }

  // Reuse detection: a token that has already been rotated or revoked must
  // never be presented again. If it is, the whole family is compromised.
  if (existing.rotatedAt || existing.revokedAt) {
    const now = new Date();
    await RefreshToken.updateMany(
      { family: existing.family, revokedAt: null },
      { $set: { revokedAt: now } }
    );

    await writeAudit({
      req,
      actor: existing.user ? { _id: existing.user } : null,
      action: 'token_reuse_detected',
      entityType: 'RefreshToken',
      entityId: existing._id,
      summary: 'Refresh token reuse detected; family revoked',
      meta: { family: existing.family },
    });

    throw new AppError(
      'Refresh token reuse detected',
      401,
      'REFRESH_REUSE'
    );
  }

  if (existing.expiresAt.getTime() <= Date.now()) {
    existing.revokedAt = new Date();
    await existing.save();
    throw new AppError('Refresh token expired', 401, 'REFRESH_EXPIRED');
  }

  const user = await User.findById(existing.user);
  if (!user || !user.isActive) {
    existing.revokedAt = new Date();
    await existing.save();
    throw new AppError('User no longer active', 401, 'USER_INACTIVE');
  }

  // Mint the replacement token in the SAME family.
  const { token: newRawToken, tokenHash: newTokenHash } = generateRefreshToken();
  const { ip, userAgent } = reqContext(req);

  const replacement = await RefreshToken.create({
    user: user._id,
    tokenHash: newTokenHash,
    family: existing.family,
    expiresAt: refreshExpiryDate(),
    userAgent,
    ip,
  });

  existing.rotatedAt = new Date();
  existing.replacedByHash = newTokenHash;
  await existing.save();

  const accessToken = issueAccessToken(user);

  return {
    accessToken,
    refreshToken: newRawToken,
    replacementId: replacement._id,
  };
}

/**
 * Logout: revoke the current refresh token (if present/known). Always succeeds
 * so the controller can clear the cookie regardless.
 */
export async function logout({ refreshToken: rawToken, req }) {
  if (rawToken) {
    const tokenHash = hashToken(rawToken);
    const existing = await RefreshToken.findOne({ tokenHash });
    if (existing && !existing.revokedAt) {
      existing.revokedAt = new Date();
      await existing.save();

      await writeAudit({
        req,
        actor: existing.user ? { _id: existing.user } : req?.user?.user,
        action: 'logout',
        entityType: 'RefreshToken',
        entityId: existing._id,
        summary: 'User logged out',
        meta: { family: existing.family },
      });
    }
  }
  return {};
}

/**
 * Change the password of the authenticated user.
 */
export async function changePassword({ user, currentPassword, newPassword, req }) {
  const fresh = await User.findById(user._id || user.id);
  if (!fresh) {
    throw new AppError('User not found', 404, 'NOT_FOUND');
  }

  const ok = await fresh.comparePassword(currentPassword);
  if (!ok) {
    throw new AppError(
      'Current PIN/password is incorrect',
      400,
      'INVALID_CURRENT_PASSWORD'
    );
  }

  // Anyone may use a 6-digit PIN (not an easy one) or an 8+ char password;
  // admins may also keep a 4-digit PIN.
  const policyMessage = passwordPolicyError(newPassword, fresh.role);
  if (policyMessage) {
    throw new AppError(policyMessage, 400, 'PASSWORD_POLICY');
  }

  fresh.passwordHash = await bcrypt.hash(newPassword, env.BCRYPT_ROUNDS);
  await fresh.save();

  // Invalidate all existing refresh tokens for this user as a security measure.
  await RefreshToken.updateMany(
    { user: fresh._id, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );

  await writeAudit({
    req,
    actor: fresh,
    action: 'password_changed',
    entityType: 'User',
    entityId: fresh._id,
    summary: `${fresh.email} changed their password`,
  });

  return { user: fresh };
}

/* ------------------------- Personal sending mailbox ------------------------ */

function emailSenderSummary(user) {
  const s = user.emailSender;
  if (!s?.email || !s?.passEnc) return { configured: false };
  return {
    configured: true,
    email: s.email,
    host: s.host,
    port: s.port,
    secure: s.secure,
    linkedAt: s.linkedAt,
  };
}

export async function getEmailSender({ user }) {
  return emailSenderSummary(user);
}

/**
 * Links (or replaces) the user's official sending mailbox. The SMTP login is
 * verified against the mail server before anything is saved, so a wrong
 * password fails here rather than at send time.
 */
export async function setEmailSender({ user, payload, req }) {
  await verifyMailAccount({
    host: payload.host,
    port: payload.port,
    secure: payload.secure,
    user: payload.email,
    pass: payload.password,
  });

  user.emailSender = {
    email: payload.email,
    host: payload.host,
    port: payload.port,
    secure: payload.secure,
    passEnc: encryptSecret(payload.password),
    linkedAt: new Date(),
  };
  await user.save();

  await writeAudit({
    req,
    actor: user,
    action: 'user.email_sender_link',
    entityType: 'User',
    entityId: user._id,
    summary: `${user.email} linked sending mailbox ${payload.email}`,
  });

  return emailSenderSummary(user);
}

export async function removeEmailSender({ user, req }) {
  const linked = user.emailSender?.email;
  user.emailSender = undefined;
  await user.save();

  if (linked) {
    await writeAudit({
      req,
      actor: user,
      action: 'user.email_sender_unlink',
      entityType: 'User',
      entityId: user._id,
      summary: `${user.email} unlinked sending mailbox ${linked}`,
    });
  }

  return { configured: false };
}

export default {
  login,
  ssoLogin,
  refresh,
  logout,
  changePassword,
  getEmailSender,
  setEmailSender,
  removeEmailSender,
};
