/**
 * Login ID rule: an optional short sign-in name an admin sets per user
 * (e.g. "rakesh.k"). 3-30 characters of small letters, digits, dot,
 * underscore or hyphen, starting with a letter, so it can never look like an
 * email (no "@") or a phone number (starts with a letter). Values are trimmed
 * and lowercased before the check, so "Rakesh.K" is stored as "rakesh.k".
 */

export const LOGIN_ID_PATTERN = /^[a-z][a-z0-9._-]{2,29}$/;

export const LOGIN_ID_MESSAGE =
  'Login ID: 3 to 30 letters, numbers, dots, dashes or underscores, starting with a letter (for example rakesh.k).';

export const LOGIN_ID_TAKEN_MESSAGE = 'That login ID is already taken.';

/** Trim + lowercase a typed login ID. */
export function normalizeLoginId(value) {
  return String(value ?? '').trim().toLowerCase();
}

export default {
  LOGIN_ID_PATTERN,
  LOGIN_ID_MESSAGE,
  LOGIN_ID_TAKEN_MESSAGE,
  normalizeLoginId,
};
