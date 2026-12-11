import { z } from 'zod';

import { PHONE_SHAPE_PATTERN, digitsOnly } from '../utils/phone.js';
import { LOGIN_ID_PATTERN } from '../utils/loginId.js';

/**
 * Single login identifier: an email (contains "@") for any user, a phone
 * number (admins only), or a login ID set by an admin. Phone-shaped values
 * must carry at least 10 digits so the last-10-digits match in the auth
 * service is meaningful. Emails and login IDs are lowercased.
 */
export const loginSchema = z.object({
  identifier: z
    .string({ required_error: 'Email, phone number or login ID is required' })
    .trim()
    .min(1, 'Email, phone number or login ID is required')
    .superRefine((value, ctx) => {
      if (value.includes('@')) {
        if (!z.string().email().safeParse(value).success) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'A valid email is required',
          });
        }
      } else if (
        PHONE_SHAPE_PATTERN.test(value)
          ? digitsOnly(value).length < 10 || digitsOnly(value).length > 15
          : !LOGIN_ID_PATTERN.test(value.toLowerCase())
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Enter a valid email address, phone number or login ID',
        });
      }
    })
    .transform((value) => (PHONE_SHAPE_PATTERN.test(value) ? value : value.toLowerCase())),
  // A 6-digit PIN or a password; no length rule at sign-in.
  password: z
    .string({ required_error: 'PIN or password is required' })
    .min(1, 'PIN or password is required'),
});

/** Central sign-on hand-off token issued by the portal's auth service. */
export const ssoSchema = z.object({
  token: z
    .string({ required_error: 'SSO token is required' })
    .min(1, 'SSO token is required')
    .max(4096, 'SSO token is too long'),
});

export const changePasswordSchema = z
  .object({
    currentPassword: z
      .string({ required_error: 'Current PIN or password is required' })
      .min(1, 'Current PIN or password is required'),
    // Only shape-checked here: the rule (a 6-digit PIN or 8+ chars, plus a
    // 4-digit PIN for admins) is enforced in the auth service where the role
    // is known.
    newPassword: z
      .string({ required_error: 'New PIN or password is required' })
      .min(1, 'New PIN or password is required')
      .max(128, 'New password is too long'),
  })
  .refine((data) => data.currentPassword !== data.newPassword, {
    message: 'New PIN or password must be different from the current one',
    path: ['newPassword'],
  });

/** Linking the user's personal sending mailbox (official email ID). */
export const emailSenderSchema = z.object({
  email: z
    .string({ required_error: 'Email address is required' })
    .trim()
    .toLowerCase()
    .email('Enter a valid email address')
    .max(200),
  password: z
    .string({ required_error: 'Mailbox password is required' })
    .min(1, 'Mailbox password is required')
    .max(200),
  host: z
    .string({ required_error: 'SMTP host is required' })
    .trim()
    .min(1, 'SMTP host is required')
    .max(200),
  port: z.coerce.number().int().min(1).max(65535).default(465),
  secure: z.boolean().default(true),
});

export default { loginSchema, ssoSchema, changePasswordSchema, emailSenderSchema };
