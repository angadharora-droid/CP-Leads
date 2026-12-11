/**
 * Mirrors backend/src/utils/passwordPolicy.js so forms can explain a problem
 * before anything is sent; the server applies the same rule again.
 *  - anyone may use a 6-digit PIN, unless it is an easy one;
 *  - admins may also keep using a 4-digit PIN;
 *  - anything else is a text password of at least 8 characters.
 */

const PIN_PATTERN = /^\d{6}$/;
const ADMIN_SHORT_PIN_PATTERN = /^\d{4}$/;

export const WEAK_PIN_MESSAGE =
  'That PIN is too easy to guess — avoid the same digit repeated or a run like 123456';

export const CREDENTIAL_HINTS = {
  admin:
    'A 6-digit PIN, or a password of at least 8 characters (admins may also use a 4-digit PIN)',
  sales_exec: 'A 6-digit PIN, or a password of at least 8 characters',
};

/** True for one digit repeated (111111) or a straight run (123456, 654321). */
export function isWeakPin(pin) {
  const digits = String(pin).split('').map(Number);
  if (digits.length < 2) return false;
  const step = digits[1] - digits[0];
  if (![-1, 0, 1].includes(step)) return false;
  return digits.every((d, i) => i === 0 || d - digits[i - 1] === step);
}

/** True when the value would be stored as a PIN rather than a password. */
export function isPin(value, role) {
  return PIN_PATTERN.test(value) || (role === 'admin' && ADMIN_SHORT_PIN_PATTERN.test(value));
}

/** @returns {string|null} an error message, or null when the value is acceptable. */
export function passwordIssueForRole(password, role) {
  if (password.length > 128) return 'Password is too long';
  if (PIN_PATTERN.test(password)) return isWeakPin(password) ? WEAK_PIN_MESSAGE : null;
  if (role === 'admin' && ADMIN_SHORT_PIN_PATTERN.test(password)) return null;
  if (password.length >= 8) return null;
  return role === 'admin'
    ? 'Use a 6-digit PIN (admins may also use a 4-digit PIN), or a password of at least 8 characters'
    : 'Use a 6-digit PIN, or a password of at least 8 characters';
}
