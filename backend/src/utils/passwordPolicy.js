/**
 * PIN-or-password rules, shared by every endpoint that sets a credential:
 *  - anyone may use a 6-digit PIN, unless it is an easy one (the same digit
 *    repeated, or a straight run up or down such as 123456 / 654321);
 *  - admins may also keep using a 4-digit PIN;
 *  - anything else is a text password of at least 8 characters.
 * PINs are hashed and stored exactly like passwords.
 */

export const PIN_PATTERN = /^\d{6}$/;
export const ADMIN_SHORT_PIN_PATTERN = /^\d{4}$/;

export const WEAK_PIN_MESSAGE =
  'That PIN is too easy to guess — avoid the same digit repeated or a run like 123456';

const MAX_LENGTH = 128;

/**
 * True for PINs that are trivially guessable: one digit repeated (111111) or
 * a straight run up or down (123456, 654321).
 * @param {string} pin
 * @returns {boolean}
 */
export function isWeakPin(pin) {
  const digits = String(pin).split('').map(Number);
  if (digits.length < 2) return false;
  const step = digits[1] - digits[0];
  if (![-1, 0, 1].includes(step)) return false;
  return digits.every((d, i) => i === 0 || d - digits[i - 1] === step);
}

/**
 * Validate a candidate PIN or password against the rules for `role`.
 * @param {string} password
 * @param {string} role
 * @returns {string|null} a human-readable error message, or null when valid.
 */
export function passwordPolicyError(password, role) {
  if (typeof password !== 'string' || password.length === 0) {
    return 'PIN or password is required';
  }
  if (password.length > MAX_LENGTH) {
    return 'Password is too long';
  }
  if (PIN_PATTERN.test(password)) {
    return isWeakPin(password) ? WEAK_PIN_MESSAGE : null;
  }
  if (role === 'admin' && ADMIN_SHORT_PIN_PATTERN.test(password)) {
    return null;
  }
  if (password.length < 8) {
    return role === 'admin'
      ? 'Use a 6-digit PIN (admins may also use a 4-digit PIN), or a password of at least 8 characters'
      : 'Use a 6-digit PIN, or a password of at least 8 characters';
  }
  return null;
}

export default {
  PIN_PATTERN,
  ADMIN_SHORT_PIN_PATTERN,
  WEAK_PIN_MESSAGE,
  isWeakPin,
  passwordPolicyError,
};
