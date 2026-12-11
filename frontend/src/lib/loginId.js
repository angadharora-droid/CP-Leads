/**
 * Mirrors backend/src/utils/loginId.js so forms can explain a problem before
 * anything is sent; the server applies the same rule again.
 * A login ID is 3-30 small letters, digits, dot, underscore or hyphen and
 * starts with a letter (so it never looks like an email or a phone number).
 * Values are trimmed and lowercased first: "Rakesh.K" becomes "rakesh.k".
 */

export const LOGIN_ID_PATTERN = /^[a-z][a-z0-9._-]{2,29}$/;

export const LOGIN_ID_MESSAGE =
  'Login ID: 3 to 30 letters, numbers, dots, dashes or underscores, starting with a letter (for example rakesh.k).';
