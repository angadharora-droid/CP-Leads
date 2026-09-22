// Central sign-on helpers. Disabled when VITE_AUTH_URL is not set.
const AUTH_URL = (import.meta.env.VITE_AUTH_URL || '').replace(/\/+$/, '');

export const SSO_APP_KEY = 'cp-leads';

export function ssoEnabled() {
  return Boolean(AUTH_URL);
}

/**
 * Ask the auth service for a hand-off token for this app. Resolves to null when
 * SSO is off, the visitor is not signed in to the portal, or no account is linked.
 * @returns {Promise<string|null>}
 */
export async function resolveSsoToken() {
  if (!AUTH_URL) return null;
  try {
    const response = await fetch(`${AUTH_URL}/auth/resolve?app=${SSO_APP_KEY}`, {
      credentials: 'include',
    });
    if (!response.ok) return null;
    const data = await response.json();
    return data?.ok && data.token ? data.token : null;
  } catch {
    return null;
  }
}

/** End the portal session too, otherwise the next page load signs in again. */
export async function ssoLogout() {
  if (!AUTH_URL) return;
  try {
    await fetch(`${AUTH_URL}/auth/logout`, { method: 'POST', credentials: 'include' });
  } catch {
    /* auth service unreachable — local logout still proceeds */
  }
}
