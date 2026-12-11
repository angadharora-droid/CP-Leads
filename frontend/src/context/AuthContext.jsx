import {
  createContext,
  useContext,
  useEffect,
  useState,
  useCallback,
} from 'react';
import api, {
  setAccessToken,
  getStoredRefreshToken,
  setStoredRefreshToken,
  performRefresh,
  registerAuthFailureHandler,
} from '@/lib/api';
import { resolveSsoToken, ssoLogout } from '@/lib/sso';

const AuthContext = createContext(null);

// Non-sensitive marker that a refresh session *might* exist. The refresh token
// itself is an httpOnly cookie JS can't read, so we use this flag to avoid
// firing /auth/refresh (and logging a 401) on a logged-out first visit.
const SESSION_HINT_KEY = 'cph_has_session';
const hasSessionHint = () => {
  try {
    return localStorage.getItem(SESSION_HINT_KEY) === '1';
  } catch {
    return false;
  }
};
const setSessionHint = (on) => {
  try {
    if (on) localStorage.setItem(SESSION_HINT_KEY, '1');
    else localStorage.removeItem(SESSION_HINT_KEY);
  } catch {
    /* storage unavailable — refresh-on-load just falls back to a 401 */
  }
};

// One-time silent session restore, deduped at module scope. React 18 StrictMode
// double-mounts effects in dev (and tabs/HMR can remount the provider); sharing
// a SINGLE promise guarantees exactly one /auth/refresh call — which both avoids
// refresh-token rotation tripping reuse-detection and prevents the stuck spinner
// a per-mount cancel flag would otherwise cause. Resolves to the user (or null).
let bootstrapPromise = null;
function bootstrapAuth() {
  if (!bootstrapPromise) {
    bootstrapPromise = (async () => {
      const restoredUser = await restoreLocalSession();
      if (restoredUser) return restoredUser;
      // No local session: accept the portal's sign-on if the visitor has one
      // (no-op unless VITE_AUTH_URL is set), otherwise stay logged out.
      return signInViaSso();
    })();
  }
  return bootstrapPromise;
}

// Silent restore of an existing local session. Resolves to the user (or null).
async function restoreLocalSession() {
  // A stored refresh token or the cookie hint means a session may exist.
  if (!hasSessionHint() && !getStoredRefreshToken()) return null;
  try {
    await performRefresh();
    const meRes = await api.get('/auth/me');
    return meRes?.data?.data?.user ?? null;
  } catch {
    // No valid session (never logged in, or token expired) — stay logged out.
    setAccessToken(null);
    setStoredRefreshToken(null);
    setSessionHint(false);
    return null;
  }
}

// Central sign-on: exchange the portal cookie for a hand-off token, then for a
// normal session via /auth/sso. Stores the result exactly as `login` does.
// Resolves to the user, or null on any miss (SSO off, not signed in, not linked).
async function signInViaSso() {
  const token = await resolveSsoToken();
  if (!token) return null;
  try {
    const res = await api.post('/auth/sso', { token });
    const { accessToken, refreshToken, user } = res?.data?.data ?? {};
    if (!user) return null;
    setAccessToken(accessToken ?? null);
    setStoredRefreshToken(refreshToken ?? null);
    setSessionHint(true);
    return user;
  } catch {
    return null;
  }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  // Clear auth state (used by the global auth-failure handler and logout).
  const clearAuth = useCallback(() => {
    setAccessToken(null);
    setStoredRefreshToken(null);
    setUser(null);
    setSessionHint(false);
  }, []);

  // Register the handler that api.js calls when a refresh ultimately fails.
  useEffect(() => {
    registerAuthFailureHandler(() => {
      clearAuth();
    });
  }, [clearAuth]);

  // On mount: restore any existing session via the single deduped attempt.
  // StrictMode may mount this twice; both share one /auth/refresh and whichever
  // mount is still alive when it resolves clears the loading state.
  useEffect(() => {
    let cancelled = false;
    bootstrapAuth().then((restoredUser) => {
      if (cancelled) return;
      setUser(restoredUser);
      setIsLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // `identifier` is an email or login ID for any user, or a phone number for admins.
  const login = useCallback(async (identifier, password) => {
    const res = await api.post('/auth/login', { identifier, password });
    const {
      accessToken,
      refreshToken,
      user: loggedInUser,
    } = res?.data?.data ?? {};
    setAccessToken(accessToken ?? null);
    setStoredRefreshToken(refreshToken ?? null);
    setUser(loggedInUser ?? null);
    setSessionHint(true);
    return loggedInUser ?? null;
  }, []);

  const logout = useCallback(async () => {
    // Also end the portal session, otherwise the next page load would sign
    // straight back in through SSO. No-op unless VITE_AUTH_URL is set.
    ssoLogout();
    try {
      // Send the stored token too so the server can revoke the session even
      // when the httpOnly cookie was blocked (cross-origin browsers).
      const storedToken = getStoredRefreshToken();
      await api.post(
        '/auth/logout',
        storedToken ? { refreshToken: storedToken } : {}
      );
    } catch {
      /* ignore — clear local state regardless */
    } finally {
      clearAuth();
    }
  }, [clearAuth]);

  const changePassword = useCallback(async (currentPassword, newPassword) => {
    await api.post('/auth/change-password', { currentPassword, newPassword });
  }, []);

  const refreshUser = useCallback(async () => {
    const meRes = await api.get('/auth/me');
    const nextUser = meRes?.data?.data?.user ?? null;
    setUser(nextUser);
    return nextUser;
  }, []);

  const value = {
    user,
    isLoading,
    isAuthenticated: !!user,
    login,
    logout,
    changePassword,
    refreshUser,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within an AuthProvider');
  return ctx;
}

export default AuthContext;
