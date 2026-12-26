import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AuthCapabilities, AuthUser, TokenResponse } from '../types/auth';
import {
  getInMemoryAccessToken,
  hasCsrfCookie,
  registerAuthClientHooks,
  setInMemoryAccessToken,
} from '../services/apiClient';
import { authService } from '../services/authService';

const SAFE_INTERNAL_HASH_RE = /^#\/[a-zA-Z0-9\-/]*(?:\?[a-zA-Z0-9_=&%.\-]*)?$/;

export function sanitizeInternalHash(rawHash: string | null | undefined, fallback = '#/dashboard'): string {
  if (!rawHash || typeof rawHash !== 'string') return fallback;
  const trimmed = rawHash.trim();
  if (!SAFE_INTERNAL_HASH_RE.test(trimmed)) return fallback;
  if (trimmed.includes('//') || trimmed.startsWith('#//')) return fallback;
  if (trimmed.startsWith('#/login') || trimmed.startsWith('#/forgot-password') || trimmed.startsWith('#/reset-password')) {
    return fallback;
  }
  return trimmed;
}

interface AuthContextValue {
  user: AuthUser | null;
  isAuthenticated: boolean;
  isInitializing: boolean;
  sessionExpired: boolean;
  mustChangePassword: boolean;
  capabilities: AuthCapabilities;
  intendedHash: string;
  setIntendedHash: (hash: string) => void;
  consumeIntendedHash: () => string;
  dismissSessionExpired: () => void;
  login: (email: string, password: string) => Promise<AuthUser>;
  logout: () => Promise<void>;
  logoutAll: () => Promise<void>;
  refreshSession: () => Promise<boolean>;
  refreshMe: () => Promise<AuthUser | null>;
  setForbiddenNotifier: (handler: ((detail: string) => void) | null) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [isInitializing, setIsInitializing] = useState<boolean>(true);
  const [sessionExpired, setSessionExpired] = useState<boolean>(false);
  const [intendedHash, setIntendedHashState] = useState<string>('#/dashboard');
  const [capabilities, setCapabilities] = useState<AuthCapabilities>({
    email_reset_available: false,
    registration_enabled: false,
  });
  const forbiddenHandlerRef = useRef<((detail: string) => void) | null>(null);

  const setIntendedHash = useCallback((hash: string) => {
    setIntendedHashState(sanitizeInternalHash(hash, '#/dashboard'));
  }, []);

  const consumeIntendedHash = useCallback(() => {
    const safe = sanitizeInternalHash(intendedHash, '#/dashboard');
    setIntendedHashState('#/dashboard');
    return safe;
  }, [intendedHash]);

  const setForbiddenNotifier = useCallback((handler: ((detail: string) => void) | null) => {
    forbiddenHandlerRef.current = handler;
  }, []);

  useEffect(() => {
    registerAuthClientHooks(
      (tokenRes: TokenResponse | null, expired: boolean) => {
        if (tokenRes?.user) {
          setUser(tokenRes.user);
          setSessionExpired(false);
        } else {
          setUser(null);
          if (expired) {
            setSessionExpired(true);
          }
        }
      },
      (detail: string) => {
        forbiddenHandlerRef.current?.(detail);
      }
    );
    return () => {
      registerAuthClientHooks(null, null);
    };
  }, []);

  useEffect(() => {
    let active = true;
    const bootstrapAuth = async () => {
      try {
        const caps = await authService.getCapabilities();
        if (active) setCapabilities(caps);

        if (hasCsrfCookie()) {
          const refreshed = await authService.refresh();
          if (active && refreshed?.user) {
            setUser(refreshed.user);
          }
        }
      } finally {
        if (active) setIsInitializing(false);
      }
    };
    void bootstrapAuth();
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async (email: string, password: string): Promise<AuthUser> => {
    const res = await authService.login(email, password);
    setUser(res.user);
    setSessionExpired(false);
    return res.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await authService.logout();
    } finally {
      setInMemoryAccessToken(null);
      setUser(null);
      setSessionExpired(false);
      setIntendedHashState('#/dashboard');
    }
  }, []);

  const logoutAll = useCallback(async () => {
    try {
      await authService.logoutAll();
    } finally {
      setInMemoryAccessToken(null);
      setUser(null);
      setSessionExpired(false);
      setIntendedHashState('#/dashboard');
    }
  }, []);

  const refreshSession = useCallback(async (): Promise<boolean> => {
    const res = await authService.refresh();
    if (res?.user) {
      setUser(res.user);
      setSessionExpired(false);
      return true;
    }
    setUser(null);
    return false;
  }, []);

  const refreshMe = useCallback(async (): Promise<AuthUser | null> => {
    if (!getInMemoryAccessToken()) return null;
    try {
      const fresh = await authService.getMe();
      setUser(fresh);
      return fresh;
    } catch {
      return null;
    }
  }, []);

  const dismissSessionExpired = useCallback(() => {
    setSessionExpired(false);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      isAuthenticated: Boolean(user && getInMemoryAccessToken()),
      isInitializing,
      sessionExpired,
      mustChangePassword: Boolean(user?.must_change_password),
      capabilities,
      intendedHash,
      setIntendedHash,
      consumeIntendedHash,
      dismissSessionExpired,
      login,
      logout,
      logoutAll,
      refreshSession,
      refreshMe,
      setForbiddenNotifier,
    }),
    [
      user,
      isInitializing,
      sessionExpired,
      capabilities,
      intendedHash,
      setIntendedHash,
      consumeIntendedHash,
      dismissSessionExpired,
      login,
      logout,
      logoutAll,
      refreshSession,
      refreshMe,
      setForbiddenNotifier,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
