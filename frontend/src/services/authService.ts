import {
  AuthCapabilities,
  AuthSession,
  AuthUser,
  TokenResponse,
} from '../types/auth';
import {
  apiJson,
  apiFetch,
  refreshAccessTokenCoordinated,
  setInMemoryAccessToken,
} from './apiClient';

export const authService = {
  async getCapabilities(): Promise<AuthCapabilities> {
    try {
      return await apiJson<AuthCapabilities>('/api/auth/capabilities', { skipAuth: true });
    } catch {
      return { email_reset_available: false, registration_enabled: false };
    }
  },

  async login(email: string, password: string): Promise<TokenResponse> {
    const data = await apiJson<TokenResponse>('/api/auth/login', {
      method: 'POST',
      skipAuth: true,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: email.trim(), password }),
    });
    setInMemoryAccessToken(data.access_token);
    return data;
  },

  async refresh(): Promise<TokenResponse | null> {
    return refreshAccessTokenCoordinated();
  },

  async logout(): Promise<void> {
    try {
      await apiFetch('/api/auth/logout', {
        method: 'POST',
        retryOn401: false,
      });
    } finally {
      setInMemoryAccessToken(null);
    }
  },

  async logoutAll(): Promise<{ ok: boolean; revoked_sessions: number }> {
    try {
      return await apiJson<{ ok: boolean; revoked_sessions: number }>('/api/auth/logout-all', {
        method: 'POST',
        retryOn401: false,
      });
    } finally {
      setInMemoryAccessToken(null);
    }
  },

  async getMe(): Promise<AuthUser> {
    return apiJson<AuthUser>('/api/auth/me');
  },

  async changePassword(currentPassword: string, newPassword: string): Promise<AuthUser> {
    return apiJson<AuthUser>('/api/auth/change-password', {
      method: 'POST',
      retryOn401: false,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });
  },

  async forgotPassword(email: string): Promise<{ ok: boolean; message: string }> {
    return apiJson<{ ok: boolean; message: string }>('/api/auth/forgot-password', {
      method: 'POST',
      skipAuth: true,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: email.trim() }),
    });
  },

  async resetPassword(token: string, newPassword: string): Promise<{ ok: boolean; message: string }> {
    return apiJson<{ ok: boolean; message: string }>('/api/auth/reset-password', {
      method: 'POST',
      skipAuth: true,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: token.trim(), new_password: newPassword }),
    });
  },

  async listSessions(): Promise<AuthSession[]> {
    const res = await apiJson<{ items: AuthSession[] }>('/api/auth/sessions');
    return res.items;
  },

  async revokeSession(sessionId: string): Promise<void> {
    await apiJson(`/api/auth/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
      retryOn401: false,
    });
  },

  async getProfile(): Promise<AuthUser> {
    return apiJson<AuthUser>('/api/profile');
  },

  async updateProfile(fullName: string): Promise<AuthUser> {
    return apiJson<AuthUser>('/api/profile', {
      method: 'PATCH',
      retryOn401: false,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ full_name: fullName.trim() }),
    });
  },
};
