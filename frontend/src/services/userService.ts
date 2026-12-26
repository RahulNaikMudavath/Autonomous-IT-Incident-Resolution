import { AdminResetResult, AuthUser, UserListResponse, UserRole } from '../types/auth';
import { apiJson } from './apiClient';

export const userService = {
  async listUsers(params: {
    q?: string;
    role?: string;
    status?: string;
    page?: number;
    perPage?: number;
  }): Promise<UserListResponse> {
    const qs = new URLSearchParams();
    if (params.q) qs.set('q', params.q);
    if (params.role && params.role !== 'all') qs.set('role', params.role);
    if (params.status && params.status !== 'all') qs.set('status', params.status);
    qs.set('page', String(params.page ?? 1));
    qs.set('per_page', String(params.perPage ?? 10));
    return apiJson<UserListResponse>(`/api/users?${qs.toString()}`);
  },

  async createUser(payload: {
    full_name: string;
    email: string;
    password: string;
    role: UserRole;
    is_active: boolean;
    must_change_password: boolean;
  }): Promise<AuthUser> {
    return apiJson<AuthUser>('/api/users', {
      method: 'POST',
      retryOn401: false,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  async updateUser(
    userId: string,
    payload: {
      full_name?: string;
      email?: string;
      role?: UserRole;
      is_active?: boolean;
      must_change_password?: boolean;
    }
  ): Promise<AuthUser> {
    return apiJson<AuthUser>(`/api/users/${encodeURIComponent(userId)}`, {
      method: 'PATCH',
      retryOn401: false,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  async activateUser(userId: string): Promise<AuthUser> {
    return apiJson<AuthUser>(`/api/users/${encodeURIComponent(userId)}/activate`, {
      method: 'POST',
      retryOn401: false,
    });
  },

  async deactivateUser(userId: string): Promise<AuthUser> {
    return apiJson<AuthUser>(`/api/users/${encodeURIComponent(userId)}/deactivate`, {
      method: 'POST',
      retryOn401: false,
    });
  },

  async revokeUserSessions(userId: string): Promise<{ ok: boolean; revoked_sessions: number }> {
    return apiJson<{ ok: boolean; revoked_sessions: number }>(
      `/api/users/${encodeURIComponent(userId)}/revoke-sessions`,
      { method: 'POST', retryOn401: false }
    );
  },

  async initiatePasswordReset(userId: string, temporaryPassword?: string): Promise<AdminResetResult> {
    return apiJson<AdminResetResult>(
      `/api/users/${encodeURIComponent(userId)}/initiate-password-reset`,
      {
        method: 'POST',
        retryOn401: false,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(temporaryPassword ? { temporary_password: temporaryPassword } : {}),
      }
    );
  },
};
