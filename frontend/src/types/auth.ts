export type UserRole = 'ADMIN' | 'OPERATOR' | 'ANALYST' | 'VIEWER';

export interface AuthUser {
  id: string;
  full_name: string;
  email: string;
  role: UserRole;
  is_active: boolean;
  must_change_password: boolean;
  locked_until?: string | null;
  last_login_at?: string | null;
  password_changed_at: string;
  created_at: string;
  updated_at: string;
  created_by?: string | null;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: AuthUser;
}

export interface AuthSession {
  id: string;
  created_at: string;
  expires_at: string;
  last_used_at?: string | null;
  revoked_at?: string | null;
  revoke_reason?: string | null;
  ip_address?: string | null;
  user_agent?: string | null;
  is_current: boolean;
  is_active: boolean;
}

export interface UserStats {
  total: number;
  active: number;
  inactive: number;
}

export interface UserListResponse {
  total: number;
  page: number;
  per_page: number;
  stats: UserStats;
  items: AuthUser[];
}

export interface AuthCapabilities {
  email_reset_available: boolean;
  registration_enabled: boolean;
}

export interface AdminResetResult {
  ok: boolean;
  delivery_method: 'email' | 'admin_temporary_password';
  email_sent: boolean;
  must_change_password: boolean;
  temporary_password?: string;
  message: string;
}
