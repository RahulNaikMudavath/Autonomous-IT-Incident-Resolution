import { AuthUser, TokenResponse } from '../types/auth';

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

export interface ApiRequestOptions extends RequestInit {
  skipAuth?: boolean;
  retryOn401?: boolean;
  _retried?: boolean;
}

type TokenRefreshListener = (token: TokenResponse | null, expired: boolean) => void;
type ForbiddenListener = (detail: string) => void;

let inMemoryAccessToken: string | null = null;
let inflightRefresh: Promise<TokenResponse | null> | null = null;
let onRefreshListener: TokenRefreshListener | null = null;
let onForbiddenListener: ForbiddenListener | null = null;

export function setInMemoryAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getInMemoryAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function registerAuthClientHooks(
  refreshListener: TokenRefreshListener | null,
  forbiddenListener: ForbiddenListener | null
): void {
  onRefreshListener = refreshListener;
  onForbiddenListener = forbiddenListener;
}

export function getCookieValue(name: string): string | null {
  if (typeof document === 'undefined' || !document.cookie) return null;
  const cookies = document.cookie.split(';');
  for (const part of cookies) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function hasCsrfCookie(): boolean {
  return Boolean(getCookieValue('aegis_csrf_token'));
}

export async function refreshAccessTokenCoordinated(): Promise<TokenResponse | null> {
  if (inflightRefresh) {
    return inflightRefresh;
  }

  inflightRefresh = (async () => {
    try {
      const csrf = getCookieValue('aegis_csrf_token');
      const headers = new Headers();
      if (csrf) {
        headers.set('X-CSRF-Token', csrf);
      }
      const res = await fetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'include',
        headers,
      });
      if (!res.ok) {
        inMemoryAccessToken = null;
        onRefreshListener?.(null, res.status === 401);
        return null;
      }
      const data = (await res.json()) as TokenResponse;
      inMemoryAccessToken = data.access_token;
      onRefreshListener?.(data, false);
      return data;
    } catch {
      return null;
    } finally {
      inflightRefresh = null;
    }
  })();

  return inflightRefresh;
}

async function parseErrorDetail(res: Response, fallback: string): Promise<string> {
  try {
    const data = await res.clone().json();
    if (data && typeof data.detail === 'string') return data.detail;
  } catch {
    // ignore JSON errors
  }
  return fallback;
}

export async function apiFetch(input: string, init: ApiRequestOptions = {}): Promise<Response> {
  const {
    skipAuth = false,
    retryOn401,
    _retried = false,
    headers: rawHeaders,
    method = 'GET',
    ...rest
  } = init;

  const upperMethod = method.toUpperCase();
  const isIdempotent = upperMethod === 'GET' || upperMethod === 'HEAD' || upperMethod === 'OPTIONS';
  const canRetry401 = typeof retryOn401 === 'boolean' ? retryOn401 : isIdempotent;

  const headers = new Headers(rawHeaders || {});
  if (!skipAuth && inMemoryAccessToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${inMemoryAccessToken}`);
  }
  const csrf = getCookieValue('aegis_csrf_token');
  if (csrf && !isIdempotent && !headers.has('X-CSRF-Token')) {
    headers.set('X-CSRF-Token', csrf);
  }

  const res = await fetch(input, {
    ...rest,
    method: upperMethod,
    credentials: 'include',
    headers,
  });

  if (res.status === 401 && !skipAuth && !_retried && canRetry401) {
    const refreshed = await refreshAccessTokenCoordinated();
    if (refreshed?.access_token) {
      return apiFetch(input, {
        ...init,
        _retried: true,
      });
    }
    return res;
  }

  if (res.status === 401 && !skipAuth && _retried) {
    inMemoryAccessToken = null;
    onRefreshListener?.(null, true);
  }

  if (res.status === 403) {
    const detail = await parseErrorDetail(res, 'Insufficient permissions for this action.');
    onForbiddenListener?.(detail);
  }

  return res;
}

export async function apiJson<T>(input: string, init: ApiRequestOptions = {}): Promise<T> {
  const res = await apiFetch(input, init);
  if (!res.ok) {
    const detail = await parseErrorDetail(res, `Request failed with status ${res.status}`);
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

export type { AuthUser };
