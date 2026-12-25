/**
 * Authenticated API client.
 * Access tokens stay in JS memory (memoryAuth.ts).
 * Refresh tokens are rotated strictly via HttpOnly SameSite=Strict cookies.
 */
import {
  clearMemorySession,
  getAccessToken,
  isAccessTokenExpiringSoon,
  setMemorySession,
  type AuthSession,
  type UserSummary,
} from '../security/memoryAuth';

export interface AuthResponsePayload {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  user: UserSummary;
}

export interface VaultItem {
  id: string;
  item_type: 'gesture_prototype' | 'voice_profile';
  label: string;
  payload: Record<string, unknown>;
  ciphertext_preview_hex: string;
  created_at: string;
  updated_at: string;
}

export interface PasskeySummary {
  id: string;
  label: string;
  prf_enabled: boolean;
  sign_count: number;
  created_at: string;
  last_used_at: string | null;
}

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let refreshInFlight: Promise<AuthSession | null> | null = null;

async function parseError(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { detail?: unknown };
    if (typeof data.detail === 'string') return data.detail;
    if (Array.isArray(data.detail)) {
      return data.detail.map((d: { msg?: string }) => d.msg ?? 'Validation error').join('; ');
    }
  } catch {
    // ignore JSON parse failure
  }
  return `Request failed (${res.status})`;
}

export async function refreshSessionCookie(): Promise<AuthSession | null> {
  if (refreshInFlight) {
    return refreshInFlight;
  }
  refreshInFlight = (async () => {
    try {
      const res = await fetch('/api/v1/auth/refresh', {
        method: 'POST',
        credentials: 'include',
      });
      if (!res.ok) {
        clearMemorySession();
        return null;
      }
      const data = (await res.json()) as AuthResponsePayload;
      return setMemorySession(data.access_token, data.expires_in, data.user);
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  requiresAuth = true
): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }

  if (requiresAuth) {
    if (!getAccessToken() || isAccessTokenExpiringSoon()) {
      await refreshSessionCookie();
    }
    const token = getAccessToken();
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }
  }

  let res = await fetch(path, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (requiresAuth && res.status === 401) {
    const refreshed = await refreshSessionCookie();
    if (refreshed) {
      headers.set('Authorization', `Bearer ${refreshed.accessToken}`);
      res = await fetch(path, {
        ...options,
        headers,
        credentials: 'include',
      });
    }
  }

  if (!res.ok) {
    throw new ApiError(res.status, await parseError(res));
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export async function registerWithPassword(
  email: string,
  displayName: string,
  password: string
): Promise<AuthSession> {
  const data = await apiFetch<AuthResponsePayload>(
    '/api/v1/auth/register',
    {
      method: 'POST',
      body: JSON.stringify({ email, display_name: displayName, password }),
    },
    false
  );
  return setMemorySession(data.access_token, data.expires_in, data.user);
}

export async function loginWithPassword(
  email: string,
  password: string
): Promise<AuthSession> {
  const data = await apiFetch<AuthResponsePayload>(
    '/api/v1/auth/login',
    {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    },
    false
  );
  return setMemorySession(data.access_token, data.expires_in, data.user);
}

export async function logoutSession(): Promise<void> {
  try {
    await apiFetch<void>('/api/v1/auth/logout', { method: 'POST' }, false);
  } finally {
    clearMemorySession();
  }
}

export function listVaultItems(): Promise<VaultItem[]> {
  return apiFetch<VaultItem[]>('/api/v1/vault/items');
}

export function createVaultItem(
  itemType: 'gesture_prototype' | 'voice_profile',
  label: string,
  payload: Record<string, unknown>
): Promise<VaultItem> {
  return apiFetch<VaultItem>('/api/v1/vault/items', {
    method: 'POST',
    body: JSON.stringify({ item_type: itemType, label, payload }),
  });
}

export function deleteVaultItem(id: string): Promise<void> {
  return apiFetch<void>(`/api/v1/vault/items/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function listPasskeys(): Promise<PasskeySummary[]> {
  return apiFetch<PasskeySummary[]>('/api/v1/auth/webauthn/credentials');
}

export function deletePasskey(id: string): Promise<void> {
  return apiFetch<void>(`/api/v1/auth/webauthn/credentials/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}
