/**
 * In-memory JWT access token store.
 * Access tokens MUST remain exclusively in JS memory — never localStorage or sessionStorage.
 */

export interface UserSummary {
  id: string;
  email: string;
  display_name: string;
  created_at: string;
}

export interface AuthSession {
  accessToken: string;
  expiresAtMs: number;
  user: UserSummary;
}

let activeSession: AuthSession | null = null;

export function setMemorySession(
  accessToken: string,
  expiresInSeconds: number,
  user: UserSummary
): AuthSession {
  activeSession = {
    accessToken,
    expiresAtMs: Date.now() + expiresInSeconds * 1000,
    user,
  };
  return activeSession;
}

export function getMemorySession(): AuthSession | null {
  return activeSession;
}

export function getAccessToken(): string | null {
  if (!activeSession) {
    return null;
  }
  return activeSession.accessToken;
}

export function clearMemorySession(): void {
  activeSession = null;
}

export function isAccessTokenExpiringSoon(bufferMs = 20_000): boolean {
  if (!activeSession) {
    return true;
  }
  return Date.now() + bufferMs >= activeSession.expiresAtMs;
}

export function verifyNoTokensInWebStorage(): boolean {
  const check = (storage: Storage | undefined): boolean => {
    if (!storage) return true;
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i) ?? '';
      const v = storage.getItem(k) ?? '';
      if (
        k.toLowerCase().includes('token') ||
        k.toLowerCase().includes('jwt') ||
        v.startsWith('eyJ')
      ) {
        return false;
      }
    }
    return true;
  };
  return check(globalThis.localStorage) && check(globalThis.sessionStorage);
}
