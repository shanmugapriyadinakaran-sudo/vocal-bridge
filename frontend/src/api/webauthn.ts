import { apiFetch, type AuthResponsePayload } from './client';
import { setMemorySession, type AuthSession } from '../security/memoryAuth';

interface PasskeyOptionsResponse {
  challenge_id: string;
  options: Record<string, unknown>;
}

const PRF_SALT_BYTES = new TextEncoder().encode('vocalbridge-prf-vault-key-v1');

function base64UrlToBuffer(b64url: string): ArrayBuffer {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeCreationOptions(raw: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const userObj = raw.user as Record<string, unknown>;
  const exclude = (raw.excludeCredentials as Array<Record<string, unknown>> | undefined) ?? [];

  return {
    ...(raw as unknown as PublicKeyCredentialCreationOptions),
    challenge: base64UrlToBuffer(String(raw.challenge)),
    user: {
      ...(userObj as unknown as PublicKeyCredentialUserEntity),
      id: base64UrlToBuffer(String(userObj.id)),
    },
    excludeCredentials: exclude.map((c) => ({
      ...(c as unknown as PublicKeyCredentialDescriptor),
      id: base64UrlToBuffer(String(c.id)),
    })),
    extensions: {
      ...((raw.extensions as AuthenticationExtensionsClientInputs | undefined) ?? {}),
      prf: { eval: { first: PRF_SALT_BYTES } },
    } as AuthenticationExtensionsClientInputs,
  };
}

function decodeRequestOptions(raw: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const allow = (raw.allowCredentials as Array<Record<string, unknown>> | undefined) ?? [];
  return {
    ...(raw as unknown as PublicKeyCredentialRequestOptions),
    challenge: base64UrlToBuffer(String(raw.challenge)),
    allowCredentials: allow.map((c) => ({
      ...(c as unknown as PublicKeyCredentialDescriptor),
      id: base64UrlToBuffer(String(c.id)),
    })),
    extensions: {
      ...((raw.extensions as AuthenticationExtensionsClientInputs | undefined) ?? {}),
      prf: { eval: { first: PRF_SALT_BYTES } },
    } as AuthenticationExtensionsClientInputs,
  };
}

function serializeRegistrationCredential(cred: PublicKeyCredential): Record<string, unknown> {
  const resp = cred.response as AuthenticatorAttestationResponse;
  const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : [];
  return {
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      attestationObject: bufferToBase64Url(resp.attestationObject),
      transports,
    },
  };
}

function serializeAuthenticationCredential(cred: PublicKeyCredential): Record<string, unknown> {
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      authenticatorData: bufferToBase64Url(resp.authenticatorData),
      signature: bufferToBase64Url(resp.signature),
      userHandle: resp.userHandle ? bufferToBase64Url(resp.userHandle) : null,
    },
  };
}

function extractPrfOutput(cred: PublicKeyCredential): ArrayBuffer | null {
  const ext = cred.getClientExtensionResults() as {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
  };
  return ext.prf?.results?.first ?? null;
}

export interface PasskeyAuthOutcome {
  session: AuthSession;
  prfOutput: ArrayBuffer | null;
  prfSupported: boolean;
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials !== 'undefined'
  );
}

export async function registerPasskey(params: {
  email?: string;
  displayName?: string;
  label?: string;
  authenticatedAttach?: boolean;
}): Promise<PasskeyAuthOutcome> {
  if (!isWebAuthnAvailable()) {
    throw new Error('WebAuthn passkeys are not supported in this browser context.');
  }

  const optsResp = await apiFetch<PasskeyOptionsResponse>(
    '/api/v1/auth/webauthn/register/options',
    {
      method: 'POST',
      body: JSON.stringify({
        email: params.email || null,
        display_name: params.displayName || null,
        label: params.label || 'Primary Passkey',
      }),
    },
    Boolean(params.authenticatedAttach)
  );

  const publicKey = decodeCreationOptions(optsResp.options);
  const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!credential) {
    throw new Error('Passkey creation was cancelled.');
  }

  const ext = credential.getClientExtensionResults() as {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
  };
  const prfOutput = ext.prf?.results?.first ?? null;
  const prfSupported = Boolean(ext.prf?.enabled || prfOutput);

  const authResp = await apiFetch<AuthResponsePayload>(
    '/api/v1/auth/webauthn/register/verify',
    {
      method: 'POST',
      body: JSON.stringify({
        challenge_id: optsResp.challenge_id,
        credential: serializeRegistrationCredential(credential),
        label: params.label || 'Primary Passkey',
        prf_enabled: prfSupported,
      }),
    },
    Boolean(params.authenticatedAttach)
  );

  const session = setMemorySession(authResp.access_token, authResp.expires_in, authResp.user);
  return { session, prfOutput, prfSupported };
}

export async function loginWithPasskey(email?: string): Promise<PasskeyAuthOutcome> {
  if (!isWebAuthnAvailable()) {
    throw new Error('WebAuthn passkeys are not supported in this browser context.');
  }

  const optsResp = await apiFetch<PasskeyOptionsResponse>(
    '/api/v1/auth/webauthn/login/options',
    {
      method: 'POST',
      body: JSON.stringify({ email: email?.trim() ? email.trim() : null }),
    },
    false
  );

  const publicKey = decodeRequestOptions(optsResp.options);
  const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!credential) {
    throw new Error('Passkey sign-in was cancelled.');
  }

  const prfOutput = extractPrfOutput(credential);

  const authResp = await apiFetch<AuthResponsePayload>(
    '/api/v1/auth/webauthn/login/verify',
    {
      method: 'POST',
      body: JSON.stringify({
        challenge_id: optsResp.challenge_id,
        credential: serializeAuthenticationCredential(credential),
      }),
    },
    false
  );

  const session = setMemorySession(authResp.access_token, authResp.expires_in, authResp.user);
  return { session, prfOutput, prfSupported: Boolean(prfOutput) };
}
