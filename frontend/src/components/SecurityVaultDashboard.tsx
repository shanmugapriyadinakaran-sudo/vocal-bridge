import React, { useCallback, useEffect, useState } from 'react';
import {
  createVaultItem,
  deletePasskey,
  deleteVaultItem,
  listPasskeys,
  listVaultItems,
  logoutSession,
  refreshSessionCookie,
  type PasskeySummary,
  type VaultItem,
} from '../api/client';
import { isWebAuthnAvailable, registerPasskey } from '../api/webauthn';
import {
  deleteEncryptedLocalRecord,
  getEncryptedLocalRecord,
  listEncryptedLocalRecords,
  putEncryptedLocalRecord,
  type EncryptedLocalRecordMetadata,
} from '../security/encryptedDb';
import {
  deriveKeyFromPrfOutput,
  deriveKeyFromRecoverySecret,
  getOrCreateDeviceKey,
  type KeySourceMode,
} from '../security/localKeyManager';
import { verifyNoTokensInWebStorage, type AuthSession } from '../security/memoryAuth';
import { GestureWaveIcon, LockIcon, PasskeyIcon, ShieldCheckIcon, SignOutIcon, VaultIcon } from './Icons';

interface SecurityVaultDashboardProps {
  session: AuthSession;
  initialPrfKey: CryptoKey | null;
  onSessionUpdate: (session: AuthSession) => void;
  onLoggedOut: () => void;
}

export const SecurityVaultDashboard: React.FC<SecurityVaultDashboardProps> = ({
  session,
  initialPrfKey,
  onSessionUpdate,
  onLoggedOut,
}) => {
  const [passkeys, setPasskeys] = useState<PasskeySummary[]>([]);
  const [vaultItems, setVaultItems] = useState<VaultItem[]>([]);
  const [localRecords, setLocalRecords] = useState<EncryptedLocalRecordMetadata[]>([]);
  const [keyMode, setKeyMode] = useState<KeySourceMode>(initialPrfKey ? 'prf' : 'device');
  const [prfKey, setPrfKey] = useState<CryptoKey | null>(initialPrfKey);
  const [recoverySecret, setRecoverySecret] = useState('');
  const [recoveryKey, setRecoveryKey] = useState<CryptoKey | null>(null);
  const [decryptedPreview, setDecryptedPreview] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const webStorageClean = verifyNoTokensInWebStorage();

  const reloadAll = useCallback(async () => {
    try {
      const [keys, items, local] = await Promise.all([
        listPasskeys(),
        listVaultItems(),
        listEncryptedLocalRecords(session.user.id),
      ]);
      setPasskeys(keys);
      setVaultItems(items);
      setLocalRecords(local);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load vault state.');
    }
  }, [session.user.id]);

  useEffect(() => {
    void reloadAll();
  }, [reloadAll]);

  async function resolveActiveLocalKey(): Promise<CryptoKey> {
    if (keyMode === 'device') {
      return getOrCreateDeviceKey(session.user.id);
    }
    if (keyMode === 'prf') {
      if (!prfKey) {
        throw new Error('WebAuthn PRF key is not unlocked in this session. Select Device Key or Recovery Secret.');
      }
      return prfKey;
    }
    if (recoveryKey) {
      return recoveryKey;
    }
    const derived = await deriveKeyFromRecoverySecret(recoverySecret, session.user.id);
    setRecoveryKey(derived);
    return derived;
  }

  async function handleRotateToken(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      const rotated = await refreshSessionCookie();
      if (!rotated) {
        onLoggedOut();
        return;
      }
      onSessionUpdate(rotated);
      setStatusMessage('Rotated HttpOnly refresh token and minted a fresh in-memory JWT.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Token rotation failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleAddPasskey(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      const outcome = await registerPasskey({
        label: `Passkey #${passkeys.length + 1}`,
        authenticatedAttach: true,
      });
      onSessionUpdate(outcome.session);
      if (outcome.prfOutput) {
        const derived = await deriveKeyFromPrfOutput(outcome.prfOutput, outcome.session.user.id);
        setPrfKey(derived);
      }
      await reloadAll();
      setStatusMessage(
        outcome.prfSupported
          ? 'Registered passkey with WebAuthn PRF support.'
          : 'Registered passkey (authenticator uses Device Key / Recovery Secret for local AES-GCM).'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey registration failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveBackendSample(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      await createVaultItem('gesture_prototype', 'Sample [HELP] Shoulder Raise', {
        token: '[HELP]',
        shots: 3,
        confidenceThreshold: 0.82,
        centroid: [0.12, -0.34, 0.08, 0.45],
      });
      await reloadAll();
      setStatusMessage('Saved gesture prototype encrypted with per-user AES-256 DEK in SQLite.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save backend vault item.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveLocalSample(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      const key = await resolveActiveLocalKey();
      const recordId = `proto-${Date.now()}`;
      await putEncryptedLocalRecord(
        key,
        keyMode,
        session.user.id,
        'gesture_prototype',
        recordId,
        `Local [WATER] Prototype (${keyMode})`,
        {
          token: '[WATER]',
          enrolledAt: new Date().toISOString(),
          frames: [
            [0.01, 0.22, -0.15],
            [0.04, 0.28, -0.12],
          ],
        }
      );
      await reloadAll();
      setStatusMessage(`Encrypted offline prototype in IndexedDB using ${keyMode} AES-256-GCM key.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to encrypt offline IndexedDB record.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDecryptLocal(rec: EncryptedLocalRecordMetadata): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      const key = await resolveActiveLocalKey();
      const data = await getEncryptedLocalRecord<Record<string, unknown>>(
        key,
        session.user.id,
        rec.kind,
        rec.recordId
      );
      setDecryptedPreview(JSON.stringify(data, null, 2));
      setStatusMessage(`Decrypted "${rec.label}" from IndexedDB.`);
    } catch (err) {
      setError(
        err instanceof Error
          ? `Decryption failed (ensure matching key mode "${rec.keyMode}"): ${err.message}`
          : 'Decryption failed.'
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout(): Promise<void> {
    setBusy(true);
    await logoutSession();
    onLoggedOut();
  }

  return (
    <main className="mx-auto max-w-5xl space-y-6 px-4 py-8">
      <header className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border-2 border-slate-700 bg-surface-card p-6">
        <div className="flex items-center gap-4">
          <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-emerald-500 text-slate-950">
            <ShieldCheckIcon className="h-8 w-8" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-ink">
              Signed in: {session.user.display_name}
            </h1>
            <p className="text-base text-ink-muted">{session.user.email}</p>
          </div>
        </div>

        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleRotateToken()}
            className="flex min-h-[52px] items-center gap-2 rounded-xl border-2 border-sky-400 bg-sky-800 px-5 py-3 text-base font-bold text-white hover:bg-sky-700"
          >
            <LockIcon className="h-5 w-5" />
            <span>Rotate Token</span>
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleLogout()}
            className="flex min-h-[52px] items-center gap-2 rounded-xl border-2 border-rose-400 bg-rose-900 px-5 py-3 text-base font-bold text-white hover:bg-rose-800"
          >
            <SignOutIcon className="h-5 w-5" />
            <span>Sign Out</span>
          </button>
        </div>
      </header>

      {statusMessage && (
        <div role="status" className="rounded-xl border-2 border-emerald-400 bg-emerald-950 p-4 text-base text-emerald-100">
          {statusMessage}
        </div>
      )}

      {error && (
        <div role="alert" className="rounded-xl border-2 border-rose-400 bg-rose-950 p-4 text-base text-rose-100">
          {error}
        </div>
      )}

      <section className="grid grid-cols-1 gap-6 md:grid-cols-2">
        <div className="rounded-2xl border-2 border-slate-700 bg-surface-card p-6">
          <h2 className="flex items-center gap-2 text-xl font-bold text-ink">
            <LockIcon className="h-6 w-6 text-sky-400" />
            <span>Session Security Checks</span>
          </h2>
          <dl className="mt-4 space-y-3 text-base">
            <div className="flex justify-between gap-4 border-b border-slate-700 pb-2">
              <dt className="text-ink-muted">Access JWT Storage</dt>
              <dd className="font-bold text-emerald-300">React Memory Only</dd>
            </div>
            <div className="flex justify-between gap-4 border-b border-slate-700 pb-2">
              <dt className="text-ink-muted">localStorage / sessionStorage Clean</dt>
              <dd className={`font-bold ${webStorageClean ? 'text-emerald-300' : 'text-rose-300'}`}>
                {webStorageClean ? 'Verified Empty of Tokens' : 'Token Detected!'}
              </dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-ink-muted">Token Expires At</dt>
              <dd className="font-mono text-sm text-ink">
                {new Date(session.expiresAtMs).toLocaleTimeString()}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-2xl border-2 border-slate-700 bg-surface-card p-6">
          <div className="flex items-center justify-between gap-3">
            <h2 className="flex items-center gap-2 text-xl font-bold text-ink">
              <PasskeyIcon className="h-6 w-6 text-sky-400" />
              <span>Passkeys ({passkeys.length})</span>
            </h2>
            <button
              type="button"
              disabled={busy || !isWebAuthnAvailable()}
              onClick={() => void handleAddPasskey()}
              className="min-h-[48px] rounded-xl border-2 border-sky-400 bg-sky-700 px-4 py-2 text-base font-bold text-white hover:bg-sky-600 disabled:opacity-50"
            >
              Add Passkey
            </button>
          </div>
          <ul className="mt-4 space-y-2">
            {passkeys.length === 0 && (
              <li className="text-base text-ink-muted">No WebAuthn passkeys enrolled yet.</li>
            )}
            {passkeys.map((pk) => (
              <li
                key={pk.id}
                className="flex items-center justify-between gap-3 rounded-xl border border-slate-600 bg-surface-elevated p-3"
              >
                <div>
                  <p className="font-semibold text-ink">{pk.label}</p>
                  <p className="text-sm text-ink-muted">
                    PRF: {pk.prf_enabled ? 'Supported' : 'Device/Recovery Fallback'} · Uses: {pk.sign_count}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void deletePasskey(pk.id).then(reloadAll).catch((e) => setError(e.message))}
                  className="min-h-[44px] min-w-[44px] rounded-lg border border-rose-400 bg-rose-950 px-3 text-sm font-bold text-rose-100 hover:bg-rose-900"
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-6 md:grid-cols-2">
        <div className="rounded-2xl border-2 border-slate-700 bg-surface-card p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="flex items-center gap-2 text-xl font-bold text-ink">
              <VaultIcon className="h-6 w-6 text-emerald-400" />
              <span>Local IndexedDB Vault (AES-GCM)</span>
            </h2>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSaveLocalSample()}
              className="min-h-[48px] rounded-xl border-2 border-emerald-400 bg-emerald-700 px-4 py-2 text-base font-bold text-white hover:bg-emerald-600"
            >
              Encrypt Local Sample
            </button>
          </div>

          <div className="mt-4 space-y-3">
            <label htmlFor="local-key-mode" className="block text-base font-semibold text-ink">
              Offline Key Source
            </label>
            <select
              id="local-key-mode"
              value={keyMode}
              onChange={(e) => {
                setKeyMode(e.target.value as KeySourceMode);
                setError(null);
              }}
              className="min-h-[48px] w-full rounded-xl border-2 border-slate-500 bg-slate-950 px-3 text-base text-white"
            >
              <option value="device">Non-Extractable Device Key (IndexedDB CryptoKey)</option>
              <option value="prf">WebAuthn PRF Key {prfKey ? '(Unlocked)' : '(Requires PRF Passkey)'}</option>
              <option value="recovery">User Recovery Secret (PBKDF2-SHA256)</option>
            </select>

            {keyMode === 'recovery' && (
              <div className="flex gap-2">
                <input
                  type="password"
                  value={recoverySecret}
                  onChange={(e) => {
                    setRecoverySecret(e.target.value);
                    setRecoveryKey(null);
                  }}
                  placeholder="Enter recovery passphrase (min 8 chars)"
                  className="min-h-[48px] flex-1 rounded-xl border-2 border-slate-500 bg-slate-950 px-3 text-base text-white"
                />
              </div>
            )}
          </div>

          <ul className="mt-4 space-y-2">
            {localRecords.map((rec) => (
              <li
                key={rec.compositeKey}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-600 bg-surface-elevated p-3"
              >
                <div className="min-w-0">
                  <p className="font-semibold text-ink">{rec.label}</p>
                  <p className="truncate font-mono text-xs text-ink-muted">
                    AES-GCM ciphertext: {rec.ciphertextHexPreview}...
                  </p>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => void handleDecryptLocal(rec)}
                    className="min-h-[44px] min-w-[44px] rounded-lg border border-sky-400 bg-sky-900 px-3 text-sm font-bold text-white"
                  >
                    Decrypt
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void deleteEncryptedLocalRecord(session.user.id, rec.kind, rec.recordId).then(reloadAll)
                    }
                    className="min-h-[44px] min-w-[44px] rounded-lg border border-rose-400 bg-rose-950 px-3 text-sm font-bold text-rose-100"
                  >
                    Delete
                  </button>
                </div>
              </li>
            ))}
          </ul>

          {decryptedPreview && (
            <pre className="mt-4 overflow-auto rounded-xl border border-emerald-500 bg-slate-950 p-3 text-xs text-emerald-200">
              {decryptedPreview}
            </pre>
          )}
        </div>

        <div className="rounded-2xl border-2 border-slate-700 bg-surface-card p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="flex items-center gap-2 text-xl font-bold text-ink">
              <GestureWaveIcon className="h-6 w-6 text-amber-400" />
              <span>Backend SQLite Vault (AES-256 DEK)</span>
            </h2>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSaveBackendSample()}
              className="min-h-[48px] rounded-xl border-2 border-amber-400 bg-amber-700 px-4 py-2 text-base font-bold text-white hover:bg-amber-600"
            >
              Save Encrypted Sample
            </button>
          </div>
          <p className="mt-2 text-sm text-ink-muted">
            Each record is encrypted at rest using a per-user 256-bit DEK wrapped by backend <code>MASTER_KEK_B64</code>.
          </p>

          <ul className="mt-4 space-y-2">
            {vaultItems.map((item) => (
              <li
                key={item.id}
                className="flex items-center justify-between gap-3 rounded-xl border border-slate-600 bg-surface-elevated p-3"
              >
                <div className="min-w-0">
                  <p className="font-semibold text-ink">{item.label}</p>
                  <p className="truncate font-mono text-xs text-ink-muted">
                    Ciphertext: {item.ciphertext_preview_hex}... · Token:{' '}
                    {String(item.payload.token ?? item.item_type)}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void deleteVaultItem(item.id).then(reloadAll)}
                  className="min-h-[44px] min-w-[44px] rounded-lg border border-rose-400 bg-rose-950 px-3 text-sm font-bold text-rose-100"
                >
                  Delete
                </button>
              </li>
            ))}
          </ul>
        </div>
      </section>
    </main>
  );
};
