import React, { useState } from 'react';
import { loginWithPassword, registerWithPassword } from '../api/client';
import { isWebAuthnAvailable, loginWithPasskey, registerPasskey } from '../api/webauthn';
import { deriveKeyFromPrfOutput } from '../security/localKeyManager';
import type { AuthSession } from '../security/memoryAuth';
import { GestureWaveIcon, LockIcon, PasskeyIcon, ShieldCheckIcon } from './Icons';

interface AuthScreenProps {
  onAuthenticated: (session: AuthSession, prfKey: CryptoKey | null) => void;
}

type AuthTab = 'passkey-login' | 'passkey-register' | 'password-login' | 'password-register';

export const AuthScreen: React.FC<AuthScreenProps> = ({ onAuthenticated }) => {
  const [tab, setTab] = useState<AuthTab>('passkey-login');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [passkeyLabel, setPasskeyLabel] = useState('Windows Hello / Device Passkey');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const webAuthnReady = isWebAuthnAvailable();

  async function handleSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (tab === 'passkey-login') {
        const outcome = await loginWithPasskey(email);
        const prfKey = outcome.prfOutput
          ? await deriveKeyFromPrfOutput(outcome.prfOutput, outcome.session.user.id)
          : null;
        onAuthenticated(outcome.session, prfKey);
      } else if (tab === 'passkey-register') {
        if (!email.trim() || !displayName.trim()) {
          throw new Error('Email and display name are required for passkey registration.');
        }
        const outcome = await registerPasskey({
          email: email.trim(),
          displayName: displayName.trim(),
          label: passkeyLabel.trim() || 'Primary Passkey',
          authenticatedAttach: false,
        });
        const prfKey = outcome.prfOutput
          ? await deriveKeyFromPrfOutput(outcome.prfOutput, outcome.session.user.id)
          : null;
        onAuthenticated(outcome.session, prfKey);
      } else if (tab === 'password-login') {
        const session = await loginWithPassword(email.trim(), password);
        onAuthenticated(session, null);
      } else {
        const session = await registerWithPassword(email.trim(), displayName.trim(), password);
        onAuthenticated(session, null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  const tabs: Array<{ id: AuthTab; label: string; icon: React.ReactNode }> = [
    { id: 'passkey-login', label: 'Passkey Sign In', icon: <PasskeyIcon className="h-6 w-6" /> },
    { id: 'passkey-register', label: 'New Passkey', icon: <ShieldCheckIcon className="h-6 w-6" /> },
    { id: 'password-login', label: 'Password Sign In', icon: <LockIcon className="h-6 w-6" /> },
    { id: 'password-register', label: 'Create Account', icon: <LockIcon className="h-6 w-6" /> },
  ];

  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-4 py-8">
      <header className="mb-6 rounded-2xl border-2 border-slate-700 bg-surface-card p-6">
        <div className="flex items-center gap-4">
          <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-sky-500 text-slate-950">
            <GestureWaveIcon className="h-8 w-8" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-ink">
              VocalBridge Assistive Security Core
            </h1>
            <p className="mt-1 text-base text-ink-muted">
              Privacy-first sign-in. Access tokens stay in RAM; offline gesture data stays encrypted.
            </p>
          </div>
        </div>
      </header>

      <section
        aria-label="Authentication methods"
        className="rounded-2xl border-2 border-slate-700 bg-surface-card p-6"
      >
        <div role="tablist" aria-label="Sign-in mode" className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {tabs.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => {
                  setTab(item.id);
                  setError(null);
                }}
                className={`flex min-h-[54px] items-center justify-start gap-3 rounded-xl border-2 px-4 py-3 text-left text-base font-semibold transition ${
                  active
                    ? 'border-sky-300 bg-sky-900 text-white'
                    : 'border-slate-600 bg-surface-elevated text-slate-100 hover:border-slate-400'
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {!webAuthnReady && (tab === 'passkey-login' || tab === 'passkey-register') && (
          <div
            role="status"
            className="mt-4 rounded-xl border-2 border-amber-400 bg-amber-950 p-4 text-base text-amber-100"
          >
            WebAuthn is unavailable in this browser context. Open via <code>http://localhost:5173</code> or use Password Sign In.
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="mt-4 rounded-xl border-2 border-rose-400 bg-rose-950 p-4 text-base font-medium text-rose-100"
          >
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-6 space-y-5">
          <div>
            <label htmlFor="auth-email" className="block text-base font-semibold text-ink">
              Email Address {tab === 'passkey-login' ? '(optional for discoverable passkeys)' : ''}
            </label>
            <input
              id="auth-email"
              type="email"
              autoComplete="username webauthn"
              required={tab !== 'passkey-login'}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@example.com"
              className="mt-2 min-h-[52px] w-full rounded-xl border-2 border-slate-500 bg-slate-950 px-4 text-lg text-white placeholder:text-slate-400 focus:border-sky-300"
            />
          </div>

          {(tab === 'passkey-register' || tab === 'password-register') && (
            <div>
              <label htmlFor="auth-name" className="block text-base font-semibold text-ink">
                Display Name
              </label>
              <input
                id="auth-name"
                type="text"
                autoComplete="name"
                required
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Your preferred name"
                className="mt-2 min-h-[52px] w-full rounded-xl border-2 border-slate-500 bg-slate-950 px-4 text-lg text-white placeholder:text-slate-400 focus:border-sky-300"
              />
            </div>
          )}

          {tab === 'passkey-register' && (
            <div>
              <label htmlFor="passkey-label" className="block text-base font-semibold text-ink">
                Passkey Label
              </label>
              <input
                id="passkey-label"
                type="text"
                value={passkeyLabel}
                onChange={(e) => setPasskeyLabel(e.target.value)}
                className="mt-2 min-h-[52px] w-full rounded-xl border-2 border-slate-500 bg-slate-950 px-4 text-lg text-white focus:border-sky-300"
              />
            </div>
          )}

          {(tab === 'password-login' || tab === 'password-register') && (
            <div>
              <label htmlFor="auth-password" className="block text-base font-semibold text-ink">
                Password {tab === 'password-register' ? '(minimum 10 characters)' : ''}
              </label>
              <input
                id="auth-password"
                type="password"
                autoComplete={tab === 'password-register' ? 'new-password' : 'current-password'}
                required
                minLength={tab === 'password-register' ? 10 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="mt-2 min-h-[52px] w-full rounded-xl border-2 border-slate-500 bg-slate-950 px-4 text-lg text-white focus:border-sky-300"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="flex min-h-[56px] w-full items-center justify-center gap-3 rounded-xl border-2 border-sky-300 bg-sky-600 px-6 py-3 text-lg font-bold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {tab.startsWith('passkey') ? <PasskeyIcon className="h-6 w-6" /> : <LockIcon className="h-6 w-6" />}
            <span>
              {busy
                ? 'Working...'
                : tab === 'passkey-login'
                  ? 'Sign In with Passkey'
                  : tab === 'passkey-register'
                    ? 'Create Account & Passkey'
                    : tab === 'password-login'
                      ? 'Sign In with Password'
                      : 'Create Account'}
            </span>
          </button>
        </form>
      </section>
    </main>
  );
};
