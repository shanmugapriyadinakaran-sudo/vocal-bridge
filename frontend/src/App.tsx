import React, { useEffect, useState } from 'react';
import { refreshSessionCookie } from './api/client';
import { AuthScreen } from './components/AuthScreen';
import { SecurityVaultDashboard } from './components/SecurityVaultDashboard';
import { clearMemorySession, type AuthSession } from './security/memoryAuth';

export const App: React.FC = () => {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [prfKey, setPrfKey] = useState<CryptoKey | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);

  useEffect(() => {
    let active = true;
    void (async () => {
      const restored = await refreshSessionCookie();
      if (active) {
        setSession(restored);
        setBootstrapping(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  if (bootstrapping) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-surface p-6 text-xl font-semibold text-ink">
        Checking secure session...
      </main>
    );
  }

  if (!session) {
    return (
      <AuthScreen
        onAuthenticated={(newSession, derivedPrfKey) => {
          setSession(newSession);
          setPrfKey(derivedPrfKey);
        }}
      />
    );
  }

  return (
    <SecurityVaultDashboard
      session={session}
      initialPrfKey={prfKey}
      onSessionUpdate={(updated) => setSession(updated)}
      onLoggedOut={() => {
        clearMemorySession();
        setPrfKey(null);
        setSession(null);
      }}
    />
  );
};
export default App;
