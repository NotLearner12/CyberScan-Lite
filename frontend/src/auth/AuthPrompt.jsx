import { useState } from 'react';
import { useAuth } from './useAuth';

const PROVIDER_LABELS = {
  github: 'GitHub',
  google: 'Google',
  linkedin: 'LinkedIn',
};

export function AuthPrompt({ title = 'Sign in to use CyberScan' }) {
  const { status, providers, signIn } = useAuth();

  return (
    <section className="auth-prompt" aria-label="Sign in required">
      <h3>{title}</h3>
      <p>Your scans, history, and reports are kept in your account.</p>
      {providers.length > 0 ? (
        <div className="auth-provider-buttons">
          {providers.map((provider) => (
            <button key={provider} type="button" onClick={() => signIn(provider)}>
              Continue with {PROVIDER_LABELS[provider] || provider}
            </button>
          ))}
        </div>
      ) : (
        <p className="auth-prompt-note" role="status">
          {status === 'checking'
            ? 'Checking sign-in options...'
            : 'Sign-in will be available when the backend is configured.'}
        </p>
      )}
    </section>
  );
}

export function AuthControls() {
  const { user, status, signOut } = useAuth();
  const [error, setError] = useState('');

  if (!user) return <AuthPrompt title="Your account" />;

  const handleSignOut = async () => {
    setError('');
    try {
      await signOut();
    } catch (signOutError) {
      setError(signOutError.message);
    }
  };

  return (
    <div className="auth-controls">
      <strong>{user.display_name || 'Signed in'}</strong>
      <span>{status === 'authenticated' ? 'Private scans enabled' : ''}</span>
      <button type="button" onClick={handleSignOut}>Sign out</button>
      {error && <span role="alert">{error}</span>}
    </div>
  );
}
