import { useEffect, useState } from 'react';
import { apiFetch, apiUrl, setCsrfToken } from '../utils/api';
import { AuthContext } from './context';

export function AuthProvider({ children }) {
  const [status, setStatus] = useState('checking');
  const [user, setUser] = useState(null);
  const [providers, setProviders] = useState([]);

  useEffect(() => {
    let active = true;
    const loadSession = async () => {
      try {
        const sessionResponse = await apiFetch('/auth/me');
        if (!sessionResponse.ok) {
          throw new Error('Authentication service is unavailable.');
        }
        const session = await sessionResponse.json();
        if (!active) return;
        setUser(session.authenticated ? session.user : null);
        setCsrfToken(session.authenticated ? session.csrf_token : null);
        setStatus(session.authenticated ? 'authenticated' : 'signed_out');

        try {
          const providersResponse = await apiFetch('/auth/providers');
          if (!providersResponse.ok) return;
          const providerList = await providersResponse.json();
          if (active) {
            setProviders(Array.isArray(providerList.providers) ? providerList.providers : []);
          }
        } catch {
          // A provider-list outage must not discard a valid user session.
        }
      } catch {
        if (!active) return;
        setUser(null);
        setCsrfToken(null);
        setStatus('unavailable');
      }
    };
    void loadSession();
    return () => { active = false; };
  }, []);

  const signIn = (provider) => {
    if (providers.includes(provider)) {
      window.location.assign(apiUrl(`/auth/login/${provider}`));
    }
  };

  const signOut = async () => {
    const response = await apiFetch('/auth/logout', { method: 'POST' });
    if (!response.ok) {
      throw new Error('Could not sign out. Please try again.');
    }
    window.location.replace('/');
  };

  return (
    <AuthContext.Provider value={{ status, user, providers, signIn, signOut }}>
      {children}
    </AuthContext.Provider>
  );
}
