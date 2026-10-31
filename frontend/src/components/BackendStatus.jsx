import { useEffect, useState } from 'react';
import { apiFetch } from '../utils/api';

function BackendStatus() {
  const [status, setStatus] = useState('checking');

  useEffect(() => {
    const checkBackend = async () => {
      try {
        const response = await apiFetch('/health');

        if (!response.ok) {
          throw new Error('Backend response was unsuccessful');
        }

        const data = await response.json();

        if (data.status === 'ok') {
          setStatus('connected');
        } else {
          setStatus('disconnected');
        }
      } catch (error) {
        console.error('Backend connection error:', error);
        setStatus('disconnected');
      }
    };

    checkBackend();
  }, []);

  return (
    <div className={`backend-status ${status}`}>
      <span className="status-dot"></span>

      {status === 'checking' && 'Checking backend...'}

      {status === 'connected' && 'Backend connected'}

      {status === 'disconnected' && 'Backend unavailable'}
    </div>
  );
}

export default BackendStatus;
