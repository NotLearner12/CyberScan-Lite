import { useEffect, useRef, useState } from 'react';
import { getSectionCache, setSectionCache } from '../utils/sectionCache';
import {
  formatSystemHealthTimestamp,
  getSystemHealthSnapshot,
  HEALTH_ENDPOINT,
} from '../utils/systemHealth';

const emptyHealth = {
  state: 'checking',
  overallStatus: 'Checking...',
  tone: 'checking',
  backendStatus: 'Checking...',
  backendTone: 'checking',
  connectionStatus: 'Checking...',
  connectionTone: 'checking',
  databaseStatus: 'Checking...',
  databaseTone: 'checking',
  checkedAt: null,
};

function SystemHealthCard({ refreshKey }) {
  const cachedHealth = getSectionCache('systemHealth');
  const [health, setHealth] = useState(cachedHealth || emptyHealth);
  const [loading, setLoading] = useState(!cachedHealth);
  const initialRefreshKey = useRef(refreshKey);

  useEffect(() => {
    let isCurrent = true;
    const forceRefresh = initialRefreshKey.current !== refreshKey;
    initialRefreshKey.current = refreshKey;
    const cached = getSectionCache('systemHealth');

    if (!forceRefresh && cached) {
      setHealth(cached);
      setLoading(false);
      return () => {
        isCurrent = false;
      };
    }

    const checkSystemHealth = async () => {
      setLoading(true);
      const checkedAt = new Date().toISOString();

      try {
        const response = await fetch(HEALTH_ENDPOINT);
        const payload = await response.json();
        const snapshot = getSystemHealthSnapshot(response.ok, payload);

        if (!response.ok) {
          throw new Error('Backend health check was unsuccessful.');
        }

        const nextHealth = {
          ...snapshot,
          checkedAt: payload.checked_at || checkedAt,
        };

        if (isCurrent) {
          setHealth(nextHealth);
          setSectionCache('systemHealth', nextHealth);
        }
      } catch {
        const nextHealth = {
          ...getSystemHealthSnapshot(false),
          checkedAt,
        };

        if (isCurrent) {
          setHealth(nextHealth);
          setSectionCache('systemHealth', nextHealth);
        }
      } finally {
        if (isCurrent) {
          setLoading(false);
        }
      }
    };

    checkSystemHealth();

    return () => {
      isCurrent = false;
    };
  }, [refreshKey]);

  const isUnavailable = health.state === 'unavailable';
  const isDegraded = health.state === 'degraded';
  const statusTone = loading ? 'checking' : health.tone;

  return (
    <section className="dashboard-card system-health-card" aria-labelledby="system-health-title">
      <div className="system-health-heading">
        <div>
          <p className="section-kicker">Dashboard Operations</p>
          <h2 id="system-health-title">System Health</h2>
          <p>Live frontend and backend connection checks.</p>
        </div>

        <span className={`system-health-summary ${statusTone}`} role="status">
          {loading ? 'Checking...' : health.overallStatus}
        </span>
      </div>

      <dl className="system-health-list">
        <div className="system-health-item">
          <dt>Frontend dashboard</dt>
          <dd><span className="system-health-status healthy">Ready</span></dd>
          <p>Loaded in this browser.</p>
        </div>
        <div className="system-health-item">
          <dt>Backend API</dt>
          <dd>
            <span className={`system-health-status ${loading ? 'checking' : health.backendTone}`}>
              {loading ? 'Checking...' : health.backendStatus}
            </span>
          </dd>
          <p>Checks the FastAPI <code>/health</code> endpoint.</p>
        </div>
        <div className="system-health-item">
          <dt>API connection</dt>
          <dd>
            <span className={`system-health-status ${loading ? 'checking' : health.connectionTone}`}>
              {loading ? 'Checking...' : health.connectionStatus}
            </span>
          </dd>
          <p>Current browser-to-backend connection.</p>
        </div>
        <div className="system-health-item">
          <dt>Database health</dt>
          <dd>
            <span className={`system-health-status ${loading ? 'checking' : health.databaseTone}`}>
              {loading ? 'Checking...' : health.databaseStatus}
            </span>
          </dd>
          <p>Verified with a lightweight SQLite query.</p>
        </div>
      </dl>

      <p className="system-health-last-check">
        Last health check: {formatSystemHealthTimestamp(health.checkedAt)}
      </p>

      {isUnavailable && !loading && (
        <p className="system-health-error">
          The dashboard could not reach the backend health endpoint. Dashboard
          data cannot be refreshed until the backend is available.
        </p>
      )}

      {isDegraded && !loading && (
        <p className="system-health-warning">
          The API is reachable, but the database health check failed. Scan
          history and report features may be unavailable.
        </p>
      )}
    </section>
  );
}

export default SystemHealthCard;
