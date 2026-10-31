import { useEffect, useRef, useState } from 'react';
import { formatVerdict } from '../utils/scanTerminology';
import { getSectionCache, setSectionCache } from '../utils/sectionCache';
import ProviderUsageCard from './ProviderUsageCard.jsx';
import SystemHealthCard from './SystemHealthCard.jsx';
import { useAuth } from '../auth/useAuth';
import { AuthPrompt } from '../auth/AuthPrompt';
import { apiFetch } from '../utils/api';

const emptyStats = {
  total_scans: 0,
  clean: 0,
  suspicious: 0,
  dangerous: 0,
  unknown: 0,
  pending: 0,
};

const verdicts = [
  { key: 'clean', label: formatVerdict('clean'), color: '#22c55e' },
  { key: 'suspicious', label: formatVerdict('suspicious'), color: '#eab308' },
  { key: 'dangerous', label: formatVerdict('dangerous'), color: '#ef4444' },
  { key: 'unknown', label: formatVerdict('unknown'), color: '#737373' },
];

function formatPercentage(value, total) {
  if (!total) {
    return '0.0%';
  }

  return `${((value / total) * 100).toFixed(1)}%`;
}

function getDonutBackground(stats, completedTotal) {
  if (!completedTotal) {
    return 'conic-gradient(#2b2b2b 0deg 360deg)';
  }

  let currentDegree = 0;
  const segments = verdicts.map((verdict) => {
    const start = currentDegree;
    currentDegree += (stats[verdict.key] / completedTotal) * 360;
    return `${verdict.color} ${start}deg ${currentDegree}deg`;
  });

  return `conic-gradient(${segments.join(', ')})`;
}

function DashboardStats({ refreshKey, onRefresh }) {
  const { user } = useAuth();
  const cachedStats = getSectionCache('dashboardStats');
  const [stats, setStats] = useState(cachedStats || emptyStats);
  const [loading, setLoading] = useState(!cachedStats);
  const [error, setError] = useState('');
  const [isModalOpen, setIsModalOpen] = useState(false);
  const closeButtonRef = useRef(null);
  const initialRefreshKey = useRef(refreshKey);

  useEffect(() => {
    if (!user) {
      return undefined;
    }
    const forceRefresh = initialRefreshKey.current !== refreshKey;
    initialRefreshKey.current = refreshKey;
    const cached = getSectionCache('dashboardStats');

    if (!forceRefresh && cached) {
      setStats(cached);
      setLoading(false);
      return undefined;
    }

    const loadStats = async () => {
      setLoading(true);
      setError('');

      try {
        const response = await apiFetch('/stats');
        const data = await response.json();

        if (!response.ok) {
          throw new Error(
            data.detail || 'Could not load dashboard statistics.'
          );
        }

        const nextStats = {
          total_scans: data.total_scans ?? 0,
          clean: data.clean ?? 0,
          suspicious: data.suspicious ?? 0,
          dangerous: data.dangerous ?? 0,
          unknown: data.unknown ?? 0,
          pending: data.pending ?? 0,
        };
        setStats(nextStats);
        setSectionCache('dashboardStats', nextStats);
      } catch (loadError) {
        console.error('Dashboard statistics error:', loadError);

        setError(
          loadError instanceof Error
            ? loadError.message
            : 'Could not load dashboard statistics.'
        );
      } finally {
        setLoading(false);
      }
    };

    loadStats();
  }, [refreshKey, user]);

  const completedTotal = verdicts.reduce(
    (total, verdict) => total + stats[verdict.key],
    0
  );
  const donutBackground = getDonutBackground(stats, completedTotal);

  useEffect(() => {
    if (!isModalOpen) {
      return undefined;
    }

    const handleKeyDown = (event) => {
      if (event.key === 'Escape') {
        setIsModalOpen(false);
      }
    };

    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    document.addEventListener('keydown', handleKeyDown);
    closeButtonRef.current?.focus();

    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isModalOpen]);

  const openModal = () => setIsModalOpen(true);
  const closeModal = () => setIsModalOpen(false);

  return (
    <div className="dashboard-overview-grid">
      <SystemHealthCard refreshKey={refreshKey} />

      {!user ? <AuthPrompt title="Sign in to see your scan distribution" /> : <section className="dashboard-card scan-distribution-card">
      <div className="scan-distribution-heading">
        <div>
          <p className="section-kicker">Dashboard</p>
          <h1>Scan Distribution</h1>
          <p className="scan-distribution-subtitle">
            A live summary of verdicts recorded by CyberScan Lite.
          </p>
        </div>

        <button
          className="module-refresh-button"
          type="button"
          onClick={onRefresh}
          disabled={loading}
          aria-label="Refresh dashboard statistics"
        >
          Refresh
        </button>

        {loading && (
          <span className="dashboard-status" role="status">
            Updating...
          </span>
        )}
      </div>

      {error && <p className="dashboard-error">{error}</p>}

      <div className="scan-distribution-layout">
        <button
          className="scan-distribution-trigger"
          type="button"
          onClick={openModal}
          aria-haspopup="dialog"
          aria-expanded={isModalOpen}
          aria-label="Open scan distribution details"
        >
          <span
            className="scan-donut"
            style={{ background: donutBackground }}
            aria-hidden="true"
          >
            <span className="scan-donut-hole">
              <strong>{stats.total_scans}</strong>
              <span>Total scans</span>
            </span>
          </span>
          <span className="scan-distribution-hint">View Details</span>
        </button>
      </div>

      {isModalOpen && (
        <div
          className="scan-distribution-modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              closeModal();
            }
          }}
        >
          <section
            className="scan-distribution-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="scan-distribution-modal-title"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="scan-distribution-modal-header">
              <div>
                <p className="section-kicker">Dashboard details</p>
                <h2 id="scan-distribution-modal-title">Scan Distribution</h2>
              </div>

              <button
                ref={closeButtonRef}
                className="scan-distribution-modal-close"
                type="button"
                onClick={closeModal}
                aria-label="Close scan distribution details"
              >
                ×
              </button>
            </div>

            <div className="scan-distribution-modal-body">
              <div className="scan-distribution-modal-summary">
                <span>Total scans</span>
                <strong>{stats.total_scans}</strong>
              </div>

              <div className="scan-distribution-detail-list">
                {verdicts.map((verdict) => (
                  <div className="scan-distribution-detail-row" key={verdict.key}>
                    <span
                      className="scan-distribution-indicator"
                      style={{ backgroundColor: verdict.color }}
                      aria-hidden="true"
                    />
                    <span className="scan-distribution-detail-label">
                      {verdict.label}
                    </span>
                    <strong>{stats[verdict.key]}</strong>
                    <span className="scan-distribution-detail-percentage">
                      {formatPercentage(stats[verdict.key], completedTotal)}
                    </span>
                  </div>
                ))}
              </div>

              {stats.pending > 0 && (
                <p className="scan-distribution-pending">
                  Pending old scans: <strong>{stats.pending}</strong> (not part
                  of the verdict distribution)
                </p>
              )}

              {!completedTotal && (
                <p className="scan-distribution-empty modal-empty-state">
                  No completed verdict distribution is available yet.
                </p>
              )}
            </div>
          </section>
        </div>
      )}
      </section>}

      {user && <ProviderUsageCard refreshKey={refreshKey} />}
    </div>
  );
}

export default DashboardStats;
