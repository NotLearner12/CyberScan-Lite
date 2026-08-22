import { useEffect, useRef, useState } from 'react';
import {
  formatScanStatus,
  formatVerdict,
  getVerdictTone,
} from '../utils/scanTerminology';
import { getSectionCache, setSectionCache } from '../utils/sectionCache';

const HISTORY_URL = 'http://127.0.0.1:8000/history';

// Keep the identity column isolated so a future role-aware table can swap
// SHA-256 for an authenticated "Scanned by" value without changing rows.
const IDENTITY_COLUMN = {
  key: 'sha256',
  label: 'SHA-256',
};

function getDisplayVerdict(scan) {
  if (scan.final_verdict && scan.final_verdict !== 'pending') {
    return formatVerdict(scan.final_verdict);
  }

  return formatVerdict('inconclusive');
}

function formatDate(value) {
  if (!value) {
    return '—';
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return '—';
  }

  return date.toLocaleDateString(undefined, {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
}

function formatTime(value) {
  if (!value) {
    return '—';
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return '—';
  }

  return date.toLocaleTimeString(undefined, {
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  });
}

function formatDuration(startedAt, completedAt) {
  if (!startedAt || !completedAt) {
    return '—';
  }

  const started = new Date(startedAt);
  const completed = new Date(completedAt);

  if (
    Number.isNaN(started.getTime()) ||
    Number.isNaN(completed.getTime())
  ) {
    return '—';
  }

  const durationMilliseconds = completed.getTime() - started.getTime();

  if (durationMilliseconds < 0) {
    return '—';
  }

  const totalSeconds = durationMilliseconds / 1000;

  if (totalSeconds < 60) {
    return `${totalSeconds.toFixed(1)}s`;
  }

  const minutes = Math.floor(totalSeconds / 60);
  const seconds = Math.round(totalSeconds % 60);

  if (seconds === 60) {
    return `${minutes + 1}m 00s`;
  }

  return `${minutes}m ${String(seconds).padStart(2, '0')}s`;
}

function shortenSha256(value) {
  if (!value) {
    return '—';
  }

  if (value.length <= 16) {
    return value;
  }

  return `${value.slice(0, 8)}…${value.slice(-4)}`;
}

function getScanStatus(scan) {
  const status = scan.scan_status || scan.status || scan.execution_status;

  return formatScanStatus(status);
}

function getScanLabel(scan) {
  return scan.scan_type === 'hash_reputation'
    ? 'SHA-256 Hash Check'
    : scan.file_name || 'Unnamed file';
}

function HistoryTable({ refreshKey, onRefresh }) {
  const cachedScans = getSectionCache('history');
  const [scans, setScans] = useState(cachedScans || []);
  const [loading, setLoading] = useState(!cachedScans);
  const [error, setError] = useState('');
  const initialRefreshKey = useRef(refreshKey);

  useEffect(() => {
    const forceRefresh = initialRefreshKey.current !== refreshKey;
    initialRefreshKey.current = refreshKey;
    const cached = getSectionCache('history');

    if (!forceRefresh && cached) {
      setScans(cached);
      setLoading(false);
      return undefined;
    }

    const loadHistory = async () => {
      setLoading(true);
      setError('');

      try {
        const response = await fetch(HISTORY_URL);
        const data = await response.json();

        if (!response.ok) {
          throw new Error(
            data.detail || 'Could not load scan history.'
          );
        }

        const nextScans = Array.isArray(data.scans) ? data.scans : [];
        setScans(nextScans);
        setSectionCache('history', nextScans);
      } catch (loadError) {
        console.error('History error:', loadError);

        setError(
          loadError instanceof Error
            ? loadError.message
            : 'Could not load scan history.'
        );
      } finally {
        setLoading(false);
      }
    };

    loadHistory();
  }, [refreshKey]);

  return (
    <section className="history-card">
      <div className="history-heading">
        <div>
          <p className="eyebrow">Scan activity</p>
          <h2>Audit log</h2>
        </div>

        <span className="history-count">
          {scans.length} shown
        </span>

        <button
          className="module-refresh-button"
          type="button"
          onClick={onRefresh}
          disabled={loading}
          aria-label="Refresh scan history"
        >
          Refresh
        </button>
      </div>

      {loading && (
        <p className="history-message">Loading scan history...</p>
      )}

      {!loading && error && (
        <p className="history-error">{error}</p>
      )}

      {!loading && !error && scans.length === 0 && (
        <p className="history-message">No files have been scanned yet.</p>
      )}

      {!loading && !error && scans.length > 0 && (
        <div className="history-table-scroll">
          <table className="history-table">
            <thead>
              <tr>
                <th scope="col">File</th>
                <th scope="col">{IDENTITY_COLUMN.label}</th>
                <th scope="col">Date</th>
                <th scope="col">Started</th>
                <th scope="col">Completed</th>
                <th scope="col">Duration</th>
                <th scope="col">Status</th>
                <th scope="col">Verdict</th>
              </tr>
            </thead>

            <tbody>
              {scans.map((scan) => {
                const displayVerdict = getDisplayVerdict(scan);
                const fullSha256 = scan[IDENTITY_COLUMN.key] || '';

                return (
                  <tr key={scan.id}>
                    <td className="history-table-file">
                      {getScanLabel(scan)}
                    </td>
                    <td>
                      <span
                        className="history-table-hash"
                        title={fullSha256 || undefined}
                      >
                        {shortenSha256(fullSha256)}
                      </span>
                    </td>
                    <td>{formatDate(scan.scanned_at)}</td>
                    <td>{formatTime(scan.started_at)}</td>
                    <td>{formatTime(scan.completed_at)}</td>
                    <td>
                      {formatDuration(
                        scan.started_at,
                        scan.completed_at
                      )}
                    </td>
                    <td>{getScanStatus(scan)}</td>
                    <td>
                      <span
                        className={`verdict-badge verdict-${getVerdictTone(
                          scan.final_verdict
                        )}`}
                      >
                        {displayVerdict}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export default HistoryTable;
