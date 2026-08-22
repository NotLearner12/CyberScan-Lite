import { useEffect, useRef, useState } from 'react';
import {
  formatVerdict,
  getVerdictTone,
} from '../utils/scanTerminology';
import { getSectionCache, setSectionCache } from '../utils/sectionCache';

const REPORTS_LIST_URL = 'http://127.0.0.1:8000/reports';
const REPORT_DOWNLOAD_URL = 'http://127.0.0.1:8000/reports';

function getDisplayVerdict(scan) {
  if (scan.final_verdict && scan.final_verdict !== 'pending') {
    return formatVerdict(scan.final_verdict);
  }

  return formatVerdict('inconclusive');
}

function formatDate(value) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return 'Date unavailable';
  }

  return date.toLocaleDateString(undefined, {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
}

function formatTime(value) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return '';
  }

  return date.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
  });
}

function getScanLabel(scan) {
  return scan.scan_type === 'hash_reputation'
    ? 'SHA-256 Hash Check'
    : scan.file_name || 'Unnamed file';
}

function DownloadsTable({ refreshKey, onRefresh }) {
  const cachedScans = getSectionCache('reports');
  const [scans, setScans] = useState(cachedScans || []);
  const [loading, setLoading] = useState(!cachedScans);
  const [error, setError] = useState('');
  const initialRefreshKey = useRef(refreshKey);

  useEffect(() => {
    const forceRefresh = initialRefreshKey.current !== refreshKey;
    initialRefreshKey.current = refreshKey;
    const cached = getSectionCache('reports');

    if (!forceRefresh && cached) {
      setScans(cached);
      setLoading(false);
      return undefined;
    }

    const loadReports = async () => {
      setLoading(true);
      setError('');

      try {
        const response = await fetch(REPORTS_LIST_URL);
        const data = await response.json();

        if (!response.ok) {
          throw new Error(
            data.detail || 'Could not load generated reports.'
          );
        }

        const nextScans = Array.isArray(data.scans)
          ? data.scans.filter((scan) => scan && scan.id != null)
          : [];
        setScans(nextScans);
        setSectionCache('reports', nextScans);
      } catch (loadError) {
        console.error('Downloads error:', loadError);

        setError(
          loadError instanceof Error
            ? loadError.message
            : 'Could not load generated reports.'
        );
      } finally {
        setLoading(false);
      }
    };

    loadReports();
  }, [refreshKey]);

  return (
    <section className="downloads-card">
      <div className="downloads-heading">
        <div>
          <p className="eyebrow">Generated reports</p>
          <h2>Report library</h2>
        </div>

        <span className="downloads-count">
          {scans.length} available
        </span>

        <button
          className="module-refresh-button"
          type="button"
          onClick={onRefresh}
          disabled={loading}
          aria-label="Refresh generated reports"
        >
          Refresh
        </button>
      </div>

      {loading && (
        <p className="downloads-message">Loading generated reports...</p>
      )}

      {!loading && error && (
        <p className="downloads-error">{error}</p>
      )}

      {!loading && !error && scans.length === 0 && (
        <p className="downloads-message">No reports available yet.</p>
      )}

      {!loading && !error && scans.length > 0 && (
        <div className="downloads-list" aria-label="Generated reports">
          <div className="downloads-list-header" aria-hidden="true">
            <span>Name</span>
            <span>Scan date</span>
            <span>Verdict</span>
            <span>Action</span>
          </div>

          {scans.map((scan) => {
            const displayVerdict = getDisplayVerdict(scan);
            const date = formatDate(scan.scanned_at);
            const time = formatTime(scan.scanned_at);

            return (
              <article className="downloads-row" key={scan.id}>
                <div className="downloads-file">
                  <strong>{getScanLabel(scan)}</strong>
                  <span>CyberScan report · Scan #{scan.id}</span>
                </div>

                <div className="downloads-date">
                  <strong>{date}</strong>
                  {time && <span>{time}</span>}
                </div>

                <span
                  className={`verdict-badge verdict-${getVerdictTone(
                    scan.final_verdict
                  )}`}
                >
                  {displayVerdict}
                </span>

                <a
                  className="downloads-action"
                  href={`${REPORT_DOWNLOAD_URL}/${scan.id}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Download Report
                </a>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

export default DownloadsTable;
