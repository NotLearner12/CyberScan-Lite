import { useEffect, useRef, useState } from 'react';
import {
  formatProviderUsageRemaining,
  formatProviderUsageStatus,
  getProviderUsageTone,
} from '../utils/scanTerminology';
import { getSectionCache, setSectionCache } from '../utils/sectionCache';

const emptyUsage = {
  providers: [],
};

function normalizeProvider(provider = {}) {
  return {
    provider: provider.provider || 'Provider',
    display_name: provider.display_name || provider.provider || 'Provider',
    description: provider.description || 'Provider reputation context',
    configured: Boolean(provider.configured),
    configured_label: provider.configured_label || (
      provider.configured ? 'Yes' : 'No'
    ),
    status: provider.status || 'unknown',
    status_label: provider.status_label || null,
    last_seen_at: provider.last_seen_at || null,
    last_status: provider.last_status || null,
    last_assessment: provider.last_assessment || null,
    last_source: provider.last_source || null,
    last_success_at: provider.last_success_at || null,
    last_error_at: provider.last_error_at || null,
    api_calls_today: Number(provider.api_calls_today || 0),
    cache_hits_today: Number(provider.cache_hits_today || 0),
    requests_today: Number(provider.requests_today || 0),
    remaining_quota: provider.remaining_quota ?? null,
    quota_source: provider.quota_source || 'not_exposed',
    remaining_label: provider.remaining_label || null,
    message: provider.message || 'No provider activity recorded yet.',
  };
}

function formatActivityTimestamp(value) {
  if (!value) {
    return null;
  }

  const timestamp = new Date(value);
  if (Number.isNaN(timestamp.getTime())) {
    return String(value);
  }

  return timestamp.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

function getActivitySummary(provider) {
  const configuredLine = `Configured: ${provider.configured_label}`;

  if (!provider.configured) {
    return {
      configuredLine,
      statusLine: null,
      activityLine: 'Last activity: Not available',
    };
  }

  const statusLine = provider.last_status
    ? `Last status: ${provider.last_status}${
        provider.last_assessment ? ` / ${provider.last_assessment}` : ''
      }`
    : null;
  const activityTime = formatActivityTimestamp(provider.last_seen_at);

  return {
    configuredLine,
    statusLine,
    activityLine: activityTime
      ? `Last activity: ${activityTime}`
      : 'Last activity: Never',
  };
}

function ProviderUsageCard({ refreshKey }) {
  const cachedUsage = getSectionCache('providerUsage');
  const [usage, setUsage] = useState(cachedUsage || emptyUsage);
  const [loading, setLoading] = useState(!cachedUsage);
  const [error, setError] = useState('');
  const initialRefreshKey = useRef(refreshKey);

  useEffect(() => {
    const forceRefresh = initialRefreshKey.current !== refreshKey;
    initialRefreshKey.current = refreshKey;
    const cached = getSectionCache('providerUsage');

    if (!forceRefresh && cached) {
      setUsage(cached);
      setLoading(false);
      return undefined;
    }

    const loadProviderUsage = async () => {
      setLoading(true);
      setError('');

      try {
        const response = await fetch('http://127.0.0.1:8000/provider-usage');
        const data = await response.json();

        if (!response.ok) {
          throw new Error('Provider usage unavailable.');
        }

        const nextUsage = {
          generated_at: data.generated_at || null,
          window: data.window || null,
          providers: Array.isArray(data.providers)
            ? data.providers.map(normalizeProvider)
            : [],
        };
        setUsage(nextUsage);
        setSectionCache('providerUsage', nextUsage);
      } catch (loadError) {
        console.error('Provider usage error:', loadError);
        setError('Provider usage unavailable.');
      } finally {
        setLoading(false);
      }
    };

    loadProviderUsage();
  }, [refreshKey]);

  return (
    <section className="dashboard-card provider-usage-card">
      <div className="provider-usage-heading">
        <div>
          <p className="section-kicker">Provider Activity</p>
          <h2>Provider Usage</h2>
          <p>Based on latest CyberScan provider activity.</p>
        </div>

        {loading && (
          <span className="dashboard-status" role="status">
            Updating...
          </span>
        )}
      </div>

      <p className="provider-usage-helper">
        Usage window: Today · API calls exclude cache hits
      </p>

      {error && <p className="provider-usage-error">{error}</p>}

      {!error && !loading && usage.providers.length === 0 && (
        <p className="provider-usage-empty">No provider activity recorded yet.</p>
      )}

      <div className="provider-usage-list">
        {usage.providers.map((provider) => {
          const tone = getProviderUsageTone(provider.status);
          const activitySummary = getActivitySummary(provider);

          return (
            <article className="provider-usage-row" key={provider.provider}>
              <div className="provider-usage-row-heading">
                <h3>{provider.display_name}</h3>
                <span className={`provider-usage-badge ${tone}`}>
                  {provider.status_label || formatProviderUsageStatus(provider.status)}
                </span>
              </div>

              <p className="provider-usage-description">
                {provider.description}
              </p>

              <div className="provider-usage-metrics">
                <span>
                  <strong>{provider.api_calls_today}</strong>
                  <small>API calls today</small>
                </span>
                <span>
                  <strong>{provider.cache_hits_today}</strong>
                  <small>Cache hits</small>
                </span>
                <span>
                  <strong>
                    {formatProviderUsageRemaining(
                      provider.remaining_quota,
                      provider.quota_source
                    )}
                  </strong>
                  <small>Remaining</small>
                </span>
              </div>

              <p className="provider-usage-configured">
                {activitySummary.configuredLine}
              </p>
              {activitySummary.statusLine && (
                <p className="provider-usage-last">
                  {activitySummary.statusLine}
                </p>
              )}
              <p className="provider-usage-last">
                {activitySummary.activityLine}
              </p>
            </article>
          );
        })}
      </div>
    </section>
  );
}

export default ProviderUsageCard;
