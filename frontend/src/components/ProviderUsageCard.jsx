import { useEffect, useRef, useState } from 'react';
import {
  formatProviderHealthSummary,
  getProviderUsageMetrics,
  getProviderUsagePresentation,
  getProviderUsageTone,
} from '../utils/scanTerminology';
import { getSectionCache, setSectionCache } from '../utils/sectionCache';
import { apiFetch } from '../utils/api';

const emptyUsage = {
  summary: null,
  providers: [],
};

const unavailableProviders = [
  'VirusTotal',
  'MalwareBazaar',
  'Hybrid Analysis',
  'CIRCL Hashlookup',
].map((provider) => ({
  provider,
  display_name: provider,
  configured: null,
  configured_label: 'Not available',
  status: 'unknown',
  last_seen_at: null,
  last_success_at: null,
  last_error_at: null,
  api_calls_today: null,
  cache_hits_today: null,
}));

function normalizeProvider(provider = {}) {
  const configured = typeof provider.configured === 'boolean'
    ? provider.configured
    : null;
  const normalizeCount = (value) => (
    value === null || value === undefined ? null : Number(value)
  );

  return {
    provider: provider.provider || 'Provider',
    provider_key: provider.provider_key || null,
    display_name: provider.display_name || provider.provider || 'Provider',
    description: provider.description || 'Provider reputation context',
    configured,
    configured_label: provider.configured_label || (
      configured === null ? 'Not available' : configured ? 'Yes' : 'No'
    ),
    status: provider.status || 'unknown',
    status_label: provider.status_label || null,
    last_seen_at: provider.last_seen_at || null,
    last_status: provider.last_status || null,
    last_assessment: provider.last_assessment || null,
    last_source: provider.last_source || null,
    last_success_at: provider.last_success_at || null,
    last_error_at: provider.last_error_at || null,
    last_api_at: provider.last_api_at || null,
    last_api_status: provider.last_api_status || null,
    api_calls_today: normalizeCount(provider.api_calls_today),
    cache_hits_today: normalizeCount(provider.cache_hits_today),
    requests_today: normalizeCount(provider.requests_today),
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
        const response = await apiFetch('/provider-usage');
        const data = await response.json();

        if (!response.ok) {
          throw new Error('Provider usage unavailable.');
        }

        const nextUsage = {
          generated_at: data.generated_at || null,
          window: data.window || null,
          summary: data.summary || null,
          providers: Array.isArray(data.providers)
            ? data.providers.map(normalizeProvider)
            : [],
        };
        setUsage(nextUsage);
        setSectionCache('providerUsage', nextUsage);
      } catch (loadError) {
        console.error('Provider usage error:', loadError);
        setUsage({ summary: null, providers: unavailableProviders });
        setSectionCache('providerUsage', null);
        setError('Provider health endpoint unavailable. Live states cannot be verified.');
      } finally {
        setLoading(false);
      }
    };

    loadProviderUsage();
  }, [refreshKey]);

  const matrixStatus = loading
    ? 'Updating...'
    : error
      ? 'Unavailable'
      : formatProviderHealthSummary(
          usage.summary,
          usage.providers.length
        );

  return (
    <section className="dashboard-card provider-health-card">
      <div className="provider-health-heading">
        <div>
          <p className="section-kicker">Provider Operations</p>
          <h2>Provider Health</h2>
          <p>Connectivity, configuration, and recent provider activity.</p>
        </div>

        <span className="provider-health-overview" role="status">
          {matrixStatus}
        </span>
      </div>

      <p className="provider-health-helper">
        Health describes provider operation, not file safety. Usage window:
        Today · API calls exclude cache hits.
      </p>

      {error && <p className="provider-health-error">{error}</p>}

      {!error && !loading && usage.providers.length === 0 && (
        <p className="provider-health-empty">No provider health data is available.</p>
      )}

      <div className="provider-health-matrix" role="table" aria-label="Provider health matrix">
        <div className="provider-health-matrix-header" role="row">
          <span role="columnheader">Provider</span>
          <span role="columnheader">Health</span>
          <span role="columnheader">Today</span>
          <span role="columnheader">Recent events</span>
        </div>

        {usage.providers.map((provider) => {
          const tone = getProviderUsageTone(provider.status);
          const presentation = getProviderUsagePresentation(provider.provider);
          const metrics = getProviderUsageMetrics(provider);
          const lastActivity = formatActivityTimestamp(provider.last_seen_at);
          const lastSuccess = formatActivityTimestamp(provider.last_success_at);
          const lastError = formatActivityTimestamp(provider.last_error_at);
          const configuration = provider.configured === null
            ? 'Configuration unavailable'
            : provider.configured
              ? presentation.providerType || 'Configured'
              : 'Not configured';

          return (
            <div className="provider-health-row" key={provider.provider} role="row">
              <div className="provider-health-identity" role="cell">
                <h3>{provider.display_name}</h3>
                <p>{presentation.description}</p>
                <span>{configuration}</span>
              </div>

              <div className="provider-health-state" role="cell" data-label="Health">
                <span className={`provider-usage-badge ${tone}`}>
                  {metrics.lastStatus}
                </span>
                <small>
                  Last activity: {error ? 'Not available' : lastActivity || 'No activity yet'}
                </small>
              </div>

              <div className="provider-health-activity" role="cell" data-label="Today">
                <strong>{metrics.apiCallsToday} API</strong>
                <span>{metrics.cacheHitsToday} cache</span>
                <small>Quota: {presentation.quotaLabel}</small>
              </div>

              <div className="provider-health-events" role="cell" data-label="Recent events">
                <span>
                  <small>Last success</small>
                  {error ? 'Not available' : lastSuccess || 'No success recorded'}
                </span>
                <span>
                  <small>Last error</small>
                  {error ? 'Not available' : lastError || 'No error recorded'}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

export default ProviderUsageCard;
