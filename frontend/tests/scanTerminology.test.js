import assert from 'node:assert/strict';
import test from 'node:test';

import {
  formatProviderAssessment,
  formatProviderHealthSummary,
  formatProviderResult,
  getProviderUsageMetrics,
  getProviderUsagePresentation,
  formatProviderUsageRemaining,
  formatProviderUsageStatus,
  getProviderUsageTone,
} from '../src/utils/scanTerminology.js';

test('shows CIRCL known-malicious context supplied by the backend', () => {
  const provider = {
    provider_key: 'circl',
    status: 'found',
    found: true,
    classification: 'malicious',
    assessment: 'malicious',
    message: 'CIRCL Hashlookup returned known-malicious context for this hash.',
  };

  assert.equal(
    formatProviderResult(provider),
    'CIRCL Hashlookup returned known-malicious context for this hash.'
  );
  assert.equal(
    formatProviderAssessment(provider.assessment, provider.status),
    'Malicious Evidence Detected'
  );
});

test('shows CIRCL normal known-file context without treating it as malicious', () => {
  const provider = {
    provider_key: 'circl',
    status: 'found',
    found: true,
    classification: 'unknown',
    assessment: 'inconclusive',
    message:
      'Hash found in CIRCL known-file data. The result is known-file context and not a malware verdict.',
  };

  assert.equal(
    formatProviderResult(provider),
    provider.message
  );
  assert.equal(
    formatProviderAssessment(provider.assessment, provider.status),
    'Inconclusive'
  );
});

test('formats provider usage badges and truthful quota placeholders', () => {
  assert.equal(formatProviderUsageStatus('ready'), 'Ready');
  assert.equal(formatProviderUsageStatus('healthy'), 'Healthy');
  assert.equal(formatProviderUsageStatus('attention'), 'Attention');
  assert.equal(formatProviderUsageStatus('auth_error'), 'Authentication Error');
  assert.equal(formatProviderUsageStatus('rate_limited'), 'Rate Limited');
  assert.equal(formatProviderUsageStatus('not_configured'), 'Not Configured');
  assert.equal(getProviderUsageTone('ready'), 'healthy');
  assert.equal(getProviderUsageTone('rate_limited'), 'attention');
  assert.equal(getProviderUsageTone('auth_error'), 'auth-error');
  assert.equal(getProviderUsageTone('unknown'), 'neutral');
  assert.equal(formatProviderUsageRemaining(null, 'not_exposed'), 'Not exposed');
  assert.equal(formatProviderUsageRemaining(null, 'not_tracked'), 'Not exposed');
  assert.equal(formatProviderUsageRemaining(12, 'provider'), '12');
});

test('keeps CyberScan activity counters separate from provider quota wording', () => {
  assert.deepEqual(
    getProviderUsageMetrics({
      api_calls_today: 17,
      cache_hits_today: 24,
      status: 'healthy',
    }),
    {
      apiCallsToday: '17',
      cacheHitsToday: '24',
      lastStatus: 'Healthy',
    }
  );

  assert.deepEqual(
    getProviderUsageMetrics({
      api_calls_today: 0,
      cache_hits_today: 0,
      status: 'ready',
    }),
    {
      apiCallsToday: '0',
      cacheHitsToday: '0',
      lastStatus: 'Ready',
    }
  );

  assert.deepEqual(
    getProviderUsageMetrics({ status: 'unknown' }),
    {
      apiCallsToday: '—',
      cacheHitsToday: '—',
      lastStatus: 'Unknown',
    }
  );
});

test('uses provider-specific quota and lookup wording without inventing a quota', () => {
  assert.deepEqual(getProviderUsagePresentation('virustotal'), {
    description: 'Multi-engine reputation evidence',
    quotaLabel: 'Not refreshed',
    quotaHelper:
      'CyberScan currently tracks its own VirusTotal requests. Provider account quota is not currently fetched.',
  });
  assert.equal(
    getProviderUsagePresentation('hybrid_analysis').quotaLabel,
    'Hash lookup quota not exposed'
  );
  assert.equal(
    getProviderUsagePresentation('malwarebazaar').quotaLabel,
    'Not exposed'
  );
  assert.equal(
    getProviderUsagePresentation('circl').providerType,
    'Public lookup'
  );
});

test('formats the provider matrix summary from verified backend counts', () => {
  assert.equal(
    formatProviderHealthSummary({
      operational_providers: 3,
      total_providers: 4,
    }),
    '3 / 4 operational'
  );
  assert.equal(
    formatProviderHealthSummary(null, 4),
    '4 providers monitored'
  );
});
