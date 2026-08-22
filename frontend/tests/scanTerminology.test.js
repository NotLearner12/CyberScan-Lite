import assert from 'node:assert/strict';
import test from 'node:test';

import {
  formatProviderAssessment,
  formatProviderResult,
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
  assert.equal(formatProviderUsageStatus('auth_error'), 'Auth Error');
  assert.equal(formatProviderUsageStatus('rate_limited'), 'Rate Limited');
  assert.equal(getProviderUsageTone('auth_error'), 'auth-error');
  assert.equal(getProviderUsageTone('unknown'), 'neutral');
  assert.equal(formatProviderUsageRemaining(null, 'not_exposed'), 'Not exposed');
  assert.equal(formatProviderUsageRemaining(null, 'not_tracked'), 'Not tracked');
  assert.equal(formatProviderUsageRemaining(12, 'provider'), '12');
});
