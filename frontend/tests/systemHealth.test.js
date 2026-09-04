import assert from 'node:assert/strict';
import test from 'node:test';

import {
  formatSystemHealthTimestamp,
  getSystemHealthSnapshot,
} from '../src/utils/systemHealth.js';

test('shows the backend and API connection as healthy only for a successful health response', () => {
  assert.deepEqual(getSystemHealthSnapshot(true, {
    status: 'ok',
    components: {
      api: { status: 'ok' },
      database: { status: 'ok' },
    },
  }), {
    state: 'healthy',
    overallStatus: 'Operational',
    tone: 'healthy',
    backendStatus: 'Online',
    backendTone: 'healthy',
    connectionStatus: 'Connected',
    connectionTone: 'healthy',
    databaseStatus: 'Connected',
    databaseTone: 'healthy',
  });
});

test('keeps the API online while reporting a failed database check as degraded', () => {
  assert.deepEqual(getSystemHealthSnapshot(true, {
    status: 'degraded',
    components: {
      api: { status: 'ok' },
      database: { status: 'unavailable' },
    },
  }), {
    state: 'degraded',
    overallStatus: 'Degraded',
    tone: 'attention',
    backendStatus: 'Online',
    backendTone: 'healthy',
    connectionStatus: 'Connected',
    connectionTone: 'healthy',
    databaseStatus: 'Unavailable',
    databaseTone: 'unavailable',
  });
});

test('reports an unreachable backend without inventing database health', () => {
  assert.deepEqual(getSystemHealthSnapshot(false, {}), {
    state: 'unavailable',
    overallStatus: 'Needs attention',
    tone: 'unavailable',
    backendStatus: 'Unavailable',
    backendTone: 'unavailable',
    connectionStatus: 'Unavailable',
    connectionTone: 'unavailable',
    databaseStatus: 'Not reported',
    databaseTone: 'neutral',
  });
});

test('formats health timestamps without fabricating an unavailable time', () => {
  assert.equal(formatSystemHealthTimestamp(null), 'Not checked yet');
  assert.equal(formatSystemHealthTimestamp('invalid'), 'Not available');
});
