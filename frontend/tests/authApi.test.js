import assert from 'node:assert/strict';
import test from 'node:test';

import { apiFetch, setCsrfToken } from '../src/utils/api.js';

test('API requests always include the browser session cookie', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });
    return { ok: true };
  };

  try {
    setCsrfToken('private-csrf-token');
    await apiFetch('/auth/me');
    await apiFetch('/scan', { method: 'POST', body: 'test' });

    assert.equal(calls[0].options.credentials, 'include');
    assert.equal(calls[0].options.headers.has('X-CSRF-Token'), false);
    assert.equal(calls[1].options.credentials, 'include');
    assert.equal(
      calls[1].options.headers.get('X-CSRF-Token'),
      'private-csrf-token',
    );
  } finally {
    setCsrfToken(null);
    globalThis.fetch = originalFetch;
  }
});

test('the request token can be cleared after sign-out', async () => {
  const originalFetch = globalThis.fetch;
  let headers;
  globalThis.fetch = async (_url, options) => {
    headers = options.headers;
    return { ok: true };
  };

  try {
    setCsrfToken('private-csrf-token');
    setCsrfToken(null);
    await apiFetch('/auth/logout', { method: 'POST' });
    assert.equal(headers.has('X-CSRF-Token'), false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
