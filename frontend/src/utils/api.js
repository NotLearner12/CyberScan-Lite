const viteEnvironment = import.meta.env || {};
const configuredBase = String(viteEnvironment.VITE_API_BASE_URL || '').trim();
const defaultBase = viteEnvironment.DEV ? 'http://localhost:8000' : '';

export const API_BASE_URL = (configuredBase || defaultBase).replace(/\/$/, '');

let csrfToken = null;

export function apiUrl(path) {
  return `${API_BASE_URL}${path.startsWith('/') ? path : `/${path}`}`;
}

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const method = (options.method || 'GET').toUpperCase();
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken);
  }
  return fetch(apiUrl(path), {
    ...options,
    headers,
    credentials: 'include',
  });
}
