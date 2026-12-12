let csrfTokenCache = '';

function readCsrfCookie() {
  const match = document.cookie
    .split(';')
    .map((c) => c.trim())
    .find((c) => c.startsWith('nexus_csrf='));
  return match ? decodeURIComponent(match.slice('nexus_csrf='.length)) : '';
}

export async function ensureCsrfToken() {
  if (csrfTokenCache) return csrfTokenCache;
  const fromCookie = readCsrfCookie();
  if (fromCookie) {
    csrfTokenCache = fromCookie;
    return csrfTokenCache;
  }
  const res = await fetch('/api/auth/csrf', { credentials: 'same-origin' });
  const data = await res.json();
  csrfTokenCache = data.csrfToken || '';
  return csrfTokenCache;
}

export async function apiRequest(path, { method = 'GET', body } = {}) {
  const upperMethod = method.toUpperCase();
  const headers = {
    Accept: 'application/json',
  };

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  if (!['GET', 'HEAD', 'OPTIONS'].includes(upperMethod)) {
    const token = await ensureCsrfToken();
    if (token) {
      headers['X-CSRF-Token'] = token;
    }
  }

  const response = await fetch(path, {
    method: upperMethod,
    headers,
    credentials: 'same-origin',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  let data = {};
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await response.json();
  }

  if (data && typeof data.csrfToken === 'string') {
    csrfTokenCache = data.csrfToken;
  }

  if (!response.ok) {
    const err = new Error(data.error || `Request failed with status ${response.status}`);
    err.status = response.status;
    err.data = data;
    throw err;
  }

  return data;
}
