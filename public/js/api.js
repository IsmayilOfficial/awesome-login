import { promptStepUpVerification } from './stepUp.js';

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

export async function apiRequest(path, { method = 'GET', body, skipStepUpRetry = false } = {}) {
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
    if (
      response.status === 403 &&
      data?.code === 'STEP_UP_REQUIRED' &&
      !skipStepUpRetry &&
      path !== '/api/user/step-up'
    ) {
      const verified = await promptStepUpVerification(data.methods || {}, (payload) =>
        apiRequest('/api/user/step-up', {
          method: 'POST',
          body: payload,
          skipStepUpRetry: true,
        })
      );
      if (verified) {
        return apiRequest(path, { method, body, skipStepUpRetry: true });
      }
      const canceledErr = new Error('Identity confirmation was canceled.');
      canceledErr.status = 403;
      canceledErr.data = data;
      throw canceledErr;
    }

    const err = new Error(data.error || `Request failed with status ${response.status}`);
    err.status = response.status;
    err.data = data;
    throw err;
  }

  return data;
}
