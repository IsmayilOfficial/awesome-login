import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { closeDatabase, createDatabase, setDatabase } from '../src/database/db.js';
import { hashToken } from '../src/utils/crypto.js';

class ApiClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookies = new Map();
    this.csrfToken = '';
  }

  captureCookies(res) {
    const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const raw of setCookies) {
      const firstPart = raw.split(';')[0];
      const eqIdx = firstPart.indexOf('=');
      if (eqIdx === -1) continue;
      const name = firstPart.slice(0, eqIdx).trim();
      const val = firstPart.slice(eqIdx + 1).trim();
      if (!val || raw.toLowerCase().includes('max-age=0')) this.cookies.delete(name);
      else this.cookies.set(name, val);
      if (name === 'nexus_csrf' && val) this.csrfToken = decodeURIComponent(val);
    }
  }

  async fetchCsrf() {
    const res = await this.request('GET', '/api/auth/csrf');
    if (res.data?.csrfToken) this.csrfToken = res.data.csrfToken;
    return this.csrfToken;
  }

  async request(method, path, body, { includeCsrf = true, includeCookies = true, bearerToken = null } = {}) {
    const headers = { Accept: 'application/json' };
    if (includeCookies) {
      const cookieStr = Array.from(this.cookies.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
      if (cookieStr) headers.Cookie = cookieStr;
    }
    if (bearerToken !== null) {
      headers.Authorization = `Bearer ${bearerToken}`;
    }
    if (includeCsrf && this.csrfToken && !['GET', 'HEAD'].includes(method)) {
      headers['X-CSRF-Token'] = this.csrfToken;
    }
    if (body !== undefined) headers['Content-Type'] = 'application/json';

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    if (includeCookies && bearerToken === null) {
      this.captureCookies(res);
    }
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : await res.text();
    if (includeCookies && bearerToken === null && data && typeof data === 'object' && data.csrfToken) {
      this.csrfToken = data.csrfToken;
    }
    return { status: res.status, data, headers: res.headers, setCookies };
  }
}

test('Scoped personal API tokens: hashing, scope enforcement, session-only guards, expiry, revocation, and cascade delete', async () => {
  closeDatabase();
  const db = createDatabase(':memory:');
  setDatabase(db);
  const app = createApp({ dbPath: ':memory:', authRateLimitMax: 100 });
  const server = await new Promise((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const client = new ApiClient(baseUrl);
    const password = 'Token#Password2026!';

    // 1. Unauthenticated token endpoints fail with 401
    assert.equal((await client.request('GET', '/api/user/tokens')).status, 401);
    assert.equal((await client.request('POST', '/api/user/tokens', { name: 'CI', scopes: ['profile:read'] })).status, 401);

    // 2. Register primary user
    await client.fetchCsrf();
    const reg = await client.request('POST', '/api/auth/register', {
      fullName: 'Ada Lovelace',
      email: 'ada@nexus.dev',
      password,
      acceptTerms: true,
    });
    assert.equal(reg.status, 201);
    const userId = reg.data.user.id;

    // 3. Token creation enforces CSRF and strict input validation
    assert.equal(
      (await client.request('POST', '/api/user/tokens', { name: 'No CSRF', scopes: ['profile:read'] }, { includeCsrf: false })).status,
      403
    );
    assert.equal(
      (await client.request('POST', '/api/user/tokens', { name: 'A', scopes: ['profile:read'] })).status,
      400
    );
    assert.equal(
      (await client.request('POST', '/api/user/tokens', { name: '<script>alert(1)</script>', scopes: ['profile:read'] })).status,
      400
    );
    assert.equal(
      (await client.request('POST', '/api/user/tokens', { name: 'Empty Scopes', scopes: [] })).status,
      400
    );
    assert.equal(
      (await client.request('POST', '/api/user/tokens', { name: 'Bad Scope', scopes: ['admin:all'] })).status,
      400
    );
    assert.equal(
      (await client.request('POST', '/api/user/tokens', { name: 'Bad Expiry', scopes: ['profile:read'], expiresInDays: 14 })).status,
      400
    );

    // 4. Valid creation returns plaintext token once and persists only SHA-256 hash
    const createdProfile = await client.request('POST', '/api/user/tokens', {
      name: 'CLI Profile Token',
      scopes: ['profile:read'],
      expiresInDays: 30,
    });
    assert.equal(createdProfile.status, 201);
    const profileToken = createdProfile.data.plainToken;
    const profileTokenId = createdProfile.data.token.id;
    assert.ok(profileToken.startsWith('nx_pat_'));
    assert.equal(createdProfile.data.token.status, 'active');
    assert.equal(createdProfile.data.token.token_hash, undefined);
    assert.equal(createdProfile.data.token.plainToken, undefined);

    const dbRow = db.prepare('SELECT token_hash, token_prefix FROM api_tokens WHERE id = ?').get(profileTokenId);
    assert.equal(dbRow.token_hash, hashToken(profileToken));
    assert.notEqual(dbRow.token_hash, profileToken);
    assert.equal(dbRow.token_prefix, profileToken.slice(0, 13));

    // 5. Listing tokens, overview stats, and account export never leak raw tokens or hashes
    const listRes = await client.request('GET', '/api/user/tokens');
    assert.equal(listRes.status, 200);
    assert.equal(listRes.data.tokens.length, 1);
    assert.equal(listRes.data.tokens[0].token_hash, undefined);
    assert.equal(listRes.data.tokens[0].plainToken, undefined);
    assert.ok(Array.isArray(listRes.data.availableScopes));

    const overviewRes = await client.request('GET', '/api/user/overview');
    assert.equal(overviewRes.status, 200);
    assert.equal(overviewRes.data.stats.activeTokensCount, 1);

    const exportRes = await client.request('GET', '/api/user/export');
    assert.equal(exportRes.status, 200);
    assert.equal(exportRes.data.apiTokens.length, 1);
    assert.equal(exportRes.data.apiTokens[0].token_hash, undefined);
    assert.equal(exportRes.data.apiTokens[0].plainToken, undefined);

    // 6. Bearer auth with profile:read works without cookies and does not issue CSRF cookies on /me
    const meRes = await client.request('GET', '/api/auth/me', undefined, {
      includeCookies: false,
      bearerToken: profileToken,
    });
    assert.equal(meRes.status, 200);
    assert.equal(meRes.data.authMethod, 'api_token');
    assert.equal(meRes.data.user.email, 'ada@nexus.dev');
    assert.equal(meRes.data.token.id, profileTokenId);
    assert.equal(meRes.setCookies.some((c) => c.startsWith('nexus_csrf=')), false);

    assert.equal(
      (await client.request('GET', '/api/user/profile', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      200
    );
    assert.equal(
      (await client.request('GET', '/api/user/overview', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      200
    );

    const usedRow = db.prepare('SELECT last_used_at, last_used_ip FROM api_tokens WHERE id = ?').get(profileTokenId);
    assert.ok(usedRow.last_used_at);
    assert.ok(usedRow.last_used_ip);

    // 7. Insufficient scope returns 403
    assert.equal(
      (await client.request('GET', '/api/user/sessions', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('GET', '/api/user/activity', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('GET', '/api/user/activity/export', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('GET', '/api/user/passkeys', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('GET', '/api/user/export', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('DELETE', '/api/user/sessions/fake-id', undefined, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );

    // 8. Session-only endpoints reject Bearer tokens with 403
    assert.equal(
      (await client.request('GET', '/api/user/tokens', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('POST', '/api/user/tokens', { name: 'Escalate', scopes: ['profile:read'] }, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('PUT', '/api/user/password', { currentPassword: password, newPassword: 'New#Password2026!' }, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('PUT', '/api/user/profile', { fullName: 'Blocked' }, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('DELETE', '/api/user/account', { confirmEmail: 'ada@nexus.dev', currentPassword: password }, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('POST', '/api/user/2fa/setup', {}, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('POST', '/api/user/passkeys/register/options', {}, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );
    assert.equal(
      (await client.request('POST', '/api/auth/logout', {}, { includeCookies: false, includeCsrf: false, bearerToken: profileToken })).status,
      403
    );

    // 9. Invalid Bearer token alongside a valid session cookie must NOT fall back to cookies
    assert.equal(
      (await client.request('GET', '/api/auth/me', undefined, { includeCookies: true, bearerToken: 'nx_pat_invalid_token_value' })).status,
      401
    );

    // 10. Full scoped token accesses sessions, activity, CSV, passkeys, export, and revokes a separate session without CSRF
    const fullCreated = await client.request('POST', '/api/user/tokens', {
      name: 'Ops Automation',
      scopes: ['sessions:read', 'sessions:revoke', 'activity:read', 'passkeys:read', 'account:export'],
      expiresInDays: 90,
    });
    assert.equal(fullCreated.status, 201);
    const opsToken = fullCreated.data.plainToken;
    const opsTokenId = fullCreated.data.token.id;

    // Create a second login session to revoke via Bearer token
    const secondLogin = new ApiClient(baseUrl);
    await secondLogin.fetchCsrf();
    assert.equal(
      (await secondLogin.request('POST', '/api/auth/login', { email: 'ada@nexus.dev', password })).status,
      200
    );

    const sessionsRes = await client.request('GET', '/api/user/sessions', undefined, {
      includeCookies: false,
      bearerToken: opsToken,
    });
    assert.equal(sessionsRes.status, 200);
    assert.equal(sessionsRes.data.sessions.length, 2);
    const targetSessionId = sessionsRes.data.sessions[0].id;

    const activityRes = await client.request('GET', '/api/user/activity', undefined, {
      includeCookies: false,
      bearerToken: opsToken,
    });
    assert.equal(activityRes.status, 200);
    assert.ok(activityRes.data.activity.length > 0);

    const csvRes = await client.request('GET', '/api/user/activity/export', undefined, {
      includeCookies: false,
      bearerToken: opsToken,
    });
    assert.equal(csvRes.status, 200);
    assert.ok(csvRes.headers.get('content-type').includes('text/csv'));

    const passkeysRes = await client.request('GET', '/api/user/passkeys', undefined, {
      includeCookies: false,
      bearerToken: opsToken,
    });
    assert.equal(passkeysRes.status, 200);

    const scopedExportRes = await client.request('GET', '/api/user/export', undefined, {
      includeCookies: false,
      bearerToken: opsToken,
    });
    assert.equal(scopedExportRes.status, 200);
    assert.equal(scopedExportRes.data.apiTokens.length, 2);

    const revokeSessRes = await client.request('DELETE', `/api/user/sessions/${targetSessionId}`, undefined, {
      includeCookies: false,
      includeCsrf: false,
      bearerToken: opsToken,
    });
    assert.equal(revokeSessRes.status, 200);
    assert.equal(
      (await client.request('GET', '/api/user/sessions', undefined, { includeCookies: false, bearerToken: opsToken })).data.sessions.length,
      1
    );

    // 11. Cross-user isolation: another user cannot revoke or delete Ada's tokens
    const otherClient = new ApiClient(baseUrl);
    await otherClient.fetchCsrf();
    await otherClient.request('POST', '/api/auth/register', {
      fullName: 'Bob Other',
      email: 'bob@nexus.dev',
      password,
      acceptTerms: true,
    });
    assert.equal((await otherClient.request('POST', `/api/user/tokens/${opsTokenId}/revoke`, {})).status, 404);
    assert.equal((await otherClient.request('DELETE', `/api/user/tokens/${opsTokenId}`)).status, 404);

    // 12. Ensure Ada still has an active cookie session (in case targetSessionId was Ada's first session)
    await client.fetchCsrf();
    const stillAuthed = await client.request('GET', '/api/user/tokens');
    if (stillAuthed.status === 401) {
      await client.request('POST', '/api/auth/login', { email: 'ada@nexus.dev', password });
    }

    // 13. Revoked token immediately fails with 401
    const revRes = await client.request('POST', `/api/user/tokens/${profileTokenId}/revoke`, {});
    assert.equal(revRes.status, 200);
    assert.equal(revRes.data.token.status, 'revoked');
    assert.equal(
      (await client.request('GET', '/api/auth/me', undefined, { includeCookies: false, bearerToken: profileToken })).status,
      401
    );

    // 14. Expired token immediately fails with 401
    db.prepare('UPDATE api_tokens SET expires_at = ? WHERE id = ?').run(
      new Date(Date.now() - 60_000).toISOString(),
      opsTokenId
    );
    assert.equal(
      (await client.request('GET', '/api/user/sessions', undefined, { includeCookies: false, bearerToken: opsToken })).status,
      401
    );

    // 15. Deleting a token removes the record; deleting the user cascades any remaining tokens
    const delTokRes = await client.request('DELETE', `/api/user/tokens/${profileTokenId}`);
    assert.equal(delTokRes.status, 200);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM api_tokens WHERE user_id = ?').get(userId).cnt, 1);

    const delAccount = await client.request('DELETE', '/api/user/account', {
      confirmEmail: 'ada@nexus.dev',
      currentPassword: password,
    });
    assert.equal(delAccount.status, 200);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM api_tokens WHERE user_id = ?').get(userId).cnt, 0);
  } finally {
    server.close();
    closeDatabase();
  }
});
