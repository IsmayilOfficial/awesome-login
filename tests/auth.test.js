import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { closeDatabase, createDatabase, getDatabase, setDatabase } from '../src/database/db.js';
import { generateId, generateOpaqueToken, hashToken } from '../src/utils/crypto.js';
import { generateTotpCode } from '../src/utils/totp.js';

class CookieClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookies = new Map();
    this.csrfToken = '';
  }

  captureCookies(res) {
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [];
    for (const raw of setCookies) {
      const firstPart = raw.split(';')[0];
      const eqIdx = firstPart.indexOf('=');
      if (eqIdx === -1) continue;
      const name = firstPart.slice(0, eqIdx).trim();
      const val = firstPart.slice(eqIdx + 1).trim();
      if (!val || raw.toLowerCase().includes('max-age=0')) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, val);
      }
      if (name === 'nexus_csrf' && val) {
        this.csrfToken = decodeURIComponent(val);
      }
    }
  }

  cookieHeader() {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async fetchCsrf() {
    const res = await this.request('GET', '/api/auth/csrf');
    if (res.data?.csrfToken) {
      this.csrfToken = res.data.csrfToken;
    }
    return this.csrfToken;
  }

  async request(method, path, body, { includeCsrf = true, rawBody = null } = {}) {
    const headers = { Accept: 'application/json' };
    const cookieStr = this.cookieHeader();
    if (cookieStr) headers.Cookie = cookieStr;
    if (includeCsrf && this.csrfToken && !['GET', 'HEAD'].includes(method)) {
      headers['X-CSRF-Token'] = this.csrfToken;
    }
    if (body !== undefined || rawBody !== null) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: rawBody !== null ? rawBody : body !== undefined ? JSON.stringify(body) : undefined,
    });

    this.captureCookies(res);
    let data = {};
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) {
      data = await res.json();
    }
    if (data?.csrfToken) {
      this.csrfToken = data.csrfToken;
    }
    return { status: res.status, data, headers: res.headers };
  }
}

async function startTestServer({ authRateLimitMax = 50 } = {}) {
  closeDatabase();
  const db = createDatabase(':memory:');
  setDatabase(db);
  const app = createApp({ dbPath: ':memory:', authRateLimitMax });
  const server = await new Promise((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return { server, baseUrl, db };
}

test('full NEXUS AUTH lifecycle, security rules, 2FA, sessions, and resets', async () => {
  const { server, baseUrl, db } = await startTestServer();
  try {
    const client = new CookieClient(baseUrl);

    // 1. Unauthenticated access to protected routes is blocked
    const unauthMe = await client.request('GET', '/api/auth/me');
    assert.equal(unauthMe.status, 401);

    const unauthProfile = await client.request('GET', '/api/user/profile');
    assert.equal(unauthProfile.status, 401);

    // 2. CSRF protection blocks state-changing requests without CSRF token
    const noCsrfRes = await client.request(
      'POST',
      '/api/auth/register',
      { fullName: 'Test User', email: 'test@example.com', password: 'Strong!Password1', acceptTerms: true },
      { includeCsrf: false }
    );
    assert.equal(noCsrfRes.status, 403);

    await client.fetchCsrf();

    // 3. Invalid registration data returns 400
    const badReg = await client.request('POST', '/api/auth/register', {
      fullName: 'A',
      email: 'bad-email',
      password: 'weak',
      acceptTerms: false,
    });
    assert.equal(badReg.status, 400);

    // 4. Malformed JSON returns clean 400 without stack trace
    const malformedRes = await client.request('POST', '/api/auth/login', undefined, {
      rawBody: '{bad json',
    });
    assert.equal(malformedRes.status, 400);
    assert.ok(malformedRes.data.error);

    // 5. Valid registration succeeds (201) and creates HTTP-only session
    const validPassword = 'Nexus#Password2026!';
    const regRes = await client.request('POST', '/api/auth/register', {
      fullName: 'Ada Lovelace',
      email: 'ada@nexus.dev',
      password: validPassword,
      acceptTerms: true,
    });
    assert.equal(regRes.status, 201);
    assert.equal(regRes.data.user.email, 'ada@nexus.dev');
    assert.equal(regRes.data.user.fullName, 'Ada Lovelace');
    assert.ok(client.cookies.has('nexus_session'));

    // 6. Session persistence works on /api/auth/me and /api/user/overview
    const meRes = await client.request('GET', '/api/auth/me');
    assert.equal(meRes.status, 200);
    assert.equal(meRes.data.user.email, 'ada@nexus.dev');

    const overviewRes = await client.request('GET', '/api/user/overview');
    assert.equal(overviewRes.status, 200);
    assert.equal(overviewRes.data.sessions.length, 1);
    assert.ok(overviewRes.data.recentActivity.length >= 1);

    // 7. Duplicate registration returns 409
    const client2 = new CookieClient(baseUrl);
    await client2.fetchCsrf();
    const dupRes = await client2.request('POST', '/api/auth/register', {
      fullName: 'Ada Clone',
      email: 'ADA@nexus.dev',
      password: validPassword,
      acceptTerms: true,
    });
    assert.equal(dupRes.status, 409);

    // 8. Logout terminates current session
    const logoutRes = await client.request('POST', '/api/auth/logout');
    assert.equal(logoutRes.status, 200);
    const postLogoutMe = await client.request('GET', '/api/auth/me');
    assert.equal(postLogoutMe.status, 401);

    // 9. Incorrect password returns generic 401
    const badLogin = await client.request('POST', '/api/auth/login', {
      email: 'ada@nexus.dev',
      password: 'WrongPassword123!',
    });
    assert.equal(badLogin.status, 401);
    assert.equal(badLogin.data.error, 'Invalid email or password.');

    // 10. Successful login works
    const goodLogin = await client.request('POST', '/api/auth/login', {
      email: 'ada@nexus.dev',
      password: validPassword,
      rememberMe: true,
    });
    assert.equal(goodLogin.status, 200);
    assert.equal(goodLogin.data.user.email, 'ada@nexus.dev');

    // 11. Profile update (name, avatar, pending email verification)
    const profileUpdate = await client.request('PUT', '/api/user/profile', {
      fullName: 'Ada Byron',
      email: 'ada.byron@nexus.dev',
      avatarType: 'monogram',
      avatarValue: 'cyan',
    });
    assert.equal(profileUpdate.status, 200);
    assert.equal(profileUpdate.data.user.fullName, 'Ada Byron');
    assert.equal(profileUpdate.data.user.email, 'ada@nexus.dev');
    assert.equal(profileUpdate.data.user.pendingEmail, 'ada.byron@nexus.dev');

    // 12. Create a second session and revoke it
    const secondClient = new CookieClient(baseUrl);
    await secondClient.fetchCsrf();
    const login2 = await secondClient.request('POST', '/api/auth/login', {
      email: 'ada@nexus.dev',
      password: validPassword,
    });
    assert.equal(login2.status, 200);

    const sessionsList = await client.request('GET', '/api/user/sessions');
    assert.equal(sessionsList.status, 200);
    assert.equal(sessionsList.data.sessions.length, 2);
    const nonCurrent = sessionsList.data.sessions.find((s) => !s.isCurrent);
    assert.ok(nonCurrent);

    const revokeRes = await client.request('DELETE', `/api/user/sessions/${nonCurrent.id}`);
    assert.equal(revokeRes.status, 200);
    const secondMeAfterRevoke = await secondClient.request('GET', '/api/auth/me');
    assert.equal(secondMeAfterRevoke.status, 401);

    // 13. TOTP 2FA setup (with server-side QR code), enable, backup count, login challenge, and disable
    const setup2fa = await client.request('POST', '/api/user/2fa/setup');
    assert.equal(setup2fa.status, 200);
    assert.ok(setup2fa.data.secret);
    assert.match(setup2fa.data.qrCodeDataUrl, /^data:image\/png;base64,/);

    const validTotp = generateTotpCode(setup2fa.data.secret);
    const enable2fa = await client.request('POST', '/api/user/2fa/enable', { code: validTotp });
    assert.equal(enable2fa.status, 200);
    assert.equal(enable2fa.data.user.twoFactorEnabled, true);
    assert.equal(enable2fa.data.backupCodes.length, 8);

    const overviewWith2fa = await client.request('GET', '/api/user/overview');
    assert.equal(overviewWith2fa.data.stats.backupCodesRemaining, 8);

    const client3 = new CookieClient(baseUrl);
    await client3.fetchCsrf();
    const challengeLogin = await client3.request('POST', '/api/auth/login', {
      email: 'ada@nexus.dev',
      password: validPassword,
    });
    assert.equal(challengeLogin.status, 200);
    assert.equal(challengeLogin.data.requiresTwoFactor, true);
    assert.ok(challengeLogin.data.challengeToken);

    const verify2fa = await client3.request('POST', '/api/auth/2fa/verify', {
      challengeToken: challengeLogin.data.challengeToken,
      code: generateTotpCode(setup2fa.data.secret),
    });
    assert.equal(verify2fa.status, 200);
    assert.equal(verify2fa.data.user.email, 'ada@nexus.dev');

    // Consume one backup code and verify remaining count drops to 7
    const client4 = new CookieClient(baseUrl);
    await client4.fetchCsrf();
    const challengeBackup = await client4.request('POST', '/api/auth/login', {
      email: 'ada@nexus.dev',
      password: validPassword,
    });
    const backupLogin = await client4.request('POST', '/api/auth/2fa/verify', {
      challengeToken: challengeBackup.data.challengeToken,
      code: enable2fa.data.backupCodes[0],
    });
    assert.equal(backupLogin.status, 200);
    assert.equal(backupLogin.data.usedBackupCode, true);

    const overviewAfterBackup = await client.request('GET', '/api/user/overview');
    assert.equal(overviewAfterBackup.data.stats.backupCodesRemaining, 7);

    const disable2fa = await client.request('POST', '/api/user/2fa/disable', {
      currentPassword: validPassword,
      code: generateTotpCode(setup2fa.data.secret),
    });
    assert.equal(disable2fa.status, 200);
    assert.equal(disable2fa.data.user.twoFactorEnabled, false);

    // 14. Forgot password never leaks account existence or token
    const forgotExisting = await client.request('POST', '/api/auth/forgot-password', {
      email: 'ada@nexus.dev',
    });
    const forgotMissing = await client.request('POST', '/api/auth/forgot-password', {
      email: 'nobody@nexus.dev',
    });
    assert.equal(forgotExisting.status, 200);
    assert.equal(forgotMissing.status, 200);
    assert.equal(forgotExisting.data.message, forgotMissing.data.message);
    assert.equal(forgotExisting.data.token, undefined);

    // 15. Expired reset token is rejected
    const userRow = db.prepare('SELECT id FROM users WHERE email = ?').get('ada@nexus.dev');
    const expiredRaw = generateOpaqueToken(32);
    db.prepare(
      `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).run(
      generateId(),
      userRow.id,
      hashToken(expiredRaw),
      new Date(Date.now() - 60_000).toISOString(),
      new Date().toISOString()
    );

    const expiredReset = await client.request('POST', '/api/auth/reset-password', {
      token: expiredRaw,
      newPassword: 'Updated#Password2026!',
    });
    assert.equal(expiredReset.status, 400);
    assert.match(expiredReset.data.error, /expired/i);

    // 16. Valid single-use reset token updates password, revokes sessions, and blocks reuse
    const freshRaw = generateOpaqueToken(32);
    db.prepare(
      `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).run(
      generateId(),
      userRow.id,
      hashToken(freshRaw),
      new Date(Date.now() + 600_000).toISOString(),
      new Date().toISOString()
    );

    const nextPassword = 'Updated#Password2026!';
    const validReset = await client.request('POST', '/api/auth/reset-password', {
      token: freshRaw,
      newPassword: nextPassword,
    });
    assert.equal(validReset.status, 200);

    // Prior sessions were revoked
    const revokedCheck = await client3.request('GET', '/api/auth/me');
    assert.equal(revokedCheck.status, 401);

    // Reusing the same reset token fails
    const reuseReset = await client.request('POST', '/api/auth/reset-password', {
      token: freshRaw,
      newPassword: 'Another#Password2026!',
    });
    assert.equal(reuseReset.status, 400);

    // New password works for sign-in
    const relogin = await client.request('POST', '/api/auth/login', {
      email: 'ada@nexus.dev',
      password: nextPassword,
    });
    assert.equal(relogin.status, 200);

    // 17. Activity log search and CSV export (including formula neutralization)
    db.prepare(
      `INSERT INTO activity_logs (id, user_id, event_type, category, description, status, ip_address, user_agent, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      generateId(),
      userRow.id,
      'custom.audit_test',
      'security',
      '=HYPERLINK("http://evil.test","bad")',
      'info',
      '198.51.100.7',
      'TestAgent',
      new Date().toISOString()
    );

    const searchRes = await client.request('GET', '/api/user/activity?category=security&search=198.51.100.7');
    assert.equal(searchRes.status, 200);
    assert.equal(searchRes.data.activity.length, 1);
    assert.equal(searchRes.data.total, 1);

    const wildcardRes = await client.request('GET', '/api/user/activity?search=%25%25%25');
    assert.equal(wildcardRes.status, 200);
    assert.equal(wildcardRes.data.activity.length, 0);

    const csvRawRes = await fetch(`${baseUrl}/api/user/activity/export?category=security&search=198.51.100.7`, {
      headers: { Cookie: client.cookieHeader() },
    });
    assert.equal(csvRawRes.status, 200);
    assert.match(csvRawRes.headers.get('content-type') || '', /text\/csv/);
    assert.match(csvRawRes.headers.get('content-disposition') || '', /nexus-auth-activity\.csv/);
    const csvText = await csvRawRes.text();
    assert.ok(csvText.includes('"\'=HYPERLINK'));

    // 18. Account data export (JSON) excludes password hashes and secrets
    const exportRes = await client.request('GET', '/api/user/export');
    assert.equal(exportRes.status, 200);
    assert.match(exportRes.headers.get('content-disposition') || '', /nexus-auth-account-data\.json/);
    assert.equal(exportRes.data.account.email, 'ada@nexus.dev');
    assert.equal(exportRes.data.account.password_hash, undefined);
    assert.equal(exportRes.data.account.passwordHash, undefined);
    assert.equal(exportRes.data.account.two_factor_secret, undefined);
    assert.equal(exportRes.data.account.twoFactorSecret, undefined);
    assert.ok(Array.isArray(exportRes.data.sessions));
    assert.ok(Array.isArray(exportRes.data.activityLogs));

    // 19. Verified account deletion rejects wrong email/password, then cascades removal
    const badDelEmail = await client.request('DELETE', '/api/user/account', {
      confirmEmail: 'wrong@nexus.dev',
      currentPassword: nextPassword,
    });
    assert.equal(badDelEmail.status, 400);

    const badDelPw = await client.request('DELETE', '/api/user/account', {
      confirmEmail: 'ada@nexus.dev',
      currentPassword: 'WrongPassword1!',
    });
    assert.equal(badDelPw.status, 401);

    const delOk = await client.request('DELETE', '/api/user/account', {
      confirmEmail: 'ada@nexus.dev',
      currentPassword: nextPassword,
    });
    assert.equal(delOk.status, 200);
    assert.equal(delOk.data.deleted, true);

    const postDelMe = await client.request('GET', '/api/auth/me');
    assert.equal(postDelMe.status, 401);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM users WHERE id = ?').get(userRow.id).cnt, 0);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ?').get(userRow.id).cnt, 0);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM activity_logs WHERE user_id = ?').get(userRow.id).cnt, 0);
  } finally {
    server.close();
    closeDatabase();
  }
});

test('login rate limiter returns 429 after exceeding allowed attempts', async () => {
  const { server, baseUrl } = await startTestServer({ authRateLimitMax: 3 });
  try {
    const client = new CookieClient(baseUrl);
    await client.fetchCsrf();

    for (let i = 0; i < 3; i++) {
      const res = await client.request('POST', '/api/auth/login', {
        email: 'missing@nexus.dev',
        password: 'WrongPassword1!',
      });
      assert.equal(res.status, 401);
    }

    const throttled = await client.request('POST', '/api/auth/login', {
      email: 'missing@nexus.dev',
      password: 'WrongPassword1!',
    });
    assert.equal(throttled.status, 429);
    assert.ok(throttled.headers.get('retry-after'));
  } finally {
    server.close();
    closeDatabase();
  }
});
