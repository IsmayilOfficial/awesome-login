import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createApp } from '../src/app.js';
import { closeDatabase, createDatabase, setDatabase } from '../src/database/db.js';
import { hashToken } from '../src/utils/crypto.js';
import { generateTotpCode } from '../src/utils/totp.js';
import { buildSignedWebhookHeaders, validateWebhookUrl } from '../src/services/webhookService.js';

class ApiClient {
  constructor(baseUrl, userAgent = 'Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0') {
    this.baseUrl = baseUrl;
    this.userAgent = userAgent;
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

  async request(method, path, body, { includeCsrf = true, includeCookies = true, bearerToken = null, userAgent } = {}) {
    const headers = {
      Accept: 'application/json',
      'User-Agent': userAgent || this.userAgent,
    };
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

test('Security intelligence: score progression, trusted devices, alerts, backup code regeneration, step-up auth, token rotation, and signed webhooks', async () => {
  closeDatabase();
  const db = createDatabase(':memory:');
  setDatabase(db);
  const app = createApp({ dbPath: ':memory:', authRateLimitMax: 200 });
  const server = await new Promise((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const uaPrimary = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36';
    const uaSecondary = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Firefox/128.0';
    const client = new ApiClient(baseUrl, uaPrimary);
    const password = 'Intel#Password2026!';

    // 1. Register user (auto-trusts initial device)
    await client.fetchCsrf();
    const reg = await client.request('POST', '/api/auth/register', {
      fullName: 'Elena Vance',
      email: 'elena@nexus.dev',
      password,
      acceptTerms: true,
    });
    assert.equal(reg.status, 201);
    const userId = reg.data.user.id;

    // 2. Check initial security score & checklist in overview
    const ov1 = await client.request('GET', '/api/user/overview');
    assert.equal(ov1.status, 200);
    assert.equal(ov1.data.securityScore.maxScore, 100);
    assert.ok(ov1.data.securityScore.score < 50); // email unverified, no 2FA, no passkey
    assert.equal(ov1.data.trustedDevices.length, 1);
    assert.equal(ov1.data.sessions[0].isTrustedDevice, true);
    assert.equal(ov1.data.stats.unreadAlertsCount, 0);

    // Verify email -> score increases by 15
    const evRow = db.prepare('SELECT id FROM email_verification_tokens WHERE user_id = ?').get(userId);
    assert.ok(evRow);
    db.prepare('UPDATE users SET email_verified = 1 WHERE id = ?').run(userId);

    // 3. Login from a DIFFERENT device/User-Agent raises an unread warning alert
    const client2 = new ApiClient(baseUrl, uaSecondary);
    await client2.fetchCsrf();
    const login2 = await client2.request('POST', '/api/auth/login', {
      email: 'elena@nexus.dev',
      password,
    });
    assert.equal(login2.status, 200);

    const alertsRes = await client.request('GET', '/api/user/alerts');
    assert.equal(alertsRes.status, 200);
    assert.equal(alertsRes.data.unreadCount, 1);
    assert.equal(alertsRes.data.alerts[0].alertType, 'auth.new_device_login');
    assert.equal(alertsRes.data.alerts[0].severity, 'warning');
    const alertId = alertsRes.data.alerts[0].id;

    // Sessions list shows secondary session as unrecognized
    const sessRes = await client.request('GET', '/api/user/sessions');
    assert.equal(sessRes.status, 200);
    const unrecognizedSess = sessRes.data.sessions.find((s) => s.isTrustedDevice === false);
    assert.ok(unrecognizedSess);

    // Trust that session device -> no alert on subsequent login from uaSecondary
    const trustRes = await client.request('POST', `/api/user/devices/trust-session/${unrecognizedSess.id}`);
    assert.equal(trustRes.status, 200);
    assert.ok(trustRes.data.device.id);

    const client2Again = new ApiClient(baseUrl, uaSecondary);
    await client2Again.fetchCsrf();
    assert.equal((await client2Again.request('POST', '/api/auth/login', { email: 'elena@nexus.dev', password })).status, 200);

    const alertsAfterTrust = await client.request('GET', '/api/user/alerts');
    assert.equal(alertsAfterTrust.data.alerts.length, 1); // Still just the 1 alert

    // Mark alert read, mark all read, and dismiss alert
    assert.equal((await client.request('POST', `/api/user/alerts/${alertId}/read`)).status, 200);
    assert.equal((await client.request('GET', '/api/user/alerts?unreadOnly=true')).data.alerts.length, 0);
    assert.equal((await client.request('POST', '/api/user/alerts/read-all')).status, 200);
    assert.equal((await client.request('DELETE', `/api/user/alerts/${alertId}`)).status, 200);
    assert.equal((await client.request('GET', '/api/user/alerts')).data.alerts.length, 0);

    // Untrust secondary device
    assert.equal((await client.request('DELETE', `/api/user/devices/${trustRes.data.device.id}`)).status, 200);
    assert.equal((await client.request('GET', '/api/user/devices')).data.devices.length, 1);

    // 4. Enable 2FA & test backup code regeneration
    const setup2fa = await client.request('POST', '/api/user/2fa/setup');
    assert.equal(setup2fa.status, 200);
    const totpCode = generateTotpCode(setup2fa.data.secret);
    const enable2fa = await client.request('POST', '/api/user/2fa/enable', { code: totpCode });
    assert.equal(enable2fa.status, 200);
    const initialBackupCodes = enable2fa.data.backupCodes;
    assert.equal(initialBackupCodes.length, 8);

    const regenRes = await client.request('POST', '/api/user/2fa/backup-codes/regenerate');
    assert.equal(regenRes.status, 200);
    assert.equal(regenRes.data.backupCodes.length, 8);
    assert.notDeepEqual(regenRes.data.backupCodes, initialBackupCodes);

    // Old backup code must fail during 2FA login, regenerated code must succeed
    const client3 = new ApiClient(baseUrl, uaPrimary);
    await client3.fetchCsrf();
    const challengeRes = await client3.request('POST', '/api/auth/login', {
      email: 'elena@nexus.dev',
      password,
    });
    assert.equal(challengeRes.status, 200);
    assert.equal(challengeRes.data.requiresTwoFactor, true);

    const oldCodeAttempt = await client3.request('POST', '/api/auth/2fa/verify', {
      challengeToken: challengeRes.data.challengeToken,
      code: initialBackupCodes[0],
    });
    assert.equal(oldCodeAttempt.status, 401);

    const newCodeAttempt = await client3.request('POST', '/api/auth/2fa/verify', {
      challengeToken: challengeRes.data.challengeToken,
      code: regenRes.data.backupCodes[0],
    });
    assert.equal(newCodeAttempt.status, 200);

    // 5. Token expiry warnings & one-click rotation
    const tokNever = await client.request('POST', '/api/user/tokens', {
      name: 'Legacy Script',
      scopes: ['profile:read', 'activity:read'],
      expiresInDays: null,
    });
    assert.equal(tokNever.status, 201);
    assert.equal(tokNever.data.token.expiryWarning, 'never_expires');

    const tokSoon = await client.request('POST', '/api/user/tokens', {
      name: 'Short Runner',
      scopes: ['profile:read', 'sessions:read'],
      expiresInDays: 7,
    });
    assert.equal(tokSoon.status, 201);
    assert.equal(tokSoon.data.token.expiryWarning, 'expiring_soon');

    // Rotate tokSoon -> old token fails (401), new token works (200) and keeps scopes
    const rotated = await client.request('POST', `/api/user/tokens/${tokSoon.data.token.id}/rotate`);
    assert.equal(rotated.status, 201);
    assert.ok(rotated.data.plainToken.startsWith('nx_pat_'));
    assert.notEqual(rotated.data.plainToken, tokSoon.data.plainToken);
    assert.equal(rotated.data.revokedToken.status, 'revoked');
    assert.deepEqual(rotated.data.token.scopes, ['profile:read', 'sessions:read']);

    const oldBearerRes = await client.request('GET', '/api/auth/me', undefined, {
      includeCookies: false,
      bearerToken: tokSoon.data.plainToken,
    });
    assert.equal(oldBearerRes.status, 401);

    const newBearerRes = await client.request('GET', '/api/user/devices', undefined, {
      includeCookies: false,
      bearerToken: rotated.data.plainToken,
    });
    assert.equal(newBearerRes.status, 200);
    assert.equal(newBearerRes.data.devices.length, 1);

    // Check Security Score upgraded after email verified + TOTP + backup codes
    const ov2 = await client.request('GET', '/api/user/overview');
    assert.equal(ov2.data.securityScore.score, 75); // 15 email + 20 pw + 25 2FA + 10 codes + 5 partial token hygiene

    // 6. Step-up verification enforcement when session step_up_verified_at is >10 minutes old
    const staleIso = new Date(Date.now() - 15 * 60 * 1000).toISOString();
    db.prepare('UPDATE sessions SET step_up_verified_at = ? WHERE user_id = ?').run(staleIso, userId);

    const blockedCreateToken = await client.request('POST', '/api/user/tokens', {
      name: 'Blocked While Stale',
      scopes: ['profile:read'],
      expiresInDays: 30,
    });
    assert.equal(blockedCreateToken.status, 403);
    assert.equal(blockedCreateToken.data.code, 'STEP_UP_REQUIRED');
    assert.deepEqual(blockedCreateToken.data.methods, { password: true, totp: true, passkey: false });

    const blockedWebhook = await client.request('POST', '/api/user/webhooks', {
      name: 'Blocked Hook',
      url: 'https://example.com/hook',
      events: ['auth.login_new_device'],
    });
    assert.equal(blockedWebhook.status, 403);
    assert.equal(blockedWebhook.data.code, 'STEP_UP_REQUIRED');

    // Wrong credential fails step-up
    const badStepUp = await client.request('POST', '/api/user/step-up', { password: 'WrongPassword123!' });
    assert.equal(badStepUp.status, 401);

    // Valid TOTP or password satisfies step-up and unlocks sensitive routes
    const okStepUp = await client.request('POST', '/api/user/step-up', {
      totpCode: generateTotpCode(setup2fa.data.secret),
    });
    assert.equal(okStepUp.status, 200);
    assert.equal(okStepUp.data.stepUpFresh, true);

    // 7. Signed Webhooks & SSRF guards
    assert.equal(validateWebhookUrl('http://127.0.0.1:3000/hook').valid, false);
    assert.equal(validateWebhookUrl('http://localhost/hook').valid, false);
    assert.equal(validateWebhookUrl('http://169.254.169.254/latest/meta-data').valid, false);
    assert.equal(validateWebhookUrl('https://10.0.0.5/hook').valid, false);
    assert.equal(validateWebhookUrl('https://user:pass@example.com/hook').valid, false);
    assert.equal(validateWebhookUrl('https://hooks.example.com/nexus').valid, true);

    const ssrfReject = await client.request('POST', '/api/user/webhooks', {
      name: 'Local SSRF Attempt',
      url: 'http://127.0.0.1:8080/internal',
      events: ['security.alert_created'],
    });
    assert.equal(ssrfReject.status, 400);

    const createdHook = await client.request('POST', '/api/user/webhooks', {
      name: 'Audit SIEM',
      url: 'https://hooks.example.com/nexus-events',
      events: ['auth.login_new_device', 'security.alert_created'],
    });
    assert.equal(createdHook.status, 201);
    assert.ok(createdHook.data.signingSecret.startsWith('whsec_'));
    const hookId = createdHook.data.webhook.id;

    // Verify encrypted secret is stored (not plaintext) and never returned on GET /webhooks
    const rawHookRow = db.prepare('SELECT secret_encrypted FROM webhooks WHERE id = ?').get(hookId);
    assert.ok(rawHookRow.secret_encrypted);
    assert.ok(!rawHookRow.secret_encrypted.includes(createdHook.data.signingSecret));

    const hookList = await client.request('GET', '/api/user/webhooks');
    assert.equal(hookList.status, 200);
    assert.equal(hookList.data.webhooks.length, 1);
    assert.equal(hookList.data.webhooks[0].secretEncrypted, undefined);
    assert.equal(hookList.data.webhooks[0].signingSecret, undefined);

    // Verify HMAC signature format matches canonical t.<payload> HMAC-SHA256
    const samplePayload = JSON.stringify({ id: 'd1', event: 'webhook.test' });
    const signedHeaders = buildSignedWebhookHeaders({
      secret: createdHook.data.signingSecret,
      eventType: 'webhook.test',
      deliveryId: 'd1',
      payloadString: samplePayload,
      timestamp: 1700000000,
    });
    const expectedHmac = crypto
      .createHmac('sha256', createdHook.data.signingSecret)
      .update(`1700000000.${samplePayload}`)
      .digest('hex');
    assert.equal(signedHeaders['X-Nexus-Signature'], `t=1700000000,v1=${expectedHmac}`);

    // Update webhook, rotate secret, inspect deliveries after test attempt, and verify cross-user isolation
    const patchedHook = await client.request('PATCH', `/api/user/webhooks/${hookId}`, { active: false });
    assert.equal(patchedHook.status, 200);
    assert.equal(patchedHook.data.webhook.active, false);

    const rotatedHook = await client.request('POST', `/api/user/webhooks/${hookId}/rotate-secret`);
    assert.equal(rotatedHook.status, 200);
    assert.notEqual(rotatedHook.data.signingSecret, createdHook.data.signingSecret);

    // Cross-user isolation checks
    const other = new ApiClient(baseUrl, uaPrimary);
    await other.fetchCsrf();
    assert.equal(
      (await other.request('POST', '/api/auth/register', {
        fullName: 'Other User',
        email: 'other@nexus.dev',
        password,
        acceptTerms: true,
      })).status,
      201
    );
    assert.equal((await other.request('DELETE', `/api/user/webhooks/${hookId}`)).status, 404);
    assert.equal((await other.request('POST', `/api/user/tokens/${rotated.data.token.id}/rotate`)).status, 404);

    // Delete webhook and cascade delete primary account
    assert.equal((await client.request('DELETE', `/api/user/webhooks/${hookId}`)).status, 200);
    assert.equal(
      (await client.request('DELETE', '/api/user/account', {
        confirmEmail: 'elena@nexus.dev',
        currentPassword: password,
      })).status,
      200
    );
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM trusted_devices WHERE user_id = ?').get(userId).cnt, 0);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM security_alerts WHERE user_id = ?').get(userId).cnt, 0);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM webhooks WHERE user_id = ?').get(userId).cnt, 0);

    // Prevent unused import lint warnings if hashToken wasn't needed
    assert.ok(hashToken('probe').length === 64);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    closeDatabase();
  }
});
