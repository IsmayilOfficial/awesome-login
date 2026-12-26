import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createApp } from '../src/app.js';
import { closeDatabase, createDatabase, setDatabase } from '../src/database/db.js';

function cborEncode(value) {
  if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
    const buf = Buffer.from(value);
    return Buffer.concat([cborHeader(2, buf.length), buf]);
  }
  if (typeof value === 'string') {
    const buf = Buffer.from(value, 'utf8');
    return Buffer.concat([cborHeader(3, buf.length), buf]);
  }
  if (typeof value === 'number' && Number.isInteger(value)) {
    if (value >= 0) return cborHeader(0, value);
    return cborHeader(1, -1 - value);
  }
  if (value instanceof Map) {
    const parts = [cborHeader(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat(parts);
  }
  if (Array.isArray(value)) {
    const parts = [cborHeader(4, value.length)];
    for (const item of value) parts.push(cborEncode(item));
    return Buffer.concat(parts);
  }
  if (value && typeof value === 'object') {
    const entries = Object.entries(value);
    const parts = [cborHeader(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error(`Unsupported CBOR value: ${typeof value}`);
}

function cborHeader(major, length) {
  const prefix = major << 5;
  if (length < 24) return Buffer.from([prefix | length]);
  if (length < 0x100) return Buffer.from([prefix | 24, length]);
  if (length < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = prefix | 25;
    b.writeUInt16BE(length, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = prefix | 26;
  b.writeUInt32BE(length, 1);
  return b;
}

class VirtualAuthenticator {
  constructor(rpId, origin) {
    this.rpId = rpId;
    this.origin = origin;
    this.credentialId = crypto.randomBytes(32);
    this.counter = 0;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.publicKey = publicKey;
    this.privateKey = privateKey;
  }

  getCosePublicKey() {
    const jwk = this.publicKey.export({ format: 'jwk' });
    const x = Buffer.from(jwk.x, 'base64url');
    const y = Buffer.from(jwk.y, 'base64url');
    const cose = new Map();
    cose.set(1, 2); // kty: EC2
    cose.set(3, -7); // alg: ES256
    cose.set(-1, 1); // crv: P-256
    cose.set(-2, x);
    cose.set(-3, y);
    return cborEncode(cose);
  }

  buildRegistrationResponse(challenge, { userVerified = true } = {}) {
    this.counter += 1;
    const rpIdHash = crypto.createHash('sha256').update(this.rpId).digest();
    const flags = Buffer.from([0x01 | (userVerified ? 0x04 : 0) | 0x40]); // UP | UV | AT
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(this.counter, 0);
    const aaguid = Buffer.alloc(16, 0);
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(this.credentialId.length, 0);
    const coseKey = this.getCosePublicKey();
    const authData = Buffer.concat([rpIdHash, flags, counterBuf, aaguid, credIdLen, this.credentialId, coseKey]);

    const attestationObject = cborEncode({
      fmt: 'none',
      attStmt: {},
      authData,
    });

    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge,
        origin: this.origin,
        crossOrigin: false,
      }),
      'utf8'
    );

    const id = this.credentialId.toString('base64url');
    return {
      id,
      rawId: id,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: attestationObject.toString('base64url'),
        transports: ['internal', 'hybrid'],
      },
    };
  }

  buildAuthenticationResponse(challenge, { counterOverride = null, userVerified = true, corruptSignature = false } = {}) {
    const nextCounter = counterOverride !== null ? counterOverride : this.counter + 1;
    if (counterOverride === null) this.counter = nextCounter;

    const rpIdHash = crypto.createHash('sha256').update(this.rpId).digest();
    const flags = Buffer.from([0x01 | (userVerified ? 0x04 : 0)]); // UP | UV
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(nextCounter, 0);
    const authenticatorData = Buffer.concat([rpIdHash, flags, counterBuf]);

    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge,
        origin: this.origin,
        crossOrigin: false,
      }),
      'utf8'
    );

    const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();
    const signatureBase = Buffer.concat([authenticatorData, clientDataHash]);
    const signature = crypto.sign('sha256', signatureBase, this.privateKey);
    if (corruptSignature) {
      signature[signature.length - 1] ^= 0xff;
    }

    const id = this.credentialId.toString('base64url');
    return {
      id,
      rawId: id,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        authenticatorData: authenticatorData.toString('base64url'),
        signature: signature.toString('base64url'),
      },
    };
  }
}

class CookieClient {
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

  async request(method, path, body, { includeCsrf = true } = {}) {
    const headers = { Accept: 'application/json' };
    const cookieStr = Array.from(this.cookies.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookieStr) headers.Cookie = cookieStr;
    if (includeCsrf && this.csrfToken && !['GET', 'HEAD'].includes(method)) {
      headers['X-CSRF-Token'] = this.csrfToken;
    }
    if (body !== undefined) headers['Content-Type'] = 'application/json';

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    this.captureCookies(res);
    const data = (res.headers.get('content-type') || '').includes('application/json') ? await res.json() : {};
    if (data?.csrfToken) this.csrfToken = data.csrfToken;
    return { status: res.status, data, headers: res.headers };
  }
}

test('WebAuthn passkey registration, biometric sign-in, replay & clone defense, management, and cascade delete', async () => {
  closeDatabase();
  const db = createDatabase(':memory:');
  setDatabase(db);
  const app = createApp({ dbPath: ':memory:', authRateLimitMax: 50 });
  const server = await new Promise((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const client = new CookieClient(baseUrl);

    // 1. Protected passkey endpoints reject unauthenticated calls
    assert.equal((await client.request('GET', '/api/user/passkeys')).status, 401);
    assert.equal((await client.request('POST', '/api/auth/passkey/login/options', {}, { includeCsrf: false })).status, 403);

    // 2. Register an account
    await client.fetchCsrf();
    const password = 'Passkey#Password2026!';
    const reg = await client.request('POST', '/api/auth/register', {
      fullName: 'Grace Hopper',
      email: 'grace@nexus.dev',
      password,
      acceptTerms: true,
    });
    assert.equal(reg.status, 201);
    const userId = reg.data.user.id;

    // 3. Begin and complete real ES256 WebAuthn registration
    const authn = new VirtualAuthenticator('127.0.0.1', baseUrl);
    const regOpts = await client.request('POST', '/api/user/passkeys/register/options', {
      name: 'MacBook Touch ID',
    });
    assert.equal(regOpts.status, 200);
    assert.equal(regOpts.data.options.rp.id, '127.0.0.1');
    assert.ok(regOpts.data.challengeToken);

    const attestation = authn.buildRegistrationResponse(regOpts.data.options.challenge, { userVerified: true });
    const regVerify = await client.request('POST', '/api/user/passkeys/register/verify', {
      challengeToken: regOpts.data.challengeToken,
      response: attestation,
      name: 'MacBook Touch ID',
    });
    assert.equal(regVerify.status, 201);
    assert.equal(regVerify.data.passkey.name, 'MacBook Touch ID');
    assert.equal(regVerify.data.passkey.public_key, undefined);
    assert.equal(regVerify.data.passkey.publicKey, undefined);
    const passkeyId = regVerify.data.passkey.id;

    // 4. Replaying the same registration challenge fails
    const replayReg = await client.request('POST', '/api/user/passkeys/register/verify', {
      challengeToken: regOpts.data.challengeToken,
      response: attestation,
    });
    assert.equal(replayReg.status, 400);

    // 5. Overview and JSON export list passkey metadata without public keys
    const overview = await client.request('GET', '/api/user/overview');
    assert.equal(overview.status, 200);
    assert.equal(overview.data.stats.passkeysCount, 1);
    assert.equal(overview.data.passkeys.length, 1);

    const exportRes = await client.request('GET', '/api/user/export');
    assert.equal(exportRes.status, 200);
    assert.equal(exportRes.data.passkeys.length, 1);
    assert.equal(exportRes.data.passkeys[0].public_key, undefined);
    assert.equal(exportRes.data.passkeys[0].publicKey, undefined);

    // 6. Rename passkey (and reject invalid HTML characters)
    const badRename = await client.request('PATCH', `/api/user/passkeys/${passkeyId}`, { name: '<script>' });
    assert.equal(badRename.status, 400);

    const goodRename = await client.request('PATCH', `/api/user/passkeys/${passkeyId}`, { name: 'Work Laptop Biometric' });
    assert.equal(goodRename.status, 200);
    assert.equal(goodRename.data.passkey.name, 'Work Laptop Biometric');

    // 7. Cross-user isolation: another user cannot rename or delete Grace's passkey
    const otherClient = new CookieClient(baseUrl);
    await otherClient.fetchCsrf();
    await otherClient.request('POST', '/api/auth/register', {
      fullName: 'Other User',
      email: 'other@nexus.dev',
      password,
      acceptTerms: true,
    });
    assert.equal(
      (await otherClient.request('PATCH', `/api/user/passkeys/${passkeyId}`, { name: 'Hijacked' })).status,
      404
    );
    assert.equal((await otherClient.request('DELETE', `/api/user/passkeys/${passkeyId}`)).status, 404);

    // 8. Sign out and test non-enumerating passkey login options
    await client.request('POST', '/api/auth/logout');
    const missingOpts = await client.request('POST', '/api/auth/passkey/login/options', {
      email: 'nobody@nexus.dev',
    });
    assert.equal(missingOpts.status, 200);
    assert.equal(missingOpts.data.options.allowCredentials, undefined);

    // 9. Successful discoverable biometric passkey login
    const loginOpts = await client.request('POST', '/api/auth/passkey/login/options', {
      rememberMe: true,
    });
    assert.equal(loginOpts.status, 200);
    const assertion = authn.buildAuthenticationResponse(loginOpts.data.options.challenge, { userVerified: true });
    const loginVerify = await client.request('POST', '/api/auth/passkey/login/verify', {
      challengeToken: loginOpts.data.challengeToken,
      response: assertion,
    });
    assert.equal(loginVerify.status, 200);
    assert.equal(loginVerify.data.user.email, 'grace@nexus.dev');
    assert.equal(loginVerify.data.userVerified, true);
    assert.ok(client.cookies.has('nexus_session'));

    // 10. Replay of the same authentication challenge fails
    const replayAuth = await client.request('POST', '/api/auth/passkey/login/verify', {
      challengeToken: loginOpts.data.challengeToken,
      response: assertion,
    });
    assert.equal(replayAuth.status, 401);

    // 11. Corrupted signature is rejected
    const badSigOpts = await client.request('POST', '/api/auth/passkey/login/options', {
      email: 'grace@nexus.dev',
    });
    assert.equal(badSigOpts.data.options.allowCredentials.length, 1);
    const badSigAssertion = authn.buildAuthenticationResponse(badSigOpts.data.options.challenge, { corruptSignature: true });
    const badSigRes = await client.request('POST', '/api/auth/passkey/login/verify', {
      challengeToken: badSigOpts.data.challengeToken,
      response: badSigAssertion,
    });
    assert.equal(badSigRes.status, 401);

    // 12. Counter regression (cloned authenticator detection) is rejected
    const cloneOpts = await client.request('POST', '/api/auth/passkey/login/options', {
      email: 'grace@nexus.dev',
    });
    const cloneAssertion = authn.buildAuthenticationResponse(cloneOpts.data.options.challenge, { counterOverride: 1 });
    const cloneRes = await client.request('POST', '/api/auth/passkey/login/verify', {
      challengeToken: cloneOpts.data.challengeToken,
      response: cloneAssertion,
    });
    assert.equal(cloneRes.status, 401);

    // 13. Valid second passkey can be registered and account deletion cascades passkey cleanup
    const opts2 = await client.request('POST', '/api/user/passkeys/register/options', { name: 'Backup Key' });
    const authn2 = new VirtualAuthenticator('127.0.0.1', baseUrl);
    const att2 = authn2.buildRegistrationResponse(opts2.data.options.challenge, { userVerified: false });
    const verify2 = await client.request('POST', '/api/user/passkeys/register/verify', {
      challengeToken: opts2.data.challengeToken,
      response: att2,
      name: 'Backup Key',
    });
    assert.equal(verify2.status, 201);

    // Remove first passkey explicitly
    const delPasskey = await client.request('DELETE', `/api/user/passkeys/${passkeyId}`);
    assert.equal(delPasskey.status, 200);
    assert.equal((await client.request('GET', '/api/user/passkeys')).data.passkeys.length, 1);

    // Account deletion cascades remaining passkey and challenges
    const delAccount = await client.request('DELETE', '/api/user/account', {
      confirmEmail: 'grace@nexus.dev',
      currentPassword: password,
    });
    assert.equal(delAccount.status, 200);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM webauthn_credentials WHERE user_id = ?').get(userId).cnt, 0);
    assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM webauthn_challenges WHERE user_id = ?').get(userId).cnt, 0);
  } finally {
    server.close();
    closeDatabase();
  }
});
