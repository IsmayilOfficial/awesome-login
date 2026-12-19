import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluatePasswordStrength,
  isValidEmail,
  normalizeEmail,
  validateAvatarPayload,
  validateFullName,
  validatePassword,
} from '../src/utils/validation.js';
import { generateTotpCode, generateTotpSecret, verifyTotpCode } from '../src/utils/totp.js';

test('email validation normalizes and rejects malformed inputs', () => {
  assert.equal(normalizeEmail('  User@Example.COM  '), 'user@example.com');
  assert.equal(isValidEmail('security@nexus-auth.io'), true);
  assert.equal(isValidEmail('not-an-email'), false);
  assert.equal(isValidEmail('missing@domain'), false);
});

test('full name validation rejects short names and HTML brackets', () => {
  assert.equal(validateFullName('A').valid, false);
  assert.equal(validateFullName('<script>alert(1)</script>').valid, false);
  const ok = validateFullName('  Elena Vance  ');
  assert.equal(ok.valid, true);
  assert.equal(ok.value, 'Elena Vance');
});

test('password policy enforces strong complexity and scores accurately', () => {
  const weak = validatePassword('password');
  assert.equal(weak.valid, false);

  const strong = validatePassword('Nexus#Auth2026!');
  assert.equal(strong.valid, true);
  assert.equal(strong.strength.score, 4);

  const medium = evaluatePasswordStrength('Abcd123!');
  assert.equal(medium.isAcceptable, true);
  assert.ok(medium.score >= 3);
});

test('avatar validation allows safe presets and blocks invalid payloads', () => {
  assert.equal(validateAvatarPayload('monogram', 'violet').valid, true);
  assert.equal(validateAvatarPayload('monogram', 'neon-pink').valid, false);
  assert.equal(validateAvatarPayload('image', 'javascript:alert(1)').valid, false);
  assert.equal(validateAvatarPayload('image', 'data:image/png;base64,iVBORw0KGgo=').valid, true);
});

test('TOTP generator and verifier validate RFC 6238 6-digit codes', () => {
  const secret = generateTotpSecret();
  assert.ok(secret.length >= 16);
  const now = Date.now();
  const code = generateTotpCode(secret, 0, now);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotpCode(secret, code, 1, now), true);
  assert.equal(verifyTotpCode(secret, '000000', 0, now + 300000), false);
});

test('CSV export neutralizes formula injection and escapes quotes', async () => {
  const { sanitizeCsvCell, buildCsvDocument } = await import('../src/utils/export.js');
  assert.equal(sanitizeCsvCell('=SUM(A1:A2)'), '"\'=SUM(A1:A2)"');
  assert.equal(sanitizeCsvCell('+cmd'), '"\'+cmd"');
  assert.equal(sanitizeCsvCell('-100'), '"\'-100"');
  assert.equal(sanitizeCsvCell('@risk'), '"\'@risk"');
  assert.equal(sanitizeCsvCell('hello "world"'), '"hello ""world"""');

  const csv = buildCsvDocument(['Event', 'Note'], [['login', '=1+1']]);
  assert.equal(csv, '"Event","Note"\r\n"login","\'=1+1"');
});
