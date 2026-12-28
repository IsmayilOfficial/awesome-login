import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { AppError } from '../middleware/errorMiddleware.js';
import { generateId, generateOpaqueToken, hashToken } from '../utils/crypto.js';
import { parseDeviceInfo } from '../utils/userAgent.js';
import { isValidEmail, normalizeEmail } from '../utils/validation.js';
import { createUserSession, formatPublicUser, logActivity } from './authService.js';
import { recordLoginDeviceCheck } from './securityIntelService.js';
import { dispatchUserWebhooks } from './webhookService.js';

const MAX_PASSKEYS_PER_USER = 20;
const ALLOWED_TRANSPORTS = new Set([
  'ble',
  'cable',
  'hybrid',
  'internal',
  'nfc',
  'smart-card',
  'usb',
]);

function resolveRelyingParty(appOrigin) {
  const configuredOrigin = config.webauthn.origin;
  const candidateOrigin = configuredOrigin || appOrigin || config.appUrl;

  let parsedOrigin;
  try {
    parsedOrigin = new URL(candidateOrigin);
  } catch {
    throw new AppError('Unable to determine relying party origin for passkeys.', 400);
  }

  if (parsedOrigin.protocol !== 'https:' && parsedOrigin.protocol !== 'http:') {
    throw new AppError('Unsupported origin protocol for WebAuthn.', 400);
  }

  const origin = parsedOrigin.origin;
  const rpID = config.webauthn.rpId || parsedOrigin.hostname;
  if (!rpID) {
    throw new AppError('Unable to determine relying party identifier for passkeys.', 400);
  }

  return {
    rpName: config.webauthn.rpName || 'NEXUS AUTH',
    rpID,
    origin,
  };
}

function validatePasskeyName(rawName, { allowDefault = false } = {}) {
  const cleaned = typeof rawName === 'string' ? rawName.trim().replace(/\s+/g, ' ') : '';
  if (!cleaned) {
    if (allowDefault) {
      return { valid: true, value: 'Passkey' };
    }
    return { valid: false, message: 'Passkey name is required.' };
  }
  if (cleaned.length > 60) {
    return { valid: false, message: 'Passkey name must be 60 characters or fewer.' };
  }
  if (/[<>]/.test(cleaned)) {
    return { valid: false, message: 'Passkey name cannot contain angle brackets.' };
  }
  return { valid: true, value: cleaned };
}

function parseTransports(transportsJson) {
  if (!transportsJson) return [];
  try {
    const parsed = JSON.parse(transportsJson);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((t) => typeof t === 'string' && ALLOWED_TRANSPORTS.has(t));
  } catch {
    return [];
  }
}

function sanitizeTransports(rawTransports) {
  if (!Array.isArray(rawTransports)) return [];
  return Array.from(
    new Set(rawTransports.filter((t) => typeof t === 'string' && ALLOWED_TRANSPORTS.has(t)))
  );
}

function pruneStaleChallenges(db) {
  const cutoffIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  db.prepare(
    'DELETE FROM webauthn_challenges WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?)'
  ).run(cutoffIso, cutoffIso);
}

export function formatPublicPasskey(row) {
  return {
    id: row.id,
    credentialId: row.credential_id,
    name: row.name,
    deviceType: row.device_type || 'singleDevice',
    backedUp: Boolean(row.backed_up),
    transports: parseTransports(row.transports_json),
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at || null,
  };
}

export function listUserPasskeys(userId) {
  const db = getDatabase(config.dbPath);
  const rows = db
    .prepare(
      `SELECT id, credential_id, name, device_type, backed_up, transports_json, created_at, last_used_at
       FROM webauthn_credentials
       WHERE user_id = ?
       ORDER BY created_at DESC`
    )
    .all(userId);
  return rows.map(formatPublicPasskey);
}

export async function beginPasskeyRegistration(userId, { name, appOrigin }) {
  const db = getDatabase(config.dbPath);
  pruneStaleChallenges(db);

  const userRow = db
    .prepare('SELECT id, full_name, email FROM users WHERE id = ? LIMIT 1')
    .get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  const nameCheck = validatePasskeyName(name, { allowDefault: true });
  if (!nameCheck.valid) {
    throw new AppError(nameCheck.message, 400);
  }

  const existing = db
    .prepare('SELECT credential_id, transports_json FROM webauthn_credentials WHERE user_id = ?')
    .all(userId);

  if (existing.length >= MAX_PASSKEYS_PER_USER) {
    throw new AppError(`You can register up to ${MAX_PASSKEYS_PER_USER} passkeys per account.`, 400);
  }

  const rp = resolveRelyingParty(appOrigin);
  const options = await generateRegistrationOptions({
    rpName: rp.rpName,
    rpID: rp.rpID,
    userName: userRow.email,
    userID: new TextEncoder().encode(userRow.id),
    userDisplayName: userRow.full_name,
    timeout: 60_000,
    attestationType: 'none',
    excludeCredentials: existing.map((cred) => ({
      id: cred.credential_id,
      transports: parseTransports(cred.transports_json),
    })),
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
  });

  const challengeToken = generateOpaqueToken(32);
  const nowIso = new Date().toISOString();
  const expiresAt = new Date(Date.now() + config.webauthnChallengeTtlMs).toISOString();

  db.prepare(
    `INSERT INTO webauthn_challenges
      (id, flow_token_hash, user_id, challenge, type, rp_id, origin, pending_name, remember_me, expires_at, created_at)
     VALUES (?, ?, ?, ?, 'registration', ?, ?, ?, 0, ?, ?)`
  ).run(
    generateId(),
    hashToken(challengeToken),
    userRow.id,
    options.challenge,
    rp.rpID,
    rp.origin,
    nameCheck.value,
    expiresAt,
    nowIso
  );

  return {
    options,
    challengeToken,
  };
}

export async function completePasskeyRegistration(
  userId,
  { challengeToken, response, name, ipAddress, userAgent }
) {
  if (typeof challengeToken !== 'string' || challengeToken.length < 16) {
    throw new AppError('Passkey registration challenge token is missing.', 400);
  }
  if (!response || typeof response !== 'object' || typeof response.id !== 'string') {
    throw new AppError('Invalid passkey attestation payload.', 400);
  }

  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const challenge = db
    .prepare(
      `SELECT * FROM webauthn_challenges
       WHERE flow_token_hash = ? AND user_id = ? AND type = 'registration'
         AND used_at IS NULL AND expires_at > ?
       LIMIT 1`
    )
    .get(hashToken(challengeToken), userId, nowIso);

  if (!challenge) {
    throw new AppError('Passkey registration session expired. Please try again.', 400);
  }

  // Consume challenge immediately so it cannot be replayed on retry.
  db.prepare('UPDATE webauthn_challenges SET used_at = ? WHERE id = ?').run(nowIso, challenge.id);

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: challenge.challenge,
      expectedOrigin: challenge.origin,
      expectedRPID: challenge.rp_id,
      requireUserPresence: true,
      requireUserVerification: config.webauthn.requireUserVerification,
    });
  } catch {
    throw new AppError('Passkey verification failed. Please try registering again.', 400);
  }

  if (!verification.verified || !verification.registrationInfo) {
    throw new AppError('Passkey could not be verified.', 400);
  }

  const { credential, credentialDeviceType, credentialBackedUp, aaguid, userVerified } =
    verification.registrationInfo;

  const duplicate = db
    .prepare('SELECT id FROM webauthn_credentials WHERE credential_id = ? LIMIT 1')
    .get(credential.id);
  if (duplicate) {
    throw new AppError('This passkey is already registered.', 409);
  }

  const finalNameCheck = validatePasskeyName(name || challenge.pending_name, { allowDefault: true });
  if (!finalNameCheck.valid) {
    throw new AppError(finalNameCheck.message, 400);
  }

  const transports = sanitizeTransports(
    response.response?.transports || credential.transports || []
  );
  const passkeyId = generateId();
  const publicKeyB64 = Buffer.from(credential.publicKey).toString('base64url');

  db.prepare(
    `INSERT INTO webauthn_credentials
      (id, user_id, credential_id, public_key, counter, device_type, backed_up, transports_json, name, aaguid, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    passkeyId,
    userId,
    credential.id,
    publicKeyB64,
    Number(credential.counter || 0),
    credentialDeviceType || 'singleDevice',
    credentialBackedUp ? 1 : 0,
    JSON.stringify(transports),
    finalNameCheck.value,
    typeof aaguid === 'string' ? aaguid : null,
    nowIso
  );

  logActivity(db, {
    userId,
    eventType: 'security.passkey_added',
    category: 'security',
    description: userVerified
      ? `Registered biometric passkey "${finalNameCheck.value}"`
      : `Registered passkey "${finalNameCheck.value}"`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  const saved = db
    .prepare(
      `SELECT id, credential_id, name, device_type, backed_up, transports_json, created_at, last_used_at
       FROM webauthn_credentials WHERE id = ? LIMIT 1`
    )
    .get(passkeyId);

  const formatted = formatPublicPasskey(saved);
  dispatchUserWebhooks(userId, 'security.passkey_changed', {
    action: 'registered',
    passkeyId: formatted.id,
    name: formatted.name,
  });
  return formatted;
}

export async function beginPasskeyAuthentication({ email, rememberMe = false, appOrigin }) {
  const db = getDatabase(config.dbPath);
  pruneStaleChallenges(db);

  const rp = resolveRelyingParty(appOrigin);
  let scopedUserId = null;
  let allowCredentials = [];

  if (typeof email === 'string' && email.trim()) {
    const normalizedEmail = normalizeEmail(email);
    if (isValidEmail(normalizedEmail)) {
      const userRow = db
        .prepare('SELECT id FROM users WHERE email = ? LIMIT 1')
        .get(normalizedEmail);
      if (userRow) {
        const creds = db
          .prepare('SELECT credential_id, transports_json FROM webauthn_credentials WHERE user_id = ?')
          .all(userRow.id);
        if (creds.length > 0) {
          scopedUserId = userRow.id;
          allowCredentials = creds.map((cred) => ({
            id: cred.credential_id,
            transports: parseTransports(cred.transports_json),
          }));
        }
      }
    }
  }

  const options = await generateAuthenticationOptions({
    rpID: rp.rpID,
    timeout: 60_000,
    allowCredentials: allowCredentials.length > 0 ? allowCredentials : undefined,
    userVerification: config.webauthn.requireUserVerification ? 'required' : 'preferred',
  });

  const challengeToken = generateOpaqueToken(32);
  const nowIso = new Date().toISOString();
  const expiresAt = new Date(Date.now() + config.webauthnChallengeTtlMs).toISOString();

  db.prepare(
    `INSERT INTO webauthn_challenges
      (id, flow_token_hash, user_id, challenge, type, rp_id, origin, remember_me, expires_at, created_at)
     VALUES (?, ?, ?, ?, 'authentication', ?, ?, ?, ?, ?)`
  ).run(
    generateId(),
    hashToken(challengeToken),
    scopedUserId,
    options.challenge,
    rp.rpID,
    rp.origin,
    rememberMe ? 1 : 0,
    expiresAt,
    nowIso
  );

  return {
    options,
    challengeToken,
  };
}

export async function completePasskeyAuthentication({
  challengeToken,
  response,
  ipAddress,
  userAgent,
}) {
  if (typeof challengeToken !== 'string' || challengeToken.length < 16) {
    throw new AppError('Passkey sign-in challenge token is missing.', 400);
  }
  if (!response || typeof response !== 'object' || typeof response.id !== 'string') {
    throw new AppError('Invalid passkey assertion payload.', 400);
  }

  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const challenge = db
    .prepare(
      `SELECT * FROM webauthn_challenges
       WHERE flow_token_hash = ? AND type = 'authentication'
         AND used_at IS NULL AND expires_at > ?
       LIMIT 1`
    )
    .get(hashToken(challengeToken), nowIso);

  if (!challenge) {
    throw new AppError('Passkey sign-in session expired. Please try again.', 401);
  }

  // Consume challenge immediately to prevent replay attacks.
  db.prepare('UPDATE webauthn_challenges SET used_at = ? WHERE id = ?').run(nowIso, challenge.id);

  const credRow = db
    .prepare('SELECT * FROM webauthn_credentials WHERE credential_id = ? LIMIT 1')
    .get(response.id);

  if (!credRow) {
    throw new AppError('Passkey could not be verified.', 401);
  }

  if (challenge.user_id && challenge.user_id !== credRow.user_id) {
    throw new AppError('Passkey could not be verified.', 401);
  }

  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(credRow.user_id);
  if (!userRow) {
    throw new AppError('Passkey could not be verified.', 401);
  }

  if (userRow.locked_until) {
    const lockedUntilMs = Date.parse(userRow.locked_until);
    if (Number.isFinite(lockedUntilMs) && lockedUntilMs > Date.now()) {
      const minutesLeft = Math.max(1, Math.ceil((lockedUntilMs - Date.now()) / 60_000));
      throw new AppError(
        `Account temporarily locked due to repeated failed attempts. Try again in ${minutesLeft} minute(s).`,
        423
      );
    }
  }

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challenge.challenge,
      expectedOrigin: challenge.origin,
      expectedRPID: challenge.rp_id,
      credential: {
        id: credRow.credential_id,
        publicKey: new Uint8Array(Buffer.from(credRow.public_key, 'base64url')),
        counter: Number(credRow.counter || 0),
        transports: parseTransports(credRow.transports_json),
      },
      requireUserVerification: config.webauthn.requireUserVerification,
    });
  } catch {
    logActivity(db, {
      userId: userRow.id,
      eventType: 'auth.passkey_failed',
      category: 'security',
      description: `Failed passkey verification attempt (${credRow.name})`,
      status: 'error',
      ipAddress,
      userAgent,
    });
    throw new AppError('Passkey could not be verified.', 401);
  }

  if (!verification.verified || !verification.authenticationInfo) {
    throw new AppError('Passkey could not be verified.', 401);
  }

  const { newCounter, userVerified, credentialBackedUp } = verification.authenticationInfo;
  const previousCounter = Number(credRow.counter || 0);
  if (previousCounter > 0 && newCounter <= previousCounter) {
    logActivity(db, {
      userId: userRow.id,
      eventType: 'security.passkey_clone_warning',
      category: 'security',
      description: `Blocked passkey "${credRow.name}" due to suspicious signature counter regression`,
      status: 'error',
      ipAddress,
      userAgent,
    });
    throw new AppError('Passkey security check failed. Please remove and re-register this key.', 401);
  }

  db.prepare(
    'UPDATE webauthn_credentials SET counter = ?, backed_up = ?, last_used_at = ? WHERE id = ?'
  ).run(Number(newCounter || 0), credentialBackedUp ? 1 : credRow.backed_up, nowIso, credRow.id);

  db.prepare(
    `UPDATE users
     SET failed_login_attempts = 0,
         locked_until = NULL,
         last_login_at = ?,
         last_login_ip = ?,
         updated_at = ?
     WHERE id = ?`
  ).run(nowIso, ipAddress, nowIso, userRow.id);

  const session = createUserSession(db, {
    userId: userRow.id,
    rememberMe: Boolean(challenge.remember_me),
    ipAddress,
    userAgent,
  });

  const deviceCheck = recordLoginDeviceCheck(db, {
    userId: userRow.id,
    ipAddress,
    userAgent,
    method: 'passkey',
  });

  logActivity(db, {
    userId: userRow.id,
    eventType: 'auth.login_passkey_success',
    category: 'auth',
    description: userVerified
      ? `Signed in with biometric passkey "${credRow.name}" from ${deviceCheck.deviceLabel}`
      : `Signed in with passkey "${credRow.name}" from ${deviceCheck.deviceLabel}`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userRow.id, 'auth.login_success', {
    method: 'passkey',
    passkeyName: credRow.name,
    deviceLabel: deviceCheck.deviceLabel,
    ipAddress,
    isNewDevice: deviceCheck.isNewDevice,
  });

  const refreshed = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userRow.id);
  return {
    user: formatPublicUser(refreshed),
    session,
    userVerified: Boolean(userVerified),
    passkeyName: credRow.name,
  };
}

export function renameUserPasskey(userId, passkeyId, name, { ipAddress, userAgent }) {
  const nameCheck = validatePasskeyName(name, { allowDefault: false });
  if (!nameCheck.valid) {
    throw new AppError(nameCheck.message, 400);
  }

  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare(
      `SELECT id, name FROM webauthn_credentials WHERE id = ? AND user_id = ? LIMIT 1`
    )
    .get(passkeyId, userId);

  if (!existing) {
    throw new AppError('Passkey not found.', 404);
  }

  db.prepare('UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?').run(
    nameCheck.value,
    passkeyId,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'security.passkey_renamed',
    category: 'security',
    description: `Renamed passkey "${existing.name}" to "${nameCheck.value}"`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  const updated = db
    .prepare(
      `SELECT id, credential_id, name, device_type, backed_up, transports_json, created_at, last_used_at
       FROM webauthn_credentials WHERE id = ? LIMIT 1`
    )
    .get(passkeyId);

  return formatPublicPasskey(updated);
}

export function deleteUserPasskey(userId, passkeyId, { ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare(
      `SELECT id, name FROM webauthn_credentials WHERE id = ? AND user_id = ? LIMIT 1`
    )
    .get(passkeyId, userId);

  if (!existing) {
    throw new AppError('Passkey not found.', 404);
  }

  db.prepare('DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?').run(
    passkeyId,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'security.passkey_removed',
    category: 'security',
    description: `Removed passkey "${existing.name}"`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userId, 'security.passkey_changed', {
    action: 'removed',
    passkeyId,
    name: existing.name,
  });

  return { deleted: true };
}

export async function beginPasskeyStepUp(userId, { appOrigin }) {
  const db = getDatabase(config.dbPath);
  pruneStaleChallenges(db);

  const creds = db
    .prepare('SELECT credential_id, transports_json FROM webauthn_credentials WHERE user_id = ?')
    .all(userId);

  if (creds.length === 0) {
    throw new AppError('No passkeys are registered on this account.', 400);
  }

  const rp = resolveRelyingParty(appOrigin);
  const options = await generateAuthenticationOptions({
    rpID: rp.rpID,
    timeout: 60_000,
    allowCredentials: creds.map((cred) => ({
      id: cred.credential_id,
      transports: parseTransports(cred.transports_json),
    })),
    userVerification: config.webauthn.requireUserVerification ? 'required' : 'preferred',
  });

  const challengeToken = generateOpaqueToken(32);
  const nowIso = new Date().toISOString();
  const expiresAt = new Date(Date.now() + config.webauthnChallengeTtlMs).toISOString();

  db.prepare(
    `INSERT INTO webauthn_challenges
      (id, flow_token_hash, user_id, challenge, type, rp_id, origin, remember_me, expires_at, created_at)
     VALUES (?, ?, ?, ?, 'step_up', ?, ?, 0, ?, ?)`
  ).run(
    generateId(),
    hashToken(challengeToken),
    userId,
    options.challenge,
    rp.rpID,
    rp.origin,
    expiresAt,
    nowIso
  );

  return {
    options,
    challengeToken,
  };
}

export async function completePasskeyStepUp(
  userId,
  sessionId,
  { challengeToken, response, ipAddress = 'unknown', userAgent = '' }
) {
  if (typeof challengeToken !== 'string' || challengeToken.length < 16) {
    throw new AppError('Passkey step-up challenge token is missing.', 400);
  }
  if (!response || typeof response !== 'object' || typeof response.id !== 'string') {
    throw new AppError('Invalid passkey assertion payload.', 400);
  }

  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const challenge = db
    .prepare(
      `SELECT * FROM webauthn_challenges
       WHERE flow_token_hash = ? AND user_id = ? AND type = 'step_up'
         AND used_at IS NULL AND expires_at > ?
       LIMIT 1`
    )
    .get(hashToken(challengeToken), userId, nowIso);

  if (!challenge) {
    throw new AppError('Passkey verification session expired. Please try again.', 401);
  }

  db.prepare('UPDATE webauthn_challenges SET used_at = ? WHERE id = ?').run(nowIso, challenge.id);

  const credRow = db
    .prepare('SELECT * FROM webauthn_credentials WHERE credential_id = ? AND user_id = ? LIMIT 1')
    .get(response.id, userId);

  if (!credRow) {
    throw new AppError('Passkey does not match this account.', 401);
  }

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challenge.challenge,
      expectedOrigin: challenge.origin,
      expectedRPID: challenge.rp_id,
      credential: {
        id: credRow.credential_id,
        publicKey: new Uint8Array(Buffer.from(credRow.public_key, 'base64url')),
        counter: Number(credRow.counter || 0),
        transports: parseTransports(credRow.transports_json),
      },
      requireUserVerification: config.webauthn.requireUserVerification,
    });
  } catch {
    logActivity(db, {
      userId,
      eventType: 'security.step_up_failed',
      category: 'security',
      description: `Step-up identity check failed (passkey "${credRow.name}")`,
      status: 'error',
      ipAddress,
      userAgent,
    });
    throw new AppError('Passkey verification failed.', 401);
  }

  if (!verification.verified || !verification.authenticationInfo) {
    throw new AppError('Passkey verification failed.', 401);
  }

  const { newCounter, userVerified, credentialBackedUp } = verification.authenticationInfo;
  const previousCounter = Number(credRow.counter || 0);
  if (previousCounter > 0 && newCounter <= previousCounter) {
    throw new AppError('Passkey security check failed. Please remove and re-register this key.', 401);
  }

  db.prepare(
    'UPDATE webauthn_credentials SET counter = ?, backed_up = ?, last_used_at = ? WHERE id = ?'
  ).run(Number(newCounter || 0), credentialBackedUp ? 1 : credRow.backed_up, nowIso, credRow.id);

  const expiresAt = new Date(Date.now() + config.stepUpWindowMs).toISOString();
  db.prepare('UPDATE sessions SET step_up_verified_at = ? WHERE id = ? AND user_id = ?').run(
    nowIso,
    sessionId,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'security.step_up_verified',
    category: 'security',
    description: userVerified
      ? `Completed biometric passkey step-up check ("${credRow.name}")`
      : `Completed passkey step-up check ("${credRow.name}")`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  return {
    verifiedAt: nowIso,
    expiresAt,
    method: 'passkey',
    passkeyName: credRow.name,
  };
}

