import dns from 'node:dns/promises';
import net from 'node:net';
import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { AppError } from '../middleware/errorMiddleware.js';
import {
  computeHmacSha256,
  decryptSecret,
  encryptSecret,
  generateId,
  generateOpaqueToken,
} from '../utils/crypto.js';
import { logActivity } from './authService.js';
import { publishUserEvent } from './realtimeService.js';

export const WEBHOOK_SECRET_PREFIX = 'whsec_';
const MAX_WEBHOOKS_PER_USER = 10;
const MAX_DELIVERIES_KEPT_PER_HOOK = 50;

const pendingRetryTimers = new Set();

export function clearPendingWebhookRetries() {
  for (const timer of pendingRetryTimers) {
    clearTimeout(timer);
  }
  pendingRetryTimers.clear();
}

export const AVAILABLE_WEBHOOK_EVENTS = [
  {
    id: 'auth.login_new_device',
    label: 'New device sign-in',
    description: 'Triggered when a session starts from an untrusted browser or device.',
  },
  {
    id: 'auth.login_success',
    label: 'Successful sign-in',
    description: 'Triggered on every password, 2FA, passkey, or OAuth sign-in.',
  },
  {
    id: 'security.password_changed',
    label: 'Password changed',
    description: 'Triggered when the account password is updated or reset.',
  },
  {
    id: 'security.2fa_changed',
    label: '2FA & backup codes',
    description: 'Triggered when TOTP is enabled, disabled, or backup codes are regenerated.',
  },
  {
    id: 'security.passkey_changed',
    label: 'Passkeys updated',
    description: 'Triggered when a WebAuthn passkey is registered or removed.',
  },
  {
    id: 'security.api_token_changed',
    label: 'API tokens updated',
    description: 'Triggered when personal API tokens are created, rotated, or revoked.',
  },
  {
    id: 'security.alert_created',
    label: 'Security alerts',
    description: 'Triggered whenever a warning or critical security alert is raised.',
  },
];

const VALID_EVENT_IDS = new Set(AVAILABLE_WEBHOOK_EVENTS.map((e) => e.id));

function isPrivateOrReservedIpv4(ip) {
  const octets = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

export function isPrivateOrReservedIp(rawIp) {
  const ip = String(rawIp || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  const family = net.isIP(ip);
  if (family === 4) {
    return isPrivateOrReservedIpv4(ip);
  }
  if (family === 6) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('::ffff:')) {
      const v4 = ip.slice('::ffff:'.length);
      if (net.isIP(v4) === 4) return isPrivateOrReservedIpv4(v4);
      return true;
    }
    if (/^(fc|fd)/i.test(ip)) return true; // Unique local address (fc00::/7)
    if (/^fe[89ab]/i.test(ip)) return true; // Link-local (fe80::/10)
    if (ip.startsWith('ff')) return true; // Multicast
    return false;
  }
  return true;
}

export function validateWebhookUrl(rawUrl) {
  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!trimmed) {
    return { valid: false, message: 'Webhook URL is required.' };
  }
  if (trimmed.length > 500) {
    return { valid: false, message: 'Webhook URL must be 500 characters or fewer.' };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, message: 'Enter a valid http:// or https:// webhook URL.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, message: 'Webhook URL must use HTTPS or HTTP.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, message: 'Webhook URL must not include embedded credentials.' };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
  ) {
    return { valid: false, message: 'Webhook URL must point to a public external endpoint.' };
  }

  const cleanHost = host.replace(/^\[|\]$/g, '');
  if (net.isIP(cleanHost) && isPrivateOrReservedIp(cleanHost)) {
    return { valid: false, message: 'Private, loopback, and link-local addresses are not permitted.' };
  }

  return { valid: true, value: parsed.toString(), hostname: cleanHost };
}

async function assertPublicDnsTarget(urlStr) {
  const check = validateWebhookUrl(urlStr);
  if (!check.valid) {
    throw new AppError(check.message, 400);
  }
  if (net.isIP(check.hostname)) {
    return check.value;
  }
  let records;
  try {
    records = await dns.lookup(check.hostname, { all: true });
  } catch {
    throw new AppError('Could not resolve webhook hostname.', 400);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new AppError('Webhook hostname did not resolve to an address.', 400);
  }
  for (const record of records) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new AppError('Webhook hostname resolves to a restricted internal address.', 400);
    }
  }
  return check.value;
}

function validateWebhookName(rawName) {
  const cleaned = typeof rawName === 'string' ? rawName.trim().replace(/\s+/g, ' ') : '';
  if (!cleaned || cleaned.length < 2 || cleaned.length > 60) {
    return { valid: false, message: 'Webhook name must be between 2 and 60 characters.' };
  }
  if (/[<>]/.test(cleaned)) {
    return { valid: false, message: 'Webhook name cannot contain angle brackets.' };
  }
  return { valid: true, value: cleaned };
}

function validateEvents(rawEvents) {
  if (!Array.isArray(rawEvents) || rawEvents.length === 0) {
    return { valid: false, message: 'Select at least one webhook event to subscribe to.' };
  }
  const unique = Array.from(
    new Set(rawEvents.filter((e) => typeof e === 'string').map((e) => e.trim()))
  );
  if (unique.length === 0 || unique.some((e) => !VALID_EVENT_IDS.has(e))) {
    return { valid: false, message: 'One or more selected webhook events are invalid.' };
  }
  return { valid: true, value: unique };
}

function parseEvents(eventsJson) {
  try {
    const parsed = JSON.parse(eventsJson || '[]');
    return Array.isArray(parsed) ? parsed.filter((e) => typeof e === 'string' && VALID_EVENT_IDS.has(e)) : [];
  } catch {
    return [];
  }
}

export function formatPublicWebhook(row) {
  return {
    id: row.id,
    name: row.name,
    url: row.url,
    secretPrefix: row.secret_prefix,
    events: parseEvents(row.events_json),
    active: Boolean(row.active),
    lastDeliveryAt: row.last_delivery_at || null,
    lastDeliveryStatus: row.last_delivery_status ?? null,
    failureCount: Number(row.failure_count || 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function tryParsePayload(jsonStr) {
  if (!jsonStr) return null;
  try {
    return JSON.parse(jsonStr);
  } catch {
    return null;
  }
}

export function formatDelivery(row) {
  const maxAttempts = Number(row.max_attempts || config.webhookMaxAttempts || 3);
  const attemptNumber = Number(row.attempt_number || 1);
  const success = Boolean(row.success);
  let status = row.status;
  if (!status) {
    status = success ? 'delivered' : attemptNumber >= maxAttempts ? 'dead_letter' : 'retrying';
  }

  return {
    id: row.id,
    webhookId: row.webhook_id,
    eventType: row.event_type,
    statusCode: row.status_code ?? null,
    success,
    errorMessage: row.error_message || null,
    durationMs: row.duration_ms ?? null,
    attemptNumber,
    maxAttempts,
    status,
    nextRetryAt: row.next_retry_at || null,
    replayedFromId: row.replayed_from_id || null,
    payload: tryParsePayload(row.payload_json),
    createdAt: row.created_at,
  };
}

export function buildSignedWebhookHeaders({ secret, eventType, deliveryId, payloadString, timestamp }) {
  const ts = timestamp ?? Math.floor(Date.now() / 1000);
  const signature = computeHmacSha256(secret, `${ts}.${payloadString}`);
  return {
    'Content-Type': 'application/json',
    'User-Agent': 'NEXUS-AUTH-Webhook/1.0',
    'X-Nexus-Event': eventType,
    'X-Nexus-Delivery': deliveryId,
    'X-Nexus-Timestamp': String(ts),
    'X-Nexus-Signature': `t=${ts},v1=${signature}`,
  };
}

export function listUserWebhooks(userId) {
  const db = getDatabase(config.dbPath);
  const rows = db
    .prepare(
      `SELECT id, name, url, secret_prefix, events_json, active, last_delivery_at, last_delivery_status, failure_count, created_at, updated_at
       FROM webhooks
       WHERE user_id = ?
       ORDER BY created_at DESC`
    )
    .all(userId);
  return rows.map(formatPublicWebhook);
}

export function listWebhookDeliveries(userId, webhookId, { limit = 30, status = 'all' } = {}) {
  const db = getDatabase(config.dbPath);
  const hook = db
    .prepare('SELECT id FROM webhooks WHERE id = ? AND user_id = ? LIMIT 1')
    .get(webhookId, userId);
  if (!hook) {
    throw new AppError('Webhook not found.', 404);
  }
  const safeLimit = Math.min(100, Math.max(1, Number.parseInt(limit, 10) || 30));
  let query = `SELECT id, webhook_id, user_id, event_type, payload_json, status_code, success, error_message, duration_ms, attempt_number, max_attempts, status, next_retry_at, replayed_from_id, created_at
       FROM webhook_deliveries
       WHERE webhook_id = ? AND user_id = ?`;
  const params = [webhookId, userId];
  if (status && status !== 'all') {
    query += ' AND status = ?';
    params.push(status);
  }
  query += ' ORDER BY created_at DESC LIMIT ?';
  params.push(safeLimit);

  const rows = db.prepare(query).all(...params);
  return rows.map(formatDelivery);
}

export function createUserWebhook(userId, { name, url, events, ipAddress = 'unknown', userAgent = '' }) {
  const nameCheck = validateWebhookName(name);
  if (!nameCheck.valid) throw new AppError(nameCheck.message, 400);

  const urlCheck = validateWebhookUrl(url);
  if (!urlCheck.valid) throw new AppError(urlCheck.message, 400);

  const eventsCheck = validateEvents(events);
  if (!eventsCheck.valid) throw new AppError(eventsCheck.message, 400);

  const db = getDatabase(config.dbPath);
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM webhooks WHERE user_id = ?').get(userId);
  if (Number(countRow?.cnt || 0) >= MAX_WEBHOOKS_PER_USER) {
    throw new AppError(`You can configure up to ${MAX_WEBHOOKS_PER_USER} webhooks per account.`, 400);
  }

  const rawSecret = `${WEBHOOK_SECRET_PREFIX}${generateOpaqueToken(24)}`;
  const secretPrefix = rawSecret.slice(0, 12);
  const secretEncrypted = encryptSecret(rawSecret, config.sessionSecret);
  const id = generateId();
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO webhooks
      (id, user_id, name, url, secret_prefix, secret_encrypted, events_json, active, failure_count, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`
  ).run(
    id,
    userId,
    nameCheck.value,
    urlCheck.value,
    secretPrefix,
    secretEncrypted,
    JSON.stringify(eventsCheck.value),
    nowIso,
    nowIso
  );

  logActivity(db, {
    userId,
    eventType: 'security.webhook_created',
    category: 'security',
    description: `Added signed webhook "${nameCheck.value}"`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  const saved = db.prepare('SELECT * FROM webhooks WHERE id = ? LIMIT 1').get(id);
  return {
    webhook: formatPublicWebhook(saved),
    signingSecret: rawSecret,
  };
}

export function updateUserWebhook(userId, webhookId, { name, url, events, active }, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT * FROM webhooks WHERE id = ? AND user_id = ? LIMIT 1')
    .get(webhookId, userId);
  if (!existing) {
    throw new AppError('Webhook not found.', 404);
  }

  let nextName = existing.name;
  if (name !== undefined) {
    const check = validateWebhookName(name);
    if (!check.valid) throw new AppError(check.message, 400);
    nextName = check.value;
  }

  let nextUrl = existing.url;
  if (url !== undefined) {
    const check = validateWebhookUrl(url);
    if (!check.valid) throw new AppError(check.message, 400);
    nextUrl = check.value;
  }

  let nextEventsJson = existing.events_json;
  if (events !== undefined) {
    const check = validateEvents(events);
    if (!check.valid) throw new AppError(check.message, 400);
    nextEventsJson = JSON.stringify(check.value);
  }

  const nextActive = typeof active === 'boolean' ? (active ? 1 : 0) : existing.active;
  const nowIso = new Date().toISOString();

  db.prepare(
    `UPDATE webhooks
     SET name = ?, url = ?, events_json = ?, active = ?, updated_at = ?
     WHERE id = ? AND user_id = ?`
  ).run(nextName, nextUrl, nextEventsJson, nextActive, nowIso, webhookId, userId);

  logActivity(db, {
    userId,
    eventType: 'security.webhook_updated',
    category: 'security',
    description: `Updated webhook "${nextName}" (${nextActive ? 'active' : 'paused'})`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  const updated = db.prepare('SELECT * FROM webhooks WHERE id = ? LIMIT 1').get(webhookId);
  return formatPublicWebhook(updated);
}

export function rotateWebhookSecret(userId, webhookId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT id, name FROM webhooks WHERE id = ? AND user_id = ? LIMIT 1')
    .get(webhookId, userId);
  if (!existing) {
    throw new AppError('Webhook not found.', 404);
  }

  const rawSecret = `${WEBHOOK_SECRET_PREFIX}${generateOpaqueToken(24)}`;
  const secretPrefix = rawSecret.slice(0, 12);
  const secretEncrypted = encryptSecret(rawSecret, config.sessionSecret);
  const nowIso = new Date().toISOString();

  db.prepare(
    'UPDATE webhooks SET secret_prefix = ?, secret_encrypted = ?, updated_at = ? WHERE id = ? AND user_id = ?'
  ).run(secretPrefix, secretEncrypted, nowIso, webhookId, userId);

  logActivity(db, {
    userId,
    eventType: 'security.webhook_secret_rotated',
    category: 'security',
    description: `Rotated signing secret for webhook "${existing.name}"`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  const updated = db.prepare('SELECT * FROM webhooks WHERE id = ? LIMIT 1').get(webhookId);
  return {
    webhook: formatPublicWebhook(updated),
    signingSecret: rawSecret,
  };
}

export function deleteUserWebhook(userId, webhookId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT id, name FROM webhooks WHERE id = ? AND user_id = ? LIMIT 1')
    .get(webhookId, userId);
  if (!existing) {
    throw new AppError('Webhook not found.', 404);
  }

  db.prepare('DELETE FROM webhooks WHERE id = ? AND user_id = ?').run(webhookId, userId);

  logActivity(db, {
    userId,
    eventType: 'security.webhook_deleted',
    category: 'security',
    description: `Deleted webhook "${existing.name}"`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  return { deleted: true };
}

function pruneOldDeliveries(db, webhookId) {
  db.prepare(
    `DELETE FROM webhook_deliveries
     WHERE webhook_id = ? AND id NOT IN (
       SELECT id FROM webhook_deliveries WHERE webhook_id = ? ORDER BY created_at DESC LIMIT ?
     )`
  ).run(webhookId, webhookId, MAX_DELIVERIES_KEPT_PER_HOOK);
}

async function deliverToHook(hookRow, eventType, data, {
  deliveryId = generateId(),
  attemptNumber = 1,
  maxAttempts = config.webhookMaxAttempts || 3,
  replayedFromId = null,
  existingPayloadString = null,
} = {}) {
  const db = getDatabase(config.dbPath);
  const timestamp = Math.floor(Date.now() / 1000);
  const nowIso = new Date().toISOString();
  const payloadString =
    existingPayloadString ||
    JSON.stringify({
      id: deliveryId,
      event: eventType,
      createdAt: nowIso,
      data: data || {},
    });

  let statusCode = null;
  let success = false;
  let errorMessage = null;
  const startedAt = Date.now();

  try {
    const safeUrl = await assertPublicDnsTarget(hookRow.url);
    const signingSecret = decryptSecret(hookRow.secret_encrypted, config.sessionSecret);
    const headers = buildSignedWebhookHeaders({
      secret: signingSecret,
      eventType,
      deliveryId,
      payloadString,
      timestamp,
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.webhookTimeoutMs);
    try {
      const response = await fetch(safeUrl, {
        method: 'POST',
        headers,
        body: payloadString,
        redirect: 'manual',
        signal: controller.signal,
      });
      statusCode = response.status;
      success = response.status >= 200 && response.status < 300;
      if (!success) {
        errorMessage =
          response.status >= 300 && response.status < 400
            ? 'Redirects are not followed for webhook deliveries.'
            : `Endpoint responded with HTTP ${response.status}.`;
      }
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    errorMessage = err?.name === 'AbortError'
      ? 'Delivery timed out after 5 seconds.'
      : err?.message || 'Network delivery failed.';
  }

  const durationMs = Math.max(0, Date.now() - startedAt);
  const willRetry = !success && attemptNumber < maxAttempts;
  const status = success ? 'delivered' : willRetry ? 'retrying' : 'dead_letter';

  const retryDelays = config.webhookRetryDelaysMs || [2000, 5000];
  const delayMs = retryDelays[attemptNumber - 1] ?? 5000;
  const nextRetryAt = willRetry ? new Date(Date.now() + delayMs).toISOString() : null;

  if (attemptNumber === 1) {
    db.prepare(
      `INSERT INTO webhook_deliveries
        (id, webhook_id, user_id, event_type, payload_json, status_code, success, error_message, duration_ms, attempt_number, max_attempts, status, next_retry_at, replayed_from_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      deliveryId,
      hookRow.id,
      hookRow.user_id,
      eventType,
      payloadString,
      statusCode,
      success ? 1 : 0,
      errorMessage,
      durationMs,
      attemptNumber,
      maxAttempts,
      status,
      nextRetryAt,
      replayedFromId,
      nowIso
    );
  } else {
    db.prepare(
      `UPDATE webhook_deliveries
       SET status_code = ?,
           success = ?,
           error_message = ?,
           duration_ms = ?,
           attempt_number = ?,
           status = ?,
           next_retry_at = ?
       WHERE id = ?`
    ).run(
      statusCode,
      success ? 1 : 0,
      errorMessage,
      durationMs,
      attemptNumber,
      status,
      nextRetryAt,
      deliveryId
    );
  }

  db.prepare(
    `UPDATE webhooks
     SET last_delivery_at = ?,
         last_delivery_status = ?,
         failure_count = CASE WHEN ? = 1 THEN 0 ELSE failure_count + 1 END,
         updated_at = ?
     WHERE id = ?`
  ).run(nowIso, statusCode, success ? 1 : 0, nowIso, hookRow.id);

  pruneOldDeliveries(db, hookRow.id);

  const row = db.prepare('SELECT * FROM webhook_deliveries WHERE id = ? LIMIT 1').get(deliveryId);
  const formatted = formatDelivery(row);

  publishUserEvent(hookRow.user_id, 'webhook.delivery', formatted);

  if (willRetry) {
    const retryTimer = setTimeout(async () => {
      pendingRetryTimers.delete(retryTimer);
      try {
        const freshDb = getDatabase(config.dbPath);
        const freshHook = freshDb
          .prepare('SELECT * FROM webhooks WHERE id = ? AND user_id = ? LIMIT 1')
          .get(hookRow.id, hookRow.user_id);
        if (freshHook && freshHook.active) {
          await deliverToHook(freshHook, eventType, data, {
            deliveryId,
            attemptNumber: attemptNumber + 1,
            maxAttempts,
            replayedFromId,
            existingPayloadString: payloadString,
          });
        }
      } catch {
        // ignore background retry failure
      }
    }, delayMs);
    if (typeof retryTimer.unref === 'function') {
      retryTimer.unref();
    }
    pendingRetryTimers.add(retryTimer);
  }

  return formatted;
}

export async function sendTestWebhookDelivery(userId, webhookId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const hookRow = db
    .prepare('SELECT * FROM webhooks WHERE id = ? AND user_id = ? LIMIT 1')
    .get(webhookId, userId);
  if (!hookRow) {
    throw new AppError('Webhook not found.', 404);
  }

  const delivery = await deliverToHook(hookRow, 'webhook.test', {
    message: 'Signed test delivery from NEXUS AUTH.',
    webhookName: hookRow.name,
  });

  logActivity(db, {
    userId,
    eventType: 'security.webhook_tested',
    category: 'security',
    description: `Sent test delivery to "${hookRow.name}" (${delivery.success ? `HTTP ${delivery.statusCode}` : 'failed'})`,
    status: delivery.success ? 'success' : 'error',
    ipAddress,
    userAgent,
  });

  return delivery;
}

export async function replayWebhookDelivery(
  userId,
  webhookId,
  deliveryId,
  { ipAddress = 'unknown', userAgent = '' } = {}
) {
  const db = getDatabase(config.dbPath);
  const hookRow = db
    .prepare('SELECT * FROM webhooks WHERE id = ? AND user_id = ? LIMIT 1')
    .get(webhookId, userId);
  if (!hookRow) {
    throw new AppError('Webhook not found.', 404);
  }

  const deliveryRow = db
    .prepare(
      'SELECT * FROM webhook_deliveries WHERE id = ? AND webhook_id = ? AND user_id = ? LIMIT 1'
    )
    .get(deliveryId, webhookId, userId);
  if (!deliveryRow) {
    throw new AppError('Webhook delivery record not found.', 404);
  }

  let originalPayload = {};
  try {
    originalPayload = JSON.parse(deliveryRow.payload_json);
  } catch {
    originalPayload = { data: {} };
  }

  const replayData = originalPayload.data || {};
  const delivery = await deliverToHook(hookRow, deliveryRow.event_type, replayData, {
    replayedFromId: deliveryId,
  });

  logActivity(db, {
    userId,
    eventType: 'security.webhook_replayed',
    category: 'security',
    description: `Replayed webhook delivery for event "${deliveryRow.event_type}" to "${hookRow.name}"`,
    status: delivery.success ? 'success' : 'error',
    ipAddress,
    userAgent,
  });

  return delivery;
}

export function dispatchUserWebhooks(userId, eventType, data) {
  try {
    const db = getDatabase(config.dbPath);
    const hooks = db
      .prepare('SELECT * FROM webhooks WHERE user_id = ? AND active = 1')
      .all(userId);
    for (const hook of hooks) {
      const events = parseEvents(hook.events_json);
      if (!events.includes(eventType)) continue;
      // Fire-and-forget so outbound delivery never delays user-facing responses.
      deliverToHook(hook, eventType, data).catch(() => {});
    }
  } catch {
    // Non-blocking best-effort dispatch
  }
}

