import { config } from '../config/env.js';
import { constantTimeEqual, generateOpaqueToken } from '../utils/crypto.js';

export function isHttpsRequest(req) {
  return (
    req.secure === true ||
    req.headers['x-forwarded-proto'] === 'https' ||
    config.isProd
  );
}

export function getCookieOptions(req, { httpOnly = true, maxAgeMs } = {}) {
  const secure = isHttpsRequest(req);
  const options = {
    httpOnly,
    secure,
    sameSite: secure ? 'none' : 'lax',
    path: '/',
  };
  if (secure) {
    options.partitioned = true;
  }
  if (typeof maxAgeMs === 'number') {
    options.maxAge = maxAgeMs;
  }
  return options;
}

export function issueCsrfToken(req, res) {
  let token = req.cookies?.[config.csrfCookieName];
  if (!token || typeof token !== 'string' || token.length < 24) {
    token = generateOpaqueToken(32);
  }
  res.cookie(
    config.csrfCookieName,
    token,
    getCookieOptions(req, { httpOnly: false, maxAgeMs: 7 * 24 * 60 * 60 * 1000 })
  );
  return token;
}

function isOriginAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const parsedOrigin = new URL(origin);
    const forwardedHost = req.headers['x-forwarded-host'];
    const hostHeader = typeof forwardedHost === 'string' && forwardedHost
      ? forwardedHost.split(',')[0].trim()
      : req.headers.host;
    if (!hostHeader) return false;
    return parsedOrigin.host === hostHeader;
  } catch {
    return false;
  }
}

export function verifyCsrf(req, res, next) {
  const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS']);
  if (safeMethods.has(req.method)) {
    return next();
  }

  const authHeader = req.headers?.authorization;
  if (typeof authHeader === 'string' && authHeader.trim().startsWith('Bearer ')) {
    return next();
  }

  if (!isOriginAllowed(req)) {
    return res.status(403).json({
      error: 'Cross-origin request rejected.',
    });
  }

  const cookieToken = req.cookies?.[config.csrfCookieName];
  const headerToken = req.headers['x-csrf-token'];

  if (
    typeof cookieToken !== 'string' ||
    typeof headerToken !== 'string' ||
    !cookieToken ||
    !constantTimeEqual(cookieToken, headerToken)
  ) {
    return res.status(403).json({
      error: 'Invalid or missing security token. Please refresh and try again.',
    });
  }

  return next();
}
