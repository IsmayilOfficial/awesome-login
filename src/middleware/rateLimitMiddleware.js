import { extractClientIp } from '../utils/userAgent.js';

export function createRateLimiter({
  windowMs = 15 * 60 * 1000,
  maxAttempts = 15,
  message = 'Too many requests. Please wait a few minutes and try again.',
  keyPrefix = 'rl',
} = {}) {
  const buckets = new Map();

  function cleanupExpired(now) {
    if (buckets.size < 500) return;
    for (const [k, entry] of buckets.entries()) {
      if (now >= entry.resetAt) {
        buckets.delete(k);
      }
    }
  }

  function middleware(req, res, next) {
    const now = Date.now();
    cleanupExpired(now);

    const ip = extractClientIp(req);
    const key = `${keyPrefix}:${ip}`;
    let entry = buckets.get(key);

    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(key, entry);
    }

    entry.count += 1;

    const remaining = Math.max(0, maxAttempts - entry.count);
    const resetSeconds = Math.ceil((entry.resetAt - now) / 1000);
    res.setHeader('X-RateLimit-Limit', String(maxAttempts));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(entry.resetAt / 1000)));

    if (entry.count > maxAttempts) {
      res.setHeader('Retry-After', String(Math.max(1, resetSeconds)));
      return res.status(429).json({
        error: message,
        retryAfterSeconds: Math.max(1, resetSeconds),
      });
    }

    return next();
  }

  middleware.reset = () => buckets.clear();
  return middleware;
}
