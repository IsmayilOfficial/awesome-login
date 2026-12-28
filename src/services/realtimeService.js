const MAX_SUBSCRIBERS_PER_USER = 5;
const KEEPALIVE_INTERVAL_MS = 25_000;

const userSubscribers = new Map();
const keepaliveTimers = new Set();

function writeSseChunk(res, chunk) {
  if (!res || res.writableEnded || res.destroyed) {
    return false;
  }
  try {
    res.write(chunk);
    return true;
  } catch {
    return false;
  }
}

export function subscribeUserStream(userId, res) {
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') {
    res.flushHeaders();
  }

  let subscribers = userSubscribers.get(userId);
  if (!subscribers) {
    subscribers = new Set();
    userSubscribers.set(userId, subscribers);
  }

  if (subscribers.size >= MAX_SUBSCRIBERS_PER_USER) {
    const oldest = subscribers.values().next().value;
    if (oldest) {
      subscribers.delete(oldest);
      try {
        oldest.end();
      } catch {
        // ignore close failure
      }
    }
  }

  subscribers.add(res);
  writeSseChunk(
    res,
    `event: connected\ndata: ${JSON.stringify({
      event: 'connected',
      createdAt: new Date().toISOString(),
    })}\n\n`
  );

  const keepalive = setInterval(() => {
    writeSseChunk(res, ': keepalive\n\n');
  }, KEEPALIVE_INTERVAL_MS);
  if (typeof keepalive.unref === 'function') {
    keepalive.unref();
  }
  keepaliveTimers.add(keepalive);

  const cleanup = () => {
    clearInterval(keepalive);
    keepaliveTimers.delete(keepalive);
    const set = userSubscribers.get(userId);
    if (set) {
      set.delete(res);
      if (set.size === 0) {
        userSubscribers.delete(userId);
      }
    }
  };

  res.on('close', cleanup);
  res.on('error', cleanup);
}

export function publishUserEvent(userId, eventType, payload = {}) {
  const subscribers = userSubscribers.get(userId);
  if (!subscribers || subscribers.size === 0) {
    return 0;
  }

  const envelope = JSON.stringify({
    event: eventType,
    payload,
    createdAt: new Date().toISOString(),
  });
  const chunk = `event: ${eventType}\ndata: ${envelope}\n\n`;

  let delivered = 0;
  for (const res of Array.from(subscribers)) {
    if (writeSseChunk(res, chunk)) {
      delivered += 1;
    } else {
      subscribers.delete(res);
    }
  }
  if (subscribers.size === 0) {
    userSubscribers.delete(userId);
  }
  return delivered;
}

export function closeAllUserStreams() {
  for (const timer of keepaliveTimers) {
    clearInterval(timer);
  }
  keepaliveTimers.clear();
  for (const subscribers of userSubscribers.values()) {
    for (const res of subscribers) {
      try {
        res.end();
      } catch {
        // ignore close failure
      }
    }
  }
  userSubscribers.clear();
}
