import net from 'node:net';

const MAX_ALLOWLIST_ENTRIES = 32;

export function normalizeIpAddress(rawIp) {
  let cleaned = String(rawIp || '').trim();
  if (!cleaned) return '';

  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    cleaned = cleaned.slice(1, -1);
  }

  const zoneIdx = cleaned.indexOf('%');
  if (zoneIdx !== -1) {
    cleaned = cleaned.slice(0, zoneIdx);
  }

  const lower = cleaned.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const v4Candidate = lower.slice('::ffff:'.length);
    if (net.isIPv4(v4Candidate)) {
      return v4Candidate;
    }
  }

  return lower;
}

function ipv4ToBigInt(ip) {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

function ipv6ToBigInt(ip) {
  let normalized = ip.toLowerCase();
  if (normalized.includes('.')) {
    const lastColon = normalized.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4Part = normalized.slice(lastColon + 1);
    const v4Int = ipv4ToBigInt(v4Part);
    if (v4Int === null) return null;
    const high = Number((v4Int >> 16n) & 0xffffn).toString(16);
    const low = Number(v4Int & 0xffffn).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${high}:${low}`;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) return null;

  let groups = [];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill('0'), ...right];
  } else {
    groups = normalized.split(':');
  }

  if (groups.length !== 8) return null;

  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
    result = (result << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return result;
}

function parseRule(entry) {
  const trimmed = String(entry || '').trim();
  if (!trimmed) return null;

  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    const norm = normalizeIpAddress(trimmed);
    const family = net.isIP(norm);
    if (!family) return null;
    return {
      canonical: norm,
      family,
      bits: family === 4 ? 32 : 128,
      value: family === 4 ? ipv4ToBigInt(norm) : ipv6ToBigInt(norm),
    };
  }

  const ipPart = normalizeIpAddress(trimmed.slice(0, slashIdx));
  const prefixRaw = trimmed.slice(slashIdx + 1).trim();
  if (!/^\d+$/.test(prefixRaw)) return null;
  const prefix = Number.parseInt(prefixRaw, 10);
  const family = net.isIP(ipPart);
  if (!family) return null;
  const maxBits = family === 4 ? 32 : 128;
  if (prefix < 0 || prefix > maxBits) return null;

  return {
    canonical: `${ipPart}/${prefix}`,
    family,
    bits: prefix,
    value: family === 4 ? ipv4ToBigInt(ipPart) : ipv6ToBigInt(ipPart),
  };
}

export function parseAllowedIpList(input) {
  if (input === undefined || input === null || input === '') {
    return { valid: true, value: [] };
  }

  let rawEntries = [];
  if (Array.isArray(input)) {
    rawEntries = input.map((item) => String(item || '').trim()).filter(Boolean);
  } else if (typeof input === 'string') {
    rawEntries = input
      .split(/[\n,;]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  } else {
    return { valid: false, message: 'Allowed IPs must be provided as an array or comma-separated list.' };
  }

  if (rawEntries.length > MAX_ALLOWLIST_ENTRIES) {
    return {
      valid: false,
      message: `API token allowlist supports up to ${MAX_ALLOWLIST_ENTRIES} IP or CIDR entries.`,
    };
  }

  const canonicalSet = new Set();
  for (const entry of rawEntries) {
    const parsed = parseRule(entry);
    if (!parsed || parsed.value === null) {
      return {
        valid: false,
        message: `Invalid IP or CIDR entry: "${entry}". Example: 203.0.113.10 or 10.0.0.0/24.`,
      };
    }
    canonicalSet.add(parsed.canonical);
  }

  return { valid: true, value: Array.from(canonicalSet) };
}

function ipMatchesParsedRule(clientFamily, clientInt, rule) {
  if (!rule || rule.value === null || rule.family !== clientFamily) {
    return false;
  }
  if (rule.bits === 0) return true;
  const totalBits = rule.family === 4 ? 32 : 128;
  const shift = BigInt(totalBits - rule.bits);
  return (clientInt >> shift) === (rule.value >> shift);
}

export function isIpAllowed(clientIp, allowedList) {
  if (!Array.isArray(allowedList) || allowedList.length === 0) {
    return true;
  }

  const normClient = normalizeIpAddress(clientIp);
  const clientFamily = net.isIP(normClient);
  if (!clientFamily) {
    return false;
  }
  const clientInt = clientFamily === 4 ? ipv4ToBigInt(normClient) : ipv6ToBigInt(normClient);
  if (clientInt === null) {
    return false;
  }

  for (const entry of allowedList) {
    const parsed = parseRule(entry);
    if (ipMatchesParsedRule(clientFamily, clientInt, parsed)) {
      return true;
    }
  }
  return false;
}
