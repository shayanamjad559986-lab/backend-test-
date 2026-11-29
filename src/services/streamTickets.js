import crypto from 'node:crypto';
import { ENV } from '../config/env.js';
import { AppError } from '../utils/errors.js';

// ============================================================================
// SIGNED STREAM URLS
// ----------------------------------------------------------------------------
// `/api/v1/stream/*` proxies arbitrary remote media, so it must never be an
// anonymous open proxy. Every analysis result wraps its upstream URL in a
// short-lived HMAC ticket:
//
//   /api/v1/stream/proxy?url=<signed>            (inner url is signed)
//   /api/v1/stream/proxy?url=...&sig=<hmac>      (outer signature)
//
// A ticket carries no storage path and no credential — only the upstream URL
// it authorises, an expiry and a random nonce.
// ============================================================================

const TICKET_VERSION = 'v1';
const MAX_TOKEN_LENGTH = 4096;

function b64url(value) {
  return Buffer.from(value, 'utf8').toString('base64url');
}

function sign(encodedPayload) {
  const secret = `${ENV.DOWNLOAD_TICKET_SECRET}::stream-ticket`;
  return crypto.createHmac('sha256', secret).update(encodedPayload).digest('base64url');
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/** Signs a direct upstream URL into an opaque, expiring token. */
export function signStreamUrl(rawUrl, ttlSeconds = ENV.STREAM_TICKET_TTL_SECONDS) {
  const url = String(rawUrl || '').trim();
  if (!url) return '';
  const issuedAt = Math.floor(Date.now() / 1000);
  const payload = {
    iss: 'ultradownloader',
    kind: 'stream',
    u: url,
    iat: issuedAt,
    exp: issuedAt + Math.max(60, Number(ttlSeconds) || 900),
    n: crypto.randomBytes(6).toString('hex'),
  };
  const encoded = b64url(JSON.stringify(payload));
  return `${TICKET_VERSION}.${encoded}.${sign(encoded)}`;
}

/** Verifies a stream token and returns its upstream URL, or null when invalid. */
export function verifyStreamUrl(token) {
  const raw = String(token || '').trim();
  if (!raw || raw.length > MAX_TOKEN_LENGTH) return null;
  const parts = raw.split('.');
  if (parts.length !== 3 || parts[0] !== TICKET_VERSION) return null;
  const [, encoded, signature] = parts;
  if (!safeEqual(sign(encoded), signature)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (payload?.iss !== 'ultradownloader' || payload?.kind !== 'stream') return null;
  if (!payload?.exp || payload.exp <= Math.floor(Date.now() / 1000)) return null;
  return String(payload.u || '') || null;
}

/**
 * Reads the upstream URL for a stream request.
 *
 * SECURITY (C5): a raw upstream URL is NOT accepted. `/api/v1/stream/*` is a
 * media proxy and must never be usable as an anonymous open proxy — every
 * target has to carry a valid signed ticket issued by an analysis result.
 * (`/stream/subtitle` is the one exception: it accepts a raw URL but keeps the
 * SSRF guard, and the URL is echoed back only after that check.)
 */
export function resolveStreamTarget(req, { allowRaw = false } = {}) {
  const raw = String(req.query?.url || '').trim();
  if (!raw) {
    throw new AppError(400, 'STREAM_URL_REQUIRED', 'Missing stream url parameter.');
  }
  if (raw.startsWith(`${TICKET_VERSION}.`)) {
    const upstream = verifyStreamUrl(raw);
    if (!upstream) {
      throw new AppError(
        403,
        'STREAM_TICKET_INVALID',
        'This stream link is expired or was modified. Re-analyse the video to get a fresh link.'
      );
    }
    return upstream;
  }
  if (allowRaw) {
    return raw;
  }
  throw new AppError(
    403,
    'STREAM_TICKET_REQUIRED',
    'This stream link is missing its signature. Re-analyse the video to get a fresh download link.'
  );
}

/**
 * Builds a same-origin stream path with a signed upstream URL so browsers and
 * IDM can follow it long after the analysis response was sent.
 */
export function buildSignedStreamPath(pathname, rawUpstreamUrl, extraParams = {}) {
  const signed = signStreamUrl(rawUpstreamUrl);
  const params = new URLSearchParams({ url: signed });
  for (const [key, value] of Object.entries(extraParams)) {
    if (value === undefined || value === null || value === '') continue;
    params.set(key, String(value));
  }
  return `${pathname}?${params.toString()}`;
}
