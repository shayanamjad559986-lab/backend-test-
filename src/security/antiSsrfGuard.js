import dns from 'node:dns/promises';
import net from 'node:net';
import { AppError } from '../utils/errors.js';
import { runtimeEnginePreferences } from '../services/trafficEngine.js';

const FORBIDDEN_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  '0.0.0.0',
  '::1',
  '[::1]',
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.internal',
  'instance-data',
]);

const DRM_SUBSCRIPTION_DOMAINS = [
  'netflix.com',
  'primevideo.com',
  'disneyplus.com',
  'hulu.com',
  'max.com',
  'hbomax.com',
  'tv.apple.com',
  'peacocktv.com',
];

const dohCache = new Map();
const MAX_DOH_CACHE_SIZE = 500;

export function isHostnameMatch(hostname, domain) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const d = String(domain || '').toLowerCase().replace(/^\*?\./, '').replace(/\.$/, '');
  if (!h || !d) return false;
  return h === d || h.endsWith(`.${d}`);
}

export async function resolvePublicIpViaDoH(hostname) {
  const now = Date.now();
  const cached = dohCache.get(hostname);
  if (cached && cached.exp > now) return cached.ips;

  const endpoints =
    runtimeEnginePreferences.dohProvider === 'google'
      ? [
          `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
        ]
      : [
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
          `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
        ];

  for (const ep of endpoints) {
    try {
      const r = await fetch(ep, {
        headers: { Accept: 'application/dns-json' },
        signal: AbortSignal.timeout(4000),
      });
      if (!r.ok) continue;
      const j = await r.json();
      const ips = (j.Answer || [])
        .filter((a) => a.type === 1 && net.isIPv4(a.data))
        .map((a) => a.data);
      if (ips.length > 0) {
        if (dohCache.size >= MAX_DOH_CACHE_SIZE) {
          for (const [k, v] of dohCache.entries()) {
            if (v.exp <= now || dohCache.size >= MAX_DOH_CACHE_SIZE) {
              dohCache.delete(k);
              if (dohCache.size < MAX_DOH_CACHE_SIZE) break;
            }
          }
        }
        dohCache.set(hostname, { ips, exp: now + 10 * 60 * 1000 });
        return ips;
      }
    } catch {
      // try fallback DoH resolver
    }
  }
  return [];
}

export function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();

  if (clean.startsWith('::ffff:')) {
    return isPrivateOrReservedIp(clean.slice(7));
  }

  // IPv4-compatible IPv6 (e.g., ::127.0.0.1)
  if (clean.startsWith('::') && net.isIPv4(clean.slice(2))) {
    return isPrivateOrReservedIp(clean.slice(2));
  }

  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map(Number);
    const [a, b, c] = parts;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && c === 0) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }

  if (net.isIPv6(clean)) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true;
    if (
      clean.startsWith('fe8') ||
      clean.startsWith('fe9') ||
      clean.startsWith('fea') ||
      clean.startsWith('feb')
    ) {
      return true;
    }
    if (clean.startsWith('ff')) return true; // Multicast
    if (clean.startsWith('64:ff9b:')) return true; // NAT64 well-known prefix
    if (clean.startsWith('100::') || clean.startsWith('0100::')) return true; // Discard prefix
    if (clean.startsWith('2001:db8:') || clean.startsWith('2001:0db8:')) return true; // Documentation
    return false;
  }

  return true;
}

// Auto-heal common WhatsApp/Telegram copy-paste domain typos (e.g. ww.mirrobox.com, www.terabox.ap, www.1024tera.co)
export function normalizeCommonMirrorTypos(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return rawUrl;
  return rawUrl
    .trim()
    .replace(/^(https?:\/\/)ww\.mirrobox\.com\b/i, '$1www.mirrobox.com')
    .replace(/^(https?:\/\/)(?:www\.)?terabox\.ap(?=\/|$|\?)/i, '$1www.terabox.app')
    .replace(/^(https?:\/\/)(?:www\.)?1024tera\.co(?=\/|$|\?)/i, '$1www.1024tera.com')
    .replace(/^(https?:\/\/)(?:www\.)?4funbox\.co(?=\/|$|\?)/i, '$1www.4funbox.com');
}

// Synchronous Fast Layer-1 URL + Private CIDR + Honest Widevine DRM Check
export function validateSafeExternalUrlSync(rawUrl) {
  const healed = normalizeCommonMirrorTypos(rawUrl);
  if (!healed || typeof healed !== 'string' || healed.length > 4096) {
    throw new AppError(400, 'INVALID_URL', 'Please provide a valid HTTP or HTTPS video URL.');
  }

  let parsed;
  try {
    parsed = new URL(healed);
  } catch {
    throw new AppError(400, 'INVALID_URL', 'Malformed URL format. Ensure https:// is included.');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new AppError(400, 'INVALID_URL', 'Only http:// and https:// URLs are permitted.');
  }

  if (parsed.username || parsed.password) {
    throw new AppError(400, 'SSRF_BLOCKED', 'Embedded credentials inside URLs are blocked for security.');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (FORBIDDEN_HOSTNAMES.has(host) || host.endsWith('.localhost') || host.endsWith('.internal')) {
    throw new AppError(
      403,
      'SSRF_BLOCKED',
      'Security Guard (Anti-SSRF): Localhost, internal hosts, and cloud metadata endpoints are strictly forbidden.'
    );
  }

  const bareHost = host.replace(/^\[|\]$/g, '');
  if (net.isIP(bareHost) && isPrivateOrReservedIp(bareHost)) {
    throw new AppError(
      403,
      'SSRF_BLOCKED',
      'Security Guard (Anti-SSRF): Private, loopback, and link-local IP ranges are strictly forbidden.'
    );
  }

  if (DRM_SUBSCRIPTION_DOMAINS.some((domain) => isHostnameMatch(host, domain))) {
    throw new AppError(
      422,
      'DRM_PROTECTED',
      'Encrypted Hardware DRM Stream (Widevine/PlayReady) — Subscription-encrypted streams cannot be extracted.'
    );
  }

  return parsed;
}

// Asynchronous Layer-2 DNS-Rebinding Guard
export async function assertSafeOutboundUrl(rawUrl, { performDnsCheck = false } = {}) {
  const parsed = validateSafeExternalUrlSync(rawUrl);
  const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');

  if (performDnsCheck && !net.isIP(bareHost)) {
    try {
      const records = await dns.lookup(bareHost, { all: true });
      const hasPrivate = records.some((rec) => isPrivateOrReservedIp(rec.address));
      if (hasPrivate) {
        throw new AppError(
          403,
          'SSRF_BLOCKED',
          `DNS Rebinding Blocked: Host ${bareHost} resolved to private/internal IP.`
        );
      }
    } catch (err) {
      if (err instanceof AppError) throw err;
    }
  }

  return parsed;
}

// ============================================================================
// SAFE OUTBOUND FETCH — manual redirect following (max 5 hops), re-validating
// EVERY hop with assertSafeOutboundUrl (protocol + forbidden hosts + DNS
// rebinding check). Never uses fetch(..., { redirect: 'follow' }).
// ============================================================================
export const MAX_OUTBOUND_REDIRECTS = 5;
export const DEFAULT_OUTBOUND_TIMEOUT_MS = 25000;

export async function fetchSafeOutbound(rawUrl, init = {}) {
  const { timeoutMs, ...fetchInit } = init;
  let current = rawUrl;
  for (let hop = 0; hop <= MAX_OUTBOUND_REDIRECTS; hop += 1) {
    const parsed = await assertSafeOutboundUrl(current, { performDnsCheck: true });
    const signal = fetchInit.signal ?? AbortSignal.timeout(timeoutMs ?? DEFAULT_OUTBOUND_TIMEOUT_MS);
    let res;
    try {
      res = await fetch(parsed.toString(), { ...fetchInit, redirect: 'manual', signal });
    } catch (err) {
      if (err?.name === 'AbortError' || err?.name === 'TimeoutError') {
        throw new AppError(504, 'UPSTREAM_TIMEOUT', 'Upstream request timed out.');
      }
      throw err;
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get('location');
      if (!location) return res;
      if (hop === MAX_OUTBOUND_REDIRECTS) {
        await res.body?.cancel?.().catch(() => {});
        throw new AppError(502, 'TOO_MANY_REDIRECTS', 'Upstream redirected too many times (max 5 hops).');
      }
      const method = String(fetchInit.method || 'GET').toUpperCase();
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')) {
        delete fetchInit.body;
        fetchInit.method = 'GET';
      }
      await res.body?.cancel?.().catch(() => {});
      current = new URL(location, parsed.toString()).toString();
      continue;
    }
    return res;
  }
  throw new AppError(502, 'TOO_MANY_REDIRECTS', 'Upstream redirected too many times (max 5 hops).');
}
