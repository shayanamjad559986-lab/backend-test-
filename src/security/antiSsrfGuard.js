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

/** Strip exactly one trailing dot and lowercase a hostname (FQDN form). */
export function normalizeHostname(rawHostname) {
  let host = String(rawHostname || '').trim().toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  return host;
}

export function isHostnameMatch(hostname, domain) {
  const h = normalizeHostname(hostname).replace(/^\[|\]$/g, '');
  const d = normalizeHostname(domain).replace(/^\*?\./, '');
  if (!h || !d) return false;
  return h === d || h.endsWith(`.${d}`);
}

export async function resolvePublicIpViaDoH(hostname) {
  const now = Date.now();
  const host = normalizeHostname(hostname);
  const cached = dohCache.get(host);
  if (cached && cached.exp > now) return cached.ips;

  const endpoints =
    runtimeEnginePreferences.dohProvider === 'google'
      ? [
          `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
        ]
      : [
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
          `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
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
        dohCache.set(host, { ips, exp: now + 10 * 60 * 1000 });
        return ips;
      }
    } catch {
      // try fallback DoH resolver
    }
  }
  return [];
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;
}

const IPV4_BLOCKED_CIDRS = [
  ['0.0.0.0', 8], // "this network" / 0.0.0.0
  ['10.0.0.0', 8], // private
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local + cloud metadata (169.254.169.254 / .170.2)
  ['172.16.0.0', 12], // private
  ['192.0.0.0', 24], // IETF protocol assignments (incl. 192.0.0.170/.171)
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.168.0.0', 16], // private
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved + broadcast
].map(([base, bits]) => {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { baseInt: ipv4ToInt(base) & mask, mask };
});

export function isBlockedIpv4(ip) {
  const value = ipv4ToInt(ip);
  return IPV4_BLOCKED_CIDRS.some(({ baseInt, mask }) => (value & mask) === baseInt);
}

function normalizeIpv6(raw) {
  try {
    // URL parser normalises IPv6 textual forms (compression, zero padding).
    return new URL(`http://[${raw}]/`).hostname.replace(/^\[|\]$/g, '').toLowerCase();
  } catch {
    return String(raw || '').toLowerCase();
  }
}

export function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = normalizeIpv6(String(ip).replace(/^\[|\]$/g, ''));

  if (clean.startsWith('::ffff:')) {
    return isPrivateOrReservedIp(clean.slice(7));
  }

  // IPv4-compatible IPv6 (e.g., ::127.0.0.1)
  if (clean.startsWith('::') && net.isIPv4(clean.slice(2))) {
    return isPrivateOrReservedIp(clean.slice(2));
  }

  if (net.isIPv4(clean)) {
    return isBlockedIpv4(clean);
  }

  if (net.isIPv6(clean)) {
    if (clean === '::' || clean === '::1') return true;
    if (/^f[cd]/.test(clean)) return true; // unique-local fc00::/7
    if (/^fe[89ab]/.test(clean)) return true; // link-local fe80::/10
    if (/^ff/.test(clean)) return true; // multicast
    if (clean.startsWith('64:ff9b:')) return true; // NAT64 well-known prefix
    if (clean.startsWith('64:ff9b:1:')) return true; // NAT64 local-use
    if (clean.startsWith('100::')) return true; // discard-only prefix
    if (clean.startsWith('2001:db8:')) return true; // documentation
    if (clean.startsWith('2002:')) return true; // 6to4
    if (clean.startsWith('2001:2:')) return true; // benchmarking
    if (clean.startsWith('2001:10:') || clean.startsWith('2001:20:')) return true; // ORCHID
    if (clean.startsWith('3fff:')) return true; // documentation
    if (clean.startsWith('5f00:')) return true; // SRv6 SIDs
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

  // One trailing dot is stripped so `localhost.` / `metadata.google.internal.`
  // resolve to the same blocked hostname as their FQDN form.
  const host = normalizeHostname(parsed.hostname);
  if (FORBIDDEN_HOSTNAMES.has(host) || host.endsWith('.localhost') || host.endsWith('.internal')) {
    throw new AppError(
      403,
      'SSRF_BLOCKED',
      'Security Guard (Anti-SSRF): Localhost, internal hosts, and cloud metadata endpoints are strictly forbidden.'
    );
  }

  const bareHost = normalizeHostname(host.replace(/^\[|\]$/g, ''));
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

/**
 * Resolves a hostname ONCE and returns only verified-public addresses.
 * Callers pass the result to `fetchSafeOutbound({ pinnedIps })` so the fetch
 * connects to the exact IP that was validated (no re-resolution, no rebinding).
 */
export async function assertSafeResolvedAddresses(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) throw new AppError(400, 'INVALID_URL', 'URL is missing a hostname.');
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new AppError(403, 'SSRF_BLOCKED', 'Private/internal IP addresses are blocked.');
    }
    return [{ address: host, family: net.isIPv6(host) ? 6 : 4 }];
  }

  let records = [];
  try {
    records = await dns.lookup(host, { all: true });
  } catch (err) {
    throw new AppError(
      502,
      'DNS_RESOLUTION_FAILED',
      `Could not resolve host ${host} (${err?.code || 'DNS_ERROR'}).`
    );
  }
  if (!records.length) {
    throw new AppError(502, 'DNS_RESOLUTION_FAILED', `Host ${host} did not resolve to any address.`);
  }
  const hasPrivate = records.some((rec) => isPrivateOrReservedIp(rec.address));
  if (hasPrivate) {
    throw new AppError(
      403,
      'SSRF_BLOCKED',
      `DNS Rebinding Blocked: Host ${host} resolved to a private/internal IP.`
    );
  }
  return records.map((rec) => ({ address: rec.address, family: rec.family || (net.isIPv6(rec.address) ? 6 : 4) }));
}

// Asynchronous Layer-2 DNS-Rebinding Guard. DNS is checked by DEFAULT for every
// user-supplied URL; only trusted internal callers may opt out.
export async function assertSafeOutboundUrl(rawUrl, { performDnsCheck = true } = {}) {
  const parsed = validateSafeExternalUrlSync(rawUrl);
  const bareHost = normalizeHostname(parsed.hostname.replace(/^\[|\]$/g, ''));
  const pinned = { hostname: bareHost, addresses: [] };

  if (net.isIP(bareHost)) {
    pinned.addresses = [{ address: bareHost, family: net.isIPv6(bareHost) ? 6 : 4 }];
  } else if (performDnsCheck) {
    pinned.addresses = await assertSafeResolvedAddresses(bareHost);
  }
  return Object.assign(parsed, { pinned });
}

// ============================================================================
// SAFE OUTBOUND FETCH — manual redirect following (max 5 hops), re-validating
// EVERY hop (protocol + forbidden hosts + DNS + private ranges), and connecting
// to the PINNED validated IP so a second DNS answer can never redirect the
// socket to an internal address.
//
// Credentials (Cookie / Authorization / Proxy-Authorization) are stripped when
// a redirect crosses to a different host.
// ============================================================================
export const MAX_OUTBOUND_REDIRECTS = 5;
export const DEFAULT_OUTBOUND_TIMEOUT_MS = 25000;

const SENSITIVE_HEADERS = ['cookie', 'authorization', 'proxy-authorization'];

// undici's Agent accepts a `connect` hook, which lets us pin the DNS answer
// used for the TLS/HTTP connection. Loaded lazily so a runtime without a
// resolvable `undici` still works (pinning is then skipped, DNS check remains).
let undiciAgentCtor = null;
let undiciLookupCtor = null;
try {
  const undici = await import('undici');
  undiciAgentCtor = undici.Agent || null;
  undiciLookupCtor = undici.buildConnector?.({}).constructor || null;
} catch {
  undiciAgentCtor = null;
}

function buildPinnedDispatcher(pinnedHostname, addresses) {
  if (!undiciAgentCtor || !addresses?.length) return undefined;
  try {
    return new undiciAgentCtor({
      connect: {
        // Pin the exact address validated above. undici uses this for the TCP
        // connection, so DNS cannot be re-answered between check and fetch.
        lookup: (_hostname, options, callback) => {
          const family = typeof options === 'number' ? options : options?.family;
          const match =
            addresses.find((a) => !family || Number(a.family) === Number(family)) || addresses[0];
          if (typeof options === 'object' && options) options.all = false;
          callback(null, match.address, Number(match.family) || 4);
        },
      },
    });
  } catch {
    return undefined;
  }
}

function stripSensitiveHeaders(headers) {
  const next = {};
  for (const [key, value] of Object.entries(headers || {})) {
    if (SENSITIVE_HEADERS.includes(String(key).toLowerCase())) continue;
    next[key] = value;
  }
  return next;
}

export async function fetchSafeOutbound(rawUrl, init = {}) {
  const { timeoutMs, dispatcher: _ignored, ...fetchInit } = init;
  let current = rawUrl;
  let headers = { ...(fetchInit.headers || {}) };
  let originHost = '';

  for (let hop = 0; hop <= MAX_OUTBOUND_REDIRECTS; hop += 1) {
    const parsed = await assertSafeOutboundUrl(current, { performDnsCheck: true });
    const host = normalizeHostname(parsed.hostname);
    if (hop > 0 && originHost && host !== originHost) {
      headers = stripSensitiveHeaders(headers);
    }
    if (!originHost) originHost = host;

    const dispatcher = buildPinnedDispatcher(host, parsed.pinned?.addresses);
    const signal = fetchInit.signal ?? AbortSignal.timeout(timeoutMs ?? DEFAULT_OUTBOUND_TIMEOUT_MS);
    let res;
    try {
      res = await fetch(parsed.toString(), {
        ...fetchInit,
        headers,
        redirect: 'manual',
        signal,
        ...(dispatcher ? { dispatcher } : {}),
      });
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
