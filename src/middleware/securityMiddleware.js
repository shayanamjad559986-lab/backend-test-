import net from 'node:net';
import { ENV } from '../config/env.js';
import { sqlQuery, writeSecurityAuditLog } from '../db/database.js';
import { AppError } from '../utils/errors.js';
import {
  verifyPadlockTicket,
  verifyAdminAccessToken,
  verifyUserAccessToken,
  verifyTotp2FA,
} from '../security/cryptoVault.js';

export function normalizeIpAddress(rawIp) {
  const s = String(rawIp || '').trim();
  if (!s) return '127.0.0.1';
  if (s.startsWith('::ffff:')) return s.slice(7);
  if (s === '::1') return '127.0.0.1';
  return s;
}

export function isLoopbackIp(ip) {
  const normalized = normalizeIpAddress(ip);
  return normalized === '127.0.0.1' || normalized === '::1' || normalized.startsWith('127.');
}

/**
 * Trusted client IP resolution.
 *
 * `X-Forwarded-For` is NEVER read: an attacker controls every entry it can
 * prepend, so trusting it defeats the IP allowlist, the 3-strike lockout and
 * every rate limiter. The socket peer address is authoritative; when (and only
 * when) that peer is our own loopback reverse proxy, `X-Real-IP` is honoured
 * because nginx sets it from `$remote_addr` (never from the client).
 */
export function resolveClientIp(req) {
  const peer = normalizeIpAddress(req.socket?.remoteAddress || req.ip || '127.0.0.1');
  if (ENV.TRUST_PROXY !== false && isLoopbackIp(peer)) {
    const realIp = normalizeIpAddress(req.headers?.['x-real-ip'] || '');
    if (realIp && net.isIP(realIp)) return realIp;
  }
  return peer;
}

export function attachRequestContext(req, _res, next) {
  req.clientIp = resolveClientIp(req);
  req.websiteProjectId = String(req.headers['x-website-project-id'] || 'site_main_clean').slice(0, 64);

  // Optional public user JWT resolution (cookie or Bearer header only)
  const authHeader = String(req.headers.authorization || '');
  const bearerToken = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : req.cookies?.ud_user_jwt;
  if (bearerToken) {
    try {
      req.user = verifyUserAccessToken(bearerToken);
      req.userToken = bearerToken;
    } catch {
      req.user = null;
      req.userToken = null;
    }
  }
  next();
}

// Layer 2: Optional Admin IP Allowlist Guard
export function enforceAdminIpAllowlist(req, _res, next) {
  if (ENV.ADMIN_IP_ALLOWLIST.length === 0) return next();
  const normalizedAllowlist = ENV.ADMIN_IP_ALLOWLIST.map(normalizeIpAddress);
  if (normalizedAllowlist.includes(req.clientIp)) return next();
  throw new AppError(403, 'IP_NOT_ALLOWLISTED', 'Access restricted by network IP policy.');
}

// ============================================================================
// CSRF / CROSS-SITE WRITE GUARD (state-changing requests only)
// - a matching Origin is required whenever the browser sends one
// - an explicit X-Requested-With header is accepted for server-to-server calls
// - SameSite=strict cookies are the third line of defence (see cookie helpers)
// ============================================================================
function originHostOf(value) {
  try {
    return new URL(value).host.toLowerCase();
  } catch {
    return '';
  }
}

export function assertSameOriginRequest(req) {
  const origin = String(req.headers.origin || '').trim();
  const referer = String(req.headers.referer || '').trim();
  const host = String(req.headers.host || '').toLowerCase();

  if (origin) {
    const originHost = originHostOf(origin);
    const allowlisted = ENV.CORS_ORIGINS.some((o) => originHostOf(o) === originHost);
    if (originHost && (originHost === host || allowlisted)) return;
    throw new AppError(403, 'CSRF_BLOCKED', 'Cross-site request blocked (Origin not allowed).');
  }

  if (referer) {
    const refHost = originHostOf(referer);
    const allowlisted = ENV.CORS_ORIGINS.some((o) => originHostOf(o) === refHost);
    if (refHost && (refHost === host || allowlisted)) return;
    throw new AppError(403, 'CSRF_BLOCKED', 'Cross-site request blocked (Referer not allowed).');
  }

  // No Origin/Referer: allow non-browser clients (IDM / curl / server-to-server)
  // only when they explicitly opt in with X-Requested-With.
  const requestedWith = String(req.headers['x-requested-with'] || '').toLowerCase();
  if (requestedWith === 'xmlhttprequest' || requestedWith === 'ultradownloader') return;
}

export function csrfGuard(req, _res, next) {
  const method = String(req.method || 'GET').toUpperCase();
  if (['GET', 'HEAD', 'OPTIONS'].includes(method)) return next();
  assertSameOriginRequest(req);
  next();
}

// ============================================================================
// LAYER 3: 3-WRONG-ATTEMPTS = AUTOMATIC 30-MINUTE SQL IP LOCKOUT!
// ============================================================================
export async function assertAdminIpNotBanned(ipAddress) {
  const rows = await sqlQuery('SELECT * FROM ip_lockouts WHERE ip_address = ?', [ipAddress]);
  const rec = rows[0];
  if (!rec || !rec.banned_until) return;

  const unlockMs = new Date(rec.banned_until).getTime();
  if (unlockMs > Date.now()) {
    const remainingSeconds = Math.ceil((unlockMs - Date.now()) / 1000);
    throw new AppError(
      429,
      'ADMIN_IP_BANNED_30M',
      `${ENV.ADMIN_MAX_FAILED_ATTEMPTS} Wrong Attempts Detected — Access Locked for ${Math.ceil(
        remainingSeconds / 60
      )} Minutes!`,
      {
        unlocksAt: rec.banned_until,
        remainingSeconds,
      }
    );
  }

  // Expired ban -> clean reset
  await sqlQuery(
    'UPDATE ip_lockouts SET failed_attempts = 0, banned_until = NULL, updated_at = ? WHERE ip_address = ?',
    [new Date().toISOString(), ipAddress]
  );
}

export async function recordAdminFailureAndBanOnThirdStrike(ipAddress, userAgent, stage) {
  const rows = await sqlQuery('SELECT * FROM ip_lockouts WHERE ip_address = ?', [ipAddress]);
  const currentAttempts = (rows[0]?.failed_attempts || 0) + 1;
  const now = new Date().toISOString();

  if (currentAttempts >= ENV.ADMIN_MAX_FAILED_ATTEMPTS) {
    const bannedUntil = new Date(Date.now() + ENV.ADMIN_BAN_DURATION_MINUTES * 60 * 1000).toISOString();
    if (rows[0]) {
      await sqlQuery(
        'UPDATE ip_lockouts SET failed_attempts = ?, banned_until = ?, updated_at = ? WHERE ip_address = ?',
        [currentAttempts, bannedUntil, now, ipAddress]
      );
    } else {
      await sqlQuery(
        'INSERT INTO ip_lockouts (ip_address, failed_attempts, banned_until, updated_at) VALUES (?, ?, ?, ?)',
        [ipAddress, currentAttempts, bannedUntil, now]
      );
    }

    await writeSecurityAuditLog('ADMIN_IP_BANNED_30M', ipAddress, userAgent, {
      stage,
      attempts: currentAttempts,
      bannedUntil,
    });

    throw new AppError(
      429,
      'ADMIN_IP_BANNED_30M',
      `${ENV.ADMIN_MAX_FAILED_ATTEMPTS} Wrong Attempts Detected — Access Locked for ${ENV.ADMIN_BAN_DURATION_MINUTES} Minutes & Logged to Security Audit!`,
      {
        unlocksAt: bannedUntil,
        remainingSeconds: ENV.ADMIN_BAN_DURATION_MINUTES * 60,
      }
    );
  }

  if (rows[0]) {
    await sqlQuery(
      'UPDATE ip_lockouts SET failed_attempts = ?, updated_at = ? WHERE ip_address = ?',
      [currentAttempts, now, ipAddress]
    );
  } else {
    await sqlQuery(
      'INSERT INTO ip_lockouts (ip_address, failed_attempts, banned_until, updated_at) VALUES (?, ?, NULL, ?)',
      [ipAddress, currentAttempts, now]
    );
  }

  const remaining = ENV.ADMIN_MAX_FAILED_ATTEMPTS - currentAttempts;
  await writeSecurityAuditLog('ADMIN_AUTH_FAILED', ipAddress, userAgent, {
    stage,
    attemptsRemaining: remaining,
  });

  throw new AppError(
    401,
    'UNAUTHORIZED',
    `Invalid credentials (${remaining} attempt${remaining === 1 ? '' : 's'} remaining before IP lock).`,
    { attemptsRemaining: remaining }
  );
}

export async function clearAdminIpLockout(ipAddress) {
  await sqlQuery('DELETE FROM ip_lockouts WHERE ip_address = ?', [ipAddress]);
}

// Require Gate-1 Signed Padlock Ticket bound to the caller's IP before Gate-2 Login!
// Tickets are accepted from the header or cookie ONLY — never from the body.
export function requirePadlockGate1Ticket(req, _res, next) {
  const headerTicket = req.headers['x-admin-padlock-ticket'];
  const rawTicket = headerTicket || req.cookies?.ud_padlock_ticket;

  if (!rawTicket || typeof rawTicket !== 'string') {
    throw new AppError(401, 'PADLOCK_REQUIRED', 'Gate-1 Digital Padlock PIN verification is required first.');
  }

  let claims;
  try {
    claims = verifyPadlockTicket(rawTicket);
  } catch {
    throw new AppError(401, 'PADLOCK_REQUIRED', 'Padlock ticket expired or invalid — re-enter PIN.');
  }

  if (claims.scope !== 'padlock_gate_1') {
    throw new AppError(401, 'PADLOCK_SCOPE_MISMATCH', 'This ticket cannot unlock the admin gate.');
  }

  if (claims.ip && normalizeIpAddress(claims.ip) !== req.clientIp) {
    throw new AppError(
      401,
      'PADLOCK_IP_MISMATCH',
      'Padlock ticket does not match your current network IP — re-enter PIN.'
    );
  }

  req.padlockClaims = claims;
  req.padlockTicket = String(rawTicket);
  next();
}

// Require Full Gate-1 + Gate-2 Signed Super-Admin JWT Token!
export function requireSuperAdminAuth(req, _res, next) {
  const headerVal = String(req.headers['x-admin-token'] || '');
  // Header or httpOnly cookie ONLY. Query-string tokens are never accepted.
  const rawToken =
    (headerVal.startsWith('Bearer ') ? headerVal.slice(7).trim() : headerVal.trim()) ||
    req.cookies?.ud_admin_jwt;

  if (!rawToken) {
    // No credentials at all -> AUTH_REQUIRED; a bad/expired token -> UNAUTHORIZED.
    throw new AppError(401, 'AUTH_REQUIRED', 'Super-Admin authentication required.');
  }

  try {
    req.admin = verifyAdminAccessToken(rawToken);
    if (req.admin?.scope !== 'super_admin_vault') {
      throw new Error('wrong scope');
    }
    // Destructive actions re-verify against the admin's OWN TOTP secret. The
    // secret lives only on this request object (never in the JWT, never logged).
    req.admin.totpSecret = String(ENV.ADMIN_TOTP_SECRET || '');
    req.adminToken = rawToken;
    next();
  } catch {
    throw new AppError(401, 'UNAUTHORIZED', 'Super-Admin session expired or invalid.');
  }
}

export function requireRegisteredUser(req, _res, next) {
  if (!req.user) {
    // No credentials at all -> AUTH_REQUIRED; a bad/expired token -> UNAUTHORIZED.
    throw new AppError(401, 'AUTH_REQUIRED', 'Please sign in to access saved account resources.');
  }
  next();
}

// Destructive admin actions must re-prove possession of the TOTP device.
export function requireFreshTotp(req, _res, next) {
  const code = String(req.body?.totpCode || req.body?.totp || '').trim();
  if (!code) {
    throw new AppError(
      400,
      'TOTP_REQUIRED',
      'This destructive action requires a fresh 6-digit TOTP code in the request body.'
    );
  }
  // The secret always comes from the AUTHENTICATED admin's own row — never
  // from the process-wide default — so a stale token cannot authorise a
  // destructive action for a different admin identity.
  const secret = String(req.admin?.totpSecret || '');
  if (!secret) {
    throw new AppError(
      403,
      'TOTP_UNAVAILABLE',
      'This admin session cannot perform destructive actions (no TOTP secret on the session).'
    );
  }
  if (!verifyTotp2FA(code, secret)) {
    throw new AppError(
      401,
      'TOTP_INVALID',
      'The TOTP code is invalid or expired. Open your authenticator app and try again.'
    );
  }
  next();
}
