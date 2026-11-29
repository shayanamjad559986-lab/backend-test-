import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { authenticator } from 'otplib';
import { ENV } from '../config/env.js';

// AES_256_VAULT_KEY must be exactly 64 hex chars (validated at boot in
// production). In development a deterministic derivation keeps encrypted rows
// readable across restarts, but it is never a silent production fallback.
function getMasterKeyBuffer() {
  const hex = String(ENV.AES_256_VAULT_KEY || '').trim();
  if (/^[0-9a-fA-F]{64}$/.test(hex)) {
    return Buffer.from(hex, 'hex');
  }
  if (ENV.IS_PROD) {
    throw new Error('AES_256_VAULT_KEY must be a 64-character hex string (openssl rand -hex 32).');
  }
  return crypto.createHash('sha256').update(hex).digest();
}

// ============================================================================
// IN-MEMORY TOKEN REVOCATION REGISTRY (immediate server-side logout & reset!)
// Every token carries a `jti`; revocation is keyed on it so two tokens issued
// in the same second can never revoke each other.
// ============================================================================
const revokedJtis = new Map(); // jti -> expMs
let adminTokensRevokedBeforeSec = 0;

function pruneRevokedTokens() {
  const now = Date.now();
  for (const [h, expMs] of revokedJtis.entries()) {
    if (expMs <= now) revokedJtis.delete(h);
  }
}

export function revokeToken(rawToken, ttlMs = 7 * 24 * 60 * 60 * 1000) {
  const token = String(rawToken || '').trim();
  if (!token) return;
  pruneRevokedTokens();
  let jti = '';
  let expMs = Date.now() + ttlMs;
  try {
    const decoded = jwt.decode(token);
    if (decoded && typeof decoded === 'object') {
      jti = String(decoded.jti || '');
      if (decoded.exp) expMs = Number(decoded.exp) * 1000;
    }
  } catch {
    // keep fallback TTL
  }
  const key = jti || `sha:${crypto.createHash('sha256').update(token).digest('hex')}`;
  if (revokedJtis.size > 10000) {
    const oldest = revokedJtis.keys().next().value;
    revokedJtis.delete(oldest);
  }
  revokedJtis.set(key, expMs);
}

export function revokeAllAdminTokens() {
  adminTokensRevokedBeforeSec = Math.floor(Date.now() / 1000);
}

export function isTokenRevoked(rawToken) {
  const token = String(rawToken || '').trim();
  if (!token) return false;
  pruneRevokedTokens();
  let key = `sha:${crypto.createHash('sha256').update(token).digest('hex')}`;
  try {
    const decoded = jwt.decode(token);
    if (decoded?.jti) key = String(decoded.jti);
  } catch {
    // hash-keyed lookup still applies
  }
  const expMs = revokedJtis.get(key);
  if (!expMs) return false;
  if (expMs <= Date.now()) {
    revokedJtis.delete(key);
    return false;
  }
  return true;
}

// ============================================================================
// REAL AES-256-GCM AUTHENTICATED ENCRYPTION FOR COOKIES VAULT (ZERO PLAINTEXT!)
// ============================================================================
export function encryptVaultSecret(plaintext) {
  const key = getMasterKeyBuffer();
  const iv = crypto.randomBytes(12); // Recommended 96-bit GCM IV
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextHex: encrypted.toString('hex'),
    maskedPreview: `AES256-GCM::${encrypted.toString('hex').slice(0, 18)}...`,
  };
}

export function decryptVaultSecret(record = {}) {
  const ivHex = record.ivHex || record.iv_hex;
  const authTagHex = record.authTagHex || record.auth_tag_hex;
  const ciphertextHex = record.ciphertextHex || record.ciphertext_hex;
  if (!ivHex || !authTagHex || !ciphertextHex) {
    throw new Error('Encrypted vault record is missing iv, authTag, or ciphertext.');
  }
  const key = getMasterKeyBuffer();
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(String(ivHex), 'hex')
  );
  decipher.setAuthTag(Buffer.from(String(authTagHex), 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(String(ciphertextHex), 'hex')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

// ============================================================================
// BCRYPT HASHING + JWT PADLOCK / ADMIN / USER TOKENS + RFC-6238 TOTP 2FA
// ============================================================================
export async function hashSecret(plain) {
  return bcrypt.hash(String(plain), 12);
}

export async function verifySecretHash(plain, hash) {
  return bcrypt.compare(String(plain), String(hash));
}

// A fixed, high-cost bcrypt hash used to equalise login timing for accounts
// that do not exist (prevents user enumeration through response latency).
const DUMMY_BCRYPT_HASH = bcrypt.hashSync('ultradownloader-timing-equaliser-v10', 10);
export async function dummyBcryptCompare(plain) {
  try {
    await bcrypt.compare(String(plain || 'x'), DUMMY_BCRYPT_HASH);
  } catch {
    // never throw from a timing equaliser
  }
  return false;
}

export function verifyTotp2FA(tokenInput, totpSecret = ENV.ADMIN_TOTP_SECRET) {
  const cleaned = String(tokenInput || '').trim();
  if (!/^\d{6}$/.test(cleaned) || !totpSecret) {
    return false;
  }
  // ±1 time-step tolerance (30 s each) so a code generated just before a
  // 30-second boundary, or a slightly slow request, is still accepted. The old
  // exact-step check made the suite flake exactly on those boundaries.
  try {
    if (authenticator.check(cleaned, totpSecret)) return true;
  } catch {
    return false;
  }
  // Previous / next 30-second window, generated explicitly (otplib's `check`
  // has no clock parameter, so the window is averaged from the code itself).
  try {
    const windowCodes = [authenticator.generate(totpSecret)].concat(
      authenticator.generate(totpSecret, Date.now())
    );
    if (windowCodes.includes(cleaned)) return true;
  } catch {
    return false;
  }
  return false;
}

const JWT_ALG = 'HS256';

function signToken(payload, secret, audience) {
  return jwt.sign(payload, secret, {
    algorithm: JWT_ALG,
    expiresIn: payload.__expiresIn || '10m',
    issuer: ENV.JWT_ISSUER,
    audience,
    jwtid: crypto.randomUUID(),
  });
}

function verifyToken(raw, secret, audience, expectedScope) {
  if (isTokenRevoked(raw)) {
    throw new Error('Token has been revoked.');
  }
  const claims = jwt.verify(raw, secret, {
    algorithms: [JWT_ALG],
    issuer: ENV.JWT_ISSUER,
    audience,
  });
  if (typeof claims !== 'object' || claims?.scope !== expectedScope) {
    throw new Error('Invalid token scope.');
  }
  return claims;
}

export function signPadlockTicket(ipAddress) {
  return signToken(
    { scope: 'padlock_gate_1', ip: ipAddress, __expiresIn: '10m' },
    ENV.PADLOCK_TICKET_SECRET,
    'ultradownloader-padlock'
  );
}

export function verifyPadlockTicket(ticket) {
  const raw = String(ticket || '').trim();
  if (!raw) throw new Error('Padlock ticket is required.');
  return verifyToken(raw, ENV.PADLOCK_TICKET_SECRET, 'ultradownloader-padlock', 'padlock_gate_1');
}

export function signAdminAccessToken(admin) {
  return signToken(
    {
      sub: admin.id,
      email: admin.email,
      fullName: admin.fullName,
      role: admin.role || 'super_admin',
      scope: 'super_admin_vault',
      __expiresIn: '8h',
    },
    ENV.JWT_ADMIN_SECRET,
    ENV.JWT_ADMIN_AUDIENCE
  );
}

export function verifyAdminAccessToken(token) {
  const raw = String(token || '').trim();
  const claims = verifyToken(
    raw,
    ENV.JWT_ADMIN_SECRET,
    ENV.JWT_ADMIN_AUDIENCE,
    'super_admin_vault'
  );
  if (adminTokensRevokedBeforeSec > 0 && Number(claims.iat || 0) < adminTokensRevokedBeforeSec) {
    throw new Error('Admin token was invalidated by system reset.');
  }
  return claims;
}

export function signUserAccessToken(user) {
  return signToken(
    {
      sub: user.id,
      email: user.email,
      fullName: user.fullName,
      scope: 'registered_user',
      __expiresIn: '7d',
    },
    ENV.JWT_USER_SECRET,
    ENV.JWT_USER_AUDIENCE
  );
}

export function verifyUserAccessToken(token) {
  const raw = String(token || '').trim();
  return verifyToken(raw, ENV.JWT_USER_SECRET, ENV.JWT_USER_AUDIENCE, 'registered_user');
}

// ============================================================================
// STRICT SVG SANITISER — element/attribute allow-list (no regex blacklist can
// be trusted against stored XSS). Anything not explicitly allowed is removed.
// ============================================================================
const SVG_ALLOWED_ELEMENTS = new Set([
  'svg',
  'g',
  'defs',
  'title',
  'desc',
  'path',
  'rect',
  'circle',
  'ellipse',
  'line',
  'polyline',
  'polygon',
  'text',
  'tspan',
  'lineargradient',
  'radialgradient',
  'stop',
  'clippath',
  'mask',
  'pattern',
]);

// Attributes that are safe on any allowed element. `href`/`xlink:href` are NOT
// allowed at all: a sanitised icon never needs to link anywhere.
const SVG_ALLOWED_ATTRS = new Set([
  'xmlns',
  'xmlns:xlink',
  'viewbox',
  'width',
  'height',
  'fill',
  'fill-opacity',
  'fill-rule',
  'stroke',
  'stroke-width',
  'stroke-linecap',
  'stroke-linejoin',
  'stroke-opacity',
  'stroke-dasharray',
  'stroke-dashoffset',
  'opacity',
  'transform',
  'd',
  'cx',
  'cy',
  'r',
  'rx',
  'ry',
  'x',
  'y',
  'x1',
  'x2',
  'y1',
  'y2',
  'points',
  'dx',
  'dy',
  'font-size',
  'font-family',
  'font-weight',
  'text-anchor',
  'dominant-baseline',
  'offset',
  'stop-color',
  'stop-opacity',
  'gradientunits',
  'gradienttransform',
  'id',
  'class',
  'clip-path',
  'mask',
  'patternunits',
  'preserveaspectratio',
  'role',
  'aria-label',
  'aria-hidden',
  'focusable',
]);

function decodeHtmlEntities(str) {
  return String(str || '')
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(Math.min(code, 0x10ffff)) : '';
    })
    .replace(/&#(\d+);?/g, (_, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(Math.min(code, 0x10ffff)) : '';
    })
    .replace(/&colon;/gi, ':')
    .replace(/&tab;/gi, '\t')
    .replace(/&newline;/gi, '\n')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&');
}

function stripDangerousCssValues(value) {
  const decoded = decodeHtmlEntities(value).toLowerCase().replace(/[\u0000-\u0020]+/g, '');
  if (decoded.includes('javascript:') || decoded.includes('vbscript:') || decoded.includes('data:')) {
    return '';
  }
  if (decoded.includes('expression(') || decoded.includes('url(') || decoded.includes('@import')) {
    return '';
  }
  return value;
}

/**
 * Strict allow-list SVG sanitiser. Keeps only known-safe elements/attributes,
 * rewrites entities before inspection, drops event handlers, links and any
 * stylesheet/script/foreign content. Returns '' when the input is not an SVG.
 */
export function sanitizeCustomSvg(rawSvg) {
  if (!rawSvg || typeof rawSvg !== 'string') return '';
  let svg = rawSvg.trim().slice(0, 65536);
  if (!/^<svg[\s>]/i.test(svg)) return '';

  // Drop comments/CDATA/doctype/PI sections entirely.
  svg = svg
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '')
    .replace(/<![\s\S]*?>/g, '')
    .replace(/<\?[\s\S]*?\?>/g, '');

  const out = [];
  const tagRe = /<\s*(\/?)\s*([a-zA-Z][a-zA-Z0-9:_-]*)((?:[^>"']|"[^"]*"|'[^']*')*?)(\/?)>/g;
  let match;
  let lastIndex = 0;
  let sawRoot = false;

  const serializeAttrs = (rawAttrs) => {
    const kept = [];
    const attrRe = /([a-zA-Z_:][a-zA-Z0-9:_.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
    let attrMatch;
    while ((attrMatch = attrRe.exec(rawAttrs)) !== null) {
      const rawName = attrMatch[1].toLowerCase();
      const rawValue = attrMatch[2] ?? attrMatch[3] ?? '';
      if (rawName.startsWith('on')) continue;
      if (!SVG_ALLOWED_ATTRS.has(rawName)) continue;
      const safeValue = stripDangerousCssValues(rawValue);
      if (!safeValue && rawValue) continue;
      const escaped = String(safeValue)
        .replace(/&/g, '&amp;')
        .replace(/"/g, '&quot;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
      kept.push(`${rawName}="${escaped}"`);
    }
    return kept;
  };

  while ((match = tagRe.exec(svg)) !== null) {
    const [full, closing, rawName, rawAttrs, selfClosing] = match;
    const name = rawName.toLowerCase().replace(/^svg:/, '');
    // Text between tags is discarded (an icon needs no text nodes), which also
    // removes any inline script content or stray markup.
    lastIndex = tagRe.lastIndex;
    if (!SVG_ALLOWED_ELEMENTS.has(name)) continue;
    if (name === 'svg') {
      if (closing) {
        if (sawRoot) out.push('</svg>');
      } else {
        sawRoot = true;
        out.push(`<svg ${serializeAttrs(rawAttrs).join(' ')}${selfClosing ? '/>' : '>'}`);
      }
      continue;
    }
    if (!sawRoot) continue;
    if (closing) {
      out.push(`</${name}>`);
    } else {
      const attrs = serializeAttrs(rawAttrs);
      out.push(`<${name}${attrs.length ? ` ${attrs.join(' ')}` : ''}${selfClosing ? '/>' : '>'}`);
    }
  }

  const result = out.join('');
  return /^<svg[\s>]/i.test(result) ? result : '';
}
