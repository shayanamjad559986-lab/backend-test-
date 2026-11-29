import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { authenticator } from 'otplib';
import { ENV } from '../config/env.js';

function getMasterKeyBuffer() {
  const hex = String(ENV.AES_256_VAULT_KEY || '').trim();
  if (/^[0-9a-fA-F]{64}$/.test(hex)) {
    return Buffer.from(hex, 'hex');
  }
  return crypto.createHash('sha256').update(hex).digest();
}

// ============================================================================
// IN-MEMORY TOKEN REVOCATION REGISTRY (immediate server-side logout & reset!)
// ============================================================================
const revokedTokenHashes = new Map(); // sha256(token) -> expMs
let adminTokensRevokedBeforeSec = 0;

function tokenHash(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken || '')).digest('hex');
}

function pruneRevokedTokens() {
  const now = Date.now();
  for (const [h, expMs] of revokedTokenHashes.entries()) {
    if (expMs <= now) revokedTokenHashes.delete(h);
  }
}

export function revokeToken(rawToken, ttlMs = 7 * 24 * 60 * 60 * 1000) {
  const token = String(rawToken || '').trim();
  if (!token) return;
  pruneRevokedTokens();
  let expMs = Date.now() + ttlMs;
  try {
    const decoded = jwt.decode(token);
    if (decoded && typeof decoded === 'object' && decoded.exp) {
      expMs = Number(decoded.exp) * 1000;
    }
  } catch {
    // keep fallback TTL
  }
  if (revokedTokenHashes.size > 10000) {
    const oldest = revokedTokenHashes.keys().next().value;
    revokedTokenHashes.delete(oldest);
  }
  revokedTokenHashes.set(tokenHash(token), expMs);
}

export function revokeAllAdminTokens() {
  adminTokensRevokedBeforeSec = Math.floor(Date.now() / 1000);
}

export function isTokenRevoked(rawToken) {
  const token = String(rawToken || '').trim();
  if (!token) return false;
  const expMs = revokedTokenHashes.get(tokenHash(token));
  if (!expMs) return false;
  if (expMs <= Date.now()) {
    revokedTokenHashes.delete(tokenHash(token));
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

export function verifyTotp2FA(tokenInput, totpSecret = ENV.ADMIN_TOTP_SECRET) {
  const cleaned = String(tokenInput || '').trim();
  if (!cleaned) {
    return false;
  }
  try {
    return authenticator.check(cleaned, totpSecret);
  } catch {
    return false;
  }
}

export function signPadlockTicket(ipAddress) {
  return jwt.sign({ scope: 'padlock_gate_1', ip: ipAddress }, ENV.PADLOCK_TICKET_SECRET, {
    expiresIn: '10m',
  });
}

export function verifyPadlockTicket(ticket) {
  const raw = String(ticket || '').trim();
  if (isTokenRevoked(raw)) {
    throw new Error('Padlock ticket has been revoked.');
  }
  const claims = jwt.verify(raw, ENV.PADLOCK_TICKET_SECRET);
  if (claims?.scope !== 'padlock_gate_1') {
    throw new Error('Invalid padlock ticket scope.');
  }
  return claims;
}

export function signAdminAccessToken(admin) {
  return jwt.sign(
    {
      sub: admin.id,
      email: admin.email,
      fullName: admin.fullName,
      role: admin.role || 'super_admin',
      scope: 'super_admin_vault',
    },
    ENV.JWT_ADMIN_SECRET,
    { expiresIn: '8h' }
  );
}

export function verifyAdminAccessToken(token) {
  const raw = String(token || '').trim();
  if (isTokenRevoked(raw)) {
    throw new Error('Admin token has been revoked.');
  }
  const claims = jwt.verify(raw, ENV.JWT_ADMIN_SECRET);
  if (claims?.scope !== 'super_admin_vault') {
    throw new Error('Invalid admin token scope.');
  }
  if (adminTokensRevokedBeforeSec > 0 && Number(claims.iat || 0) < adminTokensRevokedBeforeSec) {
    throw new Error('Admin token was invalidated by system reset.');
  }
  return claims;
}

export function signUserAccessToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      fullName: user.fullName,
      scope: 'registered_user',
    },
    ENV.JWT_USER_SECRET,
    { expiresIn: '7d' }
  );
}

export function verifyUserAccessToken(token) {
  const raw = String(token || '').trim();
  if (isTokenRevoked(raw)) {
    throw new Error('User token has been revoked.');
  }
  const claims = jwt.verify(raw, ENV.JWT_USER_SECRET);
  if (claims?.scope !== 'registered_user') {
    throw new Error('Invalid user token scope.');
  }
  return claims;
}

// ============================================================================
// HARDENED SVG SANITIZER (blocks quoted/unquoted event handlers, nested
// javascript:/vbscript:/data: schemes, entity-obfuscated URIs, SMIL/script tags)
// ============================================================================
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
    .replace(/&newline;/gi, '\n');
}

export function sanitizeCustomSvg(rawSvg) {
  if (!rawSvg || typeof rawSvg !== 'string') return '';
  let out = rawSvg.trim().slice(0, 65536);
  if (!/^<svg[\s>]/i.test(out)) return '';

  // Iterate until fixed-point so nested payloads like "javasjavascript:cript:"
  // or split tags can never reconstruct executable markup.
  const dangerousTags = [
    'script',
    'foreignObject',
    'iframe',
    'object',
    'embed',
    'applet',
    'meta',
    'link',
    'base',
    'animate',
    'animateTransform',
    'animateMotion',
    'set',
    'handler',
    'use',
    'style',
  ];

  for (let pass = 0; pass < 6; pass += 1) {
    const prev = out;
    // Strip dangerous paired and self-closing/unclosed tags
    for (const tag of dangerousTags) {
      const pairRe = new RegExp(`<${tag}\\b[\\s\\S]*?<\\/${tag}\\s*>`, 'gi');
      const openRe = new RegExp(`<${tag}\\b[^>]*\\/?>`, 'gi');
      const closeRe = new RegExp(`<\\/${tag}\\s*>`, 'gi');
      out = out.replace(pairRe, '').replace(openRe, '').replace(closeRe, '');
    }

    // Strip ALL on* event handlers (double-quoted, single-quoted, or unquoted!)
    out = out
      .replace(/\s+on[a-z0-9_-]*\s*=\s*"[^"]*"/gi, '')
      .replace(/\s+on[a-z0-9_-]*\s*=\s*'[^']*'/gi, '')
      .replace(/\s+on[a-z0-9_-]*\s*=\s*`[^`]*`/gi, '')
      .replace(/\s+on[a-z0-9_-]*\s*=\s*[^\s>]+/gi, '');

    // Strip dangerous href / xlink:href / src / action attributes containing
    // javascript:, vbscript:, or data: (including entity-obfuscated variants)
    out = out.replace(
      /\s+(?:xlink:)?(?:href|src|action|formaction|data)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi,
      (full, d, s, u) => {
        const val = d ?? s ?? u ?? '';
        const decoded = decodeHtmlEntities(val).replace(/[\u0000-\u0020]+/g, '').toLowerCase();
        if (
          decoded.startsWith('javascript:') ||
          decoded.startsWith('vbscript:') ||
          decoded.startsWith('data:') ||
          decoded.includes('javascript:') ||
          decoded.includes('vbscript:')
        ) {
          return '';
        }
        return full;
      }
    );

    // Strip bare javascript: / vbscript: tokens anywhere remaining
    out = out.replace(/javascript\s*:/gi, '').replace(/vbscript\s*:/gi, '');

    if (out === prev) break;
  }

  return /^<svg[\s>]/i.test(out) ? out : '';
}
