import crypto from 'node:crypto';
import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
export const BACKEND_ROOT = path.resolve(path.dirname(__filename), '../..');

// No implicit development mode: an unset NODE_ENV falls back to `development`
// ONLY when the dev server is bound to loopback (checked in validateNodeEnv).
// For any non-loopback bind, production is required EXPLICITLY (M4).
const NODE_ENV_WAS_SET = String(process.env.NODE_ENV ?? '').trim() !== '';
const RAW_NODE_ENV = String(process.env.NODE_ENV || 'development').trim().toLowerCase();

// Recognised environments only. A typo like NODE_ENV=prod must never silently
// behave like development (fail-open), so it aborts boot in validateNodeEnv().
const KNOWN_NODE_ENVS = new Set(['development', 'test', 'production']);

// `.env.test` wins over `.env` so the suite can never touch the real dev DB.
// `.env` is loaded first (it never overrides an existing variable), then
// `.env.test` is force-loaded for NODE_ENV=test so test values always win.
dotenv.config({ path: path.join(BACKEND_ROOT, '.env') });
if (RAW_NODE_ENV === 'test') {
  dotenv.config({ path: path.join(BACKEND_ROOT, '.env.test'), override: true });
  // Safety net: the suite must never run against the real development DB.
  const testDb = String(process.env.DB_NAME || '').trim();
  if (!/test/i.test(testDb)) {
    console.error(
      `[UltraDownloader] NODE_ENV=test requires a dedicated test database (.env.test DB_NAME must contain "test"), got "${testDb}".`
    );
    process.exit(1);
  }
}

const rawOrigins = process.env.CORS_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173';

const IS_PROD = RAW_NODE_ENV === 'production';

// ---------------------------------------------------------------------------
// SECRETS POLICY
// - production: every secret & master admin credential MUST come from .env
//   with real non-placeholder values; missing, placeholder, weak, or reused
//   values abort boot immediately.
// - development: nothing secret is hardcoded in this repository. Missing
//   secrets are GENERATED for this process only (random, never written to
//   disk, never logged).
// ---------------------------------------------------------------------------
const RANDOM_HEX_SECRET = () => crypto.randomBytes(32).toString('hex');

const PLACEHOLDER_RE =
  /^(?:change_me|your_|replace_me|example|placeholder|default|secret|password|123456|000000|<.*>)/i;

const DENYLISTED_SECRETS = [
  'change_me',
  'your_',
  '123456',
  'placeholder',
  'password',
  'secret',
  '000000',
];

export function isPlaceholderValue(value) {
  const s = String(value || '').trim();
  if (!s) return true;
  if (PLACEHOLDER_RE.test(s)) return true;
  const upper = s.toUpperCase();
  if (upper.includes('CHANGE_ME') || upper.includes('PLACEHOLDER')) return true;
  return false;
}

function isDenylistedSecret(value) {
  const lower = String(value || '').trim().toLowerCase();
  if (!lower) return true;
  return DENYLISTED_SECRETS.some((bad) => lower.includes(bad));
}

const SECRET_KEYS = [
  'JWT_ADMIN_SECRET',
  'JWT_USER_SECRET',
  'PADLOCK_TICKET_SECRET',
  'AES_256_VAULT_KEY',
  'DOWNLOAD_TICKET_SECRET',
];

/**
 * Production secret policy:
 *   - every secret ≥ 32 chars
 *   - no placeholders / denylisted tokens
 *   - all five secrets distinct from one another
 *   - AES_256_VAULT_KEY is exactly 64 hex chars (a raw 32-byte AES-256 key)
 *   - DOWNLOAD_TICKET_TTL_SECONDS is a sane positive integer
 */
export function validateProductionEnv(envMap = process.env) {
  const errors = [];

  for (const name of SECRET_KEYS) {
    const val = String(envMap[name] || '').trim();
    if (!val) {
      errors.push(`Missing required environment variable: ${name}`);
      continue;
    }
    if (isPlaceholderValue(val) || isDenylistedSecret(val)) {
      errors.push(`Placeholder value rejected for ${name} in production`);
      continue;
    }
    if (val.length < 32) {
      errors.push(`${name} must be at least 32 characters in production`);
    }
    if (name === 'AES_256_VAULT_KEY' && !/^[0-9a-fA-F]{64}$/.test(val)) {
      errors.push('AES_256_VAULT_KEY must be exactly 64 hex characters (openssl rand -hex 32)');
    }
  }

  // Distinctness: reusing one secret for several purposes breaks the boundary
  // between padlock tickets, user tokens, admin tokens and download tickets.
  const seen = new Map();
  for (const name of SECRET_KEYS) {
    const val = String(envMap[name] || '').trim();
    if (!val) continue;
    if (seen.has(val)) {
      errors.push(`${name} must be distinct from ${seen.get(val)} in production`);
    } else {
      seen.set(val, name);
    }
  }

  const ttlRaw = envMap.DOWNLOAD_TICKET_TTL_SECONDS;
  if (ttlRaw !== undefined && ttlRaw !== '') {
    const ttl = Number(ttlRaw);
    if (!Number.isInteger(ttl) || ttl <= 0 || ttl > 86400) {
      errors.push('DOWNLOAD_TICKET_TTL_SECONDS must be an integer between 1 and 86400');
    }
  }

  const pin = String(envMap.ADMIN_MASTER_PIN || '').trim();
  if (!pin || isPlaceholderValue(pin) || !/^\d{6}$/.test(pin)) {
    errors.push('ADMIN_MASTER_PIN must be a real 6-digit numeric PIN in production');
  }

  const email = String(envMap.ADMIN_MASTER_EMAIL || '').trim();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    errors.push('ADMIN_MASTER_EMAIL must be a valid email address in production');
  }

  const password = String(envMap.ADMIN_MASTER_PASSWORD || '').trim();
  if (!password || isPlaceholderValue(password) || password.length < 12) {
    errors.push(
      'ADMIN_MASTER_PASSWORD must be a non-placeholder password of at least 12 characters in production'
    );
  }

  const totpSecret = String(envMap.ADMIN_TOTP_SECRET || '').trim();
  if (!totpSecret || isPlaceholderValue(totpSecret) || !/^[A-Z2-7=]{16,}$/i.test(totpSecret)) {
    errors.push('ADMIN_TOTP_SECRET must be a valid base32 secret (min 16 chars) in production');
  }

  return errors;
}

function parseTrustProxySetting(raw) {
  const val = String(raw ?? 'loopback').trim();
  if (!val || val.toLowerCase() === 'false') return false;
  if (val.toLowerCase() === 'true') return true;
  if (/^\d+$/.test(val)) return Number(val);
  return val;
}

function failBoot(lines) {
  console.error('[UltraDownloader] Refusing to boot due to invalid configuration:');
  for (const msg of lines) console.error(`  - ${msg}`);
  console.error('Fix backend/.env (see .env.example) and restart.');
  process.exit(1);
}

// NODE_ENV must be one of the three known values. `prod`/`staging`/anything
// else is a configuration error, not an implicit development mode.
if (!KNOWN_NODE_ENVS.has(RAW_NODE_ENV)) {
  failBoot([
    `NODE_ENV "${RAW_NODE_ENV}" is not recognised. Use development, test or production.`,
  ]);
}

if (IS_PROD) {
  const prodErrors = validateProductionEnv(process.env);
  if (prodErrors.length > 0) failBoot(prodErrors);
}

// Fail-closed for network exposure: development defaults must never be used to
// serve a publicly reachable interface. A non-loopback HOST requires an
// EXPLICIT NODE_ENV=production (development itself is bound to loopback only
// unless ALLOW_DEV_NONLOOPBACK=1 is set deliberately).
{
  const rawHost = String(process.env.HOST || '0.0.0.0').trim();
  const loopbackHosts = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
  const isLoopbackBind = loopbackHosts.has(rawHost.toLowerCase());
  const allowDevNonLoopback = String(process.env.ALLOW_DEV_NONLOOPBACK || '') === '1';
  if (!IS_PROD && !isLoopbackBind && !allowDevNonLoopback) {
    failBoot([
      `Refusing to bind ${RAW_NODE_ENV} mode to non-loopback HOST "${rawHost}".`,
      'Set NODE_ENV=production with real secrets, bind HOST=127.0.0.1,',
      'or (local/Docker only) set ALLOW_DEV_NONLOOPBACK=1 explicitly.',
    ]);
  }
  if (!NODE_ENV_WAS_SET && !isLoopbackBind) {
    failBoot([
      'NODE_ENV is not set, so production cannot be assumed. Set NODE_ENV=production explicitly.',
    ]);
  }
}

function requiredSecret(name) {
  const value = String(process.env[name] || '').trim();
  if (value && (!IS_PROD || !isPlaceholderValue(value)) && !isDenylistedSecret(value)) {
    if (IS_PROD && value.length < 32) {
      failBoot([`${name} must be at least 32 characters in production`]);
    }
    return value;
  }
  if (IS_PROD) {
    failBoot([`Missing or placeholder environment variable: ${name} (production mode).`]);
  }
  return RANDOM_HEX_SECRET();
}

// ---------------------------------------------------------------------------
// MASTER ADMIN IDENTITY (5-layer padlock)
// Development: generated for this process only, NEVER printed to stdout.
// Production : ADMIN_MASTER_PIN / _EMAIL / _PASSWORD / ADMIN_TOTP_SECRET
//              must all be real non-placeholder values in .env.
// ---------------------------------------------------------------------------
function base32Secret(bytes = 20) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const buf = crypto.randomBytes(bytes);
  let out = '';
  let bits = 0;
  let value = 0;
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

function generateDevAdminIdentity() {
  const pin = String(crypto.randomInt(100000, 1000000)); // 6 digits
  const password = `Dev-${crypto.randomBytes(12).toString('base64url')}!`;
  const email = 'admin@ultradownloader.pro';
  const totpSecret = base32Secret(20);
  return { pin, password, email, totpSecret };
}

function resolveAdminIdentity() {
  const pin = String(process.env.ADMIN_MASTER_PIN || '').trim();
  const email = String(process.env.ADMIN_MASTER_EMAIL || '').trim();
  const password = String(process.env.ADMIN_MASTER_PASSWORD || '').trim();
  const totpSecret = String(process.env.ADMIN_TOTP_SECRET || '').trim();

  if (IS_PROD) {
    return { pin, email, password, totpSecret, source: 'env' };
  }

  const generated = generateDevAdminIdentity();
  const cleanPin = pin && !isPlaceholderValue(pin) ? pin : '';
  const cleanPass = password && !isPlaceholderValue(password) ? password : '';
  const cleanTotp = totpSecret && !isPlaceholderValue(totpSecret) ? totpSecret : '';

  return {
    pin: cleanPin || generated.pin,
    email: email || generated.email,
    password: cleanPass || generated.password,
    totpSecret: cleanTotp || generated.totpSecret,
    source: cleanPin && email && cleanPass && cleanTotp ? 'env' : 'generated',
  };
}

const adminIdentity = resolveAdminIdentity();
const rawDbName = String(process.env.DB_NAME || 'ultradownloader_db').trim();
const safeDbName = /^[a-zA-Z0-9_]+$/.test(rawDbName) ? rawDbName : 'ultradownloader_db';

function positiveInt(raw, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) return fallback;
  return n;
}

// Download tickets must never fall back to the user JWT secret: they are a
// separate credential with their own TTL.
const DOWNLOAD_TICKET_SECRET = requiredSecret('DOWNLOAD_TICKET_SECRET');

export const ENV = {
  NODE_ENV: RAW_NODE_ENV,
  IS_PROD,
  PORT: Number(process.env.PORT || 4000),
  HOST: process.env.HOST || '0.0.0.0',
  TRUST_PROXY: parseTrustProxySetting(process.env.TRUST_PROXY),
  PUBLIC_SITE_URL: process.env.PUBLIC_SITE_URL || 'http://localhost:5173',
  CORS_ORIGINS: rawOrigins
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean),

  // XAMPP MySQL Connection (Default XAMPP: 127.0.0.1:3306, user=root, password="")
  DB_HOST: process.env.DB_HOST || '127.0.0.1',
  DB_PORT: Number(process.env.DB_PORT || 3306),
  DB_USER: process.env.DB_USER || 'root',
  DB_PASSWORD: process.env.DB_PASSWORD ?? '',
  DB_NAME: safeDbName,
  DB_POOL_SIZE: positiveInt(process.env.DB_POOL_SIZE, 50, 1, 500),
  // Extra ports are only probed when explicitly requested (avoid importing the
  // canonical schema into a DIFFERENT MySQL instance on 3307/3308 by accident).
  DB_PROBE_PORTS: process.env.DB_PROBE_PORTS === '1',
  DB_PROBE_TIMEOUT_MS: positiveInt(process.env.DB_PROBE_TIMEOUT_MS, 6000, 500, 60000),

  // Storage Directories
  VAULT_STORAGE_DIR: path.resolve(
    BACKEND_ROOT,
    process.env.VAULT_STORAGE_DIR || './storage/vault'
  ),
  TEMP_EPHEMERAL_DIR: path.resolve(
    BACKEND_ROOT,
    process.env.TEMP_EPHEMERAL_DIR || './storage/tmp'
  ),

  // Overall deadline for one analysis (extractor tiers run sequentially).
  EXTRACTOR_TIMEOUT_MS: Number(process.env.EXTRACTOR_TIMEOUT_MS || 25000),

  JWT_ADMIN_SECRET: requiredSecret('JWT_ADMIN_SECRET'),
  JWT_USER_SECRET: requiredSecret('JWT_USER_SECRET'),
  PADLOCK_TICKET_SECRET: requiredSecret('PADLOCK_TICKET_SECRET'),
  AES_256_VAULT_KEY: requiredSecret('AES_256_VAULT_KEY'),
  DOWNLOAD_TICKET_SECRET,
  DOWNLOAD_TICKET_TTL_SECONDS: positiveInt(process.env.DOWNLOAD_TICKET_TTL_SECONDS, 3600, 1, 86400),
  // Stream URLs handed to browsers/IDM are signed for a short window so the
  // /stream/* proxy can never be used as an anonymous open proxy.
  STREAM_TICKET_TTL_SECONDS: positiveInt(process.env.STREAM_TICKET_TTL_SECONDS, 900, 60, 86400),

  // JWT identity claims shared by every verify call.
  JWT_ISSUER: 'ultradownloader',
  JWT_ADMIN_AUDIENCE: 'ultradownloader-admin',
  JWT_USER_AUDIENCE: 'ultradownloader-users',

  // Master admin identity (seeded into the DB on first start).
  ADMIN_MASTER_PIN: adminIdentity.pin,
  ADMIN_MASTER_EMAIL: adminIdentity.email,
  ADMIN_MASTER_PASSWORD: adminIdentity.password,
  ADMIN_TOTP_SECRET: adminIdentity.totpSecret,
  ADMIN_CREDENTIALS_SOURCE: adminIdentity.source,

  ADMIN_IP_ALLOWLIST: (process.env.ADMIN_IP_ALLOWLIST || '')
    .split(',')
    .map((ip) => ip.trim())
    .filter(Boolean),
  ADMIN_MAX_FAILED_ATTEMPTS: Number(process.env.ADMIN_MAX_FAILED_ATTEMPTS || 3),
  ADMIN_BAN_DURATION_MINUTES: Number(process.env.ADMIN_BAN_DURATION_MINUTES || 30),

  GUEST_DAILY_DOWNLOAD_LIMIT: Number(process.env.GUEST_DAILY_DOWNLOAD_LIMIT || 50),
  USER_DAILY_DOWNLOAD_LIMIT: Number(process.env.USER_DAILY_DOWNLOAD_LIMIT || 500),
};
