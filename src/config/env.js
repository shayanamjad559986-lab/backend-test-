import crypto from 'node:crypto';
import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
export const BACKEND_ROOT = path.resolve(path.dirname(__filename), '../..');

dotenv.config({ path: path.join(BACKEND_ROOT, '.env') });

const rawOrigins = process.env.CORS_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173';

const RAW_NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = RAW_NODE_ENV === 'production';

// ---------------------------------------------------------------------------
// SECRETS POLICY
// - production: every secret & master admin credential MUST come from .env
//   with real non-placeholder values; missing, placeholder, or weak values
//   abort boot immediately.
// - development: nothing secret is hardcoded in this repository. Missing
//   secrets are GENERATED for this process only (random, never written to
//   disk, never logged).
// ---------------------------------------------------------------------------
const RANDOM_HEX_SECRET = () => crypto.randomBytes(32).toString('hex');

const PLACEHOLDER_RE =
  /^(?:change_me|your_|replace_me|example|placeholder|default|secret|password|123456|000000|<.*>)/i;

export function isPlaceholderValue(value) {
  const s = String(value || '').trim();
  if (!s) return true;
  if (PLACEHOLDER_RE.test(s)) return true;
  if (s.toUpperCase().includes('CHANGE_ME') || s.toUpperCase().includes('PLACEHOLDER')) return true;
  return false;
}

export function validateProductionEnv(envMap = process.env) {
  const errors = [];
  const secretKeys = [
    'JWT_ADMIN_SECRET',
    'JWT_USER_SECRET',
    'PADLOCK_TICKET_SECRET',
    'AES_256_VAULT_KEY',
  ];

  for (const name of secretKeys) {
    const val = String(envMap[name] || '').trim();
    if (!val) {
      errors.push(`Missing required environment variable: ${name}`);
    } else if (isPlaceholderValue(val)) {
      errors.push(`Placeholder value rejected for ${name} in production`);
    } else if (val.length < 32) {
      errors.push(`${name} must be at least 32 characters in production`);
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
    errors.push('ADMIN_MASTER_PASSWORD must be a non-placeholder password of at least 12 characters in production');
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

if (IS_PROD) {
  const prodErrors = validateProductionEnv(process.env);
  if (prodErrors.length > 0) {
    console.error('[UltraDownloader] Refusing to boot in production mode due to invalid configuration:');
    for (const msg of prodErrors) console.error(`  - ${msg}`);
    console.error('Set real values in backend/.env (see .env.example) and restart.');
    process.exit(1);
  }
}

function requiredSecret(name) {
  const value = String(process.env[name] || '').trim();
  if (value && (!IS_PROD || !isPlaceholderValue(value))) return value;
  if (IS_PROD) {
    console.error(
      `[UltraDownloader] Missing or placeholder environment variable: ${name} (production mode).`
    );
    process.exit(1);
  }
  return RANDOM_HEX_SECRET();
}

// ---------------------------------------------------------------------------
// MASTER ADMIN IDENTITY (5-layer padlock)
// Development: generated on first run and printed ONCE to this terminal.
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

  // Master admin identity (seeded into the DB on first start).
  ADMIN_MASTER_PIN: adminIdentity.pin,
  ADMIN_MASTER_EMAIL: adminIdentity.email,
  ADMIN_MASTER_PASSWORD: adminIdentity.password,
  ADMIN_TOTP_SECRET: adminIdentity.totpSecret,
  ADMIN_CREDENTIALS_SOURCE: adminIdentity.source,

  // No development TOTP bypass exists: TOTP is always verified against ADMIN_TOTP_SECRET.
  ADMIN_ALLOW_DEV_TOTP_CODE: '',

  ADMIN_IP_ALLOWLIST: (process.env.ADMIN_IP_ALLOWLIST || '')
    .split(',')
    .map((ip) => ip.trim())
    .filter(Boolean),
  ADMIN_MAX_FAILED_ATTEMPTS: Number(process.env.ADMIN_MAX_FAILED_ATTEMPTS || 3),
  ADMIN_BAN_DURATION_MINUTES: Number(process.env.ADMIN_BAN_DURATION_MINUTES || 30),

  GUEST_DAILY_DOWNLOAD_LIMIT: Number(process.env.GUEST_DAILY_DOWNLOAD_LIMIT || 50),
  USER_DAILY_DOWNLOAD_LIMIT: Number(process.env.USER_DAILY_DOWNLOAD_LIMIT || 500),
};
