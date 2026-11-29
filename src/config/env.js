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
// - production: every secret MUST come from .env; a missing value aborts boot.
// - development: nothing secret is hardcoded in this repository. Missing
//   secrets are GENERATED for this process only (random, never written to
//   disk, never logged). Restarting the backend therefore rotates them, which
//   is the correct behaviour for throw-away development credentials.
// ---------------------------------------------------------------------------
const RANDOM_HEX_SECRET = () => crypto.randomBytes(32).toString('hex');

function requiredSecret(name) {
  const value = process.env[name];
  if (value) return value;
  if (IS_PROD) {
    console.error(
      `[UltraDownloader] Missing required environment variable: ${name} (production mode). ` +
        'Add it to backend/.env and restart.'
    );
    process.exit(1);
  }
  return RANDOM_HEX_SECRET();
}

// ---------------------------------------------------------------------------
// MASTER ADMIN IDENTITY (5-layer padlock)
// Development: generated on first run and printed ONCE to this terminal.
// Production : ADMIN_MASTER_PIN / _EMAIL / _PASSWORD / ADMIN_TOTP_SECRET
//              must all be set in .env — the backend refuses to boot otherwise.
// The generated values are never logged by the HTTP layer, never returned by
// an API, and never written to a file.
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
  const pin = process.env.ADMIN_MASTER_PIN;
  const email = process.env.ADMIN_MASTER_EMAIL;
  const password = process.env.ADMIN_MASTER_PASSWORD;
  const totpSecret = process.env.ADMIN_TOTP_SECRET;

  if (IS_PROD) {
    const missing = [
      ['ADMIN_MASTER_PIN', pin],
      ['ADMIN_MASTER_EMAIL', email],
      ['ADMIN_MASTER_PASSWORD', password],
      ['ADMIN_TOTP_SECRET', totpSecret],
    ]
      .filter(([, value]) => !value)
      .map(([name]) => name);
    if (missing.length) {
      console.error(
        `[UltraDownloader] Missing required admin setting(s) in production: ${missing.join(', ')}. ` +
          'Set them in backend/.env and restart. No development defaults exist in this build.'
      );
      process.exit(1);
    }
    return { pin, email, password, totpSecret, source: 'env' };
  }

  const generated = generateDevAdminIdentity();
  const identity = {
    pin: pin || generated.pin,
    email: email || generated.email,
    password: password || generated.password,
    totpSecret: totpSecret || generated.totpSecret,
    source: pin && email && password && totpSecret ? 'env' : 'generated',
  };
  return identity;
}

const adminIdentity = resolveAdminIdentity();

export const ENV = {
  NODE_ENV: RAW_NODE_ENV,
  IS_PROD,
  PORT: Number(process.env.PORT || 4000),
  HOST: process.env.HOST || '0.0.0.0',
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
  DB_NAME: process.env.DB_NAME || 'ultradownloader_db',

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
  // `source: 'generated'` means the values were created for this dev run and
  // were printed once by server.js — they are not stored anywhere else.
  ADMIN_MASTER_PIN: adminIdentity.pin,
  ADMIN_MASTER_EMAIL: adminIdentity.email,
  ADMIN_MASTER_PASSWORD: adminIdentity.password,
  ADMIN_TOTP_SECRET: adminIdentity.totpSecret,
  ADMIN_CREDENTIALS_SOURCE: adminIdentity.source,

  // No development TOTP bypass exists any more: the 6-digit code must always
  // be derived from ADMIN_TOTP_SECRET.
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

if (IS_PROD && ENV.ADMIN_MASTER_PIN.length !== 6) {
  console.error('[UltraDownloader] ADMIN_MASTER_PIN must be exactly 6 digits in production.');
  process.exit(1);
}
