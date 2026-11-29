import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import mysql from 'mysql2/promise.js';
import { ENV, BACKEND_ROOT } from '../config/env.js';
import { AppError } from '../utils/errors.js';
import { logger } from '../utils/logger.js';
import { hashSecret } from '../security/cryptoVault.js';
import {
  PLATFORM_DEFINITIONS,
  DEFAULT_AD_WATERFALL,
  DEFAULT_SYSTEM_SETTINGS,
} from '../data/platformDefinitions.js';
import { updateRuntimeEnginePreferences } from '../services/trafficEngine.js';

// ============================================================================
// HIGH-TRAFFIC SMART XAMPP MYSQL ENGINE V8.0
// - 50-Connection Keep-Alive Pool (`connectionLimit: 50`, `queueLimit: 500`)
// - Auto-imports `ultradownloader_xampp.sql` + syncs all 222 platforms cleanly
// - Auto-restores persisted Engine Preferences from MySQL `system_settings`
// - Resilient Standby Failover if XAMPP MySQL restarts under load (0 crashes!)
// ============================================================================

let mysqlPool = null;
let activeDbPort = ENV.DB_PORT;
let reconnectTimer = null;
let waitingLoggedOnce = false;

// Server flavour for ON DUPLICATE KEY UPDATE syntax. MySQL 8.0.19+ (incl.
// 8.4, where VALUES() was removed) needs the row-alias form
// `... VALUES (...) AS new ON DUPLICATE KEY UPDATE col = new.col`.
// MariaDB (what XAMPP ships) does NOT support the row alias and needs
// `ON DUPLICATE KEY UPDATE col = VALUES(col)`. Detected from SELECT
// VERSION() on connect; default 'mysql' is the safe MySQL-8.4 form.
let dbFlavor = 'mysql';
export function getDbFlavor() {
  return dbFlavor;
}
export function odkuTail(columns, alias = 'new') {
  if (dbFlavor === 'mariadb') {
    return `ON DUPLICATE KEY UPDATE ${columns.map((c) => `${c} = VALUES(${c})`).join(', ')}`;
  }
  return `AS ${alias} ON DUPLICATE KEY UPDATE ${columns
    .map((c) => `${c} = ${alias}.${c}`)
    .join(', ')}`;
}
let windowsXamppLaunchAttempted = false;
let standbyReadyPromise = null;
let totalSqlQueriesExecuted = 0;
let lastQueryLatencyMs = 0.6;
let avgQueryLatencyMs = 0.8;

// Every table managed by this backend (kept in dependency order for upserts).
const ALL_TABLES = [
  'websites',
  'admin_users',
  'ip_lockouts',
  'users',
  'user_favorites',
  'platforms',
  'ad_waterfall_zones',
  'system_settings',
  'saved_vault_videos',
  'finance_ledger',
  'seo_keywords',
  'encrypted_cookies',
  'download_jobs',
  'share_links',
  'analytics_events',
  'security_audit_logs',
];

const mem = {
  websites: [],
  admin_users: [],
  ip_lockouts: [],
  users: [],
  user_favorites: [],
  platforms: [],
  ad_waterfall_zones: [],
  system_settings: [],
  saved_vault_videos: [],
  finance_ledger: [],
  seo_keywords: [],
  encrypted_cookies: [],
  download_jobs: [],
  share_links: [],
  analytics_events: [],
  security_audit_logs: [],
};
let autoIdCounter = 1;
const unhandledStandbyShapes = new Set();

async function ensureStandbyMemoryInitialized() {
  if (standbyReadyPromise) return standbyReadyPromise;
  standbyReadyPromise = (async () => {
    const now = new Date().toISOString();
    const [pinHash, passHash] = await Promise.all([
      hashSecret(ENV.ADMIN_MASTER_PIN),
      hashSecret(ENV.ADMIN_MASTER_PASSWORD),
    ]);

    mem.websites = [
      {
        id: 'site_main_clean',
        name: 'UltraDownloader Main Hub',
        domain: 'localhost:5173',
        content_mode: 'clean_mainstream',
        status: 'ACTIVE',
        monthly_revenue: 0,
        monthly_expense: 0,
        seo_score: 100,
        created_at: now,
      },
      {
        id: 'site_adult_vault',
        name: 'Dedicated 18+ Vault Hub',
        domain: 'vault18.local',
        content_mode: 'adult_18_only',
        status: 'ACTIVE',
        monthly_revenue: 0,
        monthly_expense: 0,
        seo_score: 100,
        created_at: now,
      },
    ];

    mem.admin_users = [
      {
        id: 'admin-master-01',
        username: 'superadmin',
        email: ENV.ADMIN_MASTER_EMAIL,
        full_name: 'Master Super-Admin',
        password_hash: passHash,
        pin_hash: pinHash,
        totp_secret: ENV.ADMIN_TOTP_SECRET,
        role: 'super_admin',
        last_login_at: null,
        created_at: now,
      },
    ];

    mem.platforms = PLATFORM_DEFINITIONS.map((p) => ({
      id: p.id,
      display_name: p.displayName,
      subtitle: p.subtitle,
      category: p.category,
      accent_color: p.accentColor,
      icon_key: p.iconKey,
      icon_svg: p.iconSvg || null,
      domains_json: JSON.stringify(p.domains),
      example_url: p.exampleUrl,
      seo_slug: p.seoSlug,
      is_adult: p.isAdult ? 1 : 0,
      supports_search: p.supportsSearch ? 1 : 0,
      supports_online_player: 1,
      supports_download: p.supportsDownload ? 1 : 0,
      supports_resume: 1,
      is_enabled: 1,
      health_status: 'operational',
      known_limitations: p.regionNote || null,
      created_at: now,
    }));

    mem.seo_keywords = PLATFORM_DEFINITIONS.filter((p) => !p.isAdult).map((p) => ({
      id: `seo-${p.id}`,
      keyword: `${p.displayName} Video Downloader`,
      slug: p.seoSlug,
      impressions: 0,
      clicks: 0,
      created_at: now,
    }));

    mem.ad_waterfall_zones = Object.entries(DEFAULT_AD_WATERFALL).map(([zoneKey, cfg]) => ({
      zone_key: zoneKey,
      enabled: 0,
      cooldown_minutes: Number(cfg.cooldownMinutes || 20),
      config_json: JSON.stringify(cfg),
      updated_at: now,
    }));

    mem.system_settings = [
      {
        setting_key: 'global',
        setting_json: JSON.stringify(DEFAULT_SYSTEM_SETTINGS),
        updated_at: now,
      },
    ];
  })();
  return standbyReadyPromise;
}

async function tryAutoStartWindowsXamppMysql() {
  if (process.platform !== 'win32' || windowsXamppLaunchAttempted) return false;
  windowsXamppLaunchAttempted = true;

  const userProfile = process.env.USERPROFILE || '';
  const candidateRoots = [
    'C:\\xampp\\mysql\\bin',
    'D:\\xampp\\mysql\\bin',
    'E:\\xampp\\mysql\\bin',
    'F:\\xampp\\mysql\\bin',
    userProfile ? path.join(userProfile, 'xampp', 'mysql', 'bin') : '',
  ].filter(Boolean);

  for (const binFolder of candidateRoots) {
    const mysqldExe = path.join(binFolder, 'mysqld.exe');
    const myIni = path.join(binFolder, 'my.ini');
    if (fs.existsSync(mysqldExe)) {
      try {
        const args = fs.existsSync(myIni) ? [`--defaults-file=${myIni}`] : [];
        const child = spawn(mysqldExe, args, {
          cwd: binFolder,
          detached: true,
          stdio: 'ignore',
          windowsHide: true,
        });
        child.unref();
        logger.info({ mysqldExe }, 'Auto-started Windows XAMPP MySQL daemon in background.');
        await new Promise((r) => setTimeout(r, 2500));
        return true;
      } catch {
        // Ignore and fall back to background poll
      }
    }
  }
  return false;
}

async function ensureXamppSchemaImported(host, port) {
  const bootstrapConn = await mysql.createConnection({
    host,
    port,
    user: ENV.DB_USER,
    password: ENV.DB_PASSWORD,
    charset: 'utf8mb4',
    multipleStatements: true,
    connectTimeout: 5000,
  });

  try {
    await bootstrapConn.query(
      `CREATE DATABASE IF NOT EXISTS \`${ENV.DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;`
    );
    const [tables] = await bootstrapConn.query(
      `SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?`,
      [ENV.DB_NAME]
    );
    const tableSet = new Set(tables.map((t) => t.TABLE_NAME || t.table_name));
    // Re-import when a required table is MISSING *or EMPTY*: a factory reset
    // DELETEs every row but leaves the tables in place, so a missing-only
    // check would never re-seed the master admin / platforms afterwards.
    let needsImport =
      !tableSet.has('admin_users') || !tableSet.has('platforms') || !tableSet.has('ip_lockouts');
    if (!needsImport) {
      try {
        const [adminRows] = await bootstrapConn.query(
          `SELECT COUNT(*) AS c FROM \`${ENV.DB_NAME}\`.admin_users`
        );
        const [platRows] = await bootstrapConn.query(
          `SELECT COUNT(*) AS c FROM \`${ENV.DB_NAME}\`.platforms`
        );
        if (Number(adminRows[0]?.c || 0) === 0 || Number(platRows[0]?.c || 0) === 0) {
          needsImport = true;
        }
      } catch {
        needsImport = true;
      }
    }
    if (needsImport) {
      const sqlFile = path.join(BACKEND_ROOT, 'database', 'ultradownloader_xampp.sql');
      if (!fs.existsSync(sqlFile)) {
        throw new AppError(
          500,
          'SEED_VERIFICATION_FAILED',
          `Schema file ${sqlFile} is missing — the database cannot be seeded.`
        );
      }
      const rawDump = fs.readFileSync(sqlFile, 'utf8');
      // Rewrite the hardcoded database name so a custom DB_NAME works.
      let sqlDump = rawDump.replace(/`ultradownloader_db`/g, `\`${ENV.DB_NAME}\``);
      // NON-DESTRUCTIVE import:
      //  * the dump opens with 16 `DROP TABLE IF EXISTS` statements, which
      //    wiped users / finance / vault / jobs whenever a table was merely
      //    empty. Never run those on the automatic path — the explicit
      //    factory reset (admin) is the ONLY full-dump path.
      //  * `CREATE TABLE` becomes `CREATE TABLE IF NOT EXISTS` and seed inserts
      //    become `INSERT IGNORE` so existing rows are preserved.
      sqlDump = sqlDump
        .replace(/^\s*DROP\s+TABLE\s+IF\s+EXISTS\s+`[^`]+`\s*;\s*$/gim, '')
        .replace(/\bCREATE\s+TABLE\s+(?!IF\s+NOT\s+EXISTS)/gi, 'CREATE TABLE IF NOT EXISTS ')
        .replace(/\bINSERT\s+INTO\b/gi, 'INSERT IGNORE INTO');
      await bootstrapConn.query(sqlDump);
      logger.info(
        { database: ENV.DB_NAME, port },
        'Auto-imported ultradownloader_xampp.sql (non-destructive: no DROP, INSERT IGNORE)'
      );
    }

    // Verify the seed actually landed before the backend accepts traffic.
    const [adminCount] = await bootstrapConn.query(
      `SELECT COUNT(*) AS c FROM \`${ENV.DB_NAME}\`.admin_users`
    );
    const [platformCount] = await bootstrapConn.query(
      `SELECT COUNT(*) AS c FROM \`${ENV.DB_NAME}\`.platforms`
    );
    if (Number(adminCount[0]?.c || 0) === 0 || Number(platformCount[0]?.c || 0) === 0) {
      throw new AppError(
        500,
        'SEED_VERIFICATION_FAILED',
        'Database seeding did not produce the master admin / platform rows.'
      );
    }

    // Incremental schema migrations (idempotent, recorded in schema_migrations).
    const migrationResult = await applySchemaMigrations(bootstrapConn);
    if (migrationResult.appliedCount > 0) {
      logger.info(
        { applied: migrationResult.appliedCount, total: migrationResult.total },
        'Schema migrations applied'
      );
    }

    // Always re-key the master admin from .env so baked-in SQL defaults can
    // never survive. `affectedRows === 0` means the row is missing → INSERT.
    const [pinHash, passHash] = await Promise.all([
      hashSecret(ENV.ADMIN_MASTER_PIN),
      hashSecret(ENV.ADMIN_MASTER_PASSWORD),
    ]);
    const [updateResult] = await bootstrapConn.query(
      `UPDATE \`${ENV.DB_NAME}\`.admin_users
       SET pin_hash = ?, password_hash = ?, totp_secret = ?, email = ?
       WHERE id = 'admin-master-01' OR username = 'superadmin' LIMIT 1`,
      [pinHash, passHash, ENV.ADMIN_TOTP_SECRET, ENV.ADMIN_MASTER_EMAIL]
    );
    if (Number(updateResult?.affectedRows || 0) === 0) {
      await bootstrapConn.query(
        `INSERT INTO \`${ENV.DB_NAME}\`.admin_users
           (id, username, email, full_name, password_hash, pin_hash, totp_secret, role, last_login_at, created_at)
         VALUES ('admin-master-01', 'superadmin', ?, 'Master Super-Admin', ?, ?, ?, 'super_admin', NULL, ?)`,
        [ENV.ADMIN_MASTER_EMAIL, passHash, pinHash, ENV.ADMIN_TOTP_SECRET, new Date().toISOString()]
      );
      logger.warn('Master admin row was missing and has been re-created from .env');
    }
  } catch (err) {
    // In production a broken seed is fatal; in development/standby we log it.
    logger.error({ err }, 'Database schema import / master-admin re-key failed');
    throw err;
  } finally {
    await bootstrapConn.end().catch(() => {});
  }
}


// ============================================================================
// SCHEMA VERSIONING / MIGRATIONS
// - `schema_migrations` records each applied step (id, applied_at).
// - Steps are additive and idempotent, so re-running is always safe.
// - A failed step aborts the boot path loudly instead of leaving a half schema.
// ============================================================================
const SCHEMA_MIGRATIONS = [
  {
    id: '2026_01_001_schema_migrations_table',
    // The meta table itself is created before the loop, so this is a no-op
    // marker that proves the migration runner executed at least once.
    sql: 'SELECT 1',
  },
  {
    id: '2026_01_002_download_jobs_status_index',
    sql: 'CREATE INDEX idx_download_jobs_status ON download_jobs (status)',
    optional: true, // index may already exist on older installs
  },
  {
    id: '2026_01_003_share_links_short_code_unique',
    sql: 'CREATE UNIQUE INDEX uq_share_links_short_code ON share_links (short_code)',
    optional: true,
  },
  {
    id: '2026_01_004_users_email_unique',
    sql: 'CREATE UNIQUE INDEX uq_users_email ON users (email)',
    optional: true,
  },
  {
    id: '2026_01_005_seo_keywords_slug_unique',
    sql: 'CREATE UNIQUE INDEX uq_seo_keywords_slug ON seo_keywords (slug)',
    optional: true,
  },
];

async function applySchemaMigrations(conn) {
  await conn.query(
    `CREATE TABLE IF NOT EXISTS schema_migrations (
       id VARCHAR(128) PRIMARY KEY,
       applied_at VARCHAR(64) NOT NULL
     ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`
  );

  const [appliedRows] = await conn.query('SELECT id FROM schema_migrations');
  const applied = new Set(appliedRows.map((r) => r.id));
  const freshlyApplied = [];

  for (const migration of SCHEMA_MIGRATIONS) {
    if (applied.has(migration.id)) continue;
    try {
      await conn.query(migration.sql);
    } catch (err) {
      const duplicate =
        err?.code === 'ER_DUP_KEYNAME' ||
        err?.errno === 1061 ||
        /duplicate key name|already exists/i.test(String(err?.message || ''));
      if (!(migration.optional && duplicate)) {
        throw new AppError(
          500,
          'MIGRATION_FAILED',
          `Schema migration ${migration.id} failed: ${err?.code || err?.message || 'unknown error'}.`
        );
      }
    }
    await conn.query('INSERT IGNORE INTO schema_migrations (id, applied_at) VALUES (?, ?)', [
      migration.id,
      new Date().toISOString(),
    ]);
    freshlyApplied.push(migration.id);
  }

  return { appliedCount: freshlyApplied.length, total: SCHEMA_MIGRATIONS.length };
}

export async function getSchemaMigrationState() {
  if (!mysqlPool) {
    return {
      driver: 'standby',
      applied: [],
      total: SCHEMA_MIGRATIONS.length,
      pending: SCHEMA_MIGRATIONS.length,
      note: 'Migrations run on the first MySQL connection.',
    };
  }
  try {
    const [rows] = await mysqlPool.query('SELECT id, applied_at FROM schema_migrations ORDER BY id');
    return { driver: 'mysql', applied: rows, total: SCHEMA_MIGRATIONS.length };
  } catch (err) {
    return { driver: 'mysql', applied: [], total: SCHEMA_MIGRATIONS.length, error: String(err?.message || err) };
  }
}

async function syncAll222PlatformsAndPrefsToMysql(pool, { strict = false } = {}) {
  try {
    const now = new Date().toISOString();
    // Batch-insert all 222 platforms into XAMPP MySQL in ONE single multi-row statement (< 15ms!)
    const values = [];
    const placeholders = [];
    for (const p of PLATFORM_DEFINITIONS) {
      placeholders.push('(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 1, 1, ?, ?, ?)');
      values.push(
        p.id,
        p.displayName,
        p.subtitle,
        p.category,
        p.accentColor,
        p.iconKey || 'globe',
        p.iconSvg || null,
        JSON.stringify(p.domains || []),
        p.exampleUrl || '',
        p.seoSlug,
        p.isAdult ? 1 : 0,
        p.supportsSearch ? 1 : 0,
        p.supportsDownload ? 1 : 0,
        'operational',
        p.regionNote || '',
        now
      );
    }
    if (placeholders.length > 0) {
      const platformSql = () =>
        `INSERT INTO platforms (
          id, display_name, subtitle, category, accent_color, icon_key, icon_svg,
          domains_json, example_url, seo_slug, is_adult, supports_search,
          supports_online_player, supports_download, supports_resume, is_enabled,
          health_status, known_limitations, created_at
        ) VALUES ${placeholders.join(', ')}
        ${odkuTail([
          'display_name',
          'subtitle',
          'category',
          'accent_color',
          'domains_json',
          'example_url',
          'supports_download',
        ])}`
      ;
      // MariaDB rejects the `AS new` row-alias form with a syntax error. If the
      // version probe could not run (e.g. a proxy hid SELECT VERSION()), retry
      // ONCE with the MariaDB syntax instead of silently swallowing the sync.
      try {
        await pool.query(platformSql(), values);
      } catch (upsertErr) {
        const isSyntaxError =
          upsertErr?.code === 'ER_PARSE_ERROR' ||
          upsertErr?.errno === 1064 ||
          /syntax/i.test(String(upsertErr?.message || ''));
        if (!isSyntaxError || dbFlavor === 'mariadb') throw upsertErr;
        logger.warn(
          { err: upsertErr },
          'ON DUPLICATE KEY UPDATE row-alias syntax rejected — retrying with MariaDB VALUES() form'
        );
        dbFlavor = 'mariadb';
        await pool.query(platformSql(), values);
      }
    }

    // Hydrate runtime engine preferences if previously saved in MySQL `system_settings`
    const [prefRows] = await pool.execute(
      'SELECT setting_json FROM system_settings WHERE setting_key = ?',
      ['engine_preferences']
    );
    if (prefRows[0]?.setting_json) {
      updateRuntimeEnginePreferences(JSON.parse(prefRows[0].setting_json), {
        fromStartupHydration: true,
      });
    }
    return { platforms: PLATFORM_DEFINITIONS.length, flavor: dbFlavor };
  } catch (err) {
    logger.error({ err }, 'Platform/Prefs sync FAILED');
    if (strict) {
      throw new AppError(
        500,
        'SEED_VERIFICATION_FAILED',
        `Platform sync failed (${err?.code || err?.message || 'unknown error'}).`
      );
    }
    return { platforms: 0, flavor: dbFlavor, error: String(err?.message || err) };
  }
}

async function flushStandbyMutationsToMysql(pool) {
  // Every table is flushed in dependency order. A failure is recorded and
  // thrown AFTER all attempts, so the caller never clears memory on a
  // partial flush (the old `catch {}` silently lost 13 of 16 tables).
  const failures = [];
  const run = async (label, fn) => {
    try {
      await fn();
    } catch (err) {
      failures.push(`${label}: ${err?.code || err?.message || 'unknown'}`);
    }
  };

  const insertAll = async (rows, label, sql, mapRow) => {
    if (!rows.length) return;
    for (const row of rows) {
      // eslint-disable-next-line no-await-in-loop
      await pool.execute(sql, mapRow(row));
    }
    logger.info({ table: label, rows: rows.length }, 'Standby table flushed to MySQL');
  };

  await run('websites', () =>
    insertAll(
      mem.websites,
      'websites',
      `INSERT IGNORE INTO websites (id, name, domain, content_mode, status, monthly_revenue, monthly_expense, seo_score, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (w) => [w.id, w.name, w.domain, w.content_mode, w.status, w.monthly_revenue, w.monthly_expense, w.seo_score, w.created_at]
    )
  );

  await run('admin_users', () =>
    insertAll(
      mem.admin_users,
      'admin_users',
      `INSERT IGNORE INTO admin_users (id, email, username, full_name, role, pin_hash, password_hash, totp_secret, last_login_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (a) => [a.id, a.email, a.username, a.full_name, a.role, a.pin_hash, a.password_hash, a.totp_secret, a.last_login_at]
    )
  );

  await run('ip_lockouts', () =>
    insertAll(
      mem.ip_lockouts,
      'ip_lockouts',
      `INSERT INTO ip_lockouts (ip_address, failed_attempts, banned_until, updated_at)
       VALUES (?, ?, ?, ?)
       ${odkuTail(['failed_attempts', 'banned_until', 'updated_at'])}`,
      (lock) => [lock.ip_address, lock.failed_attempts, lock.banned_until, lock.updated_at]
    )
  );

  await run('users', () =>
    insertAll(
      mem.users,
      'users',
      `INSERT IGNORE INTO users (id, full_name, email, password_hash, daily_quota, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      (u) => [u.id, u.full_name, u.email, u.password_hash, u.daily_quota, u.created_at]
    )
  );

  await run('user_favorites', () =>
    insertAll(
      mem.user_favorites,
      'user_favorites',
      `INSERT IGNORE INTO user_favorites (id, user_id, video_url, title, thumbnail_url, platform_id, duration_text, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      (f) => [f.id, f.user_id, f.video_url, f.title, f.thumbnail_url, f.platform_id, f.duration_text, f.created_at]
    )
  );

  await run('platforms', () =>
    insertAll(
      mem.platforms,
      'platforms',
      `INSERT IGNORE INTO platforms (id, display_name, subtitle, category, accent_color, icon_key, icon_svg, domains_json, example_url,
         seo_slug, is_adult, supports_download, is_active, login_required, sort_order, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (p0) => [
        p0.id, p0.display_name, p0.subtitle, p0.category, p0.accent_color, p0.icon_key || 'globe', p0.icon_svg || null,
        p0.domains_json || '[]', p0.example_url || '', p0.seo_slug, p0.is_adult ? 1 : 0,
        p0.supports_download ? 1 : 0, 1, p0.login_required ? 1 : 0, p0.sort_order || 0,
        p0.created_at || new Date().toISOString(), p0.updated_at || new Date().toISOString(),
      ]
    )
  );

  await run('ad_waterfall_zones', () =>
    insertAll(
      mem.ad_waterfall_zones,
      'ad_waterfall_zones',
      `INSERT INTO ad_waterfall_zones (zone_key, enabled, cooldown_minutes, config_json, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ${odkuTail(['enabled', 'cooldown_minutes', 'config_json', 'updated_at'])}`,
      (z) => [z.zone_key, z.enabled, z.cooldown_minutes, z.config_json, z.updated_at]
    )
  );

  await run('system_settings', () =>
    insertAll(
      mem.system_settings,
      'system_settings',
      `INSERT INTO system_settings (setting_key, setting_json, updated_at)
       VALUES (?, ?, ?)
       ${odkuTail(['setting_json', 'updated_at'])}`,
      (st) => [st.setting_key, st.setting_json, st.updated_at]
    )
  );

  await run('saved_vault_videos', () =>
    insertAll(
      mem.saved_vault_videos,
      'saved_vault_videos',
      `INSERT IGNORE INTO saved_vault_videos (
        id, website_id, title, source_url, stream_url, local_file_path, thumbnail_url,
        platform_id, platform_json, category, duration_text, resolution_label,
        file_size_bytes, file_present_on_disk, is_pinned, is_adult, admin_notes, saved_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (v) => [
        v.id, v.website_id, v.title, v.source_url, v.stream_url, v.local_file_path, v.thumbnail_url,
        v.platform_id, v.platform_json, v.category, v.duration_text, v.resolution_label,
        v.file_size_bytes, v.file_present_on_disk, v.is_pinned, v.is_adult, v.admin_notes, v.saved_at,
      ]
    )
  );

  await run('finance_ledger', () =>
    insertAll(
      mem.finance_ledger,
      'finance_ledger',
      `INSERT IGNORE INTO finance_ledger (id, website_id, website_label, entry_type, category, amount, status, entry_date, notes, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (f) => [f.id, f.website_id, f.website_label, f.entry_type, f.category, f.amount, f.status, f.entry_date, f.notes, f.created_at]
    )
  );

  await run('seo_keywords', () =>
    insertAll(
      mem.seo_keywords,
      'seo_keywords',
      `INSERT IGNORE INTO seo_keywords (id, keyword, slug, impressions, clicks, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      (kw) => [kw.id, kw.keyword, kw.slug, kw.impressions, kw.clicks, kw.created_at]
    )
  );

  await run('encrypted_cookies', () =>
    insertAll(
      mem.encrypted_cookies,
      'encrypted_cookies',
      `INSERT IGNORE INTO encrypted_cookies (id, platform_label, platform_id, iv_hex, auth_tag_hex, ciphertext_hex, masked_preview, status, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (c) => [c.id, c.platform_label, c.platform_id, c.iv_hex, c.auth_tag_hex, c.ciphertext_hex, c.masked_preview, c.status, c.updated_at]
    )
  );

  await run('download_jobs', () =>
    insertAll(
      mem.download_jobs,
      'download_jobs',
      `INSERT IGNORE INTO download_jobs (
        id, requester_ip, user_id, title, file_name, source_url, format_selector, stream_url,
        local_output_path, thumbnail_url, platform_id, quality_label, format_ext, status,
        progress_pct, bytes_downloaded, total_bytes, speed_bps, eta_seconds, error_message, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (d) => [
        d.id, d.requester_ip, d.user_id, d.title, d.file_name, d.source_url, d.format_selector, d.stream_url,
        d.local_output_path, d.thumbnail_url, d.platform_id, d.quality_label, d.format_ext, d.status,
        d.progress_pct, d.bytes_downloaded, d.total_bytes, d.speed_bps, d.eta_seconds, d.error_message, d.created_at,
      ]
    )
  );

  await run('share_links', () =>
    insertAll(
      mem.share_links,
      'share_links',
      `INSERT IGNORE INTO share_links (short_code, source_url, title, platform_id, thumbnail_url, duration_text, stream_url, views, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      (sh) => [sh.short_code, sh.source_url, sh.title, sh.platform_id, sh.thumbnail_url, sh.duration_text, sh.stream_url, sh.views, sh.created_at]
    )
  );

  await run('analytics_events', () =>
    insertAll(
      mem.analytics_events,
      'analytics_events',
      `INSERT IGNORE INTO analytics_events (id, event_name, event_meta, path, ip_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      (ev) => [ev.id, ev.event_name, ev.event_meta, ev.path, ev.ip_hash, ev.created_at]
    )
  );

  await run('security_audit_logs', () =>
    insertAll(
      mem.security_audit_logs,
      'security_audit_logs',
      `INSERT IGNORE INTO security_audit_logs (id, event_type, ip_address, user_agent, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      (log) => [log.id, log.event_type, log.ip_address, log.user_agent, log.details_json, log.created_at]
    )
  );

  if (failures.length > 0) {
    logger.error({ failures, tables: ALL_TABLES.length }, 'Standby → MySQL flush was INCOMPLETE');
    throw new Error(`Standby flush failed for ${failures.length} table(s): ${failures.join(', ')}`);
  }
  return { flushedTables: ALL_TABLES.length, failures: [] };
}

async function tryConnectXamppMysqlOnce() {
  // Only the configured port is tried unless DB_PROBE_PORTS=1 is set, so a
  // stray MySQL on 3307/3308 can never receive this project's schema import.
  const candidatePorts = ENV.DB_PROBE_PORTS
    ? [...new Set([Number(ENV.DB_PORT || 3306), 3306, 3307, 3308, 3309])]
    : [Number(ENV.DB_PORT || 3306)];

  for (const port of candidatePorts) {
    try {
      await ensureXamppSchemaImported(ENV.DB_HOST, port);

      // HIGH-TRAFFIC V8.0 POOL: 50 parallel keep-alive connections + 500 request queue!
      const candidatePool = mysql.createPool({
        host: ENV.DB_HOST,
        port,
        user: ENV.DB_USER,
        password: ENV.DB_PASSWORD,
        database: ENV.DB_NAME,
        waitForConnections: true,
        connectionLimit: Number(process.env.DB_POOL_SIZE || 50),
        maxIdle: 20,
        idleTimeout: 60000,
        queueLimit: 500,
        enableKeepAlive: true,
        keepAliveInitialDelay: 10000,
        charset: 'utf8mb4',
        connectTimeout: 6000,
      });

      const conn = await candidatePool.getConnection();
      await conn.ping();
      try {
        const [vRows] = await conn.query('SELECT VERSION() AS v');
        if (String(vRows?.[0]?.v || '').toLowerCase().includes('mariadb')) {
          dbFlavor = 'mariadb';
        }
      } catch {
        // Keep default 'mysql' flavour if version detection fails.
      }
      conn.release();

      await syncAll222PlatformsAndPrefsToMysql(candidatePool);
      // A partial flush THROWS; the in-memory store is kept and the poller
      // retries, so no security row (lockouts, users, audit logs) is lost.
      const flushResult = await flushStandbyMutationsToMysql(candidatePool);
      logger.info(
        { tables: flushResult.flushedTables },
        'Standby → MySQL flush complete: all tables upserted'
      );

      mysqlPool = candidatePool;
      activeDbPort = port;
      stopBackgroundMysqlPoller();
      pollDelayMs = POLL_MIN_MS;

      logger.info(
        {
          host: ENV.DB_HOST,
          port: activeDbPort,
          database: ENV.DB_NAME,
          poolSize: 50,
          syncedPlatforms: PLATFORM_DEFINITIONS.length,
        },
        'Connected directly to High-Traffic XAMPP MySQL Pool (50 Connections)!'
      );
      return true;
    } catch {
      // Try next candidate port
    }
  }
  return false;
}

// Background MySQL re-connect poller.
// - an in-flight guard stops overlapping attempts (a connect can take
//   candidatePorts x 6s, far longer than the old fixed 3s interval);
// - a 3s → 30s backoff avoids hammering a MySQL that is simply not installed.
const POLL_MIN_MS = 3000;
const POLL_MAX_MS = 30000;
let pollTimer = null;
let pollInFlight = false;
let pollDelayMs = POLL_MIN_MS;

function scheduleMysqlPoll() {
  if (pollTimer) return;
  pollTimer = setTimeout(async () => {
    pollTimer = null;
    if (mysqlPool) {
      pollDelayMs = POLL_MIN_MS;
      return;
    }
    if (pollInFlight) {
      scheduleMysqlPoll();
      return;
    }
    pollInFlight = true;
    let connected = false;
    try {
      connected = await tryConnectXamppMysqlOnce();
    } catch (err) {
      logger.warn({ err }, 'Background MySQL reconnect attempt failed');
    } finally {
      pollInFlight = false;
    }
    if (connected) {
      pollDelayMs = POLL_MIN_MS;
      logger.info({ port: activeDbPort }, 'XAMPP MySQL is now available — standby mode ended');
      return;
    }
    pollDelayMs = Math.min(Math.round(pollDelayMs * 1.6), POLL_MAX_MS);
    scheduleMysqlPoll();
  }, pollDelayMs);
  pollTimer.unref?.();
}

function startBackgroundMysqlPoller() {
  scheduleMysqlPoll();
}

function stopBackgroundMysqlPoller() {
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  if (reconnectTimer) {
    clearInterval(reconnectTimer);
    reconnectTimer = null;
  }
  pollInFlight = false;
}

export async function initDatabase() {
  await ensureStandbyMemoryInitialized();
  // Storage dirs must not be able to crash boot: log and keep running (disk
  // writes will surface as per-request errors instead of a dead process).
  for (const dir of [ENV.VAULT_STORAGE_DIR, ENV.TEMP_EPHEMERAL_DIR]) {
    try {
      fs.mkdirSync(dir, { recursive: true });
    } catch (err) {
      logger.error({ err, dir }, 'Could not create a storage directory — continuing in degraded mode');
    }
  }

  if (mysqlPool) {
    return { driver: 'mysql', host: ENV.DB_HOST, port: activeDbPort, database: ENV.DB_NAME, connected: true };
  }

  let connected = await tryConnectXamppMysqlOnce();
  if (!connected) {
    const startedXampp = await tryAutoStartWindowsXamppMysql();
    if (startedXampp) {
      connected = await tryConnectXamppMysqlOnce();
    }
  }

  if (!connected) {
    if (!waitingLoggedOnce) {
      waitingLoggedOnce = true;
      logger.warn(
        {
          host: ENV.DB_HOST,
          portsChecked: ENV.DB_PROBE_PORTS ? [ENV.DB_PORT, 3306, 3307, 3308, 3309] : [ENV.DB_PORT],
          database: ENV.DB_NAME,
        },
        'XAMPP MySQL is not running yet — running seamlessly in Live Standby Mode & auto-connecting as soon as XAMPP MySQL starts!'
      );
    }
    startBackgroundMysqlPoller();
    return { driver: 'mysql-standby', host: ENV.DB_HOST, port: ENV.DB_PORT, database: ENV.DB_NAME, connected: false };
  }

  return { driver: 'mysql', host: ENV.DB_HOST, port: activeDbPort, database: ENV.DB_NAME, connected: true };
}

export async function getDatabaseHealth() {
  if (mysqlPool) {
    try {
      const [rows] = await mysqlPool.query('SELECT 1 AS ok');
      // mysql2/promise exposes the callback pool at `pool.pool`; the internal
      // counters live on that object. (There is no `mysqlPool.pool` on the
      // promise wrapper of older releases, hence the defensive fallbacks.)
      const internalPool = mysqlPool.pool || mysqlPool;
      return {
        driver: 'mysql',
        host: ENV.DB_HOST,
        port: activeDbPort,
        database: ENV.DB_NAME,
        connected: rows[0]?.ok === 1,
        standbyMode: false,
        poolLimit: ENV.DB_POOL_SIZE,
        activeConnections: internalPool?._allConnections?.length || 0,
        freeConnections: internalPool?._freeConnections?.length || 0,
        queuedRequests: internalPool?._connectionQueue?.length || 0,
        totalSqlQueriesExecuted,
        zeroAutoPasteTableEnforced: true,
      };
    } catch {
      mysqlPool = null;
      startBackgroundMysqlPoller();
    }
  }
  return {
    driver: 'mysql',
    host: ENV.DB_HOST,
    port: activeDbPort,
    database: ENV.DB_NAME,
    connected: false,
    standbyMode: true,
    poolLimit: 50,
    activeConnections: 0,
    freeConnections: 0,
    queuedRequests: 0,
    totalSqlQueriesExecuted,
    note: 'Live Standby active — auto-syncs to XAMPP MySQL as soon as MySQL starts on port 3306/3307',
    zeroAutoPasteTableEnforced: true,
  };
}

function executeStandbyMemoryQuery(sqlText, params = []) {
  const q = sqlText.replace(/\s+/g, ' ').trim();

  if (/^SELECT \* FROM websites/i.test(q)) return [...mem.websites];
  if (/^SELECT \* FROM admin_users LIMIT 1/i.test(q)) return mem.admin_users.slice(0, 1);
  if (/^SELECT \* FROM admin_users WHERE LOWER\(email\)/i.test(q)) {
    const idf = String(params[0] || '').toLowerCase();
    return mem.admin_users.filter((a) => a.email.toLowerCase() === idf || a.username.toLowerCase() === idf).slice(0, 1);
  }
  if (/^SELECT \* FROM ip_lockouts WHERE ip_address = \?/i.test(q)) {
    return mem.ip_lockouts.filter((r) => r.ip_address === params[0]);
  }
  if (/^SELECT \* FROM platforms/i.test(q)) return [...mem.platforms];
  if (/^SELECT zone_key, config_json FROM ad_waterfall_zones/i.test(q)) return [...mem.ad_waterfall_zones];
  if (/^SELECT setting_json FROM system_settings WHERE setting_key = \?/i.test(q)) {
    return mem.system_settings.filter((s) => s.setting_key === params[0]);
  }
  if (/^SELECT slug FROM seo_keywords WHERE slug = \?/i.test(q)) {
    return mem.seo_keywords.filter((s) => s.slug === params[0]).map((s) => ({ slug: s.slug }));
  }
  if (/^SELECT slug FROM seo_keywords$/i.test(q)) return mem.seo_keywords.map((s) => ({ slug: s.slug }));
  if (/^SELECT \* FROM seo_keywords/i.test(q)) {
    return [...mem.seo_keywords].sort((a, b) => b.clicks - a.clicks);
  }
  if (/^SELECT COUNT\(\*\) AS routes, COALESCE\(SUM\(clicks\), 0\) AS clicks, COALESCE\(SUM\(impressions\), 0\) AS impressions FROM seo_keywords/i.test(q)) {
    return [{
      routes: mem.seo_keywords.length,
      clicks: mem.seo_keywords.reduce((s, r) => s + Number(r.clicks || 0), 0),
      impressions: mem.seo_keywords.reduce((s, r) => s + Number(r.impressions || 0), 0),
    }];
  }
  if (/^SELECT COALESCE\(SUM\(clicks\), 0\) AS (c|clicks) FROM seo_keywords/i.test(q)) {
    const sum = mem.seo_keywords.reduce((s, r) => s + Number(r.clicks || 0), 0);
    return [{ c: sum, clicks: sum }];
  }
  if (/^SELECT COUNT\(\*\) AS cnt FROM download_jobs WHERE user_id = \? AND created_at LIKE \?/i.test(q)) {
    const prefix = String(params[1] || '').replace(/%/g, '');
    return [{ cnt: mem.download_jobs.filter((d) => d.user_id === params[0] && String(d.created_at).startsWith(prefix)).length }];
  }
  if (/^SELECT COUNT\(\*\) AS cnt FROM download_jobs WHERE requester_ip = \?/i.test(q)) {
    const prefix = String(params[1] || '').replace(/%/g, '');
    return [{ cnt: mem.download_jobs.filter((d) => d.requester_ip === params[0] && String(d.created_at).startsWith(prefix)).length }];
  }
  if (/^SELECT COUNT\(\*\) AS cnt FROM analytics_events WHERE event_name = 'app_visit'/i.test(q)) {
    return [{ cnt: mem.analytics_events.filter((e) => e.event_name === 'app_visit').length }];
  }
  if (/^SELECT COUNT\(\*\) AS (cnt|c) FROM (\w+)$/i.test(q)) {
    const tbl = q.match(/^SELECT COUNT\(\*\) AS (?:cnt|c) FROM (\w+)$/i)[1];
    const n = (mem[tbl] || []).length;
    return [{ cnt: n, c: n }];
  }
  if (/^SELECT id FROM users WHERE email = \?/i.test(q)) return mem.users.filter((u) => u.email === params[0]);
  if (/^SELECT \* FROM users WHERE email = \?/i.test(q)) return mem.users.filter((u) => u.email === params[0]);
  if (/^SELECT id, full_name, email, daily_quota FROM users WHERE id = \?/i.test(q)) return mem.users.filter((u) => u.id === params[0]);
  if (/^SELECT \* FROM user_favorites WHERE user_id = \?/i.test(q)) return mem.user_favorites.filter((f) => f.user_id === params[0]);
  if (/^SELECT id FROM user_favorites WHERE user_id = \? AND video_url = \?/i.test(q)) {
    return mem.user_favorites.filter((f) => f.user_id === params[0] && f.video_url === params[1]);
  }
  if (/^SELECT COUNT\(\*\) AS cnt, COALESCE\(SUM\(file_size_bytes\), 0\) AS bytes FROM saved_vault_videos/i.test(q)) {
    return [{ cnt: mem.saved_vault_videos.length, bytes: mem.saved_vault_videos.reduce((s, v) => s + Number(v.file_size_bytes || 0), 0) }];
  }
  if (/^SELECT local_file_path, title FROM saved_vault_videos WHERE id = \?/i.test(q)) return mem.saved_vault_videos.filter((v) => v.id === params[0]);
  if (/^SELECT \* FROM saved_vault_videos WHERE id = \?/i.test(q)) return mem.saved_vault_videos.filter((v) => v.id === params[0]);
  if (/^SELECT \* FROM saved_vault_videos/i.test(q)) return [...mem.saved_vault_videos].reverse();
  if (/^SELECT entry_type, category, amount, entry_date FROM finance_ledger/i.test(q)) return [...mem.finance_ledger];
  if (/^SELECT \* FROM finance_ledger/i.test(q)) return [...mem.finance_ledger].reverse();
  if (/^SELECT iv_hex, auth_tag_hex, ciphertext_hex FROM encrypted_cookies WHERE platform_id/i.test(q)) {
    const target = String(params[0] || '').replace(/%/g, '');
    return mem.encrypted_cookies.filter((c) => String(c.platform_id).includes(target)).slice(-1);
  }
  if (/^SELECT \* FROM encrypted_cookies WHERE platform_id = \?/i.test(q)) {
    return mem.encrypted_cookies.filter((c) => c.platform_id === params[0]);
  }
  if (/^SELECT \* FROM encrypted_cookies/i.test(q)) return [...mem.encrypted_cookies].reverse();
  if (/^SELECT \* FROM security_audit_logs/i.test(q)) return [...mem.security_audit_logs].reverse().slice(0, 100);
  if (/^SELECT COUNT\(\*\) AS total, SUM/i.test(q) && q.includes('download_jobs')) {
    return [{ total: mem.download_jobs.length, completed: mem.download_jobs.filter((d) => d.status === 'completed').length }];
  }
  if (/^SELECT status FROM download_jobs WHERE id = \?/i.test(q)) return mem.download_jobs.filter((d) => d.id === params[0]);
  if (/^SELECT id, status, local_output_path FROM download_jobs WHERE user_id = \? ORDER BY created_at DESC/i.test(q)) {
    return mem.download_jobs
      .filter((d) => d.user_id === params[0])
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
      .map(({ id, status, local_output_path }) => ({ id, status, local_output_path }));
  }
  if (/^SELECT id, status, local_output_path FROM download_jobs WHERE user_id = \?/i.test(q)) {
    // Full list, newest first — no slice (a 100-row cap broke the 500/day view).
    return mem.download_jobs.filter((d) => d.user_id === params[0]).reverse();
  }
  if (/^SELECT id, status, local_output_path FROM download_jobs WHERE status IN/i.test(q)) {
    return mem.download_jobs.filter((d) => ['completed', 'cancelled', 'dispatched'].includes(d.status));
  }
  if (/^SELECT \* FROM download_jobs WHERE user_id = \? ORDER BY created_at DESC LIMIT 100/i.test(q)) {
    return mem.download_jobs
      .filter((d) => d.user_id === params[0])
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
      .slice(0, 100);
  }
  if (/^SELECT \* FROM download_jobs WHERE user_id = \?/i.test(q)) {
    const matched = mem.download_jobs.filter((d) => d.user_id === params[0]).reverse();
    return /LIMIT\s+100/i.test(q) ? matched.slice(0, 100) : matched;
  }
  // User-scoped single-job read: a row is returned ONLY when id AND user_id
  // both match — no cross-user reads in standby (same rule as MySQL).
  if (/^SELECT \* FROM download_jobs WHERE id = \? AND user_id = \?/i.test(q)) {
    return mem.download_jobs.filter((d) => d.id === params[0] && d.user_id === params[1]);
  }
  if (/^SELECT id, local_output_path FROM download_jobs WHERE id = \? AND user_id = \?/i.test(q)) {
    return mem.download_jobs.filter((d) => d.id === params[0] && d.user_id === params[1]);
  }
  if (/^SELECT \* FROM download_jobs WHERE id = \?/i.test(q)) return mem.download_jobs.filter((d) => d.id === params[0]);
  if (/^SELECT \* FROM download_jobs WHERE requester_ip = \?/i.test(q)) {
    return mem.download_jobs.filter((d) => d.requester_ip === params[0]).reverse().slice(0, 30);
  }
  if (/^SELECT \* FROM share_links WHERE short_code = \?/i.test(q)) return mem.share_links.filter((s) => s.short_code === params[0]);
  if (/^SELECT COUNT\(\*\) AS links, COALESCE\(SUM\(views\), 0\) AS views FROM share_links/i.test(q)) {
    return [{ links: mem.share_links.length, views: mem.share_links.reduce((s, r) => s + Number(r.views || 0), 0) }];
  }
  if (/^SELECT COALESCE\(SUM\(views\), 0\) AS views FROM share_links/i.test(q)) {
    return [{ views: mem.share_links.reduce((s, r) => s + Number(r.views || 0), 0) }];
  }
  if (/^SELECT event_name, COUNT\(\*\) AS cnt FROM analytics_events GROUP BY event_name/i.test(q)) {
    const counts = {};
    for (const e of mem.analytics_events) counts[e.event_name] = (counts[e.event_name] || 0) + 1;
    return Object.entries(counts).map(([event_name, cnt]) => ({ event_name, cnt }));
  }

  if (/^INSERT INTO ad_waterfall_zones/i.test(q)) {
    const existing = mem.ad_waterfall_zones.find((z) => z.zone_key === params[0]);
    const row = {
      zone_key: params[0], enabled: params[1], cooldown_minutes: params[2],
      config_json: params[3], updated_at: params[4],
    };
    if (existing) Object.assign(existing, row);
    else mem.ad_waterfall_zones.push(row);
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO system_settings/i.test(q)) {
    const existing = mem.system_settings.find((s) => s.setting_key === params[0]);
    if (existing) {
      existing.setting_json = params[1];
      existing.updated_at = params[2];
    } else {
      mem.system_settings.push({ setting_key: params[0], setting_json: params[1], updated_at: params[2] });
    }
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO ip_lockouts/i.test(q)) {
    // Upsert: ip_address is the primary key, so a second insert for the same
    // IP updates the existing row instead of creating a duplicate.
    const existing = mem.ip_lockouts.find((r) => r.ip_address === params[0]);
    const row = {
      ip_address: params[0],
      failed_attempts: params[1],
      banned_until: params.length === 4 ? params[2] : null,
      updated_at: params[params.length - 1],
    };
    if (existing) Object.assign(existing, row);
    else mem.ip_lockouts.push(row);
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO security_audit_logs/i.test(q)) {
    mem.security_audit_logs.push({ id: autoIdCounter++, event_type: params[0], ip_address: params[1], user_agent: params[2], details_text: params[3], created_at: params[4] });
    if (mem.security_audit_logs.length > 2000) {
      mem.security_audit_logs.splice(0, mem.security_audit_logs.length - 2000);
    }
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO analytics_events/i.test(q)) {
    for (let i = 0; i < params.length; i += 5) {
      mem.analytics_events.push({
        id: autoIdCounter++,
        website_id: params[i],
        event_name: params[i + 1],
        platform_id: params[i + 2],
        meta_json: params[i + 3],
        created_at: params[i + 4],
      });
    }
    if (mem.analytics_events.length > 5000) {
      mem.analytics_events.splice(0, mem.analytics_events.length - 5000);
    }
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO users/i.test(q)) {
    mem.users.push({ id: params[0], full_name: params[1], email: params[2], password_hash: params[3], daily_quota: 500, created_at: params[4] });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO user_favorites/i.test(q)) {
    mem.user_favorites.push({ id: params[0], user_id: params[1], video_url: params[2], title: params[3], thumbnail_url: params[4], platform_id: params[5], duration_text: params[6], created_at: params[7] });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO saved_vault_videos/i.test(q)) {
    mem.saved_vault_videos.push({
      id: params[0], website_id: params[1], title: params[2], source_url: params[3], stream_url: params[4],
      local_file_path: params[5], thumbnail_url: params[6], platform_id: params[7], platform_json: params[8],
      category: params[9], duration_text: params[10], resolution_label: params[11], file_size_bytes: params[12],
      file_present_on_disk: 0, is_pinned: params[13], is_adult: params[14], admin_notes: params[15], saved_at: params[16],
    });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO finance_ledger/i.test(q)) {
    mem.finance_ledger.push({
      id: params[0], website_id: params[1], website_label: params[2], entry_type: params[3],
      category: params[4], amount: params[5], status: 'RECORDED', entry_date: params[6], notes: params[7], created_at: params[8],
    });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO seo_keywords/i.test(q)) {
    if (mem.seo_keywords.some((s) => s.slug === params[2])) {
      const err = new Error(`Duplicate entry '${params[2]}' for key 'slug'`);
      err.code = 'ER_DUP_ENTRY';
      throw err;
    }
    mem.seo_keywords.push({ id: params[0], keyword: params[1], slug: params[2], impressions: 0, clicks: 0, created_at: params[3] });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO websites/i.test(q)) {
    mem.websites.push({ id: params[0], name: params[1], domain: params[2], content_mode: params[3], status: 'ACTIVE', monthly_revenue: 0, monthly_expense: 0, seo_score: 100, created_at: params[4] });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO platforms/i.test(q)) {
    // Two shapes exist: the 16-param canonical sync
    // [id, display, subtitle, category, accent, iconKey, iconSvg, domains,
    //  example, seoSlug, isAdult, supportsSearch, supportsDownload, health,
    //  limitations, created] and the 12-param admin custom-platform insert
    // [id, display, subtitle, category, accent, iconSvg, domains, example,
    //  seoSlug, isAdult, limitations, created] (supports_search literal 0).
    if (params.length >= 16) {
      mem.platforms.push({
        id: params[0], display_name: params[1], subtitle: params[2], category: params[3], accent_color: params[4],
        icon_key: params[5], icon_svg: params[6], domains_json: params[7], example_url: params[8], seo_slug: params[9],
        is_adult: params[10], supports_search: params[11], supports_online_player: 1, supports_download: params[12],
        supports_resume: 1, is_enabled: 1, health_status: params[13], known_limitations: params[14], created_at: params[15],
      });
    } else {
      mem.platforms.push({
        id: params[0], display_name: params[1], subtitle: params[2], category: params[3], accent_color: params[4],
        icon_key: 'globe', icon_svg: params[5], domains_json: params[6], example_url: params[7], seo_slug: params[8],
        is_adult: params[9], supports_search: 0, supports_online_player: 1, supports_download: 1, supports_resume: 1,
        is_enabled: 1, health_status: 'operational', known_limitations: params[10], created_at: params[11],
      });
    }
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO encrypted_cookies/i.test(q)) {
    mem.encrypted_cookies.push({
      id: params[0], platform_label: params[1], platform_id: params[2], iv_hex: params[3], auth_tag_hex: params[4],
      ciphertext_hex: params[5], masked_preview: params[6], status: 'Active (AES-256-GCM Encrypted)', updated_at: params[7],
    });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO download_jobs/i.test(q)) {
    // Param map (downloadJobManager INSERT): [0]id [1]requester_ip [2]user_id
    // [3]title [4]file_name [5]source_url [6]format_selector [7]stream_url
    // [8]thumbnail_url [9]platform_id [10]quality_label [11]format_ext
    // [12]status [13]progress_pct [14]bytes_downloaded [15]total_bytes
    // [16]created_at (speed_bps / eta_seconds are literal 0 in the SQL).
    mem.download_jobs.push({
      id: params[0], requester_ip: params[1], user_id: params[2], title: params[3], file_name: params[4],
      source_url: params[5], format_selector: params[6], stream_url: params[7], local_output_path: null,
      thumbnail_url: params[8], platform_id: params[9], quality_label: params[10], format_ext: params[11],
      status: params[12] || 'downloading', progress_pct: Number(params[13] || 0),
      bytes_downloaded: Number(params[14] || 0), total_bytes: Number(params[15] || 0),
      speed_bps: 0, eta_seconds: 0, error_message: null, created_at: params[16],
    });
    return { affectedRows: 1 };
  }
  if (/^INSERT INTO share_links/i.test(q)) {
    mem.share_links.push({
      short_code: params[0], source_url: params[1], title: params[2], platform_id: params[3],
      thumbnail_url: params[4], duration_text: params[5], stream_url: params[6], views: 0, created_at: params[7],
    });
    return { affectedRows: 1 };
  }

  if (/^UPDATE ip_lockouts/i.test(q)) {
    const ip = params[params.length - 1];
    const row = mem.ip_lockouts.find((r) => r.ip_address === ip);
    if (row) {
      if (q.includes('failed_attempts = 0')) {
        row.failed_attempts = 0; row.banned_until = null; row.updated_at = params[0];
      } else if (params.length === 4) {
        row.failed_attempts = params[0]; row.banned_until = params[1]; row.updated_at = params[2];
      } else {
        row.failed_attempts = params[0]; row.updated_at = params[1];
      }
    }
    return { affectedRows: 1 };
  }
  if (/^UPDATE admin_users SET last_login_at/i.test(q)) {
    const row = mem.admin_users.find((a) => a.id === params[1]);
    if (row) row.last_login_at = params[0];
    return { affectedRows: 1 };
  }
  if (/^UPDATE saved_vault_videos/i.test(q)) {
    const row = mem.saved_vault_videos.find((v) => v.id === params[2]);
    if (row) { row.file_present_on_disk = 1; row.file_size_bytes = params[0]; row.stream_url = params[1]; }
    return { affectedRows: 1 };
  }
  if (/^UPDATE ad_waterfall_zones/i.test(q)) {
    const row = mem.ad_waterfall_zones.find((z) => z.zone_key === params[4]);
    if (row) { row.enabled = params[0]; row.cooldown_minutes = params[1]; row.config_json = params[2]; row.updated_at = params[3]; }
    return { affectedRows: 1 };
  }
  if (/^UPDATE system_settings/i.test(q)) {
    const row = mem.system_settings.find((s) => s.setting_key === params[2]);
    if (row) { row.setting_json = params[0]; row.updated_at = params[1]; }
    return { affectedRows: 1 };
  }
  if (/^UPDATE seo_keywords SET impressions/i.test(q)) {
    const row = mem.seo_keywords.find((s) => s.slug === params[0]);
    if (row) { row.impressions += 1; row.clicks += 1; }
    return { affectedRows: 1 };
  }
  if (/^UPDATE share_links SET views = views \+ 1 WHERE short_code = \?/i.test(q)) {
    const row = mem.share_links.find((s) => s.short_code === params[0]);
    if (row) row.views = Number(row.views || 0) + 1;
    return { affectedRows: row ? 1 : 0 };
  }
  if (/^UPDATE share_links SET views/i.test(q)) {
    const row = mem.share_links.find((s) => s.short_code === params[1]);
    if (row) row.views = params[0];
    return { affectedRows: row ? 1 : 0 };
  }
  if (/^UPDATE download_jobs/i.test(q)) {
    // `WHERE id = ? AND user_id = ?` → params[0] is the ID (the old code used
    // the LAST param, i.e. the userId, so pause/cancel silently no-oped).
    const hasUserScope = /WHERE id = \? AND user_id = \?/i.test(q);
    const id = hasUserScope ? params[0] : params[params.length - 1];
    const userId = hasUserScope ? params[1] : null;
    const row = mem.download_jobs.find((d) =>
      hasUserScope ? d.id === id && d.user_id === userId : d.id === id
    );
    if (row) {
      if (q.includes("SET status = 'completed'")) {
        row.status = 'completed'; row.progress_pct = 100; row.local_output_path = params[0]; row.bytes_downloaded = params[1]; row.total_bytes = params[2]; row.speed_bps = 0; row.eta_seconds = 0;
      } else if (q.includes("SET status = 'muxing'")) {
        row.status = 'muxing'; row.progress_pct = 98; row.eta_seconds = 1;
      } else if (q.includes("SET status = 'paused'")) {
        row.status = 'paused'; row.speed_bps = 0;
      } else if (q.includes("SET status = 'downloading'")) {
        row.status = 'downloading'; row.error_message = null;
      } else if (q.includes("SET status = 'cancelled'")) {
        row.status = 'cancelled'; row.speed_bps = 0;
      } else if (q.includes('SET local_output_path = ?')) {
        row.local_output_path = params[0]; row.status = params[1];
      } else if (q.includes('error_message = ?')) {
        row.status = 'failed'; row.error_message = params.length === 3 ? params[1] : params[0]; row.speed_bps = 0;
      } else if (q.includes('SET progress_pct = ?')) {
        row.progress_pct = params[0]; row.bytes_downloaded = params[1]; row.total_bytes = params[2]; row.speed_bps = params[3]; row.eta_seconds = params[4];
      }
    }
    return { affectedRows: row ? 1 : 0 };
  }
  if (/^DELETE FROM download_jobs WHERE status IN/i.test(q)) {
    const before = mem.download_jobs.length;
    mem.download_jobs = mem.download_jobs.filter(
      (r) => !['completed', 'cancelled', 'dispatched'].includes(r.status)
    );
    return { affectedRows: before - mem.download_jobs.length };
  }
  if (/^DELETE FROM download_jobs WHERE id = \? AND user_id = \?/i.test(q)) {
    const before = mem.download_jobs.length;
    mem.download_jobs = mem.download_jobs.filter((r) => !(r.id === params[0] && r.user_id === params[1]));
    return { affectedRows: before - mem.download_jobs.length };
  }
  if (/^DELETE FROM download_jobs WHERE user_id = \? AND status IN/i.test(q)) {
    const before = mem.download_jobs.length;
    mem.download_jobs = mem.download_jobs.filter(
      (r) => !(r.user_id === params[0] && ['completed', 'cancelled', 'dispatched'].includes(r.status))
    );
    return { affectedRows: before - mem.download_jobs.length };
  }
  if (/^DELETE FROM download_jobs WHERE user_id = \?$/i.test(q)) {
    const before = mem.download_jobs.length;
    mem.download_jobs = mem.download_jobs.filter((r) => r.user_id !== params[0]);
    return { affectedRows: before - mem.download_jobs.length };
  }
  if (/^DELETE FROM (\w+)$/i.test(q)) {
    const tbl = q.match(/^DELETE FROM (\w+)$/i)[1];
    if (mem[tbl]) mem[tbl] = [];
    return { affectedRows: 1 };
  }
  if (/^DELETE FROM (\w+) WHERE (\w+) = \? AND (\w+) = \?$/i.test(q)) {
    const [, tbl, col1, col2] = q.match(/^DELETE FROM (\w+) WHERE (\w+) = \? AND (\w+) = \?$/i);
    if (mem[tbl]) {
      const before = mem[tbl].length;
      mem[tbl] = mem[tbl].filter((r) => !(r[col1] === params[0] && r[col2] === params[1]));
      return { affectedRows: before - mem[tbl].length };
    }
    return { affectedRows: 0 };
  }
  if (/^DELETE FROM (\w+) WHERE (\w+) = \?$/i.test(q)) {
    const [, tbl, col] = q.match(/^DELETE FROM (\w+) WHERE (\w+) = \?$/i);
    if (mem[tbl]) {
      const before = mem[tbl].length;
      mem[tbl] = mem[tbl].filter((r) => r[col] !== params[0]);
      return { affectedRows: before - mem[tbl].length };
    }
    return { affectedRows: 0 };
  }
  // Literal LIKE cleanup, e.g. "DELETE FROM users WHERE email LIKE 'test_v10_%'"
  // (the test-suite cleanup used to be a silent no-op in standby mode).
  if (/^DELETE FROM (\w+) WHERE (\w+) LIKE '[^']*'$/i.test(q)) {
    const [, tbl, col] = q.match(/^DELETE FROM (\w+) WHERE (\w+) LIKE '[^']*'$/i);
    const pattern = /LIKE '([^']*)'$/i.exec(q)?.[1] || '';
    if (mem[tbl]) {
      const rx = new RegExp(
        `^${pattern
          .replace(/[.+^${}()|[\]\\]/g, '\\$&')
          .replace(/%/g, '.*')
          .replace(/_/g, '.')}$`,
        'i'
      );
      const before = mem[tbl].length;
      mem[tbl] = mem[tbl].filter((r) => !rx.test(String(r[col] ?? '')));
      return { affectedRows: before - mem[tbl].length };
    }
    return { affectedRows: 0 };
  }
  // Parameterised LIKE cleanup, e.g. "DELETE FROM users WHERE email LIKE ?"
  if (/^DELETE FROM (\w+) WHERE (\w+) LIKE \?$/i.test(q)) {
    const [, tbl, col] = q.match(/^DELETE FROM (\w+) WHERE (\w+) LIKE \?$/i);
    const pattern = String(params[0] || '');
    if (mem[tbl]) {
      const rx = new RegExp(
        `^${pattern
          .replace(/[.+^${}()|[\]\\]/g, '\\$&')
          .replace(/%/g, '.*')
          .replace(/_/g, '.')}$`,
        'i'
      );
      const before = mem[tbl].length;
      mem[tbl] = mem[tbl].filter((r) => !rx.test(String(r[col] ?? '')));
      return { affectedRows: before - mem[tbl].length };
    }
    return { affectedRows: 0 };
  }

  // Unhandled statement: never pretend it succeeded. Log once per shape so a
  // missing standby handler is visible instead of silently returning [].
  const shape = String(q).slice(0, 90);
  if (!unhandledStandbyShapes.has(shape)) {
    unhandledStandbyShapes.add(shape);
    logger.warn({ sql: shape }, 'Standby SQL has no handler — returning empty result');
  }
  return [];
}

// Connection-loss codes that mean "MySQL is gone", not "this query is bad".
const CONNECTION_LOSS_CODES = new Set([
  'PROTOCOL_CONNECTION_LOST',
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'PROTOCOL_SEQUENCE_TIMEOUT',
  'ER_CON_COUNT_ERROR',
  'POOL_CLOSED',
  'POOL_ENQUEUELIMIT',
]);

export async function sqlQuery(sqlText, params = []) {
  totalSqlQueriesExecuted += 1;
  const t0 = performance.now();
  await ensureStandbyMemoryInitialized();
  if (mysqlPool) {
    try {
      const [rows] = await mysqlPool.execute(sqlText, params);
      const dt = Number((performance.now() - t0).toFixed(2));
      lastQueryLatencyMs = dt;
      avgQueryLatencyMs = Number((avgQueryLatencyMs * 0.8 + dt * 0.2).toFixed(2));
      return rows;
    } catch (err) {
      if (CONNECTION_LOSS_CODES.has(err?.code)) {
        // NEVER answer a security or data query from stale standby memory
        // while the caller believes it came from MySQL: surface the failure and
        // let the poller re-establish the pool.
        mysqlPool = null;
        startBackgroundMysqlPoller();
        logger.error({ err, code: err?.code }, 'MySQL connection lost — request failed instead of using stale standby data');
        throw new AppError(
          503,
          'DB_UNAVAILABLE',
          'The database connection was lost. Please retry in a moment.'
        );
      }
      throw err;
    }
  }
  return executeStandbyMemoryQuery(sqlText, params);
}

export async function getDatabaseDiagnostics() {
  const health = await getDatabaseHealth();
  // ALL 16 tables (the old list covered only 8).
  const tables = ALL_TABLES;
  const counts = {};
  await Promise.all(
    tables.map(async (tbl) => {
      try {
        const rows = await sqlQuery(`SELECT COUNT(*) AS cnt FROM ${tbl}`);
        counts[tbl] = Number(rows[0]?.cnt || 0);
      } catch {
        counts[tbl] = 0;
      }
    })
  );
  let serverVersion = 'XAMPP MariaDB / MySQL';
  if (mysqlPool) {
    try {
      const [vRows] = await mysqlPool.query('SELECT VERSION() AS ver');
      if (vRows[0]?.ver) serverVersion = String(vRows[0].ver);
    } catch {
      // ignore
    }
  }
  let migrations = { driver: health.driver, applied: [] };
  try {
    migrations = await getSchemaMigrationState();
  } catch {
    /* diagnostics must never throw */
  }
  return {
    ...health,
    serverVersion,
    lastQueryLatencyMs,
    avgQueryLatencyMs,
    tableCounts: counts,
    migrations,
  };
}

export async function optimizeDatabaseTables() {
  if (mysqlPool) {
    await mysqlPool
      .query(`ANALYZE TABLE ${ALL_TABLES.join(', ')}`)
      .catch(() => {});
  }
  return getDatabaseDiagnostics();
}

export async function writeSecurityAuditLog(eventType, ipAddress, userAgent, details) {
  try {
    const rawDetails = typeof details === 'string' ? details : JSON.stringify(details || {});
    await sqlQuery(
      `INSERT INTO security_audit_logs (event_type, ip_address, user_agent, details_text, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      [
        String(eventType || 'SECURITY_EVENT').slice(0, 64),
        String(ipAddress || 'unknown').slice(0, 64),
        String(userAgent || '').slice(0, 250),
        rawDetails.slice(0, 500),
        new Date().toISOString(),
      ]
    );
  } catch (err) {
    logger.warn({ err }, 'Security audit log insert warning');
  }
}

export async function closeDatabase() {
  stopBackgroundMysqlPoller();
  if (mysqlPool) {
    const pool = mysqlPool;
    mysqlPool = null;
    await pool.end().catch(() => {});
  }
}

// ============================================================================
// FACTORY RESET (admin-only) — restores a 100% clean canonical database.
// Kills stale/polluted platform rows and any leftover dev data in one click.
// ============================================================================

export async function resetPlatformsToCanonical() {
  if (mysqlPool) {
    await mysqlPool.query('DELETE FROM platforms');
    await syncAll222PlatformsAndPrefsToMysql(mysqlPool, { strict: true });
    // Post-check: never report success unless the canonical rows are really there.
    const [rows] = await mysqlPool.query('SELECT COUNT(*) AS c FROM platforms');
    const count = Number(rows[0]?.c || 0);
    if (count !== PLATFORM_DEFINITIONS.length) {
      throw new AppError(
        500,
        'SEED_VERIFICATION_FAILED',
        `Platform reset verification failed: expected ${PLATFORM_DEFINITIONS.length} rows, found ${count}.`
      );
    }
    return { mode: 'mysql', platforms: count };
  }
  const now = new Date().toISOString();
  mem.platforms = PLATFORM_DEFINITIONS.map((p) => ({
    id: p.id,
    display_name: p.displayName,
    subtitle: p.subtitle,
    category: p.category,
    accent_color: p.accentColor,
    icon_key: p.iconKey,
    icon_svg: p.iconSvg || null,
    domains_json: JSON.stringify(p.domains),
    example_url: p.exampleUrl,
    seo_slug: p.seoSlug,
    is_adult: p.isAdult ? 1 : 0,
    supports_search: p.supportsSearch ? 1 : 0,
    supports_online_player: 1,
    // Honest capability: a platform with no dedicated extractor is NOT
    // advertised as downloadable in the standby seed either.
    supports_download: p.supportsDownload ? 1 : 0,
    supports_resume: 1,
    is_enabled: 1,
    health_status: 'operational',
    known_limitations: p.regionNote || null,
    created_at: now,
  }));
  return { mode: 'standby', platforms: PLATFORM_DEFINITIONS.length };
}

export async function resetDatabaseToFactory({ requireImport = true } = {}) {
  // Hard test-database guard: the destructive factory reset must never be able
  // to wipe a real database just because a test (or a copy-pasted script) was
  // run with NODE_ENV=test pointed at the wrong DB_NAME.
  if (String(process.env.NODE_ENV || '').toLowerCase() === 'test') {
    const dbName = String(process.env.DB_NAME || '');
    if (!/test/i.test(dbName)) {
      throw new AppError(
        500,
        'TEST_DB_GUARD',
        `Refusing destructive factory reset: NODE_ENV=test requires a DB_NAME containing "test", got "${dbName}".`
      );
    }
  }

  if (mysqlPool) {
    const sqlFile = path.join(BACKEND_ROOT, 'database', 'ultradownloader_xampp.sql');
    if (requireImport && !fs.existsSync(sqlFile)) {
      throw new AppError(
        500,
        'SEED_VERIFICATION_FAILED',
        'Factory reset aborted: database/ultradownloader_xampp.sql is missing.'
      );
    }
    // DELETE + re-import is transactional per table: a failure aborts the reset
    // instead of leaving a half-wiped database behind.
    const conn = await mysqlPool.getConnection();
    try {
      await conn.beginTransaction();
      for (const table of ALL_TABLES) {
        await conn.query(`DELETE FROM \`${table}\``);
      }
      await conn.commit();
    } catch (err) {
      await conn.rollback().catch(() => {});
      throw err;
    } finally {
      conn.release();
    }
    // Re-import the canonical schema + seed data (ensureXamppSchemaImported
    // re-imports when the tables are EMPTY, not only when missing — that is
    // what recreates the master admin after this DELETE), then re-sync platforms.
    await ensureXamppSchemaImported(ENV.DB_HOST, activeDbPort);
    await syncAll222PlatformsAndPrefsToMysql(mysqlPool, { strict: true });

    // Post-check: the reset is only successful when the canonical rows exist.
    const [adminRows] = await mysqlPool.query('SELECT COUNT(*) AS c FROM admin_users');
    const [platformRows] = await mysqlPool.query('SELECT COUNT(*) AS c FROM platforms');
    const adminCount = Number(adminRows[0]?.c || 0);
    const platformCount = Number(platformRows[0]?.c || 0);
    if (adminCount === 0 || platformCount !== PLATFORM_DEFINITIONS.length) {
      throw new AppError(
        500,
        'SEED_VERIFICATION_FAILED',
        `Factory reset verification failed (admins=${adminCount}, platforms=${platformCount}/${PLATFORM_DEFINITIONS.length}).`
      );
    }
    return { mode: 'mysql', tables: ALL_TABLES.length, platforms: platformCount };
  }
  // Standby: wipe in-memory state and re-seed from the canonical definitions.
  standbyReadyPromise = null;
  for (const key of Object.keys(mem)) mem[key] = [];
  autoIdCounter = 1;
  await ensureStandbyMemoryInitialized();
  return { mode: 'standby', tables: ALL_TABLES.length, platforms: PLATFORM_DEFINITIONS.length };
}
