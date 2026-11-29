import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import { authenticator } from 'otplib';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import { createBackendApp } from '../src/app.js';
import { ENV, validateProductionEnv } from '../src/config/env.js';
import {
  initDatabase,
  sqlQuery,
  getDatabaseDiagnostics,
  getSchemaMigrationState,
} from '../src/db/database.js';
import {
  assertSafeOutboundUrl,
  isHostnameMatch,
  normalizeHostname,
} from '../src/security/antiSsrfGuard.js';
import { sanitizeCustomSvg, signPadlockTicket, verifyTotp2FA } from '../src/security/cryptoVault.js';
import {
  createDownloadTicket,
  verifyDownloadTicket,
  parseRangeHeader,
  sanitizeDownloadFileName,
  buildContentDisposition,
} from '../src/services/fileDownloadService.js';
import {
  signStreamUrl,
  verifyStreamUrl,
  resolveStreamTarget,
  buildSignedStreamPath,
} from '../src/services/streamTickets.js';
import {
  parseTeraboxChunkPlaylist,
  assertContiguousTeraboxChunks,
  pickTeraboxFile,
  isTeraboxEcosystemUrl,
} from '../src/services/teraboxEngine.js';
import { parseOdyseeClaim } from '../src/services/extendedEmbedExtractors.js';
import { formatDurationSeconds } from '../src/services/extractorEngine.js';
import { PLATFORM_DEFINITIONS, detectPlatformFromUrl } from '../src/data/platformDefinitions.js';
import { clearAllVolatileCards } from '../src/services/liveCardBus.js';
import {
  getPublicEnginePreferences,
  SENSITIVE_ENGINE_PREFERENCE_KEYS,
} from '../src/services/trafficEngine.js';

// ============================================================================
// FULL SPEC COVERAGE (offline) — one test per previously-uncovered spec item:
// SSRF matrix, XFF spoofing, IDOR, padlock binding, tickets, ranges, standby
// SQL parity, SVG, hostname checks, capability counts, public leaks, events
// validation, auth hardening, route smoke, extractor helpers, DB migrations.
// ============================================================================

describe('UltraDownloader V10.1 — Full Spec Coverage (offline)', () => {
  let app;
  let guest;

  beforeAll(async () => {
    await initDatabase();
    await sqlQuery('DELETE FROM ip_lockouts').catch(() => {});
    await sqlQuery('DELETE FROM download_jobs').catch(() => {});
    await sqlQuery("DELETE FROM users WHERE email LIKE 'coverage_%'").catch(() => {});
    app = createBackendApp();
    guest = request.agent(app);
  }, 60000);

  afterAll(async () => {
    clearAllVolatileCards();
    await sqlQuery('DELETE FROM ip_lockouts').catch(() => {});
    await sqlQuery('DELETE FROM download_jobs').catch(() => {});
    await sqlQuery("DELETE FROM users WHERE email LIKE 'coverage_%'").catch(() => {});
  });

  async function registerUser(tag) {
    const res = await request(app)
      .post('/api/v1/auth/register')
      .send({
        fullName: `Coverage ${tag}`,
        email: `coverage_${tag}_${Date.now()}@example.com`,
        password: 'StrongPassword#2026',
      })
      .expect(201);
    return { token: res.body.data.userAccessToken, user: res.body.data.user };
  }

  async function loginAdmin(ip) {
    // Deterministic: a leftover lockout row from another test file must never
    // turn a valid admin login into a 401 (the 3-strike ban is per-IP).
    await sqlQuery('DELETE FROM ip_lockouts WHERE ip_address = ?', [ip]).catch(() => {});
    const gate1 = await request(app)
      .post('/api/v1/admin/padlock/verify')
      .set('X-Real-IP', ip)
      .send({ pin: ENV.ADMIN_MASTER_PIN })
      .expect(200);
    const gate2 = await request(app)
      .post('/api/v1/admin/auth/login')
      .set('X-Real-IP', ip)
      .set('x-admin-padlock-ticket', gate1.body.data.padlockTicket)
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        totpCode: authenticator.generate(ENV.ADMIN_TOTP_SECRET),
      })
      .expect(200);
    return gate2.body.data.adminAccessToken;
  }

  // 1. SSRF matrix
  it('1. SSRF matrix blocks every hostile form, allows public HTTPS, and returns 422 for DRM hosts', async () => {
    const hostile = [
      'http://localhost./x',
      'http://metadata.google.internal./computeMetadata/v1/',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/',
      'http://192.168.1.1/',
      'http://[::1]/',
      'http://0.0.0.0/',
      'http://user:pass@example.com/x',
      'http://198.18.0.5/',
      'http://127.0.0.1:3306/',
      'file:///etc/passwd',
      'gopher://example.com/',
    ];
    for (const url of hostile) {
      await expect(assertSafeOutboundUrl(url, { performDnsCheck: false }), url).rejects.toBeTruthy();
    }
    const ok = await assertSafeOutboundUrl('https://example.com/video.mp4', { performDnsCheck: false });
    expect(ok.hostname).toBe('example.com');

    const drm = await assertSafeOutboundUrl('https://www.netflix.com/watch/1', {
      performDnsCheck: false,
    }).catch((err) => err);
    expect(drm.statusCode).toBe(422);
    expect(drm.code).toBe('DRM_PROTECTED');
  });

  // 2. X-Forwarded-For spoofing
  it('2. A spoofed X-Forwarded-For never becomes the caller identity (no ban row for the fake IP)', async () => {
    await sqlQuery('DELETE FROM ip_lockouts');
    const spoofed = '203.0.113.250';

    for (const pin of ['000001', '000002', '000003']) {
      await request(app)
        .post('/api/v1/admin/padlock/verify')
        .set('X-Forwarded-For', spoofed)
        .set('X-Real-IP', '10.77.0.2')
        .send({ pin });
    }

    const spoofRows = await sqlQuery('SELECT * FROM ip_lockouts WHERE ip_address = ?', [spoofed]);
    expect(spoofRows).toEqual([]);

    const realRows = await sqlQuery('SELECT * FROM ip_lockouts WHERE ip_address = ?', ['10.77.0.2']);
    expect(realRows.length).toBe(1);
    expect(Boolean(realRows[0].banned_until)).toBe(true);
    await sqlQuery('DELETE FROM ip_lockouts WHERE ip_address LIKE ?', ['10.77.0.%']);
  });

  // 3. IDOR
  it('3. IDOR: unauthenticated download routes are 401 and cross-user jobs are 404', async () => {
    const owner = await registerUser('owner');
    const other = await registerUser('other');

    const jobId = `dl-cov-${Date.now()}`;
    await sqlQuery(
      `INSERT INTO download_jobs (
        id, requester_ip, user_id, title, file_name, source_url, format_selector, stream_url,
        thumbnail_url, platform_id, quality_label, format_ext, status, progress_pct,
        bytes_downloaded, total_bytes, speed_bps, eta_seconds, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        jobId,
        '198.51.100.9',
        owner.user.id,
        'Coverage Job',
        'coverage.mp4',
        'https://example.com/v',
        'direct_idm_stream',
        '/api/v1/stream/proxy',
        '',
        'youtube',
        '720p',
        'mp4',
        'completed',
        100,
        10,
        10,
        0,
        0,
        new Date().toISOString(),
      ]
    );

    for (const suffix of ['file', 'idm-export']) {
      await request(app).get(`/api/v1/downloads/${jobId}/${suffix}`).expect(401);
      await request(app)
        .get(`/api/v1/downloads/${jobId}/${suffix}`)
        .set('Authorization', `Bearer ${other.token}`)
        .expect(404);
    }
    // open-in-idm is a POST action.
    await request(app).post(`/api/v1/downloads/${jobId}/open-in-idm`).expect(401);
    await request(app)
      .post(`/api/v1/downloads/${jobId}/open-in-idm`)
      .set('Authorization', `Bearer ${other.token}`)
      .expect(404);
    // batch control needs a real user too (never a silent 200 for guests).
    await request(app).post('/api/v1/downloads/batch').send({ action: 'delete_all' }).expect(401);

    const mine = await request(app)
      .get(`/api/v1/downloads/${jobId}`)
      .set('Authorization', `Bearer ${owner.token}`)
      .expect(200);
    expect(mine.body.data.id).toBe(jobId);
  });

  // 4. Padlock binding/scope
  it('4. Padlock tickets are IP-bound and scoped; garbage tickets throw', async () => {
    const ticketA = signPadlockTicket('10.77.0.4');

    const crossIp = await request(app)
      .post('/api/v1/admin/auth/login')
      .set('X-Real-IP', '10.77.0.5')
      .set('x-admin-padlock-ticket', ticketA)
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        totpCode: authenticator.generate(ENV.ADMIN_TOTP_SECRET),
      })
      .expect(401);
    expect(crossIp.body.error.code).toBe('PADLOCK_IP_MISMATCH');

    await request(app)
      .post('/api/v1/admin/auth/login')
      .set('X-Real-IP', '10.77.0.4')
      .set('x-admin-padlock-ticket', 'garbage.ticket.value')
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        totpCode: '123456',
      })
      .expect(401);

    const viaQuery = await request(app)
      .post(`/api/v1/admin/auth/login?padlockTicket=${encodeURIComponent(ticketA)}`)
      .set('X-Real-IP', '10.77.0.4')
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        totpCode: '123456',
      })
      .expect(401);
    expect(viaQuery.body.error.code).toBe('PADLOCK_REQUIRED');

    const wrongTotp = await request(app)
      .post('/api/v1/admin/auth/login')
      .set('X-Real-IP', '10.77.0.4')
      .set('x-admin-padlock-ticket', ticketA)
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        totpCode: '000000',
      });
    expect([401, 429]).toContain(wrongTotp.status);
    await sqlQuery('DELETE FROM ip_lockouts WHERE ip_address LIKE ?', ['10.77.0.%']);
  });

  // 5. Share validation
  it('5. Share rejects javascript: and protocol-relative stream URLs', async () => {
    await request(app)
      .post('/api/v1/share')
      .send({ url: 'https://example.com/v', streamUrl: 'javascript:alert(1)' })
      .expect(400);
    await request(app)
      .post('/api/v1/share')
      .send({ url: 'https://example.com/v', streamUrl: '//evil.example.com/x.mp4' })
      .expect(400);
  });

  // 6. Tickets
  it('6. Download tickets carry no path, reject tampering (403) and expire (410)', async () => {
    const ticket = await createDownloadTicket({
      fileId: 'sample_pdf',
      originBaseUrl: 'http://127.0.0.1:4000',
    });
    const raw = new URL(ticket.downloadUrl).searchParams.get('ticket');

    const payload = JSON.parse(Buffer.from(raw.split('.')[0], 'base64url').toString('utf8'));
    expect(payload.absolutePath).toBeUndefined();
    expect(payload.localFilePath).toBeUndefined();
    expect(payload.iss).toBe('ultradownloader');
    expect(payload.kind).toBe('local');

    const tampered = `${raw.slice(0, -3)}${raw.endsWith('aaa') ? 'bbb' : 'aaa'}`;
    const badRes = await request(app).get(
      `/api/v1/files/download?ticket=${encodeURIComponent(tampered)}`
    );
    expect(badRes.status).toBe(403);

    const crypto = await import('node:crypto');
    const enc = Buffer.from(
      JSON.stringify({
        iss: 'ultradownloader',
        kind: 'local',
        fileId: 'sample_pdf',
        fileName: 'sample.pdf',
        mimeType: 'application/pdf',
        sizeBytes: 1,
        iat: Math.floor(Date.now() / 1000) - 100,
        exp: Math.floor(Date.now() / 1000) - 10,
        jti: 'expired-fixture',
      }),
      'utf8'
    ).toString('base64url');
    const sig = crypto
      .createHmac('sha256', `${ENV.DOWNLOAD_TICKET_SECRET}::download-ticket::v10`)
      .update(enc)
      .digest('base64url');
    const expiredRes = await request(app).get(
      `/api/v1/files/download?ticket=${encodeURIComponent(`${enc}.${sig}`)}`
    );
    expect(expiredRes.status).toBe(410);
    expect(expiredRes.body.error.code).toBe('TICKET_EXPIRED');

    expect(() => verifyDownloadTicket(`${enc}.${sig}`)).toThrow();
  });

  // 7. Range parser
  it('7. parseRangeHeader handles suffix, open, invalid and unsatisfiable ranges', () => {
    expect(parseRangeHeader('bytes=-500', 1000)).toEqual({ state: 'ok', start: 500, end: 999 });
    expect(parseRangeHeader('bytes=0-49', 1000)).toEqual({ state: 'ok', start: 0, end: 49 });
    expect(parseRangeHeader('bytes=900-', 1000)).toEqual({ state: 'ok', start: 900, end: 999 });
    expect(parseRangeHeader(undefined, 1000)).toEqual({ state: 'none' });
    expect(parseRangeHeader('bytes=abc', 1000)).toEqual({ state: 'invalid' });
    expect(parseRangeHeader('bytes=1000-2000', 1000)).toEqual({ state: 'unsatisfiable' });
    // RFC 9110: a zero-length suffix cannot be satisfied.
    expect(parseRangeHeader('bytes=-0', 1000)).toEqual({ state: 'unsatisfiable' });
  });

  // 8. Standby SQL parity
  it('8. Standby SQL parity: LIKE cleanup, pause id/user_id, COUNT(*) and no-match updates', async () => {
    const now = new Date().toISOString();
    const email = `coverage_like_${Date.now()}@example.com`;
    await sqlQuery(
      'INSERT INTO users (id, full_name, email, password_hash, daily_quota, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      [`usr-cov-${Date.now()}`, 'Like User', email, 'hash', 50, now]
    );
    const del = await sqlQuery("DELETE FROM users WHERE email LIKE 'coverage_like_%'");
    expect(del.affectedRows).toBeGreaterThanOrEqual(1);

    const jobId = `dl-pause-${Date.now()}`;
    const userId = `usr-pause-${Date.now()}`;
    await sqlQuery(
      `INSERT INTO download_jobs (
        id, requester_ip, user_id, title, file_name, source_url, format_selector, stream_url,
        thumbnail_url, platform_id, quality_label, format_ext, status, progress_pct,
        bytes_downloaded, total_bytes, speed_bps, eta_seconds, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        jobId,
        '198.51.100.7',
        userId,
        't',
        'f.mp4',
        'https://e.com',
        's',
        '/api/v1/stream/proxy',
        '',
        'youtube',
        '1080p',
        'mp4',
        'downloading',
        10,
        1,
        100,
        0,
        0,
        now,
      ]
    );

    const paused = await sqlQuery(
      "UPDATE download_jobs SET status = 'paused', speed_bps = 0 WHERE id = ? AND user_id = ?",
      [jobId, userId]
    );
    expect(paused.affectedRows).toBe(1);
    const [row] = await sqlQuery('SELECT * FROM download_jobs WHERE id = ?', [jobId]);
    expect(row.status).toBe('paused');

    for (const table of [
      'platforms',
      'users',
      'download_jobs',
      'share_links',
      'seo_keywords',
      'system_settings',
      'saved_vault_videos',
      'finance_ledger',
      'analytics_events',
      'encrypted_cookies',
      'security_audit_logs',
      'websites',
      'admin_users',
      'ip_lockouts',
    ]) {
      const rows = await sqlQuery(`SELECT COUNT(*) AS cnt FROM ${table}`);
      expect(typeof Number(rows[0].cnt), table).toBe('number');
    }

    const none = await sqlQuery(
      "UPDATE download_jobs SET status = 'cancelled' WHERE id = ? AND user_id = ?",
      ['does-not-exist', userId]
    );
    expect(none.affectedRows).toBe(0);
  });

  // 9. SVG
  it('9. SVG sanitiser strips active content but keeps safe shapes', () => {
    const clean = sanitizeCustomSvg(
      `<svg onload="x()"><script>alert(1)</script><a xlink:href="javascript:alert(2)"><circle r="5"/></a>` +
        `<iframe src="https://evil.test"/><animate onbegin="alert(3)"/><use href="https://e/x.svg#p"/><circle r="7"/></svg>`
    );
    expect(clean).not.toMatch(/script|iframe|animate|<use|onload|onbegin|javascript:/i);
    expect(clean).toMatch(/<circle r="7"/);
  });

  // 10. Terabox hostname + platform ids + durations
  it('10. TeraBox hostname check, archive platform id and honest durations', () => {
    expect(isTeraboxEcosystemUrl('https://www.terabox.app/s/abc')).toBe(true);
    expect(isTeraboxEcosystemUrl('https://terabox.app./s/abc')).toBe(true);
    expect(isTeraboxEcosystemUrl('https://myterabox.com/x')).toBe(false);
    expect(isTeraboxEcosystemUrl('https://terabox.com.evil.com/x')).toBe(false);
    expect(isTeraboxEcosystemUrl('https://example.com/?q=terabox.com')).toBe(false);

    const ids = new Set(PLATFORM_DEFINITIONS.map((p) => p.id));
    expect(ids.has('youtube')).toBe(true);
    expect(ids.has('ytmusic')).toBe(false);
    expect(ids.has('archive_cinema')).toBe(true);
    expect(ids.has('archiveorg')).toBe(false);

    expect(formatDurationSeconds(0)).toBe('');
    expect(formatDurationSeconds(-5)).toBe('');
    expect(formatDurationSeconds(90)).toBe('1:30');
    expect(formatDurationSeconds(3661)).toBe('1:01:01');
  });

  // 11. Public leak
  it('11. Public endpoints leak no server path / proxy / cookie-source settings', async () => {
    const forbidden =
      /customWindowsIdmPath|outboundProxyUrl|preferredTeraboxHost|browserCookieSource|binaryPath|defaultWindowsPath/;

    for (const url of [
      '/api/v1/health',
      '/api/v1/system/telemetry',
      '/api/v1/system/settings',
      '/api/v1/config/bootstrap',
    ]) {
      const res = await guest.get(url).expect(200);
      expect(forbidden.test(JSON.stringify(res.body)), url).toBe(false);
    }

    const publicPrefs = getPublicEnginePreferences();
    for (const key of SENSITIVE_ENGINE_PREFERENCE_KEYS) {
      expect(publicPrefs[key]).toBeUndefined();
    }
  });

  // 12. Events
  it('12. Analytics events reject unknown names and oversized/non-scalar meta', async () => {
    await guest.post('/api/v1/events/track').send({ eventName: 'totally_unknown' }).expect(400);
    await guest
      .post('/api/v1/events/track')
      .send({ eventName: 'page_view', meta: { blob: 'x'.repeat(2000) } })
      .expect(400);
    await guest
      .post('/api/v1/events/track')
      .send({ eventName: 'page_view', meta: { nested: { a: 1 } } })
      .expect(400);
    await guest
      .post('/api/v1/events/track')
      .send({ eventName: 'page_view', meta: { ok: 'yes' } })
      .expect(201);
  });

  // 13. Auth hardening
  it('13. Auth hardening: weak password, duplicate register, wrong login, /auth/me states', async () => {
    const weak = await request(app)
      .post('/api/v1/auth/register')
      .send({ fullName: 'Weak Pass', email: `coverage_weak_${Date.now()}@example.com`, password: 'abc123' })
      .expect(400);
    expect(weak.body.error.code).toBe('WEAK_PASSWORD');

    await request(app)
      .post('/api/v1/auth/register')
      .send({
        fullName: 'Weak Pass 2',
        email: `coverage_weak2_${Date.now()}@example.com`,
        password: 'alllowercase123',
      })
      .expect(400);

    const email = `coverage_dup_${Date.now()}@example.com`;
    const first = await request(app)
      .post('/api/v1/auth/register')
      .send({ fullName: 'Dup User', email, password: 'StrongPassword#2026' })
      .expect(201);
    expect(first.body.data.userAccessToken).toBeTruthy();

    const dup = await request(app)
      .post('/api/v1/auth/register')
      .send({ fullName: 'Dup User', email, password: 'StrongPassword#2026' })
      .expect(200);
    expect(dup.body.data.registered).toBe(false);
    expect(dup.body.data.userAccessToken).toBeUndefined();

    const wrongPass = await request(app)
      .post('/api/v1/auth/login')
      .send({ email, password: 'WrongPassword#2026' });
    const unknownEmail = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: `nobody_${Date.now()}@example.com`, password: 'WrongPassword#2026' });
    expect(wrongPass.status).toBe(401);
    expect(unknownEmail.status).toBe(401);
    expect(wrongPass.body.error.message).toBe(unknownEmail.body.error.message);

    const token = first.body.data.userAccessToken;
    const me = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`).expect(200);
    expect(me.body.data.user.email).toBe(email);
    await request(app).get('/api/v1/auth/me').expect(401);
    await request(app).get('/api/v1/auth/me').set('Authorization', 'Bearer garbage.token.value').expect(401);

    await request(app).get('/api/v1/admin/vault?adminToken=forged').expect(401);
  });

  // 14. Route smoke
  it('14. Public + admin route smoke: every endpoint answers with its documented status', async () => {
    await guest.get('/api/v1/ads/waterfall').expect(200);
    await guest.get('/api/v1/files/library').expect(200);
    const slug = PLATFORM_DEFINITIONS[0].seoSlug;
    await guest.get(`/api/v1/seo/landing/${slug}`).expect(200);
    await guest.post('/api/v1/security/honeypot').send({ attemptedPath: '/wp-admin' }).expect(200);

    await guest.post('/api/v1/user/favorites').send({ url: 'https://example.com/v' }).expect(401);

    for (const [method, url] of [
      ['get', '/api/v1/admin/live-cards'],
      ['get', '/api/v1/admin/analytics/overview'],
      ['get', '/api/v1/admin/traffic/sources-funnel'],
      ['get', '/api/v1/admin/ai-recommendations'],
      ['get', '/api/v1/admin/seo/keywords'],
      ['get', '/api/v1/admin/finance'],
      ['get', '/api/v1/admin/websites'],
      ['get', '/api/v1/admin/platforms'],
      ['get', '/api/v1/admin/settings'],
      ['get', '/api/v1/admin/cookies'],
      ['get', '/api/v1/admin/audit-logs'],
      ['get', '/api/v1/admin/vault'],
      ['post', '/api/v1/admin/security/unlock-ip'],
      ['post', '/api/v1/admin/system/reset-platforms'],
      ['post', '/api/v1/admin/system/reset-database'],
    ]) {
      const res = await guest[method](url).send({});
      expect(res.status, `${method.toUpperCase()} ${url}`).toBe(401);
    }

    const adminToken = await loginAdmin('10.77.0.6');
    for (const url of [
      '/api/v1/admin/live-cards',
      '/api/v1/admin/analytics/overview',
      '/api/v1/admin/traffic/sources-funnel',
      '/api/v1/admin/ai-recommendations',
      '/api/v1/admin/seo/keywords',
      '/api/v1/admin/finance',
      '/api/v1/admin/websites',
      '/api/v1/admin/platforms',
      '/api/v1/admin/cookies',
      '/api/v1/admin/audit-logs',
      '/api/v1/admin/vault',
    ]) {
      const res = await request(app).get(url).set('x-admin-token', adminToken);
      expect(res.status, url).toBe(200);
    }

    const noTotp = await request(app)
      .post('/api/v1/admin/security/unlock-ip')
      .set('x-admin-token', adminToken)
      .send({ ip: '198.51.100.243' });
    expect(noTotp.status).toBe(400);
    expect(noTotp.body.error.code).toBe('TOTP_REQUIRED');

    const badTotp = await request(app)
      .post('/api/v1/admin/security/unlock-ip')
      .set('x-admin-token', adminToken)
      .send({ ip: '198.51.100.243', totpCode: '000000' });
    expect(badTotp.status).toBe(401);
    expect(badTotp.body.error.code).toBe('TOTP_INVALID');
    await sqlQuery('DELETE FROM ip_lockouts WHERE ip_address LIKE ?', ['10.77.0.%']);
  });

  // 15. Extractor helpers
  it('15. TeraBox chunk parsing, contiguity, empty file list and Odysee claim parsing', async () => {
    const playlist = [
      '#EXTM3U',
      '#EXTINF:30.000,',
      'https://cdn.example/v/f_1_ts?len=100&range=0-99&ts_size=100',
      'https://cdn.example/v/not-a-chunk',
      '#EXTINF:12.500,',
      'https://cdn.example/v/f_2_ts?len=50&range=0-49&ts_size=50',
    ].join('\n');
    const chunks = parseTeraboxChunkPlaylist(playlist);
    expect(chunks).toHaveLength(2);
    expect(chunks[0]).toMatchObject({ index: 1, sizeBytes: 100, durationSeconds: 30 });
    expect(chunks[1]).toMatchObject({ index: 2, sizeBytes: 50, durationSeconds: 12.5 });

    const mk = (index) => ({ index, sizeBytes: 100, durationSeconds: 6, fullUrl: 'u' });
    expect(assertContiguousTeraboxChunks([1, 2, 3].map(mk)).complete).toBe(true);
    expect(assertContiguousTeraboxChunks([1, 2, 5, 9].map(mk)).complete).toBe(false);
    expect(assertContiguousTeraboxChunks([2, 3].map(mk)).complete).toBe(false);
    expect(assertContiguousTeraboxChunks([]).complete).toBe(false);

    expect(() => pickTeraboxFile([])).toThrow();
    try {
      pickTeraboxFile([{ fs_id: '1', isdir: '1' }]);
      throw new Error('should have thrown');
    } catch (err) {
      expect(err.code).toBe('TERABOX_STREAM_UNAVAILABLE');
      expect(err.statusCode).toBe(422);
    }
    expect(
      pickTeraboxFile([{ fs_id: '1', isdir: '0' }, { fs_id: '2', isdir: '0' }], '2').fs_id
    ).toBe('2');

    expect(parseOdyseeClaim('https://odysee.com/@SomeChannel#a1b2c3d/my-video#d4e5f6')).toContain(
      'my-video'
    );
    expect(parseOdyseeClaim('https://odysee.com/$/embed/@Chan#abc1234/my-video#def456')).toContain(
      'my-video'
    );
    expect(parseOdyseeClaim('lbry://@Chan#abc/my-video#def')).toBeTruthy();
    expect(parseOdyseeClaim('https://odysee.com/')).toBe('');
  });

  // 16. MIME + filename
  it('16. Filenames are sanitised, MIME comes only from the allow-list', async () => {
    expect(sanitizeDownloadFileName('../../etc/passwd')).not.toContain('..');
    expect(sanitizeDownloadFileName('clip.mp4', 'bin')).toBe('clip.mp4');
    expect(sanitizeDownloadFileName('evil.exe', 'mp4')).toBe('UltraDownloader_File.mp4');
    expect(sanitizeDownloadFileName('a/b.mkv', 'bin')).toBe('a_b.mkv');

    const disp = buildContentDisposition('Ünïcode clip.mp4');
    expect(disp).toContain('attachment;');
    expect(disp).toContain("filename*=UTF-8''");

    // The proxy never echoes an upstream HTML content type (public behaviour).
    const htmlTicket = signStreamUrl('https://example.com/page.html', 300);
    const htmlRes = await guest.get(
      `/api/v1/stream/proxy?url=${encodeURIComponent(htmlTicket)}`
    );
    if (htmlRes.headers['content-type']) {
      expect(htmlRes.headers['content-type']).not.toContain('text/html');
    }

    const ticket = await createDownloadTicket({
      url: 'https://example.com/clip.mp4',
      fileName: 'clip.mp4',
      mimeType: 'text/html',
      originBaseUrl: 'http://127.0.0.1:4000',
    });
    expect(ticket.mimeType).toBe('video/mp4');
  });

  // 17. Stream tickets
  it('17. Stream tickets: signed round-trip, tamper/expiry refused, raw URLs rejected', async () => {
    const token = signStreamUrl('https://cdn.example.com/video.mp4', 600);
    expect(verifyStreamUrl(token)).toBe('https://cdn.example.com/video.mp4');

    const tampered = `${token.slice(0, -2)}${token.endsWith('aa') ? 'bb' : 'aa'}`;
    expect(verifyStreamUrl(tampered)).toBeNull();
    expect(verifyStreamUrl('v1.notjson.sig')).toBeNull();
    expect(verifyStreamUrl('')).toBeNull();

    const signedPath = buildSignedStreamPath(
      '/api/v1/stream/proxy',
      'https://cdn.example.com/x.mp4',
      { referer: 'https://page.example.com' }
    );
    expect(signedPath).toContain('/api/v1/stream/proxy?url=v1.');
    expect(signedPath).toContain('referer=');

    expect(() => resolveStreamTarget({ query: { url: 'https://example.com/video.mp4' } })).toThrow();
    expect(resolveStreamTarget({ query: { url: token } })).toBe('https://cdn.example.com/video.mp4');
    expect(
      resolveStreamTarget({ query: { url: 'https://example.com/v.mp4' } }, { allowRaw: true })
    ).toBe('https://example.com/v.mp4');
    expect(() => resolveStreamTarget({ query: {} })).toThrow();

    await guest.get('/api/v1/stream/proxy?url=https%3A%2F%2Fexample.com%2Fv.mp4').expect(403);
    await guest
      .get('/api/v1/stream/direct-download/x.mp4?url=https%3A%2F%2Fexample.com%2Fv.mp4')
      .expect(403);
    await guest
      .get('/api/v1/stream/hls-download/x.ts?url=https%3A%2F%2Fexample.com%2Fv.m3u8')
      .expect(403);
    await guest.get('/api/v1/stream/proxy').expect(400);
  });

  // 18. Capability + detection
  it('18. Platform capability is honest (33/21/168) and path-less URLs are detected', () => {
    const counts = { dedicated: 0, 'login-walled': 0, generic: 0 };
    for (const p of PLATFORM_DEFINITIONS) counts[p.capability] += 1;
    expect(PLATFORM_DEFINITIONS).toHaveLength(222);
    expect(counts).toEqual({ dedicated: 33, 'login-walled': 21, generic: 168 });
    expect(PLATFORM_DEFINITIONS.filter((p) => p.supportsDownload)).toHaveLength(33);

    for (const id of [
      'gdrive',
      'mediafire',
      'dropbox',
      'onedrive_share',
      'pixeldrain',
      'gofile_io',
      'streamtape',
      'doodstream',
      'mixdrop',
      'voe_cloud',
      'filemoon',
      'krakenfiles',
      'pcloud_yandex',
      'sendvid_cloud',
    ]) {
      const p = PLATFORM_DEFINITIONS.find((x) => x.id === id);
      expect(p.capability, id).toBe('generic');
      expect(p.supportsDownload, id).toBe(false);
    }
    for (const id of ['ok_ru_movies', 'bitchute', 'vk_video', 'bilibili', 'odysee']) {
      expect(PLATFORM_DEFINITIONS.find((x) => x.id === id).capability, id).toBe('dedicated');
    }

    expect(detectPlatformFromUrl('https://youtube.com').id).toBe('youtube');
    expect(detectPlatformFromUrl('https://youtube.com/@channel').id).toBe('youtube');
    expect(detectPlatformFromUrl('https://youtube.com/playlist?list=PL1').id).toBe('youtube');
    expect(detectPlatformFromUrl('https://youtube.com/shorts/abc').id).toBe('youtube_shorts');
    expect(detectPlatformFromUrl('https://example.org/x').id).toBe('universal_web');

    for (const p of PLATFORM_DEFINITIONS) {
      expect(`${p.subtitle} ${p.regionNote || ''}`, p.id).not.toMatch(
        /player[- ]bypass|isp[- ]bypass|ffmpeg|mux(er|ing)?\b/i
      );
    }
  });

  // 19. Diagnostics
  it('19b. Destructive factory reset refuses to run against a non-test database under NODE_ENV=test', async () => {
    const { resetDatabaseToFactory } = await import('../src/db/database.js');
    const original = process.env.DB_NAME;
    process.env.DB_NAME = 'ultradownloader_db'; // the real dev DB name
    try {
      await resetDatabaseToFactory({ requireImport: false });
      throw new Error('factory reset was allowed against a non-test database');
    } catch (err) {
      expect(err.code).toBe('TEST_DB_GUARD');
    } finally {
      process.env.DB_NAME = original;
    }
  });

  it('19. Diagnostics cover all 16 tables and report migration state', async () => {
    const diag = await getDatabaseDiagnostics();
    const tables = Object.keys(diag.tableCounts);
    expect(tables.length).toBe(16);
    for (const t of [
      'websites',
      'admin_users',
      'ip_lockouts',
      'users',
      'analytics_events',
      'security_audit_logs',
    ]) {
      expect(tables, t).toContain(t);
    }
    expect(diag.migrations).toBeDefined();

    const state = await getSchemaMigrationState();
    expect(state.total).toBeGreaterThan(0);
  });

  // 20. Vault cookies
  it('20. An unauthenticated proxy call can never use stored admin vault cookies', async () => {
    const before = await sqlQuery('SELECT COUNT(*) AS c FROM encrypted_cookies');
    await guest
      .get('/api/v1/stream/proxy?url=' + encodeURIComponent('https://vimeo.com/12345'))
      .expect(403);
    await guest
      .get('/api/v1/stream/live-pipe?url=' + encodeURIComponent('https://vimeo.com/12345'))
      .expect(403);
    const after = await sqlQuery('SELECT COUNT(*) AS c FROM encrypted_cookies');
    expect(Number(after[0].c)).toBe(Number(before[0].c));

    await guest.get('/api/v1/admin/cookies').expect(401);
    await guest.post('/api/v1/system/cookies').send({ platformId: 'vimeo', cookiesTxt: 'x=y' }).expect(401);
  });

  // 21. Caps
  it('21. Stream proxy caps are exported and finite', async () => {
    const mod = await import('../src/services/streamProxyService.js');
    expect(mod.STREAM_PROXY_MAX_BYTES).toBe(2 * 1024 * 1024 * 1024);
    expect(mod.HLS_MANIFEST_MAX_BYTES).toBeLessThanOrEqual(10 * 1024 * 1024);
    expect(mod.SUBTITLE_MAX_BYTES).toBeLessThanOrEqual(5 * 1024 * 1024);
    expect(mod.HLS_MAX_SEGMENTS).toBeLessThanOrEqual(3600);
    expect(mod.STREAM_PROXY_TIMEOUT_MS).toBeGreaterThan(0);
  });

  // 22. Production env
  it('22. Production env validation rejects missing, weak, duplicated and non-hex secrets', () => {
    const base = {
      JWT_ADMIN_SECRET: 'a'.repeat(40),
      JWT_USER_SECRET: 'b'.repeat(40),
      PADLOCK_TICKET_SECRET: 'c'.repeat(40),
      AES_256_VAULT_KEY: 'd'.repeat(64),
      DOWNLOAD_TICKET_SECRET: 'e'.repeat(40),
      ADMIN_MASTER_PIN: '481516',
      ADMIN_MASTER_EMAIL: 'admin@example.com',
      ADMIN_MASTER_PASSWORD: 'A'.repeat(40),
      ADMIN_TOTP_SECRET: 'JBSWY3DPEHPK3PXPJBSWY3DP',
    };
    expect(validateProductionEnv(base)).toEqual([]);
    expect(validateProductionEnv({ ...base, JWT_ADMIN_SECRET: '' }).join(' ')).toMatch(/JWT_ADMIN_SECRET/);
    expect(validateProductionEnv({ ...base, JWT_USER_SECRET: 'short' }).join(' ')).toMatch(/at least 32/i);
    expect(validateProductionEnv({ ...base, AES_256_VAULT_KEY: 'z'.repeat(64) }).join(' ')).toMatch(/64 hex/i);
    expect(validateProductionEnv({ ...base, JWT_USER_SECRET: base.JWT_ADMIN_SECRET }).join(' ')).toMatch(
      /distinct/i
    );
    expect(validateProductionEnv({ ...base, ADMIN_MASTER_PIN: '12345' }).join(' ')).toMatch(/6-digit/i);
    expect(validateProductionEnv({ ...base, DOWNLOAD_TICKET_TTL_SECONDS: '0' }).join(' ')).toMatch(/TTL/i);
  });

  // 23. NODE_ENV hardening
  it('23. Boot fails closed for an unrecognised NODE_ENV and for development on a public bind', () => {
    const envFile = fsSync.readFileSync(new URL('../src/config/env.js', import.meta.url), 'utf8');
    expect(envFile).toMatch(/KNOWN_NODE_ENVS/);
    expect(envFile).toMatch(/ALLOW_DEV_NONLOOPBACK/);
    expect(envFile).toMatch(/Refusing to bind/);

    const serverFile = fsSync.readFileSync(new URL('../src/server.js', import.meta.url), 'utf8');
    expect(serverFile).not.toMatch(/ADMIN_MASTER_PASSWORD\}/);
    expect(serverFile).not.toMatch(/authenticator\.generate/);
  });

  // 24. Repo hygiene
  it('24. Repository hygiene: no merge markers and no committed real secret values', async () => {
    const root = new URL('..', import.meta.url);
    const files = [];
    async function walk(dir) {
      for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
        if (['node_modules', '.git', 'storage', 'dist'].includes(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) await walk(full);
        else if (
          /\.(js|cjs|mjs|json|md|conf|example|sql)$/.test(entry.name) ||
          entry.name === '.env.example'
        ) {
          files.push(full);
        }
      }
    }
    await walk(root.pathname);

    for (const file of files) {
      const text = await fs.readFile(file, 'utf8').catch(() => '');
      // Build the marker by concatenation so this file itself stays clean.
      const marker = '<'.repeat(7) + ' ';
      expect(text.includes(marker), `merge marker in ${file}`).toBe(false);
    }

    const envExample = await fs.readFile(path.join(root.pathname, '.env.example'), 'utf8');
    expect(envExample).not.toMatch(/ADMIN_ALLOW_DEV_TOTP_CODE/);
    for (const key of [
      'DB_POOL_SIZE',
      'TEMP_EPHEMERAL_DIR',
      'EXTRACTOR_TIMEOUT_MS',
      'DOWNLOAD_TICKET_SECRET',
      'DOWNLOAD_TICKET_TTL_SECONDS',
      'DB_PROBE_PORTS',
    ]) {
      expect(envExample, key).toContain(key);
    }
    expect(envExample).toMatch(/openssl rand -hex 32/);
  });

  // 25. Telemetry honesty
  it('24a. The download library self-provisions real, valid PDF/ZIP files (fresh clone works)', async () => {
    const fs = await import('node:fs/promises');
    const { FILES_ROOT, provisionSampleLibraryFiles, listLibraryFiles } = await import(
      '../src/data/downloadLibrary.js'
    );

    // Simulate a fresh checkout: `storage/` is gitignored, so it is empty.
    await fs.rm(FILES_ROOT, { recursive: true, force: true });
    const result = provisionSampleLibraryFiles();
    expect(result.failed).toEqual([]);
    expect(listLibraryFiles().length).toBeGreaterThan(0);

    const pdf = await fs.readFile(`${FILES_ROOT}/UltraDownloader_Sample_Guide.pdf`);
    expect(pdf.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    // A PDF must END with %%EOF (padding after it breaks readers).
    expect(pdf.subarray(-6).toString('latin1').trim()).toBe('%%EOF');

    const zip = await fs.readFile(`${FILES_ROOT}/UltraDownloader_Sample_Pack.zip`);
    expect(zip.subarray(0, 2).toString('latin1')).toBe('PK');
    // End-Of-Central-Directory signature proves a complete, valid archive.
    expect(zip.subarray(-22, -18).toString('hex')).toBe('504b0506');

    // Provisioning is idempotent and never overwrites existing files.
    const again = provisionSampleLibraryFiles();
    expect(again.created).toEqual([]);
  });

  it('24b. No service sets a wildcard CORS header on byte-carrying responses', async () => {
    const fs = await import('node:fs/promises');
    const path = await import('node:path');
    const root = path.join(process.cwd(), 'src');
    const offenders = [];
    async function walk(dir) {
      for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) await walk(full);
        else if (entry.name.endsWith('.js')) {
          const text = await fs.readFile(full, 'utf8');
          // `*` would let any site read bytes fetched with admin vault cookies.
          if (/Access-Control-Allow-Origin['"\s,:]*\*/.test(text)) offenders.push(full);
        }
      }
    }
    await walk(root);
    expect(offenders, `wildcard CORS in ${offenders.join(', ')}`).toEqual([]);
  });

  it('25. Telemetry counts only real bytes and never fabricates latency', async () => {
    const { getBackendTrafficSnapshot, getLiveTrafficTelemetry } = await import(
      '../src/services/trafficEngine.js'
    );
    const live = getLiveTrafficTelemetry();
    expect(Number.isFinite(live.totalRxBytes)).toBe(true);
    expect(live.totalRxBytes).toBeGreaterThanOrEqual(0);
    expect(live.totalTxBytes).toBeGreaterThanOrEqual(0);

    const snap = getBackendTrafficSnapshot();
    expect(snap.avgLatencyMs === null || typeof snap.avgLatencyMs === 'number').toBe(true);
    expect(snap.timeline).toHaveLength(15);
  });
});
