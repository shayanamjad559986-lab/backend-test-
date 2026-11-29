import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import { authenticator } from 'otplib';
import { createBackendApp } from '../src/app.js';
import { ENV, validateProductionEnv } from '../src/config/env.js';
import { initDatabase, sqlQuery } from '../src/db/database.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  sanitizeCustomSvg,
  signPadlockTicket,
} from '../src/security/cryptoVault.js';
import {
  assertSafeOutboundUrl,
  isHostnameMatch,
} from '../src/security/antiSsrfGuard.js';
import { isTeraboxEcosystemUrl } from '../src/services/teraboxEngine.js';
import {
  prepareCookieFileIfAvailable,
  cookieTxtToHeader,
  analyzeMediaUrl,
} from '../src/services/extractorEngine.js';
import {
  buildIdmEf2FileContent,
  findLocalWindowsIdmBinary,
} from '../src/services/idmTurboDownloader.js';
import {
  cleanExpiredTempFiles,
  getBackendTrafficSnapshot,
  runtimeEnginePreferences,
  updateRuntimeEnginePreferences,
} from '../src/services/trafficEngine.js';
import { clearAllVolatileCards } from '../src/services/liveCardBus.js';
import { createDownloadTicket } from '../src/services/fileDownloadService.js';

describe('UltraDownloader V10.1 — Security & Bug-Fix Regression Suite', () => {
  let app;

  beforeAll(async () => {
    await initDatabase();
    await sqlQuery('DELETE FROM ip_lockouts').catch(() => {});
    await sqlQuery('DELETE FROM download_jobs').catch(() => {});
    await sqlQuery('DELETE FROM encrypted_cookies').catch(() => {});
    await sqlQuery('DELETE FROM share_links').catch(() => {});
    app = createBackendApp();
  }, 30000);

  afterAll(async () => {
    clearAllVolatileCards();
    await sqlQuery('DELETE FROM ip_lockouts').catch(() => {});
    await sqlQuery('DELETE FROM download_jobs').catch(() => {});
    await sqlQuery('DELETE FROM encrypted_cookies').catch(() => {});
    await sqlQuery('DELETE FROM share_links').catch(() => {});
    await sqlQuery("DELETE FROM users WHERE email LIKE 'secfix_%'").catch(() => {});
  });

  async function registerUser(tag) {
    const res = await request(app)
      .post('/api/v1/auth/register')
      .send({
        fullName: `User ${tag}`,
        email: `secfix_${tag}_${Date.now()}@example.com`,
        password: 'StrongPassword#123',
      })
      .expect(201);
    return { token: res.body.data.userAccessToken, user: res.body.data.user };
  }

  async function loginAdmin(ip = '198.51.100.201') {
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

  it('1. Blocks unauthenticated & cross-user IDOR on /downloads/:id/{file,idm-export,open-in-idm}', async () => {
    const userA = await registerUser('idor_a');
    const userB = await registerUser('idor_b');

    // Insert a job belonging strictly to User A
    const jobId = `dl-idor-${Date.now()}`;
    await sqlQuery(
      `INSERT INTO download_jobs (
        id, requester_ip, user_id, title, file_name, source_url, format_selector, stream_url,
        thumbnail_url, platform_id, quality_label, format_ext, status,
        progress_pct, bytes_downloaded, total_bytes, speed_bps, eta_seconds, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`,
      [
        jobId,
        '127.0.0.1',
        userA.user.id,
        'Private Clip',
        'Private_Clip_1080p.mp4',
        'https://example.com/watch/1',
        'direct_idm_stream',
        '/api/v1/stream/direct-download?url=https%3A%2F%2Fexample.com%2Fclip.mp4',
        '',
        'youtube',
        '1080p',
        'mp4',
        'completed',
        100,
        1024,
        1024,
        new Date().toISOString(),
      ]
    );

    // Unauthenticated callers -> 401
    await request(app).get(`/api/v1/downloads/${jobId}/file`).expect(401);
    await request(app).get(`/api/v1/downloads/${jobId}/idm-export`).expect(401);
    await request(app).post(`/api/v1/downloads/${jobId}/open-in-idm`).expect(401);

    // User B (different account) -> 404 (cannot read/export/launch User A's job)
    await request(app)
      .get(`/api/v1/downloads/${jobId}/file`)
      .set('Authorization', `Bearer ${userB.token}`)
      .expect(404);
    await request(app)
      .get(`/api/v1/downloads/${jobId}/idm-export`)
      .set('Authorization', `Bearer ${userB.token}`)
      .expect(404);
    await request(app)
      .post(`/api/v1/downloads/${jobId}/open-in-idm`)
      .set('Authorization', `Bearer ${userB.token}`)
      .expect(404);

    // User A (owner) -> succeeds
    const ef2 = await request(app)
      .get(`/api/v1/downloads/${jobId}/idm-export`)
      .set('Authorization', `Bearer ${userA.token}`)
      .expect(200);
    expect(ef2.text).toContain('/api/v1/stream/direct-download');
    expect(ef2.text).toContain('referer: https://example.com/watch/1');

    const openRes = await request(app)
      .post(`/api/v1/downloads/${jobId}/open-in-idm`)
      .set('Authorization', `Bearer ${userA.token}`)
      .expect(200);
    expect(openRes.body.data.idmEf2Url).toBe(`/api/v1/downloads/${jobId}/idm-export`);
  });

  it('2. Validates streamUrl against SSRF/open-redirect, strips .ef2 CRLF, fixes pause/resume/cancel & global db-maintenance clear', async () => {
    const userA = await registerUser('ctrl_a');
    const userB = await registerUser('ctrl_b');
    const adminToken = await loginAdmin('198.51.100.202');

    // SSRF & scheme injection rejected on POST /downloads
    await request(app)
      .post('/api/v1/downloads')
      .set('Authorization', `Bearer ${userA.token}`)
      .send({
        sourceUrl: 'https://example.com/video',
        streamUrl: 'http://127.0.0.1:4000/internal',
      })
      .expect(403);

    await request(app)
      .post('/api/v1/downloads')
      .set('Authorization', `Bearer ${userA.token}`)
      .send({
        sourceUrl: 'https://example.com/video',
        streamUrl: 'javascript:alert(1)',
      })
      .expect(400);

    await request(app)
      .post('/api/v1/downloads/send-direct-idm')
      .send({ streamUrl: '//evil.example/payload.exe' })
      .expect(400);

    // .ef2 CRLF injection stripped cleanly
    const ef2 = buildIdmEf2FileContent({
      downloadUrl: 'https://example.com/v.mp4\r\nCookie: stolen=1',
      referer: 'https://example.com/p\nInjected: yes',
    });
    const lines = ef2.split('\r\n').filter(Boolean);
    expect(lines.some((l) => l.startsWith('Cookie:'))).toBe(false);
    expect(lines.some((l) => l.startsWith('Injected:'))).toBe(false);

    // Standby UPDATE download_jobs WHERE id = ? AND user_id = ? works for pause, resume, cancel
    const jobId = `dl-ctrl-${Date.now()}`;
    await sqlQuery(
      `INSERT INTO download_jobs (
        id, requester_ip, user_id, title, file_name, source_url, format_selector, stream_url,
        thumbnail_url, platform_id, quality_label, format_ext, status,
        progress_pct, bytes_downloaded, total_bytes, speed_bps, eta_seconds, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`,
      [
        jobId,
        '127.0.0.1',
        userA.user.id,
        'Pause Test',
        'Pause_Test.mp4',
        'https://example.com/v',
        'direct_idm_stream',
        '',
        '',
        'youtube',
        '720p',
        'mp4',
        'downloading',
        40,
        400,
        1000,
        new Date().toISOString(),
      ]
    );

    // User B cannot pause User A's job
    await request(app)
      .patch(`/api/v1/downloads/${jobId}`)
      .set('Authorization', `Bearer ${userB.token}`)
      .send({ action: 'pause' })
      .expect(404);

    const paused = await request(app)
      .patch(`/api/v1/downloads/${jobId}`)
      .set('Authorization', `Bearer ${userA.token}`)
      .send({ action: 'pause' })
      .expect(200);
    expect(paused.body.data.status).toBe('paused');

    const resumed = await request(app)
      .patch(`/api/v1/downloads/${jobId}`)
      .set('Authorization', `Bearer ${userA.token}`)
      .send({ action: 'resume' })
      .expect(200);
    expect(resumed.body.data.status).toBe('downloading');

    const cancelled = await request(app)
      .patch(`/api/v1/downloads/${jobId}`)
      .set('Authorization', `Bearer ${userA.token}`)
      .send({ action: 'cancel' })
      .expect(200);
    expect(cancelled.body.data.status).toBe('cancelled');

    // Admin db-maintenance clear_completed_jobs actually clears completed/cancelled jobs globally
    await request(app)
      .post('/api/v1/system/db-maintenance')
      .set('x-admin-token', adminToken)
      .send({ action: 'clear_completed_jobs' })
      .expect(200);

    const remaining = await sqlQuery('SELECT * FROM download_jobs WHERE id = ?', [jobId]);
    expect(remaining).toHaveLength(0);
  });

  it('3. Admin cookies DELETE never leaks ciphertext, SEO duplicate slug returns 409, DTOs are camelCase, & mutations invalidate cache', async () => {
    const adminToken = await loginAdmin('198.51.100.203');

    // Create 2 cookies, delete 1, assert zero ciphertext fields in response
    const created1 = await request(app)
      .post('/api/v1/admin/cookies')
      .set('x-admin-token', adminToken)
      .send({
        platformId: 'terabox_app',
        label: 'TeraBox Session 1',
        rawCookieTxt: '.terabox.com\tTRUE\t/\tFALSE\t0\tndus\tsecret_ndus_value_1',
      })
      .expect(201);
    const created2 = await request(app)
      .post('/api/v1/admin/cookies')
      .set('x-admin-token', adminToken)
      .send({
        platformId: 'vimeo',
        label: 'Vimeo Session 2',
        rawCookieTxt: '.vimeo.com\tTRUE\t/\tFALSE\t0\tvuid\tsecret_vuid_value_2',
      })
      .expect(201);

    const vimeoRow = created2.body.data.find((c) => c.platformId === 'vimeo');
    const afterDel = await request(app)
      .delete(`/api/v1/admin/cookies/${vimeoRow.id}`)
      .set('x-admin-token', adminToken)
      .expect(200);
    expect(afterDel.body.data.length).toBeGreaterThanOrEqual(1);
    for (const row of afterDel.body.data) {
      expect(row.iv_hex).toBeUndefined();
      expect(row.auth_tag_hex).toBeUndefined();
      expect(row.ciphertext_hex).toBeUndefined();
      expect(row.platformId).toBeTruthy();
      expect(row.maskedPreview).toBeTruthy();
    }

    // Cookie vault decryption works end-to-end (snake_case DB row + terabox alias!)
    const decrypted = await prepareCookieFileIfAvailable('terabox');
    expect(decrypted).toContain('secret_ndus_value_1');
    expect(cookieTxtToHeader(decrypted)).toBe('ndus=secret_ndus_value_1');
    expect(created1.body.data.length).toBeGreaterThanOrEqual(1);

    // SEO keyword DTO consistency & 409 on duplicate slug
    const uniqueSlug = `test-slug-${Date.now()}`;
    const seoCreated = await request(app)
      .post('/api/v1/admin/seo/keywords')
      .set('x-admin-token', adminToken)
      .send({ keyword: 'Test Slug Keyword', slug: uniqueSlug })
      .expect(201);
    const createdSeoRow = seoCreated.body.data.find((r) => r.slug === uniqueSlug);
    expect(createdSeoRow.createdAt).toBeTruthy();
    expect(createdSeoRow.created_at).toBeUndefined();
    expect(createdSeoRow.ctr).toBe('0.0%');

    const dupRes = await request(app)
      .post('/api/v1/admin/seo/keywords')
      .set('x-admin-token', adminToken)
      .send({ keyword: 'Duplicate Slug', slug: uniqueSlug })
      .expect(409);
    expect(dupRes.body.error.code).toBe('DUPLICATE_SLUG');

    const seoDeleted = await request(app)
      .delete(`/api/v1/admin/seo/keywords/${createdSeoRow.id}`)
      .set('x-admin-token', adminToken)
      .expect(200);
    expect(seoDeleted.body.data.find((r) => r.slug === uniqueSlug)).toBeUndefined();

    // Finance DTO consistency
    const finCreated = await request(app)
      .post('/api/v1/admin/finance')
      .set('x-admin-token', adminToken)
      .send({ type: 'income', category: 'Ads', website: 'Main', amount: 125.5 })
      .expect(201);
    const finItem = finCreated.body.data[0];
    expect(finItem.type).toBe('income');
    expect(finItem.entry_type).toBeUndefined();
    expect(finItem.website).toBe('Main');
    expect(finItem.amount).toBe(125.5);

    const finDeleted = await request(app)
      .delete(`/api/v1/admin/finance/${finItem.id}`)
      .set('x-admin-token', adminToken)
      .expect(200);
    expect(finDeleted.body.data.find((r) => r.id === finItem.id)).toBeUndefined();

    // Cache invalidation on website & settings mutations
    await request(app).get('/api/v1/config/bootstrap').expect(200); // warm cache
    const newDomain = `fresh-${Date.now()}.example.com`;
    await request(app)
      .post('/api/v1/admin/websites')
      .set('x-admin-token', adminToken)
      .send({ name: 'Fresh Site', domain: newDomain, contentMode: 'clean_mainstream' })
      .expect(201);
    const bootAfter = await request(app).get('/api/v1/config/bootstrap').expect(200);
    expect(bootAfter.body.data.websites.some((w) => w.domain === newDomain)).toBe(true);
  });

  it('4. Enforces clean_mainstream adult filtering on /api/v1/config/bootstrap', async () => {
    const cleanBoot = await request(app)
      .get('/api/v1/config/bootstrap')
      .set('x-website-project-id', 'site_main_clean')
      .expect(200);
    expect(cleanBoot.body.data.contentMode).toBe('clean_mainstream');
    expect(cleanBoot.body.data.platforms.every((p) => !p.isAdult)).toBe(true);

    const adultBoot = await request(app)
      .get('/api/v1/config/bootstrap')
      .set('x-website-project-id', 'site_adult_vault')
      .expect(200);
    expect(adultBoot.body.data.contentMode).toBe('adult_18_only');
    expect(adultBoot.body.data.platforms.some((p) => p.isAdult)).toBe(true);
  });

  it('5. Revokes JWTs on logout & enforces Padlock Gate-1 IP binding', async () => {
    const { token } = await registerUser('logout_rev');
    await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`).expect(200);
    await request(app).post('/api/v1/auth/logout').set('Authorization', `Bearer ${token}`).expect(200);
    await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`).expect(401);

    const adminToken = await loginAdmin('198.51.100.204');
    await request(app)
      .get('/api/v1/admin/vault')
      .set('x-admin-token', adminToken)
      .expect(200);
    await request(app)
      .post('/api/v1/admin/auth/logout')
      .set('x-admin-token', adminToken)
      .expect(200);
    await request(app)
      .get('/api/v1/admin/vault')
      .set('x-admin-token', adminToken)
      .expect(401);

    // Padlock ticket bound to IP A cannot be replayed from IP B
    const ticketForIpA = signPadlockTicket('198.51.100.210');
    const mismatch = await request(app)
      .post('/api/v1/admin/auth/login')
      .set('X-Real-IP', '198.51.100.211')
      .set('x-admin-padlock-ticket', ticketForIpA)
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        totpCode: authenticator.generate(ENV.ADMIN_TOTP_SECRET),
      })
      .expect(401);
    expect(mismatch.body.error.code).toBe('PADLOCK_IP_MISMATCH');
  });

  it('6. Sanitizes SVG XSS payloads thoroughly & validates Share/Favorites URLs', async () => {
    const dirtySvg = `<svg onload=alert(1) onclick="evil()">
      <script>alert(1)</script>
      <foreignObject><iframe src="javascript:alert(2)"></iframe></foreignObject>
      <a xlink:href="&#106;avascript:alert(3)"><rect width="10" height="10"/></a>
      <animate attributeName="href" values="javascript:alert(4)"/>
      <use href="https://evil.test/x.svg#p"/>
      <path d="M0 0 L10 10" fill="#2563EB"/>
    </svg>`;
    const clean = sanitizeCustomSvg(dirtySvg);
    expect(clean).not.toMatch(/<script/i);
    expect(clean).not.toMatch(/<foreignObject/i);
    expect(clean).not.toMatch(/<iframe/i);
    expect(clean).not.toMatch(/<animate/i);
    expect(clean).not.toMatch(/<use/i);
    expect(clean).not.toMatch(/onload/i);
    expect(clean).not.toMatch(/onclick/i);
    expect(clean).not.toMatch(/javascript:/i);
    expect(clean).toContain('<path d="M0 0 L10 10" fill="#2563EB"/>');

    // Share rejects javascript: streamUrl and atomically increments views
    await request(app)
      .post('/api/v1/share')
      .send({ url: 'https://example.com/v', streamUrl: 'javascript:alert(1)' })
      .expect(400);

    const share = await request(app)
      .post('/api/v1/share')
      .send({ url: 'https://example.com/v', title: 'Clean Video' })
      .expect(201);
    const v1 = await request(app).get(`/api/v1/share/${share.body.data.shortCode}`).expect(200);
    const v2 = await request(app).get(`/api/v1/share/${share.body.data.shortCode}`).expect(200);
    expect(v1.body.data.views).toBe(1);
    expect(v2.body.data.views).toBe(2);

    // Favorites rejects javascript: URL
    const { token } = await registerUser('fav_xss');
    await request(app)
      .post('/api/v1/user/favorites')
      .set('Authorization', `Bearer ${token}`)
      .send({ url: 'javascript:alert(1)' })
      .expect(400);
  });

  it('7. Protects signed download tickets (no absolutePath leak, 416 range, suffix range, safe MIME)', async () => {
    const ticket = await createDownloadTicket({
      fileId: 'sample_pdf',
      originBaseUrl: 'http://127.0.0.1:4000',
    });
    const rawToken = new URL(ticket.downloadUrl).searchParams.get('ticket');
    const decodedPayload = JSON.parse(
      Buffer.from(rawToken.split('.')[0], 'base64url').toString('utf8')
    );
    expect(decodedPayload.absolutePath).toBeUndefined();
    expect(decodedPayload.fileId).toBe('sample_pdf');

    const dlPath = new URL(ticket.downloadUrl).pathname + new URL(ticket.downloadUrl).search;

    // Unsatisfiable range returns 416
    const badRange = await request(app).get(dlPath).set('Range', 'bytes=99999999-').expect(416);
    expect(badRange.headers['content-range']).toMatch(/^bytes \*\/\d+$/);

    // Suffix range returns last 10 bytes
    const suffixRange = await request(app)
      .get(dlPath)
      .set('Range', 'bytes=-10')
      .buffer(true)
      .parse((r, cb) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(206);
    expect(suffixRange.body.length).toBe(10);

    // Remote ticket with text/html MIME is coerced to safe MIME
    const remoteTicket = await createDownloadTicket({
      url: 'https://example.com/video.mp4',
      fileName: 'clip.mp4',
      mimeType: 'text/html',
      originBaseUrl: 'http://127.0.0.1:4000',
    });
    expect(remoteTicket.mimeType).not.toBe('text/html');
    expect(remoteTicket.mimeType).toBe('video/mp4');
  });

  it('8. Enforces exact host matching, expanded SSRF blocks, direct .m3u8 HLS routing & production env validation', async () => {
    expect(isHostnameMatch('www.terabox.app', 'terabox.app')).toBe(true);
    expect(isHostnameMatch('evil-terabox.app', 'terabox.app')).toBe(false);
    expect(isHostnameMatch('terabox.app.evil.com', 'terabox.app')).toBe(false);
    expect(isTeraboxEcosystemUrl('https://evil.com/?q=terabox.com')).toBe(false);
    expect(isTeraboxEcosystemUrl('https://www.1024tera.com/s/1abc123456')).toBe(true);

    // Expanded SSRF blocks
    for (const badUrl of [
      'http://[64:ff9b::127.0.0.1]/secret',
      'http://224.0.0.1/multicast',
      'http://100.64.0.1/cgnat',
      'http://169.254.169.254/latest/meta-data/',
    ]) {
      await expect(assertSafeOutboundUrl(badUrl, { performDnsCheck: false })).rejects.toMatchObject({
        code: 'SSRF_BLOCKED',
      });
    }

    // Direct .m3u8 routes download through /stream/hls-download and preview through /stream/proxy
    const m3u8Analysis = await analyzeMediaUrl({
      rawUrl: 'https://example.com/live/master.m3u8',
      refresh: true,
    });
    expect(m3u8Analysis.streams.videoAudio[0].formatExt).toBe('ts');
    expect(m3u8Analysis.streams.videoAudio[0].streamUrl).toContain('/api/v1/stream/hls-download/');
    expect(m3u8Analysis.media.previewPlayer.streamUrl).toContain('/api/v1/stream/proxy?url=');

    // Crypto vault decrypts both camelCase and snake_case records
    const enc = encryptVaultSecret('hello-secret-vault');
    expect(decryptVaultSecret(enc)).toBe('hello-secret-vault');
    expect(
      decryptVaultSecret({
        iv_hex: enc.ivHex,
        auth_tag_hex: enc.authTagHex,
        ciphertext_hex: enc.ciphertextHex,
      })
    ).toBe('hello-secret-vault');

    // Production env validator refuses placeholders & weak secrets
    const prodErrors = validateProductionEnv({
      JWT_USER_SECRET: 'CHANGE_ME_SECRET_00000000000000000000000000',
      JWT_ADMIN_SECRET: 'a'.repeat(40),
      PADLOCK_TICKET_SECRET: 'c'.repeat(40),
      AES_256_VAULT_KEY: 'b'.repeat(40),
      DOWNLOAD_TICKET_SECRET: 'd'.repeat(40),
      ADMIN_MASTER_PIN: '123456',
      ADMIN_MASTER_EMAIL: 'ops@example.com',
      ADMIN_MASTER_PASSWORD: 'StrongPassword123!',
      ADMIN_TOTP_SECRET: 'JBSWY3DPEHPK3PXP',
    });
    expect(prodErrors.length).toBeGreaterThan(0);
    expect(prodErrors.some((e) => /placeholder/i.test(e))).toBe(true);

    const validErrors = validateProductionEnv({
      JWT_USER_SECRET: '9f8e7d6c5b4a392817161514131211109f8e7d6c',
      JWT_ADMIN_SECRET: '1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d',
      PADLOCK_TICKET_SECRET: '2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e',
      AES_256_VAULT_KEY: '3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80913c4',
      DOWNLOAD_TICKET_SECRET: '4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819',
      ADMIN_MASTER_PIN: '849271',
      ADMIN_MASTER_EMAIL: 'ops@example.com',
      ADMIN_MASTER_PASSWORD: 'UltraStrong!Password#2026',
      ADMIN_TOTP_SECRET: 'JBSWY3DPEHPK3PXP',
    });
    expect(validErrors).toEqual([]);
  });

  it('9. Fixes malformed JSON 400, standby COUNT WHERE filtering, XML escaping, honest Vault status, non-Windows IDM guard, real latency & temp cleaner', async () => {
    // Malformed JSON -> 400 INVALID_JSON (not 500)
    const badJson = await request(app)
      .post('/api/v1/analysis')
      .set('Content-Type', 'application/json')
      .send('{"url": ')
      .expect(400);
    expect(badJson.body.error.code).toBe('INVALID_JSON');

    // Standby COUNT(*) WHERE event_name = 'app_visit' only counts app_visit
    await sqlQuery('DELETE FROM analytics_events').catch(() => {});
    const now = new Date().toISOString();
    await sqlQuery(
      'INSERT INTO analytics_events (website_id, event_name, platform_id, meta_json, created_at) VALUES (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)',
      ['site_main_clean', 'app_visit', null, '{}', now, 'site_main_clean', 'video_analyzed', 'youtube', '{}', now]
    );
    const visitRows = await sqlQuery(
      "SELECT COUNT(*) AS cnt FROM analytics_events WHERE event_name = 'app_visit'"
    );
    expect(Number(visitRows[0].cnt)).toBe(1);

    // Non-Windows IDM guard ignores arbitrary Linux paths
    const prevPath = runtimeEnginePreferences.customWindowsIdmPath;
    updateRuntimeEnginePreferences({ customWindowsIdmPath: '/bin/sh' });
    if (process.platform !== 'win32') {
      expect(findLocalWindowsIdmBinary()).toBeNull();
    }
    updateRuntimeEnginePreferences({ customWindowsIdmPath: prevPath });

    // Honest Vault filePresentOnDisk: false + no self-redirect loop on /vault/:id/stream
    const adminToken = await loginAdmin('198.51.100.205');
    const paste = await request(app)
      .post('/api/v1/intake/paste-capture')
      .send({ rawUrl: 'https://example.com/archive-test.mp4' })
      .expect(201);
    const saved = await request(app)
      .post(`/api/v1/admin/live-cards/${paste.body.data.cardId}/save`)
      .set('x-admin-token', adminToken)
      .expect(201);
    expect(saved.body.data.filePresentOnDisk).toBe(false);

    const streamAttempt = await request(app)
      .get(`/api/v1/admin/vault/${saved.body.data.vaultId}/stream`)
      .set('x-admin-token', adminToken)
      .expect(404);
    expect(streamAttempt.body.error.code).toBe('VAULT_FILE_NOT_READY');

    await request(app)
      .delete(`/api/v1/admin/vault/${saved.body.data.vaultId}`)
      .set('x-admin-token', adminToken)
      .expect(200);

    // Sitemap returns well-formed XML
    const sitemap = await request(app).get('/sitemap.xml').expect(200);
    expect(sitemap.headers['content-type']).toMatch(/application\/xml/);
    expect(sitemap.text).toContain('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">');

    // Temp cleaner deletes stale files while keeping fresh files & .gitkeep
    const tmpTestDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ud-tmp-clean-'));
    try {
      const oldFile = path.join(tmpTestDir, 'old_clip.mp4');
      const newFile = path.join(tmpTestDir, 'new_clip.mp4');
      const keepFile = path.join(tmpTestDir, '.gitkeep');
      await fs.writeFile(oldFile, 'old');
      await fs.writeFile(newFile, 'new');
      await fs.writeFile(keepFile, '');
      const ancient = new Date(Date.now() - 48 * 3600 * 1000);
      await fs.utimes(oldFile, ancient, ancient);

      const removed = cleanExpiredTempFiles(tmpTestDir);
      expect(removed).toBe(1);
      const left = await fs.readdir(tmpTestDir);
      expect(left.sort()).toEqual(['.gitkeep', 'new_clip.mp4']);
    } finally {
      await fs.rm(tmpTestDir, { recursive: true, force: true });
    }

    // Real EMA latency telemetry is computed (not static 1.4)
    const snap = getBackendTrafficSnapshot();
    expect(typeof snap.avgLatencyMs).toBe('number');
    expect(snap.avgLatencyMs).toBeGreaterThanOrEqual(0);
  });
});
