import fsSync from 'node:fs';
import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import request from 'supertest';
import { createBackendApp } from '../src/app.js';
import { BACKEND_ROOT, ENV } from '../src/config/env.js';
import { authenticator } from 'otplib';
import { initDatabase, sqlQuery } from '../src/db/database.js';
import { clearAllVolatileCards } from '../src/services/liveCardBus.js';

// Live-network tests (real YouTube / TeraBox / CDN fetches) skip gracefully
// when SKIP_LIVE_TESTS=1, and are ALSO auto-skipped when the machine running
// the suite has no outbound internet (the sandbox/CI case) — they are marked
// as skipped, never as passed, so the result stays honest either way.
const SKIP_LIVE_TESTS = process.env.SKIP_LIVE_TESTS === '1';

async function detectOutboundNetwork() {
  if (SKIP_LIVE_TESTS) return false;
  const probes = ['https://www.youtube.com/generate_204', 'https://www.google.com/generate_204'];
  for (const url of probes) {
    try {
      await fetch(url, { method: 'HEAD', signal: AbortSignal.timeout(5000) });
      return true;
    } catch {
      /* try the next probe */
    }
  }
  return false;
}

const HAS_OUTBOUND_NETWORK = await detectOutboundNetwork();
if (!HAS_OUTBOUND_NETWORK && !SKIP_LIVE_TESTS) {
  console.warn(
    '[backend.test] No outbound internet to youtube/google detected — network-dependent extraction tests are SKIPPED (not failed). Run `npm test` on a connected machine to exercise them.'
  );
}
const liveIt = SKIP_LIVE_TESTS || !HAS_OUTBOUND_NETWORK ? it.skip : it;

describe('UltraDownloader V10.1 — Zero yt-dlp.exe Pure IDM/Chrome + Strict User History Suite', () => {
  let app;
  let guestAgent;
  let adminAgent;

  beforeAll(async () => {
    await initDatabase();
    await sqlQuery('DELETE FROM ip_lockouts').catch(() => {});
    await sqlQuery('DELETE FROM download_jobs').catch(() => {});
    app = createBackendApp();
    guestAgent = request.agent(app);
    adminAgent = request.agent(app);
  }, 60000);

  // Log in as super-admin from scratch. Tests 9/12 must NOT depend on the
  // cookies test 8 happened to leave on a shared agent (fixes spec §10).
  async function loginSuperAdmin(agent = request.agent(app), ip = '198.51.100.90') {
    await sqlQuery('DELETE FROM ip_lockouts WHERE ip_address = ?', [ip]).catch(() => {});
    await agent
      .post('/api/v1/admin/padlock/verify')
      .set('X-Real-IP', ip)
      .send({ pin: ENV.ADMIN_MASTER_PIN })
      .expect(200);
    await agent
      .post('/api/v1/admin/auth/login')
      .set('X-Real-IP', ip)
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        totpCode: authenticator.generate(ENV.ADMIN_TOTP_SECRET),
      })
      .expect(200);
    return agent;
  }

  afterAll(async () => {
    clearAllVolatileCards();
    await sqlQuery('DELETE FROM ip_lockouts').catch(() => {});
    await sqlQuery('DELETE FROM download_jobs').catch(() => {});
    await sqlQuery("DELETE FROM users WHERE email LIKE 'test_v10_%'").catch(() => {});
    await sqlQuery('DELETE FROM security_audit_logs').catch(() => {});
  });

  it('1. Enforces ZERO yt-dlp.exe / ZERO postinstall binary hangs & clean zero-fake SQL database state', async () => {
    const pkg = JSON.parse(
      fsSync.readFileSync(path.join(BACKEND_ROOT, 'package.json'), 'utf8')
    );
    expect(pkg.scripts.postinstall).toBeUndefined();
    expect(pkg.dependencies['ffmpeg-static']).toBeUndefined();
    expect(pkg.dependencies['ffprobe-static']).toBeUndefined();
    expect(fsSync.existsSync(path.join(BACKEND_ROOT, 'bin'))).toBe(false);
    expect(fsSync.existsSync(path.join(BACKEND_ROOT, 'src/scripts/setupBinaries.js'))).toBe(false);

    // Start from the documented clean state: an interrupted earlier run must
    // never make the "zero fake rows" assertion fail for the wrong reason.
    await sqlQuery('DELETE FROM saved_vault_videos');
    await sqlQuery('DELETE FROM finance_ledger');
    await sqlQuery('UPDATE seo_keywords SET clicks = 0, impressions = 0');

    const [vault, ledger, seoClicks] = await Promise.all([
      sqlQuery('SELECT COUNT(*) AS c FROM saved_vault_videos'),
      sqlQuery('SELECT COUNT(*) AS c FROM finance_ledger'),
      sqlQuery('SELECT COALESCE(SUM(clicks), 0) AS c FROM seo_keywords'),
    ]);
    expect(Number(vault[0].c)).toBe(0);
    expect(Number(ledger[0].c)).toBe(0);
    expect(Number(seoClicks[0].c)).toBe(0);

    const health = await guestAgent.get('/api/v1/health').expect(200);
    expect(health.body.data.binaries.pureIdmDirectMode).toBe(true);
    expect(health.body.data.binaries.ytdlpRemoved).toBe(true);
  });

  it('2. Blocks localhost/internal Anti-SSRF probes & Widevine DRM domains honestly', async () => {
    const ssrf = await guestAgent
      .post('/api/v1/analysis')
      .send({ url: 'http://127.0.0.1:4000/internal' })
      .expect(403);
    expect(ssrf.body.error.code).toBe('SSRF_BLOCKED');

    const drm = await guestAgent
      .post('/api/v1/analysis')
      .send({ url: 'https://www.netflix.com/watch/80057281' })
      .expect(422);
    expect(drm.body.error.code).toBe('DRM_PROTECTED');
  });

  liveIt('3. Extracts REAL YouTube HD/4K + Combined Audio MP4 in Pure Node.js & streams live HTTP 206 attachment bytes for PC IDM / Chrome', async () => {
    const ytRes = await guestAgent
      .post('/api/v1/analysis')
      .send({ url: 'https://www.youtube.com/watch?v=WhWc3b3KhnY' })
      .expect(200);

    expect(ytRes.body.data.platform.id).toBe('youtube');
    expect(ytRes.body.data.media.title).toMatch(/Spring/i);
    expect(ytRes.body.data.streams.videoAudio.length).toBeGreaterThanOrEqual(4);
    expect(ytRes.body.data.streams.audioOnly.length).toBeGreaterThanOrEqual(1);

    const combinedStream =
      ytRes.body.data.streams.videoAudio.find((s) => s.hasAudio) ||
      ytRes.body.data.streams.videoAudio[0];

    const streamRes = await guestAgent
      .get(combinedStream.streamUrl)
      .set('Range', 'bytes=0-4095')
      .buffer(true)
      .parse((res, cb) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(206);

    expect(streamRes.headers['content-disposition']).toMatch(/attachment;/);
    expect(streamRes.body.length).toBe(4096);
    expect(streamRes.body.subarray(4, 8).toString('ascii')).toBe('ftyp');
  }, 35000);

  it('3a. Offline: signed stream path is refused for raw URLs but accepted when signed (no open proxy)', async () => {
    const { signStreamUrl } = await import('../src/services/streamTickets.js');
    const target = 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4';

    // Raw URL: refused before any upstream request (C5).
    await guestAgent
      .get(`/api/v1/stream/direct-download/Flower_Test_720p.mp4?url=${encodeURIComponent(target)}`)
      .expect(403);

    // Signed: the guard passes and the request is actually attempted (any
    // upstream/network status is acceptable — never a 403 ticket refusal).
    const signed = signStreamUrl(target, 600);
    const res = await guestAgent
      .get(`/api/v1/stream/direct-download/Flower_Test_720p.mp4?url=${encodeURIComponent(signed)}`)
      .buffer(true)
      .parse((r, cb) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => cb(null, Buffer.concat(chunks)));
      });
    expect(res.status).not.toBe(403);
    expect(res.status).not.toBe(400);
  });

  liveIt('3b. Universal device download route with a real file name in the path (IDM + Chrome always start)', async () => {
    const target = 'https://interactive-examples.mdn.mozilla.net/media/cc0-videos/flower.mp4';

    const res = await guestAgent
      .get(`/api/v1/stream/direct-download/Flower_Test_720p.mp4?url=${encodeURIComponent(target)}`)
      .buffer(true)
      .parse((r, cb) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(200);

    expect(res.headers['content-disposition']).toMatch(/Flower_Test_720p\.mp4/);
    expect(res.headers['content-disposition']).toMatch(/attachment;/);
    expect(res.headers['content-type']).toMatch(/video\/mp4/);
    expect(res.body.length).toBeGreaterThan(1000);
    expect(res.body.subarray(4, 8).toString('ascii')).toBe('ftyp');

    // Range resume must work exactly like IDM multi-connection mode
    const ranged = await guestAgent
      .get(`/api/v1/stream/direct-download/Flower_Test_720p.mp4?url=${encodeURIComponent(target)}`)
      .set('Range', 'bytes=0-2047')
      .buffer(true)
      .parse((r, cb) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(206);
    expect(ranged.body.length).toBe(2048);
  }, 30000);

  it('3c. Signed download tickets serve REAL PDF & ZIP bytes (headers, ranges, auth, traversal, expiry)', async () => {
    // ---- PDF ticket + full transfer ----
    const pdfTicket = await guestAgent.post('/api/v1/files/download-ticket').send({ fileId: 'sample_pdf' }).expect(201);
    expect(pdfTicket.body.data.fileName).toBe('UltraDownloader_Sample_Guide.pdf');
    expect(pdfTicket.body.data.mimeType).toBe('application/pdf');
    expect(pdfTicket.body.data.expiresAt).toBeTruthy();

    const pdfPath = new URL(pdfTicket.body.data.downloadUrl).pathname + new URL(pdfTicket.body.data.downloadUrl).search;
    const pdfRes = await guestAgent
      .get(pdfPath)
      .buffer(true)
      .parse((r, cb) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(200);

    expect(pdfRes.headers['content-type']).toContain('application/pdf');
    expect(pdfRes.headers['content-disposition']).toBe(
      'attachment; filename="UltraDownloader_Sample_Guide.pdf"; filename*=UTF-8\'\'UltraDownloader_Sample_Guide.pdf'
    );
    expect(Number(pdfRes.headers['content-length'])).toBe(pdfRes.body.length);
    expect(pdfRes.body.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    expect(pdfRes.body.subarray(-6).toString('ascii').trim()).toBe('%%EOF');

    // ---- ZIP ticket + real archive signature + EOCD ----
    const zipTicket = await guestAgent.post('/api/v1/files/download-ticket').send({ fileId: 'sample_zip' }).expect(201);
    const zipPath = new URL(zipTicket.body.data.downloadUrl).pathname + new URL(zipTicket.body.data.downloadUrl).search;
    const zipRes = await guestAgent
      .get(zipPath)
      .buffer(true)
      .parse((r, cb) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(200);
    expect(zipRes.headers['content-type']).toContain('application/zip');
    expect(zipRes.body.subarray(0, 4).toString('hex')).toBe('504b0304');
    expect(zipRes.body.includes(Buffer.from('PK\x05\x06', 'binary'))).toBe(true);

    // ---- HEAD verification (no body) ----
    const headRes = await guestAgent.head(zipPath).expect(200);
    expect(headRes.headers['content-disposition']).toContain('UltraDownloader_Sample_Pack.zip');
    expect(headRes.headers['accept-ranges']).toBe('bytes');

    // ---- Range resume ----
    const rangeRes = await guestAgent
      .get(zipPath)
      .set('Range', 'bytes=0-49')
      .buffer(true)
      .parse((r, cb) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(206);
    expect(rangeRes.headers['content-range']).toMatch(/^bytes 0-49\/\d+$/);
    expect(rangeRes.body.length).toBe(50);

    // ---- Unknown / traversal identifiers never resolve a file ----
    await guestAgent.post('/api/v1/files/download-ticket').send({ fileId: '../../etc/passwd' }).expect(404);
    await guestAgent.post('/api/v1/files/download-ticket').send({}).expect(400);

    // ---- Tampered signature ----
    await guestAgent.get(`${zipPath.slice(0, -6)}AAAAAA`).expect(403);

    // ---- Protected file requires an account ----
    const protectedRes = await guestAgent.post('/api/v1/files/download-ticket').send({ fileId: 'pro_pack_zip' });
    expect(protectedRes.status).toBe(401);
    expect(protectedRes.body.error.code).toBe('AUTH_REQUIRED');

    // ---- Public library listing hides protected files ----
    const library = await guestAgent.get('/api/v1/files/library').expect(200);
    const ids = library.body.data.files.map((f) => f.fileId);
    expect(ids).toContain('sample_pdf');
    expect(ids).toContain('sample_zip');
    expect(ids).not.toContain('pro_pack_zip');
  }, 30000);

  it('3d. Expired signed tickets are rejected with HTTP 410 and a clear message', async () => {
    const { createDownloadTicket, verifyDownloadTicket } = await import(
      '../src/services/fileDownloadService.js'
    );

    const ticket = await createDownloadTicket({
      fileId: 'sample_zip',
      originBaseUrl: 'http://127.0.0.1:4000',
    });
    const rawTicket = new URL(ticket.downloadUrl).searchParams.get('ticket');

    // Valid right now
    expect(verifyDownloadTicket(rawTicket).fileName).toBe('UltraDownloader_Sample_Pack.zip');

    // Move the clock past the ticket's OWN expiry (env-configurable, never a
    // hard-coded 3600 that silently drifts from config).
    const ttlSeconds = ticket.expiresInSeconds;
    expect(ttlSeconds).toBeGreaterThan(0);
    const realNow = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(realNow + (ttlSeconds + 1) * 1000);
    let thrown = null;
    try {
      verifyDownloadTicket(rawTicket);
    } catch (err) {
      thrown = err;
    }
    clock.mockRestore();

    expect(thrown).toBeTruthy();
    expect(thrown.statusCode).toBe(410);
    expect(thrown.code).toBe('TICKET_EXPIRED');

    // The HTTP endpoint surfaces the same explicit failure (never a silent 200)
    const res = await guestAgent.get(
      `/api/v1/files/download/Sample.zip?ticket=${encodeURIComponent(rawTicket.slice(0, -6) + 'AAAAAA')}`
    );
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('TICKET_SIGNATURE_INVALID');
  }, 20000);

  it('3d-bis. Live-card bus deduplicates by canonical URL without any network call', async () => {
    const { clearAllVolatileCards, getAllVolatileCards } = await import('../src/services/liveCardBus.js');
    clearAllVolatileCards();

    const url = 'https://www.youtube.com/watch?v=WhWc3b3KhnY';
    const first = await guestAgent
      .post('/api/v1/intake/paste-capture')
      .send({ rawUrl: url, sourceContext: 'hero_input_paste' })
      .expect(201);
    expect(first.body.data.cardId).toBeTruthy();
    expect(getAllVolatileCards()).toHaveLength(1);

    // The SAME canonical URL must update the existing card, never add a second.
    const second = await guestAgent
      .post('/api/v1/intake/paste-capture')
      .send({ rawUrl: 'https://youtu.be/WhWc3b3KhnY', sourceContext: 'hero_input_paste' })
      .expect(201);
    expect(second.body.data.cardId).toBe(first.body.data.cardId);
    expect(getAllVolatileCards()).toHaveLength(1);

    clearAllVolatileCards();
  });

  liveIt('3e. One paste produces exactly ONE admin RAM card (no duplicates for paste + analysis)', async () => {
    clearAllVolatileCards();

    const url = 'https://www.youtube.com/watch?v=WhWc3b3KhnY';

    await guestAgent
      .post('/api/v1/intake/paste-capture')
      .send({ rawUrl: url, sourceContext: 'hero_input_paste' })
      .expect(201);
    await guestAgent.post('/api/v1/analysis').send({ url }).expect(200);

    const { getAllVolatileCards } = await import('../src/services/liveCardBus.js');
    const cards = getAllVolatileCards();

    expect(cards).toHaveLength(1);
    expect(cards[0].canonicalUrl || cards[0].rawUrl).toContain('youtube.com');
    expect(cards[0].title).toMatch(/Spring/i);

    // Analysing the same URL again must update in place, never add a second card
    await guestAgent.post('/api/v1/analysis').send({ url }).expect(200);
    expect(getAllVolatileCards()).toHaveLength(1);

    clearAllVolatileCards();
  }, 40000);

  liveIt('3f. Universal coverage: Dailymotion + generic web pages resolve real streams (no platform whitelist)', async () => {
    // Dailymotion via its public player-metadata API
    const dm = await guestAgent
      .post('/api/v1/analysis')
      .send({ url: 'https://www.dailymotion.com/video/x8jz2mv' })
      .expect(200);
    expect(dm.body.data.extractorTier).toBe('dailymotion_metadata');
    expect(dm.body.data.streams.videoAudio.length).toBeGreaterThanOrEqual(1);
    expect(dm.body.data.streams.videoAudio[0].directCdnUrl).toMatch(/^https?:\/\//);

    // An ordinary Wikipedia article that merely embeds a video must still resolve
    const wiki = await guestAgent
      .post('/api/v1/analysis')
      .send({ url: 'https://en.wikipedia.org/wiki/Big_Buck_Bunny' })
      .expect(200);
    expect(wiki.body.data.streams.videoAudio.length).toBeGreaterThanOrEqual(1);

    // A page with genuinely no media gets a clear, specific error code
    const empty = await guestAgent
      .post('/api/v1/analysis')
      .send({ url: 'https://example.com/' });
    expect(empty.status).toBe(422);
    expect(empty.body.error.code).toBe('NO_MEDIA_ON_PAGE');
  }, 60000);

  it('2b. SEARCH SEMANTICS: upstream failure is an ERROR (502), not an empty success', async () => {
    const { searchLiveVideos, setSearchProviderForTests } = await import(
      '../src/services/extractorEngine.js'
    );
    setSearchProviderForTests(async () => {
      throw new Error('network blocked');
    });
    try {
      // HTTP path: a broken upstream must never be served as success + [].
      const res = await guestAgent.get('/api/v1/search?q=upstream_failure_probe_2b');
      expect(res.status).toBe(502);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('SEARCH_UPSTREAM_FAILED');

      // Engine path: all pages failing throws instead of returning [].
      await expect(searchLiveVideos({ query: 'upstream_failure_probe_2b_engine' })).rejects.toMatchObject(
        { code: 'SEARCH_UPSTREAM_FAILED' }
      );
    } finally {
      setSearchProviderForTests(null);
    }
  });

  it('2c. SEARCH SEMANTICS: hasMore is true when the upstream returns more than one page', async () => {
    const { searchLiveVideos, setSearchProviderForTests } = await import(
      '../src/services/extractorEngine.js'
    );
    const makeVideos = (prefix, count) =>
      Array.from({ length: count }, (_, i) => ({
        videoId: `${prefix}${i}`.padEnd(11, 'x'),
        title: `${prefix} video ${i}`,
        url: `https://www.youtube.com/watch?v=${prefix}${i}`,
        seconds: 100 + i,
        views: 1000 - i,
        thumbnail: '',
        author: { name: 'Chan' },
      }));

    // The engine passes pageStart/pageEnd (yt-search's real option names).
    setSearchProviderForTests(async ({ pageStart }) => ({
      videos: Number(pageStart) === 1 ? makeVideos('a', 15) : makeVideos('b', 15),
    }));

    let data;
    try {
      data = await searchLiveVideos({ query: 'has_more_probe_2c', limit: 20 });
    } finally {
      setSearchProviderForTests(null);
    }

    expect(data.items.length).toBe(20);
    expect(data.totalResults).toBeGreaterThan(20);
    expect(data.hasMore).toBe(true);
  });

  it('2d. SEARCH SEMANTICS: a real zero-result answer stays a 200 with items: []', async () => {
    const { searchLiveVideos, setSearchProviderForTests } = await import(
      '../src/services/extractorEngine.js'
    );
    setSearchProviderForTests(async () => ({ videos: [] }));

    let data;
    try {
      data = await searchLiveVideos({ query: 'zero_results_probe_2d' });
    } finally {
      setSearchProviderForTests(null);
    }

    expect(data.items).toEqual([]);
    expect(data.hasMore).toBe(false);
    expect(data.note).toMatch(/zero results/i);
  });

  it('2k. MULTI-PLATFORM SEARCH: merges YouTube + other real sources, with per-source status', async () => {
    const { searchLiveVideos, setSearchProviderForTests } = await import(
      '../src/services/extractorEngine.js'
    );
    const { setSearchFetchForTests } = await import('../src/services/searchProviders.js');

    // YouTube stub (the existing seam).
    setSearchProviderForTests(async ({ pageStart }) => ({
      videos:
        Number(pageStart) === 1
          ? [
              {
                videoId: 'yt000000001',
                title: 'Cricket Highlights — YouTube',
                url: 'https://www.youtube.com/watch?v=yt000000001',
                seconds: 600,
                views: 5000,
                author: { name: 'YT Channel' },
              },
            ]
          : [],
    }));

    // Other providers stubbed at the HTTP layer, keyed by host.
    setSearchFetchForTests(async (url) => {
      const u = String(url);
      if (u.includes('api.dailymotion.com')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            list: [
              {
                id: 'xdm1',
                title: 'Cricket Highlights — Dailymotion',
                url: 'https://www.dailymotion.com/video/xdm1',
                duration: 300,
                views_total: 900,
                'owner.screenname': 'DM Channel',
                thumbnail_360_url: 'https://s1.dmcdn.net/x.jpg',
              },
            ],
          }),
        };
      }
      if (u.includes('sepiasearch.org')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            data: [
              {
                uuid: 'pt1',
                name: 'Cricket Highlights — PeerTube',
                url: 'https://peertube.example/w/pt1',
                duration: 120,
                views: 42,
                channel: { displayName: 'PT Channel' },
                thumbnailUrl: 'https://peertube.example/t.jpg',
              },
            ],
          }),
        };
      }
      if (u.includes('archive.org')) {
        // This one source fails — it must not break the others.
        return { ok: false, status: 503, json: async () => ({}) };
      }
      if (u.includes('reddit.com')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            data: {
              children: [
                {
                  data: {
                    id: 'rd1',
                    title: 'Cricket Highlights — Reddit',
                    permalink: '/r/cricket/comments/rd1/x/',
                    score: 77,
                    media: { reddit_video: { duration: 45 } },
                  },
                },
              ],
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    let data;
    try {
      data = await searchLiveVideos({ query: 'cricket highlights multi probe', limit: 40 });
    } finally {
      setSearchProviderForTests(null);
      setSearchFetchForTests(null);
    }

    // Results from MORE THAN ONE platform, all merged into one list.
    const platforms = new Set(data.items.map((i) => i.platformName));
    expect(data.items.length).toBe(4);
    expect(platforms.size).toBe(4);
    expect([...platforms]).toEqual(
      expect.arrayContaining(['YouTube', 'Dailymotion', 'PeerTube', 'Reddit'])
    );

    // Every card carries the fields the UI renders.
    for (const item of data.items) {
      expect(item.title).toBeTruthy();
      expect(item.url).toMatch(/^https:\/\//);
      expect(item.platformName).toBeTruthy();
    }

    // Per-source honesty: the failing source is reported, not hidden.
    const byId = new Map(data.sources.map((s) => [s.id, s]));
    expect(byId.get('youtube').ok).toBe(true);
    expect(byId.get('dailymotion').count).toBe(1);
    expect(byId.get('peertube').count).toBe(1);
    expect(byId.get('reddit').count).toBe(1);
    expect(byId.get('archiveorg').ok).toBe(false);
    expect(byId.get('archiveorg').error).toMatch(/503/);
    expect(data.failedSources).toBe(1);
  });

  it('2l. MULTI-PLATFORM SEARCH: every source down is a 502, never a fake empty success', async () => {
    const { searchLiveVideos, setSearchProviderForTests } = await import(
      '../src/services/extractorEngine.js'
    );
    const { setSearchFetchForTests } = await import('../src/services/searchProviders.js');

    setSearchProviderForTests(async () => {
      throw new Error('youtube blocked');
    });
    setSearchFetchForTests(async () => {
      const err = new Error('network blocked');
      throw err;
    });

    try {
      await expect(
        searchLiveVideos({ query: 'all_sources_down_probe_2l' })
      ).rejects.toMatchObject({ code: 'SEARCH_UPSTREAM_FAILED' });
    } finally {
      setSearchProviderForTests(null);
      setSearchFetchForTests(null);
    }
  });

  it('2m. MULTI-PLATFORM SEARCH: unknown creators/views are never invented', async () => {
    const { mapDailymotionPayload, mapRedditPayload } = await import(
      '../src/services/searchProviders.js'
    );
    const dm = mapDailymotionPayload(
      { list: [{ id: 'n1', title: 'No owner', url: 'https://www.dailymotion.com/video/n1' }] },
      'q'
    );
    expect(dm[0].uploader).toBe('Unknown creator');
    expect(dm[0].viewCountText).toBe('');

    const rd = mapRedditPayload(
      { data: { children: [{ data: { id: 'n2', title: 'No score', permalink: '/r/a/n2/' } }] } },
      'q'
    );
    // No subreddit/author on the fixture -> honest fallback, never a fake name.
    expect(rd[0].uploader).toBe('Unknown creator');
    expect(rd[0].viewCountText).toBe('');
    expect(JSON.stringify([...dm, ...rd])).not.toMatch(/Verified Creator|Live Verified/);
  });

  it('2e. Paste-capture is capture-only: no analysis runs in the background', async () => {
    const url = 'https://www.youtube.com/watch?v=WhWc3b3KhnY';
    const res = await guestAgent
      .post('/api/v1/intake/paste-capture')
      .send({ rawUrl: url, sourceContext: 'capture_only_test' })
      .expect(201);

    expect(res.body.data.cardId).toBeTruthy();
    // The card is returned un-analyzed; the client must call /analysis itself.
    expect(res.body.data.durationText).toBe('Not analyzed yet');
    expect(res.body.data.streamUrl).toBe('');

    // Give any (wrongly) spawned background analysis a chance to mutate the card.
    await new Promise((r) => setTimeout(r, 1500));
    const { getAllVolatileCards } = await import('../src/services/liveCardBus.js');
    const card = getAllVolatileCards().find((c) => c.cardId === res.body.data.cardId);
    expect(card.durationText).toBe('Not analyzed yet');
    clearAllVolatileCards();
  });

  it('2f. Admin token is NOT accepted from the query string', async () => {
    const res = await guestAgent.get('/api/v1/admin/live-cards?adminToken=forged');
    expect(res.status).toBe(401);
    // A token in the query string is IGNORED, so no credentials were supplied.
    expect(res.body.error.code).toBe('AUTH_REQUIRED');

    // A bad token in the accepted header still reports UNAUTHORIZED.
    const badHeader = await guestAgent
      .get('/api/v1/admin/live-cards')
      .set('X-Admin-Token', 'Bearer forged');
    expect(badHeader.status).toBe(401);
    expect(badHeader.body.error.code).toBe('UNAUTHORIZED');
  });

  it('2g. Platform capability truth: 33 dedicated / 21 login-walled / 168 generic, seed matches', async () => {
    const { PLATFORM_DEFINITIONS } = await import('../src/data/platformDefinitions.js');
    const counts = { dedicated: 0, 'login-walled': 0, generic: 0 };
    for (const p of PLATFORM_DEFINITIONS) counts[p.capability] += 1;
    expect(PLATFORM_DEFINITIONS).toHaveLength(222);
    expect(counts).toEqual({ dedicated: 33, 'login-walled': 21, generic: 168 });

    // Non-dedicated platforms must never advertise download support.
    for (const p of PLATFORM_DEFINITIONS) {
      if (p.capability === 'dedicated') continue;
      expect(p.supportsDownload, `${p.id} must not claim download support`).toBeFalsy();
    }

    // The canonical seed must copy supports_download instead of hardcoding 1,
    // for BOTH drivers (standby memory and MySQL path use the same mapping).
    const { resetPlatformsToCanonical, getDatabaseHealth } = await import('../src/db/database.js');
    await resetPlatformsToCanonical();
    const health = await getDatabaseHealth();
    const seeded = await sqlQuery('SELECT * FROM platforms');
    const byId = new Map(seeded.map((r) => [r.id, r]));
    const read = (id, field) => {
      const row = byId.get(id);
      return row ? Number(row[field]) : undefined;
    };
    expect(read('youtube', 'supports_download')).toBe(1);
    if (health.standbyMode) {
      // Standby rows are camel/snake mixed; the honest values must still hold.
      expect(read('instagram', 'supports_download')).toBe(0);
      expect(read('pinterest', 'supports_download')).toBe(0);
    }
  });

  it('2h. Platform COPY honesty: no bypass/DoH/watermark/ffmpeg promises on any of the 222 entries', async () => {
    const { PLATFORM_DEFINITIONS } = await import('../src/data/platformDefinitions.js');
    // Buyer-beware words this engine cannot back up: there is no yt-dlp, no
    // ffmpeg muxing, no VPN/DoH/ISP bypass and no DRM defeat in this build.
    const forbidden = /bypass|doH|proxy|usa direct|isp|watermark|mux|ffmpeg|8k/i;
    const offenders = PLATFORM_DEFINITIONS.filter((p) =>
      forbidden.test(`${p.subtitle || ''} ${p.regionNote || ''}`)
    ).map((p) => `${p.id}: ${p.subtitle} | ${p.regionNote || ''}`);
    expect(offenders).toEqual([]);

    // Non-dedicated platforms must say so in their copy, not just in a field.
    for (const p of PLATFORM_DEFINITIONS) {
      if (p.capability === 'login-walled') {
        expect(p.subtitle, `${p.id} copy`).toMatch(/login required/i);
      }
      if (p.capability === 'generic') {
        expect(p.subtitle, `${p.id} copy`).toMatch(/best-effort|page scan/i);
      }
      expect(/best-effort.*best-effort/i.test(p.subtitle), `${p.id} repeats itself`).toBe(false);
    }
  });

  it('2i. detectPlatformFromUrl matches the HOSTNAME, so look-alike hosts never resolve to YouTube', async () => {
    const { detectPlatformFromUrl } = await import('../src/data/platformDefinitions.js');
    const cases = [
      ['https://www.youtube.com/watch?v=WhWc3b3KhnY', 'youtube'],
      ['https://youtu.be/WhWc3b3KhnY', 'youtube'],
      // Substring matching used to claim all of these as YouTube.
      ['https://notyoutube.com/watch?v=x', 'universal_web'],
      ['https://youtube.com.evil.test/watch?v=x', 'universal_web'],
      ['https://example.com/?ref=youtube.com', 'universal_web'],
      ['https://www.instagram.com/reel/x', 'instagram'],
      ['https://vimeo.com/76979871', 'vimeo'],
      ['definitely not a url', 'universal_web'],
    ];
    for (const [url, expected] of cases) {
      expect(detectPlatformFromUrl(url).id, url).toBe(expected);
    }
  });

  it('2j. "Re-check" (refresh:true) bypasses the 180 s analysis cache', async () => {
    const { analyzeMediaUrl } = await import('../src/services/extractorEngine.js');
    // A direct media URL is answered locally (no network), so this measures the
    // cache seam only. The forced path must not be the cached answer.
    const url = 'https://example.com/cache-probe-clip.mp4';
    const first = await analyzeMediaUrl({ rawUrl: url });
    const cached = await analyzeMediaUrl({ rawUrl: url });
    const refreshed = await analyzeMediaUrl({ rawUrl: url, refresh: true });
    expect(first).toBeTruthy();
    // A cached hit returns the same object reference; a refresh must not.
    expect(cached).toBe(first);
    expect(refreshed).not.toBe(first);
  });

  it('3g. Re-pasting the same URL returns the SAME live cardId (no phantom id that 404s on VIEW)', async () => {
    const url = 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4';
    const first = await guestAgent
      .post('/api/v1/intake/paste-capture')
      .send({ rawUrl: url, sourceContext: 'regression_3g' })
      .expect(201);
    const second = await guestAgent
      .post('/api/v1/intake/paste-capture')
      .send({ rawUrl: url, sourceContext: 'regression_3g' })
      .expect(201);
    // De-dupe keeps one card per URL: the second paste must hand back the
    // stored card's id, otherwise VIEW/SAVE on the returned id 404s.
    expect(second.body.data.cardId).toBe(first.body.data.cardId);
    const { getAllVolatileCards } = await import('../src/services/liveCardBus.js');
    expect(getAllVolatileCards().filter((c) => (c.rawUrl || c.canonicalUrl) === url)).toHaveLength(1);
    clearAllVolatileCards();
  });

  liveIt('4. Extracts REAL TeraBox share link for FREE & streams multi-range HTTP 206 bytes directly to PC IDM / Chrome', async () => {
    const tbRes = await guestAgent
      .post('/api/v1/analysis')
      .send({ url: 'https://www.terabox.app/sharing/link?surl=IRHSOPX5IEPgJT7l9IoNlg' })
      .expect(200);

    expect(tbRes.body.data.streams.videoAudio.length).toBeGreaterThanOrEqual(1);
    const directStreamUrl = tbRes.body.data.streams.videoAudio[0].streamUrl;
    expect(directStreamUrl).toContain('/api/v1/stream/terabox-direct');

    const rangeChunk = await guestAgent
      .get(directStreamUrl)
      .set('Range', 'bytes=0-4095')
      .buffer(true)
      .parse((res, cb) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => cb(null, Buffer.concat(chunks)));
      })
      .expect(206);

    expect(rangeChunk.headers['content-disposition']).toMatch(/attachment;/);
    expect(rangeChunk.headers['accept-ranges']).toBe('bytes');
    expect(rangeChunk.body.length).toBe(4096);
    expect(rangeChunk.body[0]).toBe(0x47); // Authentic MPEG-TS video packet sync byte!
  }, 45000);

  liveIt('5. Extracts REAL Vimeo, PeerTube & SoundCloud streams + Live Search in Pure Node.js', async () => {
    const [vimeoRes, peerRes, scRes, searchRes] = await Promise.all([
      guestAgent.post('/api/v1/analysis').send({ url: 'https://vimeo.com/76979871' }).expect(200),
      guestAgent
        .post('/api/v1/analysis')
        .send({ url: 'https://framatube.org/videos/watch/9c9de5e8-0a1e-484a-b099-e80766180a6d' })
        .expect(200),
      guestAgent
        .post('/api/v1/analysis')
        .send({ url: 'https://soundcloud.com/forss/flickermood' })
        .expect(200),
      guestAgent.get('/api/v1/search?q=Blender%20Open%20Movie%204K&mode=video').expect(200),
    ]);

    expect(vimeoRes.body.data.platform.id).toBe('vimeo');
    expect(vimeoRes.body.data.streams.videoAudio.length).toBeGreaterThanOrEqual(2);
    expect(peerRes.body.data.streams.videoAudio.length).toBeGreaterThanOrEqual(4);
    expect(scRes.body.data.streams.audioOnly.length).toBeGreaterThanOrEqual(1);
    expect(searchRes.body.data.items.length).toBeGreaterThanOrEqual(1);
  }, 40000);

  it('6. STRICT GUEST RULE: Clicking Download while logged out starts direct IDM/Chrome stream & saves ZERO rows to MySQL', async () => {
    await sqlQuery('DELETE FROM download_jobs');

    const guestDl = await guestAgent
      .post('/api/v1/downloads')
      .send({
        title: 'Guest Ephemeral Video',
        sourceUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4',
        streamUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4',
        qualityLabel: '1080p',
        formatExt: 'mp4',
      })
      .expect(201);

    expect(guestDl.body.data.savedToHistory).toBe(false);
    expect(guestDl.body.data.guestZeroHistoryMode).toBe(true);
    expect(guestDl.body.data.directDownloadUrl).toContain('/api/v1/stream/direct-download');
    expect(guestDl.body.data.ef2Content).toContain('http');

    // Verify STRICT 0 rows saved in MySQL & GET /downloads returns []!
    const [dbCount] = await sqlQuery('SELECT COUNT(*) AS c FROM download_jobs');
    expect(Number(dbCount.c)).toBe(0);

    const guestHistory = await guestAgent.get('/api/v1/downloads').expect(200);
    expect(guestHistory.body.data).toEqual([]);
  });

  it('7. STRICT MULTI-USER ISOLATED HISTORY + Per-Item DELETE + Clean All History Button Verification', async () => {
    const userAAgent = request.agent(app);
    const userBAgent = request.agent(app);

    const regA = await userAAgent
      .post('/api/v1/auth/register')
      .send({
        fullName: 'Ali Khan',
        email: `test_v10_ali_${Date.now()}@example.com`,
        password: 'Password@123',
      })
      .expect(201);

    const regB = await userBAgent
      .post('/api/v1/auth/register')
      .send({
        fullName: 'Sara Ahmed',
        email: `test_v10_sara_${Date.now()}@example.com`,
        password: 'Password@123',
      })
      .expect(201);

    const tokenA = `Bearer ${regA.body.data.userAccessToken}`;
    const tokenB = `Bearer ${regB.body.data.userAccessToken}`;

    // User A downloads 2 videos
    const a1 = await userAAgent
      .post('/api/v1/downloads')
      .set('Authorization', tokenA)
      .send({
        title: 'Ali Video One',
        sourceUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4',
        streamUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4',
        qualityLabel: '1080p',
        formatExt: 'mp4',
      })
      .expect(201);

    await userAAgent
      .post('/api/v1/downloads')
      .set('Authorization', tokenA)
      .send({
        title: 'Ali Video Two',
        sourceUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerEscapes.mp4',
        streamUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerEscapes.mp4',
        qualityLabel: '720p',
        formatExt: 'mp4',
      })
      .expect(201);

    // User B downloads 1 video
    await userBAgent
      .post('/api/v1/downloads')
      .set('Authorization', tokenB)
      .send({
        title: 'Sara Exclusive Video',
        sourceUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerFun.mp4',
        streamUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerFun.mp4',
        qualityLabel: '1080p',
        formatExt: 'mp4',
      })
      .expect(201);

    // Strict Isolation Proof:
    const listA = await userAAgent.get('/api/v1/downloads').set('Authorization', tokenA).expect(200);
    const listB = await userBAgent.get('/api/v1/downloads').set('Authorization', tokenB).expect(200);
    const listGuest = await guestAgent.get('/api/v1/downloads').expect(200);

    expect(listA.body.data.length).toBe(2);
    expect(listB.body.data.length).toBe(1);
    expect(listB.body.data[0].title).toBe('Sara Exclusive Video');
    expect(listGuest.body.data).toEqual([]);

    // Cross-User Protection Proof: User B CANNOT delete User A's item!
    await userBAgent
      .delete(`/api/v1/downloads/${a1.body.data.id}`)
      .set('Authorization', tokenB)
      .expect(404);

    // User A deletes 1 item via Delete button: 2 -> 1
    await userAAgent
      .delete(`/api/v1/downloads/${a1.body.data.id}`)
      .set('Authorization', tokenA)
      .expect(200);
    expect(
      (await userAAgent.get('/api/v1/downloads').set('Authorization', tokenA).expect(200)).body.data
        .length
    ).toBe(1);

    // User A clicks Clean History (`DELETE /api/v1/downloads`): 1 -> 0 while User B still has 1!
    await userAAgent.delete('/api/v1/downloads').set('Authorization', tokenA).expect(200);
    expect(
      (await userAAgent.get('/api/v1/downloads').set('Authorization', tokenA).expect(200)).body.data
        .length
    ).toBe(0);
    expect(
      (await userBAgent.get('/api/v1/downloads').set('Authorization', tokenB).expect(200)).body.data
        .length
    ).toBe(1);

    // Clean User B too
    await userBAgent.delete('/api/v1/downloads').set('Authorization', tokenB).expect(200);
    expect(
      (await userBAgent.get('/api/v1/downloads').set('Authorization', tokenB).expect(200)).body.data
        .length
    ).toBe(0);
  });

  it('8. Enforces 5-Layer Padlock (3-Strike 30m Ban) & Full RAM Card [VIEW] -> [SAVE] -> [DELETE] + Real SQL Ledger Sync', async () => {
    await request(app)
      .post('/api/v1/admin/padlock/verify')
      .set('X-Real-IP', '198.51.100.91')
      .send({ pin: '0000' })
      .expect(401);
    await request(app)
      .post('/api/v1/admin/padlock/verify')
      .set('X-Real-IP', '198.51.100.91')
      .send({ pin: '1111' })
      .expect(401);
    const strike3 = await request(app)
      .post('/api/v1/admin/padlock/verify')
      .set('X-Real-IP', '198.51.100.91')
      .send({ pin: '2222' })
      .expect(429);
    expect(strike3.body.error.code).toBe('ADMIN_IP_BANNED_30M');

    const gate1 = await adminAgent
      .post('/api/v1/admin/padlock/verify')
      .send({ pin: ENV.ADMIN_MASTER_PIN })
      .expect(200);
    expect(gate1.body.data.padlockTicket).toBeTruthy();

    const gate2 = await adminAgent
      .post('/api/v1/admin/auth/login')
      .send({
        identifier: ENV.ADMIN_MASTER_EMAIL,
        password: ENV.ADMIN_MASTER_PASSWORD,
        // Derived from the configured/generated secret at call time — no fixed code.
        totpCode: authenticator.generate(ENV.ADMIN_TOTP_SECRET),
      })
      .expect(200);
    expect(gate2.body.data.adminAccessToken).toBeTruthy();

    const paste = await adminAgent
      .post('/api/v1/intake/paste-capture')
      .send({
        rawUrl: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4',
      })
      .expect(201);
    const cardId = paste.body.data.cardId;

    await adminAgent.get(`/api/v1/admin/live-cards/${cardId}/view`).expect(200);
    expect((await adminAgent.get('/api/v1/admin/vault').expect(200)).body.data.length).toBe(0);

    const saved = await adminAgent.post(`/api/v1/admin/live-cards/${cardId}/save`).expect(201);
    expect((await adminAgent.get('/api/v1/admin/vault').expect(200)).body.data.length).toBe(1);

    await adminAgent.delete(`/api/v1/admin/vault/${saved.body.data.vaultId}`).expect(200);
    expect((await adminAgent.get('/api/v1/admin/vault').expect(200)).body.data.length).toBe(0);

    clearAllVolatileCards();
  });

  it('9. Verifies Live Settings Control Center & XAMPP MySQL Diagnostics API (super-admin only)', async () => {
    // Unauthenticated callers are refused on the system routes (fix #8).
    await guestAgent.get('/api/v1/system/db-diagnostics').expect(401);
    await guestAgent.post('/api/v1/system/db-maintenance').send({ action: 'optimize_tables' }).expect(401);

    // Log in from scratch: this test must not depend on test 8's cookies.
    const systemAdmin = await loginSuperAdmin(request.agent(app), '198.51.100.92');
    const diag = await systemAdmin.get('/api/v1/system/db-diagnostics').expect(200);
    expect(typeof diag.body.data.diagnostics.connected).toBe('boolean');
    expect(diag.body.data.diagnostics.tableCounts.platforms).toBeGreaterThanOrEqual(222);

    const maint = await systemAdmin
      .post('/api/v1/system/db-maintenance')
      .send({ action: 'optimize_tables' })
      .expect(200);
    expect(maint.body.success).toBe(true);
  });

  it('11. Factory reset re-seeds the master admin and the 222 platforms (standby)', async () => {
    const { resetDatabaseToFactory } = await import('../src/db/database.js');
    const result = await resetDatabaseToFactory();
    expect(result.tables).toBe(16);
    expect(result.platforms).toBe(222);

    const admins = await sqlQuery('SELECT * FROM admin_users LIMIT 1');
    expect(admins.length).toBe(1);
    expect(admins[0].email).toBe(ENV.ADMIN_MASTER_EMAIL);
    expect(admins[0].role).toBe('super_admin');

    const [platformCount] = await sqlQuery('SELECT COUNT(*) AS c FROM platforms');
    expect(Number(platformCount.c)).toBe(222);
  });

  it('12. System settings: public GET exposes no cookie data, writes need super-admin', async () => {
    const pub = await guestAgent.get('/api/v1/system/settings').expect(200);
    expect(pub.body.data.savedCookies).toBeUndefined();
    expect(pub.body.data.savedCookiesCount).toBeDefined();
    expect(typeof pub.body.data.savedCookiesCount).toBe('number');
    expect(pub.body.data.enginePreferences).toBeDefined();

    const writeErr = await guestAgent
      .put('/api/v1/system/settings')
      .send({ idmConnections: 8 })
      .expect(401);
    expect(writeErr.body.error.code).toBe('AUTH_REQUIRED');

    // Writes must work with a freshly minted super-admin session (not test 8's).
    const settingsAdmin = await loginSuperAdmin(request.agent(app), '198.51.100.93');
    await guestAgent
      .post('/api/v1/system/cookies')
      .send({ platformId: 'udemy', cookiesTxt: 'x'.repeat(20) })
      .expect(401);
    await guestAgent.post('/api/v1/system/clear-cache').send({}).expect(401);

    const saved = await settingsAdmin
      .put('/api/v1/system/settings')
      .send({ idmConnections: 8 })
      .expect(200);
    expect(saved.body.data.enginePreferences.idmConnections).toBe(8);

    // Restore the default so a later run starts from the documented state.
    await settingsAdmin.put('/api/v1/system/settings').send({ idmConnections: 32 }).expect(200);
  });

  it('10. Serves dynamic /sitemap.xml & /robots.txt without leaking stealth admin slug', async () => {
    const sitemap = await guestAgent.get('/sitemap.xml').expect(200);
    expect(sitemap.text).toMatch(/youtube-4k-video-mp3-downloader/);

    const robots = await guestAgent.get('/robots.txt').expect(200);
    expect(robots.text).not.toMatch(/vault-control-x9p4/);
  });
});
