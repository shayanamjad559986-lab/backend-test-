import express from 'express';
import { v4 as uuidv4 } from 'uuid';
import { z } from 'zod';
import { ENV } from '../config/env.js';
import {
  sqlQuery,
  odkuTail,
  getDatabaseHealth,
  getDatabaseDiagnostics,
  optimizeDatabaseTables,
  writeSecurityAuditLog,
} from '../db/database.js';
import { AppError, asyncHandler, sendSuccess } from '../utils/errors.js';

// A search box takes PHRASES. Anything that is plainly a URL is rejected with a
// pointer to /download instead of being sent to YouTube as a query.
function looksLikeUrl(value) {
  const raw = String(value || '').trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return true;
  if (/^www\./i.test(raw)) return true;
  // Bare "youtube.com/watch?v=..." style input.
  return /^[a-z0-9-]+(?:\.[a-z0-9-]+)+\/[^\s]*$/i.test(raw);
}
import {
  hashSecret,
  verifySecretHash,
  dummyBcryptCompare,
  signUserAccessToken,
  encryptVaultSecret,
  revokeToken,
} from '../security/cryptoVault.js';
import {
  validateSafeExternalUrlSync,
  assertSafeOutboundUrl,
  normalizeCommonMirrorTypos,
} from '../security/antiSsrfGuard.js';
import {
  getMediaBinariesStatus,
  getActivePlatformsFromDb,
  searchLiveVideos,
  analyzeMediaUrl,
} from '../services/extractorEngine.js';
import {
  proxyRemoteMediaStream,
  streamDirectDownloadPassThrough,
  pipeLivePureJsPreview,
  proxySubtitleDownload,
  streamLocalFileWithRange,
  streamHlsDownloadAsFile,
} from '../services/streamProxyService.js';
import {
  createDownloadTicket,
  serveTicketDownload,
} from '../services/fileDownloadService.js';
import { buildSignedStreamPath } from '../services/streamTickets.js';
import { listLibraryFiles } from '../data/downloadLibrary.js';
import {
  createManagedDownloadJob,
  getDownloadJobById,
  getDownloadJobRawRow,
  listDownloadJobsForUser,
  controlManagedDownloadJob,
  batchControlDownloadJobs,
  clearCompletedJobsGlobally,
  checkAndRecordDailyDownload,
} from '../services/downloadJobManager.js';
import { pushOrUpdateVolatileCard, getAllVolatileCards } from '../services/liveCardBus.js';
import { requireRegisteredUser, requireSuperAdminAuth } from '../middleware/securityMiddleware.js';
import {
  DEFAULT_AD_WATERFALL,
  DEFAULT_SYSTEM_SETTINGS,
  detectPlatformFromUrl,
} from '../data/platformDefinitions.js';
import {
  buildLiveTeraboxM3u8Manifest,
  streamLiveTeraboxDirectDownload,
} from '../services/teraboxEngine.js';
import {
  generateIdmEf2Content,
  triggerLocalWindowsIdmDownload,
  getWindowsIdmStatus,
} from '../services/idmTurboDownloader.js';
import {
  enqueueAnalyticsWrite,
  getBackendTrafficSnapshot,
  runtimeEnginePreferences,
  getPublicEnginePreferences,
  updateRuntimeEnginePreferences,
  resetRuntimeEnginePreferences,
  clearReadThroughCache,
  cachedOrCoalesced,
} from '../services/trafficEngine.js';

export const publicRouter = express.Router();

export async function loadAdWaterfallMapFromDb() {
  return cachedOrCoalesced('sql:ad_waterfall_map', 10000, async () => {
    const rows = await sqlQuery('SELECT zone_key, config_json FROM ad_waterfall_zones');
    if (!rows.length) return DEFAULT_AD_WATERFALL;
    const map = { ...DEFAULT_AD_WATERFALL };
    for (const r of rows) {
      try {
        map[r.zone_key] = JSON.parse(r.config_json);
      } catch {
        // ignore corrupted JSON
      }
    }
    return map;
  });
}

export async function loadSystemSettingsFromDb() {
  return cachedOrCoalesced('sql:system_settings_global', 10000, async () => {
    const rows = await sqlQuery('SELECT setting_json FROM system_settings WHERE setting_key = ?', [
      'global',
    ]);
    if (!rows[0]) return DEFAULT_SYSTEM_SETTINGS;
    try {
      return { ...DEFAULT_SYSTEM_SETTINGS, ...JSON.parse(rows[0].setting_json) };
    } catch {
      return DEFAULT_SYSTEM_SETTINGS;
    }
  });
}

export async function loadWebsitesFromDb() {
  return cachedOrCoalesced('sql:websites_list', 15000, async () => {
    const rows = await sqlQuery('SELECT * FROM websites ORDER BY created_at ASC');
    return rows.map((w) => ({
      id: w.id,
      name: w.name,
      domain: w.domain,
      contentMode: w.content_mode,
      shieldMode: w.content_mode,
      status: w.status,
      monthlyRevenue: Number(w.monthly_revenue),
      monthlyExpense: Number(w.monthly_expense),
      seoScore: Number(w.seo_score),
    }));
  });
}

// High-Traffic Non-Blocking Write-Behind SQL Batcher!
function logAnalyticsEvent(websiteId, eventName, platformId = null, meta = {}) {
  enqueueAnalyticsWrite(
    sqlQuery,
    websiteId || 'site_main_clean',
    eventName,
    platformId,
    meta
  );
}

// 1. Live System Health Probe + Real-Time Backend TX/RX & High-Traffic Pool Telemetry
publicRouter.get(
  '/health',
  asyncHandler(async (_req, res) => {
    const [binaries, database] = await Promise.all([
      getMediaBinariesStatus(),
      getDatabaseHealth(),
    ]);
    return sendSuccess(res, {
      status: 'online',
      service: 'UltraDownloader Universal Downloader Engine',
      version: '10.1.0',
      database,
      binaries,
      traffic: getBackendTrafficSnapshot(),
      enginePreferences: getPublicEnginePreferences(),
      liveRamCardsCount: getAllVolatileCards().length,
      uptimeSeconds: Math.round(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  })
);

publicRouter.get(
  '/system/telemetry',
  asyncHandler(async (_req, res) => {
    const [database, binaries] = await Promise.all([
      getDatabaseHealth(),
      getMediaBinariesStatus(),
    ]);
    return sendSuccess(res, {
      traffic: getBackendTrafficSnapshot(),
      database,
      binaries,
      enginePreferences: getPublicEnginePreferences(),
      liveRamCardsCount: getAllVolatileCards().length,
      uptimeSeconds: Math.round(process.uptime()),
    });
  })
);

// 2. Full Frontend <-> Backend Synced Engine Settings API (IDM, Speed Limiter, TeraBox, Proxy/DoH, SQL)
publicRouter.get(
  '/system/settings',
  asyncHandler(async (_req, res) => {
    // Public-safe fields ONLY: cookie rows/previews are admin-only data and
    // must never leak through this unauthenticated endpoint. Full cookie
    // management lives behind super-admin auth (GET /api/v1/admin/cookies).
    const countRows = await sqlQuery('SELECT COUNT(*) AS cnt FROM encrypted_cookies').catch(
      () => [{ cnt: 0 }]
    );
    return sendSuccess(res, {
      enginePreferences: getPublicEnginePreferences(),
      windowsIdm: getWindowsIdmStatus(),
      savedCookiesCount: Number(countRows[0]?.cnt || 0),
    });
  })
);

publicRouter.put(
  '/system/settings',
  requireSuperAdminAuth,
  asyncHandler(async (req, res) => {
    const updated = updateRuntimeEnginePreferences(req.body || {});
    const now = new Date().toISOString();
    await sqlQuery(
      `INSERT INTO system_settings (setting_key, setting_json, updated_at)
       VALUES (?, ?, ?)
       ${odkuTail(['setting_json', 'updated_at'])}`,
      ['engine_preferences', JSON.stringify(updated), now]
    );
    clearReadThroughCache('analysis:');
    return sendSuccess(res, {
      enginePreferences: updated,
      windowsIdm: getWindowsIdmStatus(),
      persistedInMysql: true,
    });
  })
);

// Live MySQL Database Diagnostics & 1-Click Maintenance (Optimize Tables / Clear Cache / Clean Completed)
publicRouter.get(
  '/system/db-diagnostics',
  requireSuperAdminAuth,
  asyncHandler(async (_req, res) => {
    const [diagnostics, binaries] = await Promise.all([
      getDatabaseDiagnostics(),
      getMediaBinariesStatus(),
    ]);
    return sendSuccess(res, {
      diagnostics,
      binaries,
      // Admin-only route: full paths are allowed here.
      windowsIdm: getWindowsIdmStatus({ includePaths: true }),
      traffic: getBackendTrafficSnapshot(diagnostics),
    });
  })
);

publicRouter.post(
  '/system/db-maintenance',
  requireSuperAdminAuth,
  asyncHandler(async (req, res) => {
    const action = String(req.body?.action || 'optimize_tables');
    let clearedCacheEntries = 0;

    if (action === 'optimize_tables') {
      clearedCacheEntries = clearReadThroughCache();
      await optimizeDatabaseTables();
    } else if (action === 'flush_ram_cache') {
      clearedCacheEntries = clearReadThroughCache();
    } else if (action === 'clear_completed_jobs') {
      await clearCompletedJobsGlobally();
    } else if (action === 'factory_reset_settings') {
      const defaults = resetRuntimeEnginePreferences();
      await sqlQuery(
        `INSERT INTO system_settings (setting_key, setting_json, updated_at)
         VALUES (?, ?, ?)
         ${odkuTail(['setting_json', 'updated_at'])}`,
        ['engine_preferences', JSON.stringify(defaults), new Date().toISOString()]
      );
      clearedCacheEntries = clearReadThroughCache();
    }

    const diagnostics = await getDatabaseDiagnostics();
    return sendSuccess(res, {
      action,
      clearedCacheEntries,
      diagnostics,
      enginePreferences: runtimeEnginePreferences,
      timestamp: new Date().toISOString(),
    });
  })
);

// Save Enrolled Course / TeraBox Netscape Cookies Encrypted in MySQL (AES-256-GCM) directly from Settings!
publicRouter.post(
  '/system/cookies',
  requireSuperAdminAuth,
  asyncHandler(async (req, res) => {
    const platformId = String(req.body?.platformId || 'udemy').trim().toLowerCase();
    const platformLabel = String(req.body?.platformLabel || platformId.toUpperCase()).trim();
    const cookiesTxt = String(req.body?.cookiesTxt || '').trim();
    if (cookiesTxt.length < 10) {
      throw new AppError(400, 'VALIDATION_ERROR', 'Paste valid Netscape cookies.txt lines or session cookie header.');
    }

    const enc = encryptVaultSecret(cookiesTxt);
    const id = `ck-${uuidv4().slice(0, 8)}`;
    const now = new Date().toISOString();
    await sqlQuery('DELETE FROM encrypted_cookies WHERE platform_id = ?', [platformId]);
    await sqlQuery(
      `INSERT INTO encrypted_cookies (
        id, platform_label, platform_id, iv_hex, auth_tag_hex, ciphertext_hex, masked_preview, status, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'Active (AES-256-GCM)', ?)`,
      [
        id,
        platformLabel,
        platformId,
        enc.ivHex,
        enc.authTagHex,
        enc.ciphertextHex,
        `AES-256-GCM (${cookiesTxt.length} chars)`,
        now,
      ]
    );
    clearReadThroughCache('analysis:');
    return sendSuccess(res, { saved: true, id, platformId, platformLabel }, 201);
  })
);

publicRouter.post(
  '/system/clear-cache',
  requireSuperAdminAuth,
  asyncHandler(async (_req, res) => {
    clearReadThroughCache();
    return sendSuccess(res, { cleared: true, timestamp: new Date().toISOString() });
  })
);

// 3. Unified Frontend Bootstrap Config
publicRouter.get(
  '/config/bootstrap',
  asyncHandler(async (req, res) => {
    const [websites, allPlatforms, adWaterfallConfig, settings] = await Promise.all([
      loadWebsitesFromDb(),
      getActivePlatformsFromDb(),
      loadAdWaterfallMapFromDb(),
      loadSystemSettingsFromDb(),
    ]);

    const activeWebsite =
      websites.find((w) => w.id === req.websiteProjectId) || websites[0];

    const enabledPlatforms = allPlatforms.filter((p) => p.isEnabled !== false);
    const contentMode = activeWebsite?.contentMode || 'clean_mainstream';
    const filteredPlatforms =
      contentMode === 'adult_18_only'
        ? enabledPlatforms.filter((p) => p.isAdult || p.category === 'cloud_terabox')
        : contentMode === 'clean_mainstream'
        ? enabledPlatforms.filter((p) => !p.isAdult)
        : enabledPlatforms;

    logAnalyticsEvent(req.websiteProjectId, 'app_visit', null, {});

    return sendSuccess(res, {
      backendMode: 'node_express_lockstep_v8',
      websiteProject: activeWebsite,
      websites,
      contentMode: activeWebsite?.contentMode || 'clean_mainstream',
      platforms: filteredPlatforms,
      adWaterfallConfig,
      settings,
      enginePreferences: getPublicEnginePreferences(),
      traffic: getBackendTrafficSnapshot(),
    });
  })
);

// 4. Public User Registration & Login (Real Bcrypt + SQL Persistence)
publicRouter.post(
  '/auth/register',
  asyncHandler(async (req, res) => {
    // Password policy: 12+ characters, upper+lower+digit (H4).
    const schema = z.object({
      fullName: z.string().min(2).max(120),
      email: z.string().email().max(190),
      password: z
        .string()
        .min(12)
        .max(128)
        .regex(/[a-z]/, 'must contain a lowercase letter')
        .regex(/[A-Z]/, 'must contain an uppercase letter')
        .regex(/\d/, 'must contain a digit'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      const detail = parsed.error.issues[0]?.message || '';
      throw new AppError(
        400,
        'WEAK_PASSWORD',
        `Password must be at least 12 characters and include an uppercase letter, a lowercase letter, and a digit.${
          detail ? ` (${detail})` : ''
        }`
      );
    }

    const emailLower = parsed.data.email.trim().toLowerCase();
    const existing = await sqlQuery('SELECT id FROM users WHERE email = ?', [emailLower]);

    // Duplicate register must NOT disclose that the account exists (no 409
    // oracle, no account created, no token issued). The caller gets the same
    // 200 shape as a successful registration, but no credentials.
    if (existing.length > 0) {
      logAnalyticsEvent(req.websiteProjectId, 'register_duplicate_blocked', null, {});
      return sendSuccess(res, {
        registered: false,
        user: null,
        message:
          'If this email can be registered, you will receive a confirmation. Use "Sign in" if you already have an account.',
      });
    }

    const user = {
      id: `usr-${uuidv4().slice(0, 8)}`,
      fullName: parsed.data.fullName.trim(),
      email: emailLower,
      dailyQuota: 500,
    };
    const passHash = await hashSecret(parsed.data.password);
    await sqlQuery(
      'INSERT INTO users (id, full_name, email, password_hash, daily_quota, created_at) VALUES (?, ?, ?, ?, 500, ?)',
      [user.id, user.fullName, user.email, passHash, new Date().toISOString()]
    );

    const token = signUserAccessToken(user);
    res.cookie('ud_user_jwt', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: ENV.IS_PROD,
      path: '/',
    });
    return sendSuccess(res, { userAccessToken: token, user }, 201);
  })
);

publicRouter.post(
  '/auth/login',
  asyncHandler(async (req, res) => {
    const emailLower = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const rows = await sqlQuery('SELECT * FROM users WHERE email = ?', [emailLower]);
    const row = rows[0];
    // Constant-work comparison: an unknown email still pays one bcrypt compare,
    // so response timing cannot be used to enumerate accounts (H4).
    const passwordOk = row
      ? await verifySecretHash(password, row.password_hash)
      : await dummyBcryptCompare(password);
    if (!row || !passwordOk) {
      throw new AppError(401, 'UNAUTHORIZED', 'Invalid email or password.');
    }

    const user = {
      id: row.id,
      fullName: row.full_name,
      email: row.email,
      dailyQuota: Number(row.daily_quota),
    };
    const token = signUserAccessToken(user);
    res.cookie('ud_user_jwt', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: ENV.IS_PROD,
      path: '/',
    });
    return sendSuccess(res, { userAccessToken: token, user });
  })
);

publicRouter.get(
  '/auth/me',
  requireRegisteredUser,
  asyncHandler(async (req, res) => {
    const rows = await sqlQuery('SELECT id, full_name, email, daily_quota FROM users WHERE id = ?', [
      req.user.sub,
    ]);
    if (!rows[0]) throw new AppError(401, 'UNAUTHORIZED', 'User account not found.');
    return sendSuccess(res, {
      user: {
        id: rows[0].id,
        fullName: rows[0].full_name,
        email: rows[0].email,
        dailyQuota: Number(rows[0].daily_quota),
      },
    });
  })
);

publicRouter.post('/auth/logout', (req, res) => {
  if (req.userToken) revokeToken(req.userToken);
  res.clearCookie('ud_user_jwt', {
    httpOnly: true,
    sameSite: 'lax',
    secure: ENV.IS_PROD,
    path: '/',
  });
  return sendSuccess(res, { loggedOut: true });
});

// 5. User Synced Favorites (Real SQL CRUD)
publicRouter.get(
  '/user/favorites',
  requireRegisteredUser,
  asyncHandler(async (req, res) => {
    const rows = await sqlQuery(
      'SELECT * FROM user_favorites WHERE user_id = ? ORDER BY created_at DESC',
      [req.user.sub]
    );
    return sendSuccess(
      res,
      rows.map((r) => ({
        id: r.id,
        url: r.video_url,
        title: r.title,
        thumbnailUrl: r.thumbnail_url,
        platformId: r.platform_id,
        durationText: r.duration_text,
      }))
    );
  })
);

publicRouter.post(
  '/user/favorites',
  requireRegisteredUser,
  asyncHandler(async (req, res) => {
    const url = String(req.body?.url || '').trim();
    if (!url) throw new AppError(400, 'VALIDATION_ERROR', 'Video URL is required.');
    validateSafeExternalUrlSync(url);

    // Share data is attacker-controlled and rendered to other visitors:
    // the thumbnail must be a real http(s) URL (or our own signed path), and
    // the title is plain text only (no markup / control characters).
    const rawThumb = String(req.body?.thumbnailUrl || '').trim();
    let safeThumb = '';
    if (rawThumb) {
      if (rawThumb.startsWith('/api/v1/stream/')) {
        safeThumb = rawThumb;
      } else if (/^https?:\/\//i.test(rawThumb)) {
        try {
          const u = new URL(rawThumb);
          safeThumb = ['http:', 'https:'].includes(u.protocol) ? u.toString() : '';
        } catch {
          safeThumb = '';
        }
      }
    }

    const rawShareTitle = String(req.body?.title || '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
    const safeTitle = (rawShareTitle || rawUrl).slice(0, 300);

    const existing = await sqlQuery(
      'SELECT id FROM user_favorites WHERE user_id = ? AND video_url = ?',
      [req.user.sub, url]
    );
    if (existing[0]) {
      await sqlQuery('DELETE FROM user_favorites WHERE id = ? AND user_id = ?', [
        existing[0].id,
        req.user.sub,
      ]);
    } else {
      await sqlQuery(
        `INSERT INTO user_favorites (id, user_id, video_url, title, thumbnail_url, platform_id, duration_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          `fav-${uuidv4().slice(0, 8)}`,
          req.user.sub,
          url,
          String(req.body?.title || 'Saved Video').slice(0, 255),
          safeThumb.slice(0, 1024),
          String(req.body?.platformId || 'youtube').slice(0, 64),
          String(req.body?.durationText || '').slice(0, 64),
          new Date().toISOString(),
        ]
      );
    }

    const updated = await sqlQuery(
      'SELECT * FROM user_favorites WHERE user_id = ? ORDER BY created_at DESC',
      [req.user.sub]
    );
    return sendSuccess(
      res,
      updated.map((r) => ({
        id: r.id,
        url: r.video_url,
        title: r.title,
        thumbnailUrl: r.thumbnail_url,
        platformId: r.platform_id,
        durationText: r.duration_text,
      }))
    );
  })
);

// 6. PASTE CAPTURE — CAPTURE ONLY.
//    Creates the in-RAM live card and returns its id. It deliberately does NOT
//    run analyzeMediaUrl in the background: one paste produced two concurrent
//    extraction calls (and two cards) before, and background errors were
//    invisible to the user. The client now awaits this, then calls /analysis
//    with the returned cardId as pasteLeadId.
publicRouter.post(
  '/intake/paste-capture',
  asyncHandler(async (req, res) => {
    const rawUrl = normalizeCommonMirrorTypos(String(req.body?.rawUrl || req.body?.url || '').trim());
    const sourceContext = String(req.body?.sourceContext || 'hero_input').slice(0, 64);

    validateSafeExternalUrlSync(rawUrl);

    const platforms = await getActivePlatformsFromDb();
    const detectedPlat = detectPlatformFromUrl(rawUrl, platforms);
    const cardId = `card-${Date.now()}-${uuidv4().slice(0, 6)}`;
    const nowIso = new Date().toISOString();

    const initialCard = {
      cardId,
      rawUrl,
      canonicalUrl: rawUrl,
      title: `Pasted link (${detectedPlat.displayName})`,
      thumbnailUrl: '',
      platform: detectedPlat,
      platformId: detectedPlat.id,
      platformName: detectedPlat.displayName,
      category: detectedPlat.category,
      durationText: 'Not analyzed yet',
      resolutionLabel: 'Pending',
      estimatedSizeBytes: null,
      streamUrl: '',
      previewPlayer: { streamUrl: '' },
      isAdult: Boolean(detectedPlat.isAdult),
      isSavedToVault: false,
      sourceContext,
      createdAt: nowIso,
      pastedAt: nowIso,
    };

    // pushOrUpdateVolatileCard de-duplicates by URL, so a re-paste of the same
    // URL returns the ORIGINAL cardId (a fresh id would 404 on VIEW/SAVE).
    const storedCard = pushOrUpdateVolatileCard(initialCard);
    logAnalyticsEvent(req.websiteProjectId, 'url_pasted', detectedPlat.id, { sourceContext });

    return sendSuccess(res, storedCard, 201);
  })
);

// 7. LIVE KEYWORD SEARCH — pure Node.js `yt-search` (YouTube search pages).
//    Error semantics: an upstream failure is an ERROR (502 SEARCH_UPSTREAM_FAILED);
//    only a real, answered "zero results" response is a 200 with items: [].
publicRouter.get(
  '/search',
  asyncHandler(async (req, res) => {
    const q = String(req.query.q || '').trim();
    const mode = String(req.query.mode || 'video');
    const sort = String(req.query.sort || 'relevance');
    // The engine fetches up to 80 items; served here as pages of 20.
    const pageSize = 20;
    const page = Math.max(1, Number.parseInt(String(req.query.page || '1'), 10) || 1);

    if (!q) {
      return sendSuccess(res, { items: [], page: 1, hasMore: false, totalResults: 0 });
    }

    // A pasted LINK is not a search query. Answering 200 with zero results made
    // it look like "nothing matched"; tell the client to use the download page.
    if (looksLikeUrl(q)) {
      throw new AppError(
        422,
        'IS_A_LINK',
        'That is a link, not a search phrase. Open the Download page to analyse it.',
        { url: q }
      );
    }

    logAnalyticsEvent(req.websiteProjectId, 'search_executed', 'youtube', { q, mode });
    try {
      const data = await searchLiveVideos({ query: q, mode, sort, limit: 80 });
      const allItems = Array.isArray(data?.items) ? data.items : [];
      const start = (page - 1) * pageSize;
      const items = allItems.slice(start, start + pageSize);
      return sendSuccess(res, {
        items,
        page,
        hasMore: start + items.length < allItems.length,
        totalResults: allItems.length,
        note: data?.note,
        // Multi-platform search: say which sources answered and which did not.
        sources: data?.sources || [],
        failedSources: data?.failedSources,
        keywordSearchablePlatforms: data?.keywordSearchablePlatforms,
        platformsWithoutPublicSearch: data?.platformsWithoutPublicSearch,
      });
    } catch (err) {
      // Typed upstream failure: surface it as an error with a retry-able code.
      throw new AppError(
        502,
        err?.code === 'SEARCH_UPSTREAM_FAILED' ? 'SEARCH_UPSTREAM_FAILED' : 'SEARCH_FAILED',
        err?.code === 'SEARCH_UPSTREAM_FAILED'
          ? err.message
          : `Live search failed: ${err?.message || 'unknown error'}.`,
        { query: q, ...(err?.details || {}) }
      );
    }
  })
);

// 8. Full Multi-Engine URL Analysis (TeraBox free engine + InnerTube/social APIs
//    + universal page sniffer — pure Node.js, no yt-dlp / ffmpeg binaries)
publicRouter.post(
  '/analysis',
  asyncHandler(async (req, res) => {
    const rawUrl = String(req.body?.url || '').trim();
    const selectedPlatformId = String(req.body?.selectedPlatformId || '');
    const pasteLeadId = String(req.body?.pasteLeadId || req.body?.cardId || '');
    const ephemeralCookiesTxt = String(req.body?.ephemeralCookiesTxt || '');
    // "Re-check" (refresh:true) must bypass the 180 s analysis cache.
    const refresh = req.body?.refresh === true || req.body?.refresh === 'true';

    let analysis;
    try {
      analysis = await analyzeMediaUrl({
        rawUrl,
        selectedPlatformId,
        ephemeralCookiesTxt,
        refresh,
      });
    } catch (err) {
      // Always tell the client WHICH platform failed and WHY — never a bare error.
      let detectedPlat = null;
      try {
        const platforms = await getActivePlatformsFromDb();
        detectedPlat = detectPlatformFromUrl(rawUrl, platforms);
      } catch {
        detectedPlat = null;
      }
      let host = '';
      try {
        host = new URL(rawUrl).hostname;
      } catch {
        host = '';
      }
      err.details = {
        ...(err.details || {}),
        platformId: detectedPlat?.id || 'universal_web',
        platformName: detectedPlat?.displayName || host || 'Unknown site',
        host,
        reason: err.message,
      };
      throw err;
    }

    logAnalyticsEvent(req.websiteProjectId, 'video_analyzed', analysis.platform.id, {
      extractorTier: analysis.extractorTier,
    });

    const cardId = pasteLeadId || `card-${Date.now()}-${uuidv4().slice(0, 6)}`;
    const nowIso = new Date().toISOString();

    pushOrUpdateVolatileCard({
      cardId,
      rawUrl,
      canonicalUrl: analysis.canonicalUrl,
      title: analysis.media.title,
      thumbnailUrl: analysis.media.thumbnailUrl,
      platform: analysis.platform,
      platformId: analysis.platform.id,
      platformName: analysis.platform.displayName,
      category: analysis.platform.category,
      durationText: analysis.media.durationText,
      resolutionLabel: analysis.media.maxResolutionLabel,
      estimatedSizeBytes: analysis.media.estimatedBestSizeBytes,
      streamUrl: analysis.media.previewPlayer.streamUrl,
      previewPlayer: { streamUrl: analysis.media.previewPlayer.streamUrl },
      isAdult: Boolean(analysis.media.isAdult),
      isSavedToVault: false,
      sourceContext: 'analyzed',
      createdAt: nowIso,
      pastedAt: nowIso,
    });

    return sendSuccess(res, analysis);
  })
);

// 9. Instant Online Browser Players: TeraPlay HLS + Range Proxy + Live Pipe + Subtitles
publicRouter.get(
  '/stream/terabox-hls',
  asyncHandler(async (req, res) => {
    const surl = String(req.query.surl || '').trim();
    const fsId = String(req.query.fs_id || '').trim();
    const rawUrl = String(
      req.query.url || (surl ? `https://www.terabox.app/sharing/link?surl=${surl}` : '')
    ).trim();
    if (!rawUrl) throw new AppError(400, 'VALIDATION_ERROR', 'Missing TeraBox share URL.');
    const manifest = await buildLiveTeraboxM3u8Manifest(rawUrl, fsId);
    res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
    res.setHeader('Cache-Control', 'no-cache');
    return res.status(200).send(manifest);
  })
);

// Every /stream/* target is validated inside the service: signed ticket or a
// whitelisted upstream host (see streamProxyService.js).
publicRouter.get(
  '/stream/terabox-direct',
  asyncHandler(async (req, res) => {
    await streamLiveTeraboxDirectDownload(req, res);
  })
);

publicRouter.get(
  '/stream/direct-download',
  asyncHandler(async (req, res) => {
    await streamDirectDownloadPassThrough(req, res);
  })
);

publicRouter.get(
  '/stream/direct-download/:fileHint',
  asyncHandler(async (req, res) => {
    await streamDirectDownloadPassThrough(req, res);
  })
);

publicRouter.get(
  '/stream/hls-download',
  asyncHandler(async (req, res) => {
    await streamHlsDownloadAsFile(req, res);
  })
);

// Same handler with a real file name in the path so IDM's browser monitor
// instantly recognises the extension (e.g. `/stream/hls-download/Movie_720p.mp4`).
publicRouter.get(
  '/stream/hls-download/:fileHint',
  asyncHandler(async (req, res) => {
    await streamHlsDownloadAsFile(req, res);
  })
);

publicRouter.get(
  '/stream/proxy',
  asyncHandler(async (req, res) => {
    await proxyRemoteMediaStream(req, res);
  })
);

publicRouter.get(
  '/stream/live-pipe',
  asyncHandler(async (req, res) => {
    await pipeLivePureJsPreview(req, res);
  })
);

publicRouter.get(
  '/stream/subtitle',
  asyncHandler(async (req, res) => {
    await proxySubtitleDownload(req, res);
  })
);

// 10. Direct PC IDM / Chrome Download Trigger + Strict User-Only Download History (`0` Guest History!)
const handleTriggerDirectDownload = asyncHandler(async (req, res) => {
  const originBaseUrl = `${req.protocol}://${req.get('host')}`;
  const job = await createManagedDownloadJob({
    requesterIp: req.clientIp,
    user: req.user,
    originBaseUrl,
    deliveryMode: String(req.body?.deliveryMode || 'auto'),
    title: req.body?.title,
    sourceUrl: String(req.body?.sourceUrl || req.body?.url || ''),
    formatSelector: String(req.body?.formatSelector || 'direct_idm_stream'),
    streamUrl: String(req.body?.streamUrl || ''),
    thumbnailUrl: String(req.body?.thumbnailUrl || ''),
    platformId: String(req.body?.platformId || 'youtube'),
    qualityLabel: String(req.body?.qualityLabel || '1080p'),
    formatExt: String(req.body?.formatExt || 'mp4'),
    totalBytes: Number(req.body?.totalBytes || 0),
  });
  logAnalyticsEvent(req.websiteProjectId, 'download_started', job.platformId, {
    qualityLabel: job.qualityLabel,
    formatExt: job.formatExt,
    savedToHistory: Boolean(job.savedToHistory),
  });
  return sendSuccess(res, job, 201);
});

publicRouter.post('/downloads', handleTriggerDirectDownload);
publicRouter.post('/downloads/trigger', handleTriggerDirectDownload);

// Strictly returns ONLY the logged-in user's download history (`[]` when logged out!)
publicRouter.get(
  '/downloads',
  asyncHandler(async (req, res) => {
    const jobs = await listDownloadJobsForUser(req.user);
    return sendSuccess(res, jobs);
  })
);

// Clean All History (`DELETE /api/v1/downloads`) — removes ALL history rows for logged-in user!
publicRouter.delete(
  '/downloads',
  asyncHandler(async (req, res) => {
    if (!req.user) {
      return sendSuccess(res, { cleaned: true, jobs: [] });
    }
    const jobs = await batchControlDownloadJobs(req.user, 'delete_all');
    return sendSuccess(res, { cleaned: true, jobs });
  })
);

// Batch Toolbar Actions: `clean`, `delete_all`, `delete_completed`
publicRouter.post(
  '/downloads/batch',
  requireRegisteredUser,
  asyncHandler(async (req, res) => {
    const action = String(req.body?.action || 'delete_all');
    const jobs = await batchControlDownloadJobs(req.user, action);
    return sendSuccess(res, { action, jobs });
  })
);

// Instant Direct Send to Windows PC `IDMan.exe` (0 Server Wait -> Full Line Speed!)
publicRouter.post(
  '/downloads/send-direct-idm',
  asyncHandler(async (req, res) => {
    const rawTarget = String(req.body?.streamUrl || req.body?.sourceUrl || '').trim();
    if (!rawTarget) {
      throw new AppError(400, 'VALIDATION_ERROR', 'Missing download stream URL.');
    }
    // Daily limit applies to direct IDM sends too (guest = per-IP, user = per-account).
    await checkAndRecordDailyDownload({ userId: req.user?.sub || req.user?.id || null, requesterIp: req.clientIp });
    // SSRF & open-redirect protection: relative targets must stay strictly under
    // our own /api/v1/{stream,files}/ endpoints (never protocol-relative //evil.com).
    if (rawTarget.startsWith('/')) {
      if (
        rawTarget.startsWith('//') ||
        (!rawTarget.startsWith('/api/v1/stream/') && !rawTarget.startsWith('/api/v1/files/'))
      ) {
        throw new AppError(
          400,
          'INVALID_URL',
          'Relative download target must point to /api/v1/stream/ or /api/v1/files/.'
        );
      }
    } else {
      await assertSafeOutboundUrl(rawTarget, { performDnsCheck: true });
    }
    const cleanName =
      String(req.body?.fileName || 'UltraDownloader_Video.mp4')
        .replace(/[^\p{L}\p{N}\s_.-]/gu, '')
        .trim()
        .replace(/\s+/g, '_') || 'Video.mp4';
    const referer = String(req.body?.sourceUrl || rawTarget);

    const origin = `${req.protocol}://${req.get('host')}`;
    const absoluteTarget = rawTarget.startsWith('/') ? `${origin}${rawTarget}` : rawTarget;

    if (!/^https?:\/\//i.test(absoluteTarget)) {
      throw new AppError(400, 'INVALID_URL', 'Only http:// and https:// download targets are permitted.');
    }
    const launched = triggerLocalWindowsIdmDownload(absoluteTarget, cleanName);
    const ef2Content = generateIdmEf2Content({
      downloadUrl: absoluteTarget,
      referer,
    });

    return sendSuccess(res, {
      ...launched,
      targetUrl: absoluteTarget,
      fileName: cleanName,
      ef2Content,
    });
  })
);

publicRouter.get(
  '/downloads/:id',
  asyncHandler(async (req, res) => {
    if (!req.user) {
      throw new AppError(401, 'AUTH_REQUIRED', 'Sign in required to inspect saved download history.');
    }
    const job = await getDownloadJobById(req.params.id, req.user.sub || req.user.id);
    return sendSuccess(res, job);
  })
);

publicRouter.patch(
  '/downloads/:id',
  asyncHandler(async (req, res) => {
    const updated = await controlManagedDownloadJob(
      req.params.id,
      req.body?.action || 'delete',
      req.user
    );
    return sendSuccess(res, updated);
  })
);

publicRouter.delete(
  '/downloads/:id',
  asyncHandler(async (req, res) => {
    const updated = await controlManagedDownloadJob(req.params.id, 'delete', req.user);
    return sendSuccess(res, updated);
  })
);

publicRouter.get(
  '/downloads/:id/file',
  requireRegisteredUser,
  asyncHandler(async (req, res) => {
    const userId = req.user.sub || req.user.id;
    const rawJob = await getDownloadJobRawRow(req.params.id, userId);
    if (rawJob.local_output_path) {
      const mimeMap = {
        mp4: 'video/mp4',
        webm: 'video/webm',
        mp3: 'audio/mpeg',
        m4a: 'audio/mp4',
        ts: 'video/mp2t',
      };
      const mime = mimeMap[rawJob.format_ext] || 'application/octet-stream';
      return streamLocalFileWithRange(req, res, rawJob.local_output_path, mime, rawJob.file_name);
    }
    if (rawJob.stream_url) {
      // H3 — redirects are restricted to our own /api/v1/stream/ paths or an
      // absolute URL that passes the SSRF guard. A stored `//evil.com` or
      // `javascript:` value must never be echoed back as a Location header.
      const sUrl = String(rawJob.stream_url).trim();
      if (sUrl.startsWith('/')) {
        if (!sUrl.startsWith('/api/v1/stream/') || sUrl.startsWith('//')) {
          throw new AppError(400, 'INVALID_REDIRECT', 'Stored stream URL is not an UltraDownloader stream path.');
        }
        return res.redirect(302, sUrl);
      }
      const safe = await assertSafeOutboundUrl(sUrl, { performDnsCheck: true });
      return res.redirect(302, safe.toString());
    }
    throw new AppError(404, 'DOWNLOAD_NOT_FOUND', 'Stream target unavailable.');
  })
);

// 1-Click IDM `.ef2` Export File (Internet Download Manager Native Multi-Connection Import)
publicRouter.get(
  '/downloads/:id/idm-export',
  requireRegisteredUser,
  asyncHandler(async (req, res) => {
    const userId = req.user.sub || req.user.id;
    const rawJob = await getDownloadJobRawRow(req.params.id, userId);
    const origin = `${req.protocol}://${req.get('host')}`;
    const targetUrl =
      rawJob.stream_url?.startsWith('/') && !rawJob.stream_url.startsWith('//')
        ? `${origin}${rawJob.stream_url}`
        : /^https?:\/\//i.test(String(rawJob.stream_url || ''))
        ? rawJob.stream_url
        : `${origin}/api/v1/downloads/${rawJob.id}/file`;

    const ef2Payload = generateIdmEf2Content({
      downloadUrl: targetUrl,
      referer: rawJob.source_url,
    });
    const safeEf2Name = `${rawJob.file_name.replace(/\.[^.]+$/, '')}_IDM_32x.ef2`;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeEf2Name}"`);
    return res.status(200).send(ef2Payload);
  })
);

// Direct Windows `IDMan.exe` Trigger Endpoint
publicRouter.post(
  '/downloads/:id/open-in-idm',
  requireRegisteredUser,
  asyncHandler(async (req, res) => {
    const userId = req.user.sub || req.user.id;
    const rawJob = await getDownloadJobRawRow(req.params.id, userId);
    const origin = `${req.protocol}://${req.get('host')}`;
    const targetUrl =
      rawJob.stream_url?.startsWith('/') && !rawJob.stream_url.startsWith('//')
        ? `${origin}${rawJob.stream_url}`
        : /^https?:\/\//i.test(String(rawJob.stream_url || ''))
        ? rawJob.stream_url
        : `${origin}/api/v1/downloads/${rawJob.id}/file`;

    const result = triggerLocalWindowsIdmDownload(targetUrl, rawJob.file_name);
    return sendSuccess(res, {
      ...result,
      targetUrl,
      directDownloadUrl: rawJob.stream_url || `/api/v1/downloads/${rawJob.id}/file`,
      idmEf2Url: `/api/v1/downloads/${rawJob.id}/idm-export`,
    });
  })
);

// 10b. SIGNED FILE DOWNLOAD SYSTEM (real bytes, real browser download)
// - POST /files/download-ticket  -> verifies the target & returns a short-lived signed URL
// - GET  /files/download/:name   -> streams the real file with Content-Disposition
// - GET  /files/library          -> authorized public file catalogue
publicRouter.get(
  '/files/library',
  asyncHandler(async (req, res) => {
    return sendSuccess(res, { files: listLibraryFiles() });
  })
);

publicRouter.post(
  '/files/download-ticket',
  asyncHandler(async (req, res) => {
    const origin = `${req.protocol}://${req.get('host')}`;
    const ticket = await createDownloadTicket({
      fileId: req.body?.fileId,
      url: req.body?.url,
      fileName: req.body?.fileName,
      mimeType: req.body?.mimeType,
      sourceUrl: req.body?.sourceUrl,
      title: req.body?.title,
      qualityLabel: req.body?.qualityLabel,
      user: req.user,
      originBaseUrl: origin,
    });
    return sendSuccess(res, ticket, 201);
  })
);

const handleTicketDownload = asyncHandler(async (req, res) => {
  await serveTicketDownload(req, res, req.query.ticket || req.query.t || '');
});

publicRouter.head('/files/download', handleTicketDownload);
publicRouter.get('/files/download', handleTicketDownload);
publicRouter.head('/files/download/:fileHint', handleTicketDownload);
publicRouter.get('/files/download/:fileHint', handleTicketDownload);

// Direct one-click download for a public library file (no ticket round-trip needed
// for plain links; the endpoint still re-validates the registry + file on disk).
publicRouter.get(
  '/files/:fileId/download',
  asyncHandler(async (req, res) => {
    const origin = `${req.protocol}://${req.get('host')}`;
    const ticket = await createDownloadTicket({
      fileId: req.params.fileId,
      user: req.user,
      originBaseUrl: origin,
    });
    const target = new URL(ticket.downloadUrl);
    return res.redirect(302, `${target.pathname}${target.search}`);
  })
);

// 11. Viral Watch-Link Sharing (/v/:shortCode)
publicRouter.post(
  '/share',
  asyncHandler(async (req, res) => {
    const rawUrl = normalizeCommonMirrorTypos(String(req.body?.url || '').trim());
    validateSafeExternalUrlSync(rawUrl);

    const rawStreamUrl = String(req.body?.streamUrl || '').trim();
    let streamUrl = buildSignedStreamPath('/api/v1/stream/live-pipe', rawUrl);
    if (rawStreamUrl) {
      if (rawStreamUrl.startsWith('/api/v1/stream/') && !rawStreamUrl.startsWith('//')) {
        streamUrl = rawStreamUrl;
      } else {
        validateSafeExternalUrlSync(rawStreamUrl);
        streamUrl = rawStreamUrl;
      }
    }

    // Share data is attacker-controlled and rendered to other visitors:
    // the thumbnail must be a real http(s) URL (or our own signed path), and
    // the title is plain text only (no markup / control characters).
    const rawThumb = String(req.body?.thumbnailUrl || '').trim();
    let safeThumb = '';
    if (rawThumb) {
      if (rawThumb.startsWith('/api/v1/stream/')) {
        safeThumb = rawThumb;
      } else if (/^https?:\/\//i.test(rawThumb)) {
        try {
          const u = new URL(rawThumb);
          safeThumb = ['http:', 'https:'].includes(u.protocol) ? u.toString() : '';
        } catch {
          safeThumb = '';
        }
      }
    }

    const rawShareTitle = String(req.body?.title || '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
    const safeTitle = (rawShareTitle || rawUrl).slice(0, 300);

    const shortCode = uuidv4().replace(/-/g, '').slice(0, 7);

    await sqlQuery(
      `INSERT INTO share_links (short_code, source_url, title, platform_id, thumbnail_url, duration_text, stream_url, views, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      [
        shortCode,
        rawUrl,
        safeTitle,
        String(req.body?.platformId || 'youtube').slice(0, 64),
        safeThumb.slice(0, 1024),
        String(req.body?.durationText || '').slice(0, 64),
        streamUrl,
        new Date().toISOString(),
      ]
    );

    logAnalyticsEvent(req.websiteProjectId, 'share_created', req.body?.platformId, { shortCode });
    return sendSuccess(res, { shortCode, sharePath: `/v/${shortCode}` }, 201);
  })
);

publicRouter.get(
  '/share/:shortCode',
  asyncHandler(async (req, res) => {
    const code = String(req.params.shortCode || '').trim();
    const rows = await sqlQuery('SELECT * FROM share_links WHERE short_code = ?', [code]);
    if (!rows[0]) {
      throw new AppError(404, 'NOT_FOUND', `Shared watch link /v/${code} does not exist.`);
    }

    const found = rows[0];
    const prevViews = Number(found.views || 0);
    await sqlQuery('UPDATE share_links SET views = views + 1 WHERE short_code = ?', [code]);
    const nextViews = prevViews + 1;
    logAnalyticsEvent(req.websiteProjectId, 'share_visit', found.platform_id, { shortCode: code });

    return sendSuccess(res, {
      shortCode: found.short_code,
      url: found.source_url,
      title: found.title,
      platformId: found.platform_id,
      thumbnailUrl: found.thumbnail_url,
      durationText: found.duration_text,
      streamUrl: found.stream_url,
      views: nextViews,
    });
  })
);

// 12. 4-Stage Ad Waterfall Config & Hit-Tracked SEO Landing Metadata
publicRouter.get(
  '/ads/waterfall',
  asyncHandler(async (_req, res) => {
    const waterfall = await loadAdWaterfallMapFromDb();
    return sendSuccess(res, waterfall);
  })
);

publicRouter.get(
  '/seo/landing/:slug',
  asyncHandler(async (req, res) => {
    const slug = String(req.params.slug || '').trim().toLowerCase();
    const platforms = await getActivePlatformsFromDb();

    await sqlQuery(
      'UPDATE seo_keywords SET impressions = impressions + 1, clicks = clicks + 1 WHERE slug = ?',
      [slug]
    );
    logAnalyticsEvent(req.websiteProjectId, 'seo_landing_visit', null, { slug });

    const matched = platforms.find((p) => p.seoSlug === slug);
    if (!matched) {
      throw new AppError(404, 'NOT_FOUND', `No tool page exists for "${slug}". Use a supported platform slug or go to /sites.`);
    }

    return sendSuccess(res, {
      slug,
      platform: matched,
      metaTitle: `${matched.displayName} Online Video Player & Downloader — UltraDownloader`,
      metaDescription: `Analyze, preview in browser, and download ${matched.displayName} streams in 4K/1080p MP4 or 320kbps MP3 at 16x IDM speed.`,
    });
  })
);

// 13. Event Tracker & Fake-404 Honeypot Trap Logger
// Allow-listed analytics event names. An unknown name is rejected (400) so the
// table cannot be flooded with arbitrary attacker-chosen strings, and `meta`
// is limited to a <=1 KB, string-only object.
const ALLOWED_ANALYTICS_EVENTS = new Set([
  'page_view',
  'app_visit',
  'share_created',
  'share_visit',
  'seo_landing_visit',
  'analysis_started',
  'analysis_completed',
  'download_started',
  'download_completed',
  'search_performed',
  'favorite_added',
  'vault_saved',
  'ad_waterfall_click',
  'search_executed',
  'url_pasted',
  'video_analyzed',
]);
const MAX_EVENT_META_BYTES = 1024;

publicRouter.post(
  '/events/track',
  asyncHandler(async (req, res) => {
    const eventName = String(req.body?.eventName || 'page_view').trim();
    if (!ALLOWED_ANALYTICS_EVENTS.has(eventName)) {
      throw new AppError(
        400,
        'INVALID_EVENT_NAME',
        `Event "${eventName.slice(0, 64)}" is not a recognised analytics event.`
      );
    }

    const rawMeta = req.body?.meta;
    let meta = {};
    if (rawMeta !== undefined && rawMeta !== null) {
      if (typeof rawMeta !== 'object' || Array.isArray(rawMeta)) {
        throw new AppError(400, 'INVALID_EVENT_META', 'Event meta must be a plain object.');
      }
      const keys = Object.keys(rawMeta);
      if (keys.length > 20) {
        throw new AppError(400, 'INVALID_EVENT_META', 'Event meta may contain at most 20 keys.');
      }
      for (const key of keys) {
        const value = rawMeta[key];
        if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') {
          throw new AppError(400, 'INVALID_EVENT_META', `Event meta value for "${key.slice(0, 32)}" must be a string, number, or boolean.`);
        }
      }
      const serialized = JSON.stringify(rawMeta);
      if (Buffer.byteLength(serialized, 'utf8') > MAX_EVENT_META_BYTES) {
        throw new AppError(400, 'INVALID_EVENT_META', 'Event meta exceeds the 1 KB limit.');
      }
      meta = rawMeta;
    }

    logAnalyticsEvent(req.websiteProjectId, eventName, req.body?.platformId || null, meta);
    return sendSuccess(res, { tracked: true }, 201);
  })
);

publicRouter.post(
  '/security/honeypot',
  asyncHandler(async (req, res) => {
    const attemptedPath = String(req.body?.attemptedPath || '/admin').slice(0, 128);
    await writeSecurityAuditLog(
      'HONEYPOT_TRAP_TRIGGERED',
      req.clientIp,
      req.headers['user-agent'],
      `Blocked probe on decoy route ${attemptedPath} (Fake 404 Served)`
    );
    return sendSuccess(res, { logged: true });
  })
);
