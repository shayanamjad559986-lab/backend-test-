import { v4 as uuidv4 } from 'uuid';
import { Innertube, UniversalCache, Log } from 'youtubei.js';
import * as ytSearchModule from 'yt-search';

// ESM-safe accessor: yt-search is CJS, so the callable may live on `.default`.
// Resolved per call (never cached) so tests can swap the implementation.
const yts = (...args) => {
  const fn = ytSearchModule.default || ytSearchModule;
  return fn(...args);
};

// Test seam: lets the suite inject a stub search implementation without
// touching the module namespace (ESM namespaces are immutable). Never exposed
// through HTTP — only test files import this setter.
let injectedSearchProvider = null;
export function setSearchProviderForTests(fn) {
  injectedSearchProvider = typeof fn === 'function' ? fn : null;
}
const runYtSearch = (options) => (injectedSearchProvider || yts)(options);

Log.setLevel(Log.Level.NONE);
import { sqlQuery } from '../db/database.js';
import { ENV } from '../config/env.js';
import { AppError } from '../utils/errors.js';
import {
  assertSafeOutboundUrl,
  fetchSafeOutbound,
  isHostnameMatch,
  normalizeCommonMirrorTypos,
} from '../security/antiSsrfGuard.js';
import { decryptVaultSecret } from '../security/cryptoVault.js';
import { PLATFORM_DEFINITIONS, detectPlatformFromUrl } from '../data/platformDefinitions.js';
import { isTeraboxEcosystemUrl, analyzeTeraboxShareLink } from './teraboxEngine.js';
import { sniffEmbeddedStreamFromWebPage } from './deepPageSniffer.js';
import { tryExtendedEmbedExtractors } from './extendedEmbedExtractors.js';
import {
  CHROME_DESKTOP_UA,
  YT_ANDROID_UA,
  YT_IOS_UA,
  getWindowsIdmStatus,
} from './idmTurboDownloader.js';
import { cachedOrCoalesced, runtimeEnginePreferences } from './trafficEngine.js';
import { buildSignedStreamPath, signStreamUrl } from './streamTickets.js';
import {
  SEARCH_PROVIDERS,
  SEARCH_SOURCES,
  runAllProviders,
  mergeSearchResults,
  sortSearchResults,
} from './searchProviders.js';

// ============================================================================
// ULTRA-FAST PURE NODE.JS MULTI-PLATFORM STREAM & IDM DIRECT LINK ENGINE
// 100% Zero `yt-dlp.exe` · Zero `.exe` Postinstall Hangs · Direct HTTP 206!
// ============================================================================

let cachedScClientId = { id: '', expiresAt: 0 };

function extractBalancedJson(source, startIndex) {
  let depth = 0;
  let inStr = false;
  let escaped = false;
  const openChar = source[startIndex];
  const closeChar = openChar === '[' ? ']' : '}';
  for (let i = startIndex; i < source.length; i++) {
    const ch = source[i];
    if (inStr) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return source.slice(startIndex, i + 1);
    }
  }
  return '';
}

const KNOWN_DRM_STREAMING_HOSTS = [
  'netflix.com',
  'disneyplus.com',
  'primevideo.com',
  'hulu.com',
  'max.com',
  'hbomax.com',
  'tv.apple.com',
  'open.spotify.com',
  'peacocktv.com',
  'paramountplus.com',
];

let cachedVisitorSession = { visitorData: '', expiresAt: 0, inflight: null };

async function getYoutubeVisitorData() {
  if (cachedVisitorSession.visitorData && Date.now() < cachedVisitorSession.expiresAt) {
    return cachedVisitorSession.visitorData;
  }
  if (cachedVisitorSession.inflight) {
    return cachedVisitorSession.inflight;
  }
  cachedVisitorSession.inflight = (async () => {
    try {
      const yt = await Innertube.create({
        cache: new UniversalCache(false),
        generate_session_locally: true,
      });
      const token = yt.session?.context?.client?.visitorData || '';
      cachedVisitorSession = {
        visitorData: token,
        expiresAt: Date.now() + 25 * 60 * 1000,
        inflight: null,
      };
      return token;
    } catch {
      cachedVisitorSession.inflight = null;
      return '';
    }
  })();
  return cachedVisitorSession.inflight;
}

export async function getMediaBinariesStatus() {
  const winIdm = getWindowsIdmStatus();
  return {
    pureIdmDirectMode: true,
    ytdlpRemoved: true,
    ytdlpInstalled: false,
    ytdlpVersion: 'Removed — Pure Node.js Direct IDM/Chrome Engine',
    ffmpegInstalled: false,
    ffmpegBinaryPath: null,
    ffprobeBinaryPath: null,
    engineMode: 'Pure Node.js Direct IDM/Chrome 32x Stream Engine',
    windowsIdmDetected: winIdm.detected,
    // Binary path intentionally omitted from this public status payload (M6).
    teraboxFreeEngineReady: true,
    idmParallelThreads: runtimeEnginePreferences.idmConnections || 32,
  };
}

export async function getActivePlatformsFromDb() {
  return cachedOrCoalesced('sql:active_platforms_v10', 15000, async () => {
    const rows = await sqlQuery('SELECT * FROM platforms');
    if (!rows.length) {
      return PLATFORM_DEFINITIONS.map((p, idx) => ({ ...p, isEnabled: true, sortOrder: idx + 1 }));
    }

    const dbById = new Map(rows.map((r) => [r.id, r]));
    const extraMetaById = new Map(PLATFORM_DEFINITIONS.map((p) => [p.id, p]));

    const combined = PLATFORM_DEFINITIONS.map((def, idx) => {
      const r = dbById.get(def.id);
      if (!r) return { ...def, isEnabled: true, sortOrder: idx + 1 };
      return {
        ...def,
        id: r.id,
        displayName: r.display_name || def.displayName,
        subtitle: r.subtitle || def.subtitle,
        category: r.category || def.category,
        accentColor: r.accent_color || def.accentColor,
        iconKey: r.icon_key || def.iconKey,
        iconSvg: r.icon_svg || def.iconSvg,
        domains: (() => {
          try {
            const parsed = JSON.parse(r.domains_json || '[]');
            return parsed.length >= def.domains.length ? parsed : def.domains;
          } catch {
            return def.domains;
          }
        })(),
        exampleUrl: r.example_url || def.exampleUrl,
        seoSlug: r.seo_slug || def.seoSlug,
        isAdult: Boolean(r.is_adult ?? def.isAdult),
        isEnabled: Boolean(r.is_enabled),
        supportsSearch: Boolean(r.supports_search ?? def.supportsSearch),
        sortOrder: idx + 1,
      };
    });

    for (const r of rows) {
      if (!extraMetaById.has(r.id)) {
        combined.push({
          id: r.id,
          displayName: r.display_name,
          subtitle: r.subtitle,
          category: r.category,
          accentColor: r.accent_color,
          iconKey: r.icon_key,
          iconSvg: r.icon_svg || '',
          domains: (() => {
            try {
              const parsed = JSON.parse(r.domains_json || '[]');
              return Array.isArray(parsed) ? parsed : [];
            } catch {
              return [];
            }
          })(),
          exampleUrl: r.example_url || '',
          seoSlug: r.seo_slug,
          isAdult: Boolean(r.is_adult),
          isEnabled: Boolean(r.is_enabled),
          supportsSearch: Boolean(r.supports_search),
          sortOrder: 999,
          regionNote: 'Custom',
          authHint: 'free_direct',
          // Admin-registered custom platforms have no dedicated extractor:
          // honest generic capability, never claimed as downloadable.
          capability: 'generic',
          downloadStatus: 'best-effort',
          supportsDownload: false,
        });
      }
    }

    return combined;
  });
}

export function formatDurationSeconds(sec) {
  const n = Number(sec);
  // An UNKNOWN duration is empty — never "Live Stream", which was a claim the
  // extractor could not back up.
  if (!Number.isFinite(n) || n <= 0) return '';
  const s = Math.max(0, Math.round(n));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
  }
  return `${mins}:${String(rem).padStart(2, '0')}`;
}

function classifyResolutionTier(width, height, formatNote = '') {
  const h = Number(height || 0);
  const w = Number(width || 0);
  const maxDim = Math.max(w, h);
  if (h >= 4000 || maxDim >= 7600) return { key: '8k', title: '8K Ultra HD', sub: '4320p', rank: 8 };
  if (h >= 2000 || maxDim >= 3800) return { key: '4k', title: '4K Ultra HD', sub: '2160p', rank: 7 };
  if (h >= 1350 || maxDim >= 2500) return { key: '2k', title: '2K QHD', sub: '1440p', rank: 6 };
  if (h >= 960 || maxDim >= 1900) return { key: '1080p', title: '1080p Full HD', sub: 'FHD', rank: 5 };
  if (h >= 680 || maxDim >= 1200) return { key: '720p', title: '720p HD', sub: 'HD', rank: 4 };
  if (h >= 440) return { key: '480p', title: '480p Standard', sub: 'SD', rank: 3 };
  if (h >= 320) return { key: '360p', title: '360p Medium', sub: 'Fast', rank: 2 };
  return { key: '240p', title: formatNote || '240p Data Saver', sub: 'Low Data', rank: 1 };
}

function buildSafeDownloadFileName(rawTitle, qualitySuffix = 'HD', ext = 'mp4') {
  const cleanBase =
    String(rawTitle || 'Video')
      .replace(/[^\p{L}\p{N}\s_-]/gu, '')
      .trim()
      .replace(/\s+/g, '_')
      .slice(0, 60) || 'Video';
  const cleanQual = String(qualitySuffix || 'HD').replace(/[^a-zA-Z0-9_-]/g, '');
  return `${cleanBase}_${cleanQual}.${ext}`;
}

// Builds a same-origin direct-download path whose upstream URL is HMAC-signed
// (short-lived), so /stream/direct-download is never an anonymous open proxy.
export function wrapDirectPassThroughUrl(directMediaUrl, fileName, referer = '') {
  return buildSignedStreamPath('/api/v1/stream/direct-download', directMediaUrl, {
    filename: fileName,
    referer,
  });
}

export function cookieTxtToHeader(cookieTxt = '') {
  const raw = String(cookieTxt || '').trim();
  if (!raw) return '';
  const pairs = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (trimmed.includes('\t')) {
      const cols = trimmed.split('\t');
      if (cols.length >= 7 && cols[5].trim()) {
        pairs.push(`${cols[5].trim()}=${cols[6].trim()}`);
      }
    } else if (trimmed.includes('=')) {
      pairs.push(trimmed);
    }
  }
  return pairs.join('; ');
}

export async function prepareCookieFileIfAvailable(platformId = '', ephemeralCookiesTxt = '') {
  let cookieContent = String(ephemeralCookiesTxt || '').trim();
  if (!cookieContent && platformId) {
    const candidates = [platformId];
    if (platformId === 'terabox' || platformId.startsWith('terabox')) {
      candidates.push('terabox_app', 'terabox_com', 'terabox', '1024tera');
    }
    for (const candidateId of Array.from(new Set(candidates))) {
      const stored = await sqlQuery(
        'SELECT iv_hex, auth_tag_hex, ciphertext_hex FROM encrypted_cookies WHERE platform_id = ? ORDER BY updated_at DESC LIMIT 1',
        [candidateId]
      ).catch(() => []);
      if (stored[0]) {
        try {
          cookieContent = decryptVaultSecret(stored[0]);
          if (cookieContent) break;
        } catch {
          cookieContent = '';
        }
      }
    }
  }
  return cookieContent;
}

export function normalizeExtractorTarget(rawUrl) {
  let cleaned = normalizeCommonMirrorTypos(String(rawUrl || '').trim());
  try {
    const parsed = new URL(cleaned);
    const host = parsed.hostname.toLowerCase();
    if (isHostnameMatch(host, 'youtu.be')) {
      const vid = parsed.pathname.replace(/^\//, '').split('/')[0];
      if (vid) return `https://www.youtube.com/watch?v=${vid}`;
    }
    if (isHostnameMatch(host, 'youtube.com')) {
      const shortsMatch = /\/shorts\/([a-zA-Z0-9_-]{8,15})/.exec(parsed.pathname);
      if (shortsMatch) return `https://www.youtube.com/watch?v=${shortsMatch[1]}`;
      const embedMatch = /\/embed\/([a-zA-Z0-9_-]{8,15})/.exec(parsed.pathname);
      if (embedMatch) return `https://www.youtube.com/watch?v=${embedMatch[1]}`;
    }
  } catch {
    // pass through
  }
  return cleaned;
}

export function extractYoutubeVideoId(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const h = u.hostname.toLowerCase();
    if (isHostnameMatch(h, 'youtu.be')) {
      return u.pathname.replace(/^\//, '').split('/')[0] || '';
    }
    if (isHostnameMatch(h, 'youtube.com')) {
      if (u.searchParams.get('v')) return u.searchParams.get('v');
      const m = /\/(shorts|embed|live|v)\/([a-zA-Z0-9_-]{8,15})/.exec(u.pathname);
      if (m) return m[2];
    }
  } catch {
    // ignore
  }
  return '';
}

// ============================================================================
// 1. LIVE VIDEO & MUSIC KEYWORD SEARCH (PURE JS `yt-search` — ~600ms!)
// ============================================================================
// Each yt-search page call is bounded: a hanging YouTube request must never
// hold the HTTP request open indefinitely.
const SEARCH_PAGE_TIMEOUT_MS = 8000;

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`)),
      ms
    );
    timer.unref?.();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export async function searchLiveVideos(input, modeArg = 'video', limitArg = 12) {
  const isObj = input && typeof input === 'object';
  const cleanQuery = String(isObj ? input.query || input.q || '' : input || '').trim();
  const mode = String(isObj ? input.mode || 'video' : modeArg || 'video');
  const sort = String(isObj ? input.sort || 'relevance' : 'relevance');
  const limit = Number(isObj ? input.limit || 12 : limitArg || 12);

  if (!cleanQuery) {
    return { items: [], page: 1, hasMore: false, totalResults: 0 };
  }

  const cacheKey = `search:v11:${mode}:${sort}:${limit}:${cleanQuery.toLowerCase()}`;
  return cachedOrCoalesced(cacheKey, 90000, async () => {
    const effectiveQuery = mode === 'music' ? `${cleanQuery} official audio` : cleanQuery;
    // Fetch up to 5 result pages so we can serve 50-80 real items (deduped by video id).
    const wantedPages = Math.max(1, Math.min(5, Math.ceil(limit / 15)));

    // Fan out to YouTube AND every other source that really has a public search
    // API. Each one is independently timed out and failure-isolated.
    const providersPromise = runAllProviders({
      query: cleanQuery,
      limit: Math.min(30, Math.max(10, limit)),
    });

    const settled = await Promise.all(
      Array.from({ length: wantedPages }, (_, i) =>
        withTimeout(
          // yt-search accepts `query`/`search` plus `pageStart`/`pageEnd`.
          // (`page:` is NOT an option — it made every call fail with
          // "no query given", which is why keyword search returned nothing.)
          Promise.resolve().then(() =>
            runYtSearch({ query: effectiveQuery, pageStart: i + 1, pageEnd: i + 1 })
          ),
          SEARCH_PAGE_TIMEOUT_MS,
          `YouTube search page ${i + 1}`
        )
          .then((value) => ({ ok: true, value }))
          .catch((error) => ({
            ok: false,
            error: error?.message || 'YouTube search request failed',
          }))
      )
    );

    const failures = settled.filter((r) => !r.ok);
    const youtubeFailed = failures.length === settled.length;
    const ytFirstError = youtubeFailed
      ? String(failures[0].error || '').split('\n')[0].slice(0, 200)
      : '';

    const seenIds = new Set();
    let videos = [];
    for (const result of settled) {
      if (!result.ok) continue;
      for (const v of Array.isArray(result.value?.videos) ? result.value.videos : []) {
        const vid = v?.videoId || v?.url || v?.title;
        if (!vid || seenIds.has(vid)) continue;
        seenIds.add(vid);
        videos.push(v);
      }
    }

    // Other platforms (Dailymotion / PeerTube / Internet Archive / Reddit).
    const providerRuns = await providersPromise;
    const providerOk = providerRuns.filter((r) => r.ok);
    const providerFailureReasons = providerRuns
      .filter((r) => !r.ok)
      .map((r) => `${r.label}: ${r.error}`);

    // Nothing at all answered -> a real upstream failure, never a fake success.
    if (youtubeFailed && providerOk.length === 0) {
      throw new AppError(
        502,
        'SEARCH_UPSTREAM_FAILED',
        `Search could not reach any source from this server (${ytFirstError || 'no answer'}). ` +
          'This is an upstream network failure, not an empty result list.',
        {
          query: cleanQuery,
          attempts: settled.length + providerRuns.length,
          youtubeErrors: failures.map((f) => f.error),
          sourceErrors: providerFailureReasons,
        }
      );
    }

    // YouTube results first, then the other platforms' (already fault-isolated).
    let merged = mergeSearchResults([
      videos.map((v) => ({
        id: v.videoId || uuidv4().slice(0, 8),
        title: v.title || cleanQuery,
        url: v.url || `https://www.youtube.com/watch?v=${v.videoId}`,
        durationSeconds: Number(v.seconds || 0),
        durationText: v.timestamp || formatDurationSeconds(v.seconds || 0),
        uploader: v.author?.name || 'Unknown creator',
        channelName: v.author?.name || 'Unknown creator',
        viewCount: Number(v.views || 0),
        // Unknown view counts are left EMPTY — never invented as "Live Verified".
        viewCountText: v.views ? `${Number(v.views).toLocaleString()} views` : '',
        thumbnailUrl: v.thumbnail || v.image || '',
        // `ytmusic` / `archiveorg` were returned as platform ids but exist in no
        // registry entry; map them onto the real ids the UI can resolve.
        platformId: 'youtube',
        platformName: mode === 'music' ? 'YouTube Music' : 'YouTube',
        source: 'youtube',
      })),
      ...providerOk.map((r) => r.items),
    ]);

    // A relevance sort keeps the YouTube lead; other sorts are global.
    if (sort === 'views' || sort === 'duration_desc') {
      merged = sortSearchResults(merged, sort);
    }

    const totalResults = merged.length;
    // hasMore must be computed from the UNSLICED total.
    const truncated = merged.slice(0, limit);
    const hasMore = totalResults > truncated.length;

    // Per-source report: the UI can show exactly which platforms answered.
    const sources = [
      {
        id: 'youtube',
        label: 'YouTube',
        ok: !youtubeFailed,
        count: videos.length,
        error: youtubeFailed ? ytFirstError : '',
      },
      ...providerRuns.map((r) => ({
        id: r.id,
        label: r.label,
        ok: r.ok,
        count: r.count,
        error: r.error || '',
      })),
    ];

    // Platforms that have no public keyword search — stated, not disguised.
    const searchableSourceIds = new Set(SEARCH_SOURCES.map((s) => s.id));
    const unsupportedCount = PLATFORM_DEFINITIONS.filter(
      (p) => !searchableSourceIds.has(p.id)
    ).length;

    const items = truncated;

    // A genuine zero-result answer (every source replied, nothing matched).
    const note = items.length
      ? undefined
      : 'Every search source answered this query with zero results.';

    return {
      items,
      page: 1,
      hasMore,
      totalResults,
      note,
      // Which platforms actually answered, and why any did not.
      sources,
      failedSources: sources.filter((s) => !s.ok).length || undefined,
      // Stated plainly so nobody assumes Instagram/TikTok keyword search exists.
      keywordSearchablePlatforms: SEARCH_SOURCES.length,
      platformsWithoutPublicSearch: unsupportedCount,
    };
  });
}

// ============================================================================
// 2. DIRECT MEDIA URL INSPECTOR (.mp4 / .mkv / .webm / .m3u8 / .mp3 / .m4a)
// ============================================================================
async function inspectDirectMediaUrl(url, platform, fallbackTitle = '', fallbackThumb = '') {
  let contentLength = 0;
  let contentType = 'video/mp4';
  try {
    const headRes = await fetchSafeOutbound(url, {
      method: 'GET',
      headers: { 'User-Agent': CHROME_DESKTOP_UA, Range: 'bytes=0-1' },
      redirect: 'follow',
      signal: AbortSignal.timeout(8000),
    });
    contentType = headRes.headers.get('content-type') || 'video/mp4';
    const cr = headRes.headers.get('content-range') || '';
    if (cr.includes('/')) {
      contentLength = Number(cr.split('/')[1]) || 0;
    } else {
      contentLength = Number(headRes.headers.get('content-length') || 0);
    }
    headRes.body?.cancel?.();
  } catch {
    // non-blocking metadata probe
  }

  const parsedPath = new URL(url).pathname;
  const rawName = decodeURIComponent(parsedPath.split('/').pop() || 'Direct_Media_Stream')
    .replace(/\.(mp4|mkv|webm|m3u8|mp3|m4a)$/i, '')
    .replace(/[_-]+/g, ' ')
    .trim();
  const title = fallbackTitle || rawName || 'Direct High-Speed Media Stream';
  const isHls = /\.m3u8(\?|$)/i.test(url) || contentType.includes('mpegurl');
  const isAudio = /\.(mp3|m4a|ogg|wav|aac|flac)(\?|$)/i.test(url) || contentType.startsWith('audio/');
  // Derive the extension from the URL itself (with the content-type as a
  // fallback) instead of forcing `.mp4` onto every non-audio file.
  const extFromPath = (() => {
    const m = /\.(mp4|mkv|webm|m3u8|ts|mp3|m4a|ogg|wav|aac|flac)(\?|$)/i.exec(
      new URL(url).pathname
    );
    return m ? m[1].toLowerCase() : '';
  })();
  const extFromType = (() => {
    const t = String(contentType).toLowerCase();
    if (t.includes('mpegurl')) return 'm3u8';
    if (t.includes('matroska')) return 'mkv';
    if (t.includes('webm')) return 'webm';
    if (t.includes('mp2t')) return 'ts';
    if (t.includes('mpeg')) return 'mp3';
    if (t.includes('mp4') || t.includes('audio/m4a')) return 'm4a';
    if (t.includes('mp4')) return 'mp4';
    return '';
  })();
  const ext = isHls ? 'ts' : extFromPath === 'm3u8' ? 'ts' : extFromPath || extFromType || 'mp4';

  const dlFileName = buildSafeDownloadFileName(title, isHls ? 'HLS_Stream' : 'Direct_Original', ext);
  const passUrl = isHls
    ? buildSignedStreamPath(`/api/v1/stream/hls-download/${encodeURIComponent(dlFileName)}`, url)
    : wrapDirectPassThroughUrl(url, dlFileName, url);
  const proxyUrl = buildSignedStreamPath('/api/v1/stream/proxy', url);

  return {
    extractorTier: 'Direct IDM / Chrome HTTP 206 Stream Engine',
    platform,
    canonicalUrl: url,
    media: {
      id: `direct-${uuidv4().slice(0, 8)}`,
      title,
      uploader: new URL(url).hostname,
      durationSeconds: 0,
      durationText: isHls ? 'Live HLS Stream' : 'Direct Media',
      viewCount: null,
      viewCountText: contentLength
        ? `${(contentLength / 1048576).toFixed(1)} MB Direct CDN`
        : 'Direct CDN Ready',
      thumbnailUrl: fallbackThumb || '',
      maxResolutionLabel: isAudio ? '320kbps Audio' : 'Original Direct HD',
      estimatedBestSizeBytes: contentLength || null,
      isAdult: Boolean(platform?.isAdult),
      previewPlayer: {
        mode: isHls ? 'hls_proxy' : 'direct_range_proxy',
        streamUrl: proxyUrl,
      },
    },
    streams: {
      videoAudio: isAudio
        ? []
        : [
            {
              formatId: 'direct-original-hd',
              formatSelector: 'direct_http_stream',
              label: 'Original Full Quality — Direct PC IDM / Chrome Download',
              qualityKey: '1080p',
              qualityTitle: 'Original HD',
              qualitySub: 'IDM 32x / Chrome Direct',
              height: 1080,
              fps: null,
              formatExt: ext,
              hasAudio: true,
              hasVideo: true,
              requiresMux: false,
              badge: 'Direct IDM / Chrome',
              sizeBytes: contentLength || null,
              directCdnUrl: url,
              streamUrl: passUrl,
            },
          ],
      videoOnly: [],
      audioOnly: [
        {
          formatId: 'direct-audio-stream',
          formatSelector: 'direct_http_audio',
          label: 'Direct Audio Track — PC IDM / Chrome Download',
          qualityKey: 'audio_mp3_320',
          qualityTitle: 'Original Audio',
          qualitySub: isAudio ? 'Native MP3/M4A' : 'Direct Stream',
          height: null,
          fps: null,
          formatExt: isAudio ? ext || 'mp3' : ext,
          hasAudio: true,
          hasVideo: false,
          badge: 'Direct Audio',
          sizeBytes: contentLength || null,
          directCdnUrl: url,
          streamUrl: passUrl,
        },
      ],
      subtitles: [],
    },
    folderItems: [],
  };
}

// ============================================================================
// 3. PURE NODE.JS YOUTUBE & SHORTS DIRECT INNERTUBE RESOLVER (~250ms!)
// Returns real unencrypted googlevideo.com HTTP 206 URLs for PC IDM & Chrome!
// ============================================================================
async function extractYoutubeDirectStreams(videoId, canonicalUrl, platform) {
  const visitorData = await getYoutubeVisitorData();

  const clients = [
    {
      name: 'ANDROID',
      ua: YT_ANDROID_UA,
      id: '3',
      body: {
        clientName: 'ANDROID',
        clientVersion: '20.10.38',
        androidSdkVersion: 34,
        osName: 'Android',
        osVersion: '14',
        visitorData,
        hl: 'en',
        gl: 'US',
      },
    },
    {
      name: 'IOS',
      ua: YT_IOS_UA,
      id: '5',
      body: {
        clientName: 'IOS',
        clientVersion: '20.10.4',
        deviceMake: 'Apple',
        deviceModel: 'iPhone16,2',
        osName: 'iPhone',
        osVersion: '18.3.2.22D82',
        visitorData,
        hl: 'en',
        gl: 'US',
      },
    },
    {
      // Third fallback: the plain web client. It often succeeds when the mobile
      // clients are rejected (no PO token required for most public videos).
      name: 'WEB',
      ua: CHROME_DESKTOP_UA,
      id: '1',
      body: {
        clientName: 'WEB',
        clientVersion: '2.20250101.00.00',
        ...(visitorData ? { visitorData } : {}),
        hl: 'en',
        gl: 'US',
      },
    },
  ];

  const responses = await Promise.all(
    clients.map((c) =>
      fetchSafeOutbound('https://www.youtube.com/youtubei/v1/player?prettyPrint=false', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': c.ua,
          'X-YouTube-Client-Name': c.id,
          'X-YouTube-Client-Version': c.body.clientVersion,
          ...(visitorData ? { 'X-Goog-Visitor-Id': visitorData } : {}),
        },
        body: JSON.stringify({
          videoId,
          context: { client: c.body },
          contentCheckOk: true,
          racyCheckOk: true,
        }),
        signal: AbortSignal.timeout(12000),
      })
        .then((r) => r.json())
        .catch((err) => ({ __networkError: err?.cause?.code || err?.code || err?.message || 'NETWORK_ERROR' }))
    )
  );

  const okPayloads = responses.filter(
    (p) =>
      p?.playabilityStatus?.status === 'OK' &&
      (p?.streamingData?.formats?.length || p?.streamingData?.adaptiveFormats?.length)
  );

  if (!okPayloads.length) {
    // Distinguish "our server cannot reach YouTube" from "YouTube refuses this
    // specific video" — the user gets an honest, specific reason either way.
    const networkErrors = responses.map((p) => p?.__networkError).filter(Boolean);
    if (networkErrors.length === responses.length) {
      throw new AppError(
        503,
        'UPSTREAM_UNREACHABLE',
        `YouTube could not be reached from this server (${networkErrors[0]}). Check the server's internet connection / DNS and try again.`,
        { platformId: 'youtube', videoId, networkErrors }
      );
    }
    const upstreamReason = responses.find((p) => p?.playabilityStatus?.reason)?.playabilityStatus
      ?.reason;
    const reason = upstreamReason
      ? `YouTube refused this video: ${upstreamReason}`
      : 'Unable to extract YouTube direct streams (YouTube refused every client).';
    throw new AppError(422, 'EXTRACTION_FAILED', reason, {
      platformId: 'youtube',
      videoId,
      upstreamReason: upstreamReason || null,
      clientsTried: clients.map((c) => c.name),
      playabilityStatus: responses.map((p) => p?.playabilityStatus?.status).filter(Boolean),
    });
  }

  const primary = okPayloads[0];
  const details = primary.videoDetails || {};
  const title = details.title || 'YouTube Video';
  const durationSec = Number(details.lengthSeconds || 0);
  const viewCount = details.viewCount ? Number(details.viewCount) : null;
  const thumbs = details.thumbnail?.thumbnails || [];
  const bestThumb =
    thumbs[thumbs.length - 1]?.url || `https://i.ytimg.com/vi/${videoId}/maxresdefault.jpg`;

  const combinedFormats = [];
  const adaptiveFormats = [];
  let hlsManifestUrl = '';

  for (const payload of okPayloads) {
    if (!hlsManifestUrl && payload.streamingData?.hlsManifestUrl) {
      hlsManifestUrl = payload.streamingData.hlsManifestUrl;
    }
    for (const f of payload.streamingData?.formats || []) {
      if (f.url) combinedFormats.push(f);
    }
    for (const f of payload.streamingData?.adaptiveFormats || []) {
      if (f.url) adaptiveFormats.push(f);
    }
  }

  const videoAudio = [];
  const seenVa = new Set();
  const seenAdaptiveInVa = new Set();

  // 1) Combined Progressive Video + Audio MP4 (100% single file with sound for Chrome & PC IDM!)
  for (const f of combinedFormats.sort((a, b) => Number(b.height || 0) - Number(a.height || 0))) {
    const tier = classifyResolutionTier(f.width, f.height, f.qualityLabel);
    if (seenVa.has(tier.key)) continue;
    seenVa.add(tier.key);
    const bytes = Number(f.contentLength || 0) || Math.round(((Number(f.bitrate || 650000)) / 8) * durationSec) || null;
    const dlName = buildSafeDownloadFileName(title, `${tier.key}_VideoAudio`, 'mp4');
    videoAudio.push({
      formatId: `yt-va-${f.itag}`,
      formatSelector: `itag_${f.itag}`,
      label: `${tier.title} — Direct Combined MP4 (Video + Audio)`,
      qualityKey: tier.key,
      qualityTitle: `${tier.title} (With Sound)`,
      qualitySub: '1-Click IDM / Chrome MP4',
      height: f.height || 360,
      fps: f.fps || 30,
      formatExt: 'mp4',
      hasAudio: true,
      hasVideo: true,
      requiresMux: false,
      badge: 'Video + Sound MP4',
      sizeBytes: bytes,
      directCdnUrl: f.url,
      streamUrl: wrapDirectPassThroughUrl(f.url, dlName),
    });
  }

  // 2) High-Resolution 4K / 2K / 1080p / 720p / 480p Direct Streams (HTTP 206 multi-thread ready!)
  const videoOnly = [];
  const seenHeight = new Set();
  const sortedAdaptiveVideos = adaptiveFormats
    .filter((f) => String(f.mimeType || '').startsWith('video/'))
    .sort((a, b) => {
      const hDiff = Number(b.height || 0) - Number(a.height || 0);
      if (hDiff !== 0) return hDiff;
      const aMp4 = String(a.mimeType).includes('mp4') ? 1 : 0;
      const bMp4 = String(b.mimeType).includes('mp4') ? 1 : 0;
      if (bMp4 !== aMp4) return bMp4 - aMp4;
      return Number(b.bitrate || 0) - Number(a.bitrate || 0);
    });

  for (const f of sortedAdaptiveVideos) {
    const h = Number(f.height || 0);
    if (!h) continue;
    const tier = classifyResolutionTier(f.width, f.height, f.qualityLabel);
    const ext = String(f.mimeType || '').includes('mp4') ? 'mp4' : 'webm';
    const bytes = Number(f.contentLength || 0) || null;

    // Video-only adaptive formats have NO audio track: they belong in
    // `videoOnly` (requiresMux) and must never masquerade as "with sound".
    const voKey = `${h}-${ext}`;
    if (!seenHeight.has(voKey)) {
      seenHeight.add(voKey);
      const dlName = buildSafeDownloadFileName(title, `${h}p_Stream`, ext);
      videoOnly.push({
        formatId: `yt-vo-${f.itag}`,
        formatSelector: `itag_${f.itag}`,
        label: `${h}p ${f.fps && f.fps > 30 ? `${f.fps}fps ` : ''}Direct ${ext.toUpperCase()}`,
        qualityKey: `${h}p`,
        qualityTitle: `${h}p`,
        qualitySub: ext.toUpperCase(),
        height: h,
        fps: f.fps || 30,
        formatExt: ext,
        hasAudio: false,
        hasVideo: true,
        requiresMux: true,
        badge: 'Direct CDN (video only)',
        sizeBytes: bytes,
        directCdnUrl: f.url,
        streamUrl: wrapDirectPassThroughUrl(f.url, dlName),
      });
    }
  }

  videoAudio.sort((a, b) => {
    // Ranking: Video+Audio combined first, then video-only, pure-audio last —
    // so the default pick is ALWAYS a real video with sound, never an audio track.
    const rank = (s) => (s.hasVideo && s.hasAudio ? 3 : s.hasVideo ? 2 : 1);
    if (rank(a) !== rank(b)) return rank(b) - rank(a);
    return Number(b.height || 0) - Number(a.height || 0);
  });

  // Dedupe every stream list by its actual CDN URL (same file must never appear twice).
  const dedupeBySource = (list) => {
    const seen = new Set();
    return list.filter((item) => {
      const key = item?.directCdnUrl || item?.streamUrl || item?.formatId || '';
      if (!key || seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  };

  // 3) High-Bitrate Direct Audio Only Tracks (M4A / WebM)
  const audioOnly = [];
  const audioFormats = adaptiveFormats
    .filter((f) => String(f.mimeType || '').startsWith('audio/'))
    .sort((a, b) => Number(b.bitrate || 0) - Number(a.bitrate || 0));

  for (const af of audioFormats.slice(0, 3)) {
    const isM4a = String(af.mimeType || '').includes('mp4');
    const ext = isM4a ? 'm4a' : 'webm';
    const kbps = Math.max(64, Math.round(Number(af.bitrate || 128000) / 1000));
    const dlName = buildSafeDownloadFileName(title, `${kbps}kbps_Audio`, ext);
    audioOnly.push({
      formatId: `yt-ao-${af.itag}`,
      formatSelector: `itag_${af.itag}`,
      label: `Audio Only — ${kbps}kbps ${ext.toUpperCase()} Direct Stream`,
      qualityKey: `audio_${af.itag}`,
      qualityTitle: `${kbps}kbps`,
      qualitySub: `Direct ${ext.toUpperCase()}`,
      height: null,
      fps: null,
      formatExt: ext,
      hasAudio: true,
      hasVideo: false,
      badge: `${kbps}kbps Audio`,
      sizeBytes: Number(af.contentLength || 0) || null,
      directCdnUrl: af.url,
      streamUrl: wrapDirectPassThroughUrl(af.url, dlName),
    });
  }

  // 4) Subtitles / Captions
  const captionTracks =
    primary.captions?.playerCaptionsTracklistRenderer?.captionTracks || [];
  const subtitles = captionTracks.slice(0, 12).map((c) => {
    const vttUrl = c.baseUrl.includes('fmt=') ? c.baseUrl : `${c.baseUrl}&fmt=vtt`;
    const lang = c.languageCode || 'en';
    const name = c.name?.simpleText || c.name?.runs?.[0]?.text || lang.toUpperCase();
    return {
      lang,
      label: `${name} (VTT)`,
      ext: 'vtt',
      downloadUrl: buildSignedStreamPath('/api/v1/stream/subtitle', vttUrl, { lang }),
    };
  });

  // A `signatureCipher`-only payload has formats but no usable `url`: claiming
  // success there produced an empty result labelled "HD MP4". Fail honestly.
  if (videoAudio.length === 0 && videoOnly.length === 0 && audioOnly.length === 0) {
    if (!hlsManifestUrl) {
      throw new AppError(
        422,
        'EXTRACTION_FAILED',
        'YouTube returned only ciphered formats for this video and no playable HLS manifest could be resolved.',
        { platformId: 'youtube', videoId, cipheredOnly: true }
      );
    }
  }

  const bestPreviewSource = combinedFormats[0]?.url || hlsManifestUrl || sortedAdaptiveVideos[0]?.url;
  const previewMode = combinedFormats[0]?.url
    ? 'direct_range_proxy'
    : hlsManifestUrl
    ? 'hls_proxy'
    : 'direct_range_proxy';

  return {
    extractorTier: 'Pure Node.js Direct IDM / Chrome 32x Stream Engine',
    platform,
    canonicalUrl,
    media: {
      id: videoId,
      title,
      uploader: details.author || 'YouTube Channel',
      durationSeconds: durationSec,
      durationText: formatDurationSeconds(durationSec),
      viewCount,
      viewCountText: viewCount ? `${viewCount.toLocaleString()} views` : '',
      thumbnailUrl: bestThumb,
      maxResolutionLabel: videoAudio[0]?.qualityTitle || 'HD MP4',
      estimatedBestSizeBytes: videoAudio[0]?.sizeBytes || null,
      isAdult: false,
      previewPlayer: {
        mode: previewMode,
        streamUrl: bestPreviewSource
          ? buildSignedStreamPath('/api/v1/stream/proxy', bestPreviewSource)
          : '',
      },
    },
    streams: {
      videoAudio: dedupeBySource(videoAudio),
      videoOnly: dedupeBySource(videoOnly),
      audioOnly: dedupeBySource(audioOnly),
      subtitles,
    },
    folderItems: [],
  };
}

// ============================================================================
// 4. DEDICATED PURE-JS SOCIAL & FEDERATED API EXTRACTORS
// Covers PeerTube, TikTok (No-Watermark HD), Twitter/X, Reddit, Vimeo, Dailymotion!
// ============================================================================
// ============================================================================
// DAILYMOTION (player metadata API) — works for dailymotion.com & dai.ly links
// ============================================================================
async function tryDailymotionExtractor(healedUrl, platform) {
  let parsed;
  try {
    parsed = new URL(healedUrl);
  } catch {
    return null;
  }
  const host = parsed.hostname.toLowerCase();
  if (!isHostnameMatch(host, 'dailymotion.com') && !isHostnameMatch(host, 'dai.ly')) return null;

  let videoId = '';
  // New format: /video/<id> · Embed: /embed/video/<id> · Old: /video/<slug>/<id>
  const newFormat = /\/(?:video|embed\/video|hub)\/([a-zA-Z0-9]{6,})(?:[/?#]|$)/.exec(parsed.pathname);
  const oldFormat = /\/(?:video|embed\/video|hub)\/[^/]+\/([a-zA-Z0-9]{6,})(?:[/?#]|$)/.exec(parsed.pathname);
  if (oldFormat) videoId = oldFormat[1];
  else if (newFormat) videoId = newFormat[1];
  if (isHostnameMatch(host, 'dai.ly')) videoId = parsed.pathname.replace(/\//g, '');
  if (!videoId) return null;

  const metaRes = await fetchSafeOutbound(`https://www.dailymotion.com/player/metadata/video/${videoId}`, {
    headers: { 'User-Agent': CHROME_DESKTOP_UA, Accept: 'application/json' },
    signal: AbortSignal.timeout(12000),
  }).catch(() => null);
  if (!metaRes?.ok) return null;

  const meta = await metaRes.json().catch(() => null);
  if (!meta) return null;

  const auto = Array.isArray(meta.qualities?.auto) ? meta.qualities.auto : [];
  const mp4s = auto.filter((q) => /mp4/i.test(String(q.type || '')) && /^https?:/i.test(String(q.url || '')));
  const hls = auto.find((q) => /mpegurl/i.test(String(q.type || '')) && /^https?:/i.test(String(q.url || '')));

  if (mp4s.length === 0 && !hls?.url) return null;

  const title = String(meta.title || 'Dailymotion Video').trim();
  const thumbnailUrl = String(meta.thumbnail_url || '').trim();
  const durationText = meta.duration ? `${Math.floor(meta.duration / 60)}m ${meta.duration % 60}s` : 'Video';
  const canonicalDmUrl = `https://www.dailymotion.com/video/${videoId}`;

  const sources = mp4s.length > 0 ? mp4s : [hls];
  const videoAudio = sources.map((item, index) => {
    const isHls = /mpegurl/i.test(String(item.type || ''));
    const qualityLabel = String(item.quality || (isHls ? 'Auto HLS' : index === 0 ? 'HD' : `${index + 1}`)).toUpperCase();
    return {
      formatId: `dm-${qualityLabel}-${index}`,
      formatSelector: 'direct_idm_stream',
      qualityKey: qualityLabel,
      qualityTitle: `${qualityLabel} (Dailymotion)`,
      qualitySub: isHls ? 'HLS Stream' : 'Progressive MP4',
      formatExt: isHls ? 'ts' : 'mp4',
      hasVideo: true,
      hasAudio: true,
      requiresMux: false,
      sizeBytes: 0,
      directCdnUrl: item.url,
      streamUrl: buildSignedStreamPath(
        isHls
          ? '/api/v1/stream/hls-download/Dailymotion_Stream.ts'
          : '/api/v1/stream/direct-download/Dailymotion_Video.mp4',
        item.url,
        { referer: canonicalDmUrl }
      ),
    };
  });

  return {
    platform,
    canonicalUrl: canonicalDmUrl,
    extractorTier: 'dailymotion_metadata',
    media: {
      title,
      thumbnailUrl,
      durationText,
      maxResolutionLabel: 'HD',
      estimatedBestSizeBytes: 0,
      isAdult: false,
      subtitles: [],
      previewPlayer: {
        mode: videoAudio[0].formatExt === 'ts' ? 'hls_proxy' : 'direct_range_proxy',
        streamUrl: buildSignedStreamPath('/api/v1/stream/proxy', videoAudio[0].directCdnUrl, {
          referer: canonicalDmUrl,
        }),
      },
      streams: { videoWithAudio: videoAudio, videoOnly: [], audioOnly: [] },
    },
    streams: { videoAudio, videoOnly: [], audioOnly: [] },
  };
}

async function tryDedicatedSocialApiExtractors(healedUrl, platform, cookieHeader = '') {
  const parsed = new URL(healedUrl);
  const host = parsed.hostname.toLowerCase();

  // A) PeerTube Open REST API (`/videos/watch/<uuid>` or `/w/<uuid>`)
  const peerMatch = /\/(?:videos\/watch|w)\/([a-zA-Z0-9-]{8,40})/.exec(parsed.pathname);
  if (peerMatch) {
    const vid = peerMatch[1];
    const apiRes = await fetchSafeOutbound(`${parsed.origin}/api/v1/videos/${vid}`, {
      headers: { 'User-Agent': CHROME_DESKTOP_UA, Accept: 'application/json' },
      signal: AbortSignal.timeout(10000),
    }).catch(() => null);
    if (apiRes?.ok) {
      const meta = await apiRes.json().catch(() => null);
      if (meta) {
      const rawFiles = [
        ...(Array.isArray(meta.files) ? meta.files : []),
        ...(Array.isArray(meta.streamingPlaylists?.[0]?.files)
          ? meta.streamingPlaylists[0].files
          : []),
      ];
      if (rawFiles.length > 0) {
        const title = meta.name || 'PeerTube Video';
        const videoAudio = rawFiles
          .sort((a, b) => Number(b.resolution?.id || 0) - Number(a.resolution?.id || 0))
          .map((f, i) => {
            const h = Number(f.resolution?.id || 720);
            const tier = classifyResolutionTier(0, h, f.resolution?.label);
            const dlUrl = f.fileDownloadUrl || f.fileUrl;
            const dlName = buildSafeDownloadFileName(title, `${h}p`, 'mp4');
            return {
              formatId: `pt-${h}-${i}`,
              formatSelector: `peertube_${h}p`,
              label: `${tier.title} — Direct MP4 (Video + Audio)`,
              qualityKey: tier.key,
              qualityTitle: tier.title,
              qualitySub: 'IDM 32x / Chrome Direct',
              height: h,
              fps: f.fps || 30,
              formatExt: 'mp4',
              hasAudio: true,
              hasVideo: true,
              requiresMux: false,
              badge: 'Direct MP4',
              sizeBytes: Number(f.size || 0) || null,
              directCdnUrl: dlUrl,
              streamUrl: wrapDirectPassThroughUrl(dlUrl, dlName, healedUrl),
            };
          });

        const capsRes = await fetchSafeOutbound(`${parsed.origin}/api/v1/videos/${vid}/captions`, {
          headers: { 'User-Agent': CHROME_DESKTOP_UA },
          signal: AbortSignal.timeout(6000),
        }).catch(() => null);
        const capsJson = capsRes?.ok ? await capsRes.json().catch(() => ({ data: [] })) : { data: [] };
        const subtitles = (capsJson.data || []).map((c) => {
          const absSub = new URL(c.captionPath, parsed.origin).toString();
          return {
            lang: c.language?.id || 'en',
            label: `${c.language?.label || 'Subtitle'} (VTT)`,
            ext: 'vtt',
            downloadUrl: buildSignedStreamPath('/api/v1/stream/subtitle', absSub, {
              lang: c.language?.id || 'en',
            }),
          };
        });

        const previewRaw = videoAudio[0].directCdnUrl;
        const thumbUrl = meta.previewPath
          ? new URL(meta.previewPath, parsed.origin).toString()
          : '';

        return {
          extractorTier: 'Pure Node.js PeerTube Direct CDN Engine',
          platform,
          canonicalUrl: healedUrl,
          media: {
            id: String(meta.shortUUID || meta.uuid || vid),
            title,
            uploader: meta.account?.displayName || meta.channel?.displayName || parsed.hostname,
            durationSeconds: Number(meta.duration || 0),
            durationText: formatDurationSeconds(meta.duration || 0),
            viewCount: Number(meta.views || 0),
            viewCountText: `${Number(meta.views || 0).toLocaleString()} views`,
            thumbnailUrl: thumbUrl,
            maxResolutionLabel: videoAudio[0]?.qualityTitle || 'HD MP4',
            estimatedBestSizeBytes: videoAudio[0]?.sizeBytes || null,
            isAdult: Boolean(meta.nsfw || platform?.isAdult),
            previewPlayer: {
              mode: 'direct_range_proxy',
              streamUrl: buildSignedStreamPath('/api/v1/stream/proxy', previewRaw),
            },
          },
          streams: {
            videoAudio,
            videoOnly: [],
            audioOnly: [
              {
                formatId: 'pt-audio-track',
                formatSelector: 'peertube_audio',
                label: 'Fast Audio Stream — Direct PC IDM / Chrome',
                qualityKey: 'audio_mp3_320',
                qualityTitle: 'Audio Track',
                qualitySub: 'Direct Stream',
                height: null,
                fps: null,
                formatExt: 'mp4',
                hasAudio: true,
                hasVideo: false,
                badge: 'Direct Stream',
                sizeBytes: videoAudio[videoAudio.length - 1]?.sizeBytes || null,
                directCdnUrl: videoAudio[videoAudio.length - 1]?.directCdnUrl,
                streamUrl: videoAudio[videoAudio.length - 1]?.streamUrl,
              },
            ],
            subtitles,
          },
          folderItems: [],
        };
      }
      }
    }
  }

  // B) TikTok No-Watermark HD API
  if (isHostnameMatch(host, 'tiktok.com')) {
    const tkRes = await fetchSafeOutbound(
      `https://www.tikwm.com/api/?hd=1&url=${encodeURIComponent(healedUrl)}`,
      {
        headers: { 'User-Agent': CHROME_DESKTOP_UA },
        signal: AbortSignal.timeout(12000),
      }
    ).catch(() => null);
    const tkJson = tkRes?.ok ? await tkRes.json().catch(() => null) : null;
    if (tkJson?.code === 0 && tkJson?.data) {
      const d = tkJson.data;
      const title = d.title || `TikTok_${d.id}`;
      const isUsable = (u) => typeof u === 'string' && /^https:\/\//i.test(u.trim());
      // A TikTok card with no video URL must fail, not emit `proxy?url=undefined`.
      const hdUrl = isUsable(d.hdplay) ? d.hdplay.trim() : isUsable(d.play) ? d.play.trim() : '';
      const sdUrl = isUsable(d.play) ? d.play.trim() : hdUrl;
      const mp3Url = isUsable(d.music) ? d.music.trim() : '';
      if (!hdUrl && !mp3Url) return null;
      const videoAudio = [];
      if (hdUrl) videoAudio.push({
          formatId: 'tk-hd-nowm',
          formatSelector: 'tiktok_hd_nowm',
          label: 'Full HD 1080p — No Watermark Direct MP4',
          qualityKey: '1080p',
          qualityTitle: '1080p No-WM',
          qualitySub: 'IDM / Chrome Direct MP4',
          height: 1080,
          fps: 30,
          formatExt: 'mp4',
          hasAudio: true,
          hasVideo: true,
          requiresMux: false,
          badge: 'No Watermark HD',
          sizeBytes: Number(d.hd_size || d.size || 0) || null,
          directCdnUrl: hdUrl,
          streamUrl: wrapDirectPassThroughUrl(
            hdUrl,
            buildSafeDownloadFileName(title, '1080p_NoWM', 'mp4'),
            'https://www.tikwm.com/'
          ),
        });
      if (sdUrl) videoAudio.push({
          formatId: 'tk-sd-nowm',
          formatSelector: 'tiktok_sd_nowm',
          label: 'Standard 720p — Fast No Watermark MP4',
          qualityKey: '720p',
          qualityTitle: '720p Fast',
          qualitySub: 'No Watermark MP4',
          height: 720,
          fps: 30,
          formatExt: 'mp4',
          hasAudio: true,
          hasVideo: true,
          requiresMux: false,
          badge: 'Fast MP4',
          sizeBytes: Number(d.size || 0) || null,
          directCdnUrl: sdUrl,
          streamUrl: wrapDirectPassThroughUrl(
            sdUrl,
            buildSafeDownloadFileName(title, '720p_NoWM', 'mp4'),
            'https://www.tikwm.com/'
          ),
        });

      const audioOnly = mp3Url
        ? [
            {
              formatId: 'tk-mp3-orig',
              formatSelector: 'tiktok_music_mp3',
              label: 'Original TikTok Sound — Direct MP3 Audio',
              qualityKey: 'audio_mp3_320',
              qualityTitle: 'Original MP3',
              qualitySub: 'Direct Audio',
              height: null,
              fps: null,
              formatExt: 'mp3',
              hasAudio: true,
              hasVideo: false,
              badge: 'Direct MP3',
              sizeBytes: null,
              directCdnUrl: mp3Url,
              streamUrl: wrapDirectPassThroughUrl(
                mp3Url,
                buildSafeDownloadFileName(title, 'Audio', 'mp3'),
                'https://www.tikwm.com/'
              ),
            },
          ]
        : [];

      return {
        extractorTier: 'Pure Node.js TikTok No-Watermark HD Engine',
        platform,
        canonicalUrl: healedUrl,
        media: {
          id: String(d.id || uuidv4().slice(0, 8)),
          title,
          uploader: d.author?.nickname || d.author?.unique_id || 'TikTok Creator',
          durationSeconds: Number(d.duration || 0),
          durationText: formatDurationSeconds(d.duration || 0),
          viewCount: Number(d.play_count || 0),
          viewCountText: `${Number(d.play_count || 0).toLocaleString()} plays`,
          thumbnailUrl: d.origin_cover || d.cover || '',
          maxResolutionLabel: '1080p No-WM',
          estimatedBestSizeBytes: videoAudio[0].sizeBytes,
          isAdult: false,
          previewPlayer: {
            mode: 'direct_range_proxy',
            streamUrl: sdUrl ? buildSignedStreamPath('/api/v1/stream/proxy', sdUrl) : '',
          },
        },
        streams: { videoAudio, videoOnly: [], audioOnly, subtitles: [] },
        folderItems: [],
      };
    }
  }

  // C) Twitter / X Direct MP4 API (`api.vxtwitter.com`)
  if (isHostnameMatch(host, 'x.com') || isHostnameMatch(host, 'twitter.com')) {
    const vxUrl = `https://api.vxtwitter.com${parsed.pathname}`;
    const vxRes = await fetchSafeOutbound(vxUrl, {
      headers: { 'User-Agent': CHROME_DESKTOP_UA },
      signal: AbortSignal.timeout(10000),
    }).catch(() => null);
    const vxJson = vxRes?.ok ? await vxRes.json().catch(() => null) : null;
    const vidMedia = (vxJson?.media_extended || []).find((m) => m.type === 'video' || m.type === 'gif');
    if (vidMedia?.url) {
      const title = (vxJson.text || 'X_Twitter_Video').slice(0, 80);
      const passUrl = wrapDirectPassThroughUrl(
        vidMedia.url,
        buildSafeDownloadFileName(title, 'HD', 'mp4'),
        healedUrl
      );
      return {
        extractorTier: 'Pure Node.js X/Twitter Direct MP4 Engine',
        platform,
        canonicalUrl: healedUrl,
        media: {
          id: vxJson.tweetID || uuidv4().slice(0, 8),
          title,
          uploader: vxJson.user_name || 'X Creator',
          durationSeconds: Math.round(Number(vidMedia.duration_millis || 0) / 1000),
          durationText: formatDurationSeconds(Number(vidMedia.duration_millis || 0) / 1000),
          viewCount: Number(vxJson.likes || 0),
          viewCountText: `${Number(vxJson.likes || 0).toLocaleString()} likes`,
          thumbnailUrl: vidMedia.thumbnail_url || '',
          maxResolutionLabel: 'HD MP4',
          estimatedBestSizeBytes: null,
          isAdult: false,
          previewPlayer: {
            mode: 'direct_range_proxy',
            streamUrl: buildSignedStreamPath('/api/v1/stream/proxy', vidMedia.url),
          },
        },
        streams: {
          videoAudio: [
            {
              formatId: 'tw-hd-mp4',
              formatSelector: 'twitter_hd_mp4',
              label: 'Original HD MP4 — Direct PC IDM / Chrome Download',
              qualityKey: '1080p',
              qualityTitle: 'HD MP4',
              qualitySub: 'IDM / Chrome Direct',
              height: vidMedia.size?.height || 720,
              fps: 30,
              formatExt: 'mp4',
              hasAudio: true,
              hasVideo: true,
              requiresMux: false,
              badge: 'Direct MP4',
              sizeBytes: null,
              directCdnUrl: vidMedia.url,
              streamUrl: passUrl,
            },
          ],
          videoOnly: [],
          audioOnly: [],
          subtitles: [],
        },
        folderItems: [],
      };
    }
  }

  // D) Reddit Direct `v.redd.it` MP4 & HLS JSON API
  if (isHostnameMatch(host, 'reddit.com')) {
    const jsonEndpoint = `${parsed.origin}${parsed.pathname.replace(/\/$/, '')}.json`;
    const rdRes = await fetchSafeOutbound(jsonEndpoint, {
      headers: {
        'User-Agent': CHROME_DESKTOP_UA,
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
      },
      signal: AbortSignal.timeout(10000),
    }).catch(() => null);
    const rdJson = rdRes?.ok ? await rdRes.json().catch(() => null) : null;
    const post = rdJson?.[0]?.data?.children?.[0]?.data;
    const rv = post?.secure_media?.reddit_video || post?.media?.reddit_video;
    if (rv?.hls_url || rv?.fallback_url) {
      const title = post.title || 'Reddit Video';
      const videoAudio = [];
      const videoOnly = [];
      const audioOnly = [];

      // Reddit HLS carries muxed audio; DASH fallback_url is strictly video-only!
      if (rv.hls_url) {
        const hlsName = buildSafeDownloadFileName(title, `${rv.height || 720}p_HLS`, 'ts');
        videoAudio.push({
          formatId: 'rd-hls',
          formatSelector: 'reddit_hls',
          label: `${rv.height || 720}p HLS (Video + Audio) — Direct Download`,
          qualityKey: `${rv.height || 720}p`,
          qualityTitle: `${rv.height || 720}p HLS`,
          qualitySub: 'Video + Audio',
          height: rv.height || 720,
          fps: 30,
          formatExt: 'ts',
          hasAudio: true,
          hasVideo: true,
          requiresMux: false,
          badge: 'Video + Audio',
          sizeBytes: null,
          directCdnUrl: rv.hls_url,
          streamUrl: buildSignedStreamPath(
            `/api/v1/stream/hls-download/${encodeURIComponent(hlsName)}`,
            rv.hls_url,
            { referer: healedUrl }
          ),
        });
      }
      if (rv.fallback_url) {
        const passUrl = wrapDirectPassThroughUrl(
          rv.fallback_url,
          buildSafeDownloadFileName(title, `${rv.height || 720}p`, 'mp4'),
          healedUrl
        );
        videoOnly.push({
          formatId: 'rd-hd-mp4',
          formatSelector: 'reddit_hd_mp4',
          label: `${rv.height || 720}p MP4 (Video Only — Reddit DASH)`,
          qualityKey: `${rv.height || 720}p`,
          qualityTitle: `${rv.height || 720}p MP4`,
          qualitySub: 'Video-Only DASH',
          height: rv.height || 720,
          fps: 30,
          formatExt: 'mp4',
          hasAudio: false,
          hasVideo: true,
          requiresMux: true,
          badge: 'Video Only',
          sizeBytes: null,
          directCdnUrl: rv.fallback_url,
          streamUrl: passUrl,
        });
        if (!rv.is_gif) {
          const dashAudioUrl = rv.fallback_url.replace(/DASH_\d+\.mp4/i, 'DASH_AUDIO_128.mp4');
          if (dashAudioUrl !== rv.fallback_url) {
            audioOnly.push({
              formatId: 'rd-audio',
              formatSelector: 'reddit_audio',
              label: 'Reddit DASH Audio Track (M4A)',
              qualityKey: 'audio_m4a',
              qualityTitle: 'Audio 128k',
              qualitySub: 'Direct M4A',
              height: null,
              fps: null,
              formatExt: 'm4a',
              hasAudio: true,
              hasVideo: false,
              requiresMux: false,
              badge: 'Audio',
              sizeBytes: null,
              directCdnUrl: dashAudioUrl,
              streamUrl: wrapDirectPassThroughUrl(
                dashAudioUrl,
                buildSafeDownloadFileName(title, 'Audio', 'm4a'),
                healedUrl
              ),
            });
          }
        }
      }

      const primaryPreview = rv.hls_url || rv.fallback_url;
      return {
        extractorTier: 'Pure Node.js Reddit Direct Stream Engine',
        platform,
        canonicalUrl: healedUrl,
        media: {
          id: post.id || uuidv4().slice(0, 8),
          title,
          uploader: `r/${post.subreddit || 'reddit'}`,
          durationSeconds: Number(rv.duration || 0),
          durationText: formatDurationSeconds(rv.duration || 0),
          viewCount: Number(post.ups || 0),
          viewCountText: `${Number(post.ups || 0).toLocaleString()} upvotes`,
          thumbnailUrl: post.thumbnail?.startsWith('http') ? post.thumbnail : '',
          maxResolutionLabel: `${rv.height || 720}p HD`,
          estimatedBestSizeBytes: null,
          isAdult: Boolean(post.over_18),
          previewPlayer: {
            mode: rv.hls_url ? 'hls_proxy' : 'direct_range_proxy',
            streamUrl: buildSignedStreamPath('/api/v1/stream/proxy', primaryPreview),
          },
        },
        streams: {
          // videoAudio may ONLY contain muxed (video+audio) streams. A Reddit
          // post with just a DASH fallback_url is video-only and must stay in
          // `videoOnly` (requiresMux), never be labelled "with sound".
          videoAudio,
          videoOnly,
          audioOnly,
          subtitles: [],
        },
        folderItems: [],
      };
    }
  }

  // E) Vimeo Player Config API (`player.vimeo.com/video/<id>`)
  if (isHostnameMatch(host, 'vimeo.com')) {
    const vmMatch = /\/(?:video\/)?(\d{5,15})/.exec(parsed.pathname);
    if (vmMatch) {
      const vid = vmMatch[1];
      const vRes = await fetchSafeOutbound(`https://player.vimeo.com/video/${vid}`, {
        headers: {
          'User-Agent': CHROME_DESKTOP_UA,
          Referer: healedUrl,
          ...(cookieHeader ? { Cookie: cookieHeader } : {}),
        },
        signal: AbortSignal.timeout(12000),
      }).catch(() => null);
      const vHtml = vRes?.ok ? await vRes.text() : '';
      const markerIdx = vHtml.indexOf('window.playerConfig');
      let cfg = null;
      if (markerIdx !== -1) {
        const braceIdx = vHtml.indexOf('{', markerIdx);
        const rawJson = braceIdx !== -1 ? extractBalancedJson(vHtml, braceIdx) : '';
        if (rawJson) {
          try {
            cfg = JSON.parse(rawJson);
          } catch {
            cfg = null;
          }
        }
      }
      if (cfg?.video) {
        const title = cfg.video.title || `Vimeo_${vid}`;
        const durationSec = Number(cfg.video.duration || 0);
        const progressive = (cfg.request?.files?.progressive || []).filter(
          (p) => p?.url && /^https?:\/\//i.test(String(p.url))
        );
        const hlsCdns = cfg.request?.files?.hls?.cdns || {};
        const firstCdn = Object.values(hlsCdns)[0] || {};
        const hlsUrl = firstCdn.avc_url || firstCdn.url || '';

        // Progressive MP4s are real (video+audio) files. DASH/HLS variants
        // share ONE manifest URL, so they must produce exactly ONE entry —
        // duplicating the same HLS URL as "720p" and "360p" was a lie.
        const streamSpecs = progressive.length
          ? progressive.map((p) => ({
              h: Number(p.height || 720),
              fps: p.fps || 24,
              url: String(p.url),
              isHls: false,
              w: Number(p.width || 0),
            }))
          : hlsUrl
          ? [{ h: Number(cfg.video.height || 720), fps: 24, url: hlsUrl, isHls: true, w: 0 }]
          : [];

        if (streamSpecs.length === 0) {
          throw new AppError(
            422,
            'EXTRACTION_FAILED',
            'Vimeo did not return any playable progressive or HLS stream for this video.'
          );
        }

        const videoAudio = streamSpecs
          .sort((a, b) => b.h - a.h)
          .map((s, idx) => {
            const tier = classifyResolutionTier(s.w, s.h, s.h >= 1000 ? `${s.h}p` : '');
            const dlName = buildSafeDownloadFileName(title, s.isHls ? 'HLS' : `${s.h}p`, 'mp4');
            return {
              formatId: `vm-${s.h}-${idx}`,
              formatSelector: s.isHls ? 'vimeo_hls' : `vimeo_${s.h}p`,
              label: s.isHls
                ? `${s.h}p HLS (Video + Audio) — Direct Stream`
                : `${tier.title} — Direct MP4 (Video + Audio)`,
              qualityKey: tier.key,
              qualityTitle: tier.title,
              qualitySub: s.isHls ? 'HLS Stream' : 'Direct MP4',
              height: s.h,
              fps: s.fps,
              formatExt: s.isHls ? 'ts' : 'mp4',
              hasAudio: true,
              hasVideo: true,
              requiresMux: false,
              badge: 'Vimeo HD',
              sizeBytes: null,
              directCdnUrl: s.url,
              streamUrl: s.isHls
                ? buildSignedStreamPath(
                    `/api/v1/stream/hls-download/${encodeURIComponent(dlName)}`,
                    s.url,
                    { referer: healedUrl }
                  )
                : wrapDirectPassThroughUrl(s.url, dlName, healedUrl),
            };
          });

        const subtitles = (cfg.request?.text_tracks || [])
          .filter((t) => t?.url)
          .map((t) => {
            const absTrack = String(t.url).startsWith('http')
              ? String(t.url)
              : `https://player.vimeo.com${t.url}`;
            return {
              lang: t.lang || 'en',
              label: `${t.label || t.lang || 'Subtitle'} (VTT)`,
              ext: 'vtt',
              downloadUrl: buildSignedStreamPath('/api/v1/stream/subtitle', absTrack, {
                lang: t.lang || 'en',
              }),
            };
          });

        const bestPreview = videoAudio[0]?.directCdnUrl || '';
        return {
          extractorTier: 'Pure Node.js Vimeo Player Stream Engine',
          platform,
          canonicalUrl: healedUrl,
          media: {
            id: String(cfg.video.id || vid),
            title,
            uploader: cfg.video.owner?.name || 'Vimeo Creator',
            durationSeconds: durationSec,
            durationText: formatDurationSeconds(durationSec),
            viewCount: null,
            viewCountText: '',
            thumbnailUrl: cfg.video.thumbnail_url || '',
            maxResolutionLabel: videoAudio[0]
              ? `${videoAudio[0].height}p${videoAudio[0].formatExt === 'ts' ? ' HLS' : ''}`
              : '',
            estimatedBestSizeBytes: null,
            isAdult: false,
            previewPlayer: {
              mode: progressive.length ? 'direct_range_proxy' : 'hls_proxy',
              streamUrl: buildSignedStreamPath('/api/v1/stream/proxy', bestPreview),
            },
          },
          streams: {
            videoAudio,
            videoOnly: [],
            // Vimeo's progressive files are muxed: there is no separate audio
            // rendition, so an "audio only" entry would be a duplicate lie.
            audioOnly: [],
            subtitles,
          },
          folderItems: [],
        };
      }
    }
  }

  // F) SoundCloud Direct Progressive MP3 Stream Engine
  if (isHostnameMatch(host, 'soundcloud.com')) {
    const scRes = await fetchSafeOutbound(healedUrl, {
      headers: {
        'User-Agent': CHROME_DESKTOP_UA,
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
      },
      signal: AbortSignal.timeout(12000),
    }).catch(() => null);
    const scHtml = scRes?.ok ? await scRes.text() : '';
    const hydIdx = scHtml.indexOf('window.__sc_hydration');
    if (hydIdx !== -1) {
      const arrIdx = scHtml.indexOf('[', hydIdx);
      const rawArr = arrIdx !== -1 ? extractBalancedJson(scHtml, arrIdx) : '';
      let hydrated = [];
      if (rawArr) {
        try {
          hydrated = JSON.parse(rawArr);
        } catch {
          hydrated = [];
        }
      }
      const sound = hydrated.find((x) => x.hydratable === 'sound')?.data;
      if (sound?.media?.transcodings?.length) {
        if (!cachedScClientId.id || Date.now() > cachedScClientId.expiresAt) {
          const scripts = [
            ...scHtml.matchAll(/src="(https:\/\/a-v2\.sndcdn\.com\/assets\/[^"]+\.js)"/g),
          ].map((m) => m[1]);
          for (const jsUrl of scripts.slice(-4)) {
            const jsTxt = await fetchSafeOutbound(jsUrl)
              .then((r) => r.text())
              .catch(() => '');
            const cm = /client_id\s*:\s*"([a-zA-Z0-9]{28,38})"/.exec(jsTxt);
            if (cm?.[1]) {
              cachedScClientId = { id: cm[1], expiresAt: Date.now() + 60 * 60 * 1000 };
              break;
            }
          }
        }
        if (cachedScClientId.id) {
          const prog =
            sound.media.transcodings.find((t) => t.format?.protocol === 'progressive') ||
            sound.media.transcodings[0];
          const trRes = await fetchSafeOutbound(
            `${prog.url}?client_id=${cachedScClientId.id}&track_authorization=${encodeURIComponent(
              sound.track_authorization || ''
            )}`,
            { headers: { 'User-Agent': CHROME_DESKTOP_UA } }
          ).catch(() => null);
          const trJson = trRes?.ok ? await trRes.json().catch(() => null) : null;
          if (trJson?.url) {
            const title = sound.title || 'SoundCloud Track';
            const durationSec = Math.round(Number(sound.duration || 0) / 1000);
            // HONEST BITRATE: the progressive transcoding SoundCloud hands out
            // is NOT always 320 kbps (commonly 128 kbps "sq"). Read the real
            // preset/quality instead of advertising a made-up 320 kbps.
            const preset = String(prog?.preset || '').toLowerCase();
            const quality = String(prog?.quality || '').toLowerCase();
            const bitrateKbps =
              /hq$/.test(quality) || /mp3_1_/.test(preset)
                ? 256
                : /mp3_0_1|sq$/.test(preset + quality)
                ? 128
                : 0;
            const bitrateLabel = bitrateKbps > 0 ? `${bitrateKbps}kbps` : 'Direct';
            const passUrl = wrapDirectPassThroughUrl(
              trJson.url,
              buildSafeDownloadFileName(title, bitrateLabel, 'mp3'),
              healedUrl
            );
            return {
              extractorTier: 'Pure Node.js SoundCloud Direct MP3 Engine',
              platform,
              canonicalUrl: healedUrl,
              media: {
                id: String(sound.id || uuidv4().slice(0, 8)),
                title,
                uploader: sound.user?.username || 'SoundCloud Artist',
                durationSeconds: durationSec,
                durationText: formatDurationSeconds(durationSec),
                viewCount: Number(sound.playback_count || 0),
                viewCountText: `${Number(sound.playback_count || 0).toLocaleString()} plays`,
                thumbnailUrl: (sound.artwork_url || '').replace('-large', '-t500x500'),
                maxResolutionLabel:
                  bitrateKbps > 0 ? `MP3 ${bitrateKbps}kbps` : 'MP3 (upstream bitrate)',
                estimatedBestSizeBytes: null,
                isAdult: false,
                previewPlayer: {
                  mode: 'direct_range_proxy',
                  streamUrl: buildSignedStreamPath('/api/v1/stream/proxy', trJson.url),
                },
              },
              streams: {
                videoAudio: [],
                videoOnly: [],
                audioOnly: [
                  {
                    formatId: 'sc-mp3-direct',
                    formatSelector: 'soundcloud_mp3',
                    label:
                      bitrateKbps > 0
                        ? `${bitrateLabel} Direct MP3 — PC IDM / Chrome Download`
                        : 'Direct MP3 (upstream bitrate) — PC IDM / Chrome Download',
                    qualityKey: bitrateKbps > 0 ? `audio_mp3_${bitrateKbps}` : 'audio_mp3_direct',
                    qualityTitle: bitrateKbps > 0 ? `MP3 ${bitrateKbps}kbps` : 'MP3 (upstream bitrate)',
                    qualitySub: 'Direct MP3',
                    height: null,
                    fps: null,
                    formatExt: 'mp3',
                    hasAudio: true,
                    hasVideo: false,
                    badge: 'Direct MP3',
                    sizeBytes: null,
                    directCdnUrl: trJson.url,
                    streamUrl: passUrl,
                  },
                ],
                subtitles: [],
              },
              folderItems: [],
            };
          }
        }
      }
    }
  }

  return null;
}

// ============================================================================
// 5. MASTER UNIFIED 222-PLATFORM STREAM ANALYZER
// ============================================================================
export async function analyzeMediaUrl({
  rawUrl,
  selectedPlatformId = '',
  ephemeralCookiesTxt = '',
  // A "Re-check" press must actually re-run the extractors instead of being
  // served the 180 s read-through cache, otherwise a stale failure sticks.
  refresh = false,
  _depth = 0,
}) {
  const healedInput = normalizeExtractorTarget(rawUrl);
  await assertSafeOutboundUrl(healedInput, { performDnsCheck: true });

  const hostLower = new URL(healedInput).hostname.toLowerCase();
  if (KNOWN_DRM_STREAMING_HOSTS.some((d) => hostLower === d || hostLower.endsWith(`.${d}`))) {
    throw new AppError(
      422,
      'DRM_PROTECTED',
      'Upstream stream is encrypted with Widevine/FairPlay hardware DRM and cannot be decrypted.'
    );
  }

  const allPlatforms = await getActivePlatformsFromDb();
  const detected =
    allPlatforms.find((p) => p.id === selectedPlatformId) ||
    detectPlatformFromUrl(healedInput, allPlatforms);
  const platform = detected || {
    id: 'universal_web',
    displayName: 'Direct Web Stream',
    category: 'video',
    isAdult: false,
  };

  // `refresh: true` (the UI "Re-check" button) skips the cache entirely.
  const cacheKey =
    !refresh && !ephemeralCookiesTxt && _depth === 0
      ? `analysis:v10:${platform.id}:${healedInput}`
      : null;

  const runCoreAnalysis = async () => {
    const rawCookiesTxt = await prepareCookieFileIfAvailable(platform.id, ephemeralCookiesTxt);
    const cookieHeader = cookieTxtToHeader(rawCookiesTxt);

    // 1. Direct Media Files (.mp4 / .mkv / .webm / .m3u8 / .mp3 / .m4a)
    if (/\.(mp4|mkv|webm|m3u8|mp3|m4a)(\?.*)?$/i.test(healedInput)) {
      return inspectDirectMediaUrl(healedInput, platform);
    }

    // 2. TeraBox + iTeraPlay + TeraViralHub + All 32 Cloud Mirrors
    if (isTeraboxEcosystemUrl(healedInput)) {
      const cookies =
        rawCookiesTxt || (await prepareCookieFileIfAvailable('terabox', ephemeralCookiesTxt));
      const tbRes = await analyzeTeraboxShareLink({
        rawUrl: healedInput,
        platform,
        ephemeralCookiesTxt: cookies,
      });
      if (tbRes?.redirectToDirectUrl && _depth < 2) {
        return inspectDirectMediaUrl(tbRes.redirectToDirectUrl, platform);
      }
      return tbRes;
    }

    // 3. YouTube & YouTube Shorts Direct InnerTube HTTP 206 Engine
    const ytId = extractYoutubeVideoId(healedInput);
    if (ytId) {
      return extractYoutubeDirectStreams(ytId, healedInput, platform);
    }

    // 3b. Dailymotion player-metadata API (no whitelist guessing needed)
    const dmResult = await tryDailymotionExtractor(healedInput, platform).catch(() => null);
    if (dmResult) {
      return dmResult;
    }

    // 4. Dedicated Social & Open Federated APIs (PeerTube / TikTok / X / Reddit / Vimeo / SoundCloud)
    const socialResult = await tryDedicatedSocialApiExtractors(healedInput, platform, cookieHeader);
    if (socialResult) {
      return socialResult;
    }

    // 4b. Extended platform & cloud-host APIs (Reddit / OK.ru / BitChute / VK / Bilibili / Odysee + 14 Cloud Hosts)
    const extendedResult = await tryExtendedEmbedExtractors(
      healedInput,
      platform,
      cookieHeader
    ).catch((err) => {
      if (err instanceof AppError) throw err;
      return null;
    });
    if (extendedResult) {
      return extendedResult;
    }

    // 5. UNIVERSAL Deep HTML sniffer — works for ANY website (og:video, JSON-LD,
    //    <video>, data-* players, JW/Video.js/Plyr, escaped JS urls, iframes…)
    if (_depth < 4) {
      const sniffed = await sniffEmbeddedStreamFromWebPage(healedInput, cookieHeader).catch(() => null);
      if (sniffed && sniffed.targetUrl) {
        if (sniffed.kind === 'direct_media') {
          return inspectDirectMediaUrl(
            sniffed.targetUrl,
            platform,
            sniffed.pageTitle,
            sniffed.pageThumb
          );
        }
        if (sniffed.targetUrl !== healedInput) {
          try {
            return await analyzeMediaUrl({
              rawUrl: sniffed.targetUrl,
              selectedPlatformId: '',
              ephemeralCookiesTxt,
              _depth: _depth + 1,
            });
          } catch {
            /* keep trying other tiers below */
          }
        }
      }
    }

    // 6. Embedded player page (YouTube/Vimeo/other host) discovered in the URL
    //    itself, e.g. ?url=, ?v=, /embed/<id>
    if (_depth < 4) {
      const nested = extractNestedMediaUrl(healedInput);
      if (nested && nested !== healedInput) {
        try {
          return await analyzeMediaUrl({
            rawUrl: nested,
            selectedPlatformId: '',
            ephemeralCookiesTxt,
            _depth: _depth + 1,
          });
        } catch {
          /* fall through to the honest error below */
        }
      }
    }

    throw new AppError(
      422,
      'NO_MEDIA_ON_PAGE',
      'This page does not contain any video or audio file to download. Try the actual video post/share link (or a direct .mp4 / .m3u8 link).'
    );
  };

// Finds a nested media / embed URL inside a wrapper link
// (e.g. player.php?url=https://... , /embed/youtube/ID, ?v=ID).
function extractNestedMediaUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return '';
  }

  for (const key of ['url', 'u', 'src', 'video', 'file', 'link', 'target', 'media', 'v']) {
    const value = parsed.searchParams.get(key);
    if (!value) continue;
    const candidate = normalizeCommonMirrorTypos(String(value).trim());
    if (/^https?:\/\//i.test(candidate) && candidate !== rawUrl) return candidate;
  }

  const ytEmbed = /\/embed\/([A-Za-z0-9_-]{11})(?:[/?#]|$)/.exec(parsed.pathname);
  if (ytEmbed) return `https://www.youtube.com/watch?v=${ytEmbed[1]}`;

  const vimeoEmbed = /\/video\/(\d{6,})(?:[/?#]|$)/.exec(parsed.pathname);
  if (vimeoEmbed) return `https://vimeo.com/${vimeoEmbed[1]}`;

  return '';
}

function attachUnifiedStreamAliases(rawResult) {
  if (!rawResult || !rawResult.media) return rawResult;
  const s = rawResult.streams || {};
  const decorate = (list, fallbackLabel) =>
    (Array.isArray(list) ? list : []).map((item) => ({
      ...item,
      codecLabel:
        item.codecLabel ||
        (item.hasVideo && item.hasAudio
          ? `${(item.formatExt || 'MP4').toUpperCase()} · Video + Full Sound`
          : item.hasVideo
          ? `${(item.formatExt || 'MP4').toUpperCase()} · HD Direct Stream`
          : `${(item.formatExt || 'M4A').toUpperCase()} · High-Bitrate Audio`),
      badge: item.badge || fallbackLabel,
    }));

  // Strip pure-audio entries out of video lists so tabs can never leak audio cards.
  const onlyVideos = (list) => (Array.isArray(list) ? list : []).filter((i) => i?.hasVideo !== false);
  const videoAudio = decorate(onlyVideos(s.videoAudio || s.videoWithAudio), 'Direct IDM / Chrome');
  const videoOnly = decorate(onlyVideos(s.videoOnly), 'HD Video');
  const audioOnly = decorate(s.audioOnly, 'Direct Audio');
  const subtitles = (Array.isArray(s.subtitles) ? s.subtitles : []).map((sub) => ({
    ...sub,
    proxyUrl: sub.proxyUrl || sub.downloadUrl || sub.url || '',
    url: sub.url || sub.downloadUrl || sub.proxyUrl || '',
  }));

  const unifiedStreams = {
    videoAudio,
    videoWithAudio: videoAudio,
    videoOnly,
    audioOnly,
    subtitles,
  };

  return {
    ...rawResult,
    streams: unifiedStreams,
    media: {
      ...rawResult.media,
      streams: unifiedStreams,
      subtitles,
    },
  };
}

  const finalizeAnalysis = async () => attachUnifiedStreamAliases(await runCoreAnalysis());

  // Overall deadline: the extractor tiers run sequentially, so one slow/hanging
  // upstream must not keep the HTTP request open forever. EXTRACTOR_TIMEOUT_MS
  // (backend/.env) is the single budget for one analysis.
  const deadlineMs = Math.max(3000, Number(ENV.EXTRACTOR_TIMEOUT_MS) || 25000);
  const withDeadline = (fn) => {
    let timer;
    const guard = new Promise((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(
          new AppError(
            504,
            'EXTRACTION_TIMEOUT',
            `Analysis timed out after ${Math.round(deadlineMs / 1000)}s. The source site did not respond in time — try again, or try a direct .mp4/.m3u8 link.`,
            { timeoutMs: deadlineMs }
          )
        );
      }, deadlineMs);
      timer.unref?.();
    });
    return Promise.race([fn(), guard]).finally(() => clearTimeout(timer));
  };

  if (!cacheKey) return withDeadline(finalizeAnalysis);
  // Never cache a timeout/failure: cachedOrCoalesced only stores fulfilled values.
  return withDeadline(() => cachedOrCoalesced(cacheKey, 180000, finalizeAnalysis));
}
