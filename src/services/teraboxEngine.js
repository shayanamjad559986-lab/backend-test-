import fs from 'node:fs/promises';
import { AppError } from '../utils/errors.js';
import {
  normalizeCommonMirrorTypos,
  fetchSafeOutbound,
  isHostnameMatch,
} from '../security/antiSsrfGuard.js';
import { recordRxBytes, runtimeEnginePreferences } from './trafficEngine.js';
import { parseRangeHeader } from './fileDownloadService.js';
import { buildSignedStreamPath } from './streamTickets.js';

// ============================================================================
// 100% FREE NATIVE MULTI-MIRROR TERABOX + ITERAPLAY + TERAVIRALHUB ENGINE
// - Zero Paid API Keys · Zero Account Mandatory · Auto-Heals All 30+ Mirrors!
// - Unwraps iteraplay.com, iteraplayvideo.com & teraviralhub.com automatically!
// - Discovers ALL contiguous _<idx>_ts super-chunks (NOT truncated to 30s!)
// - Live Browser HLS Playlist Builder + 16-Thread IDM Parallel MP4 Muxer!
// ============================================================================

export const ALL_TERABOX_MIRROR_DOMAINS = [
  'terabox.com',
  'www.terabox.com',
  'terabox.app',
  'www.terabox.app',
  'terabox.ap',
  'www.terabox.ap',
  'terabox.fun',
  'www.terabox.fun',
  'teraboxapp.com',
  'www.teraboxapp.com',
  '1024tera.com',
  'www.1024tera.com',
  '1024tera.co',
  'www.1024tera.co',
  '1024terabox.com',
  'www.1024terabox.com',
  'dm.1024tera.com',
  'dm.terabox.app',
  'freeterabox.com',
  'www.freeterabox.com',
  'mirrobox.com',
  'ww.mirrobox.com',
  'www.mirrobox.com',
  'nephobox.com',
  'www.nephobox.com',
  '4funbox.com',
  'www.4funbox.com',
  '4funbox.co',
  'www.4funbox.co',
  'momerybox.com',
  'www.momerybox.com',
  'tibibox.com',
  'www.tibibox.com',
  'terasharelink.com',
  'www.terasharelink.com',
  'terasharefile.com',
  'terafileshare.com',
  'teraboxlink.com',
  'teraboxurl.com',
  'teraboxshare.com',
  'teraviralhub.com',
  'www.teraviralhub.com',
  'iteraplay.com',
  'www.iteraplay.com',
  'iteraplayvideo.com',
];

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const NORMALIZED_TERABOX_ROOT_DOMAINS = Array.from(
  new Set(ALL_TERABOX_MIRROR_DOMAINS.map((d) => d.replace(/^(?:www|ww|dm)\./i, '').toLowerCase()))
);

export function isTeraboxEcosystemUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const healed = normalizeCommonMirrorTypos(rawUrl).trim();
  let host = '';
  try {
    host = new URL(/^https?:\/\//i.test(healed) ? healed : `https://${healed}`).hostname.toLowerCase();
  } catch {
    return false;
  }
  // FQDN form (`terabox.app.`) is the same host.
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host) return false;
  // Exact host or a real sub-domain only: `myterabox.com`, `terabox.com.evil.com`
  // and `example.com/?q=terabox.com` must all fail.
  return NORMALIZED_TERABOX_ROOT_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

function extractSurlCodeFromString(str) {
  if (!str) return null;
  const decoded = (() => {
    try {
      return decodeURIComponent(str);
    } catch {
      return str;
    }
  })();

  // Match ?surl=IRHSOPX5IEPgJT7l9IoNlg or &surl=...
  const qMatch = /[?&](?:surl|shorturl)=([A-Za-z0-9_-]{6,64})/i.exec(decoded);
  if (qMatch?.[1]) {
    const raw = qMatch[1];
    return {
      rawSurl: raw.startsWith('1') && raw.length > 20 ? raw.slice(1) : raw,
      apiShortUrl: raw.startsWith('1') ? raw : `1${raw}`,
    };
  }

  // Match /s/1IRHSOPX5IEPgJT7l9IoNlg or /wap/share/filelist?surl=...
  const pathMatch = /\/s\/([A-Za-z0-9_-]{6,64})/i.exec(decoded);
  if (pathMatch?.[1]) {
    const code = pathMatch[1];
    return {
      rawSurl: code.startsWith('1') ? code.slice(1) : code,
      apiShortUrl: code.startsWith('1') ? code : `1${code}`,
    };
  }

  return null;
}

// Unwrap iteraplay.com / teraviralhub.com wrapper links into canonical TeraBox surl!
export async function resolveTeraboxTargetInfo(rawInputUrl) {
  const healed = normalizeCommonMirrorTypos(rawInputUrl);
  let parsed;
  try {
    parsed = new URL(healed);
  } catch {
    throw new AppError(400, 'INVALID_URL', 'Invalid TeraBox / Cloud share link.');
  }

  // 1. Check query parameter wrapper first (e.g. https://iteraplay.com/?url=https://terabox.app/s/...)
  const isIteraplayHost =
    isHostnameMatch(parsed.hostname, 'iteraplay.com') ||
    isHostnameMatch(parsed.hostname, 'iteraplayvideo.com');
  if (!isIteraplayHost || runtimeEnginePreferences.autoUnwrapIteraplay) {
    for (const [, val] of parsed.searchParams.entries()) {
      if (val && (isTeraboxEcosystemUrl(val) || val.includes('/s/') || val.includes('surl='))) {
        const inner = extractSurlCodeFromString(val);
        if (inner) return { ...inner, fsIdHint: parsed.searchParams.get('fs_id') || '' };
      }
    }
  }

  // 2. Direct /sharing/link?surl=... or /s/1... on ANY of the 30+ TeraBox mirrors!
  const direct = extractSurlCodeFromString(healed);
  if (direct) {
    return { ...direct, fsIdHint: parsed.searchParams.get('fs_id') || '' };
  }

  // 3. Scrape wrapper page (e.g. teraviralhub.com post page or shortened iteraplay redirect)
  const resp = await fetchSafeOutbound(healed, {
    headers: { 'User-Agent': UA, Accept: 'text/html,*/*' },
    redirect: 'follow',
    signal: AbortSignal.timeout(12000),
  });
  const finalAfterRedirect = extractSurlCodeFromString(resp.url);
  if (finalAfterRedirect) {
    return { ...finalAfterRedirect, fsIdHint: '' };
  }

  const pageHtml = await resp.text();
  const embeddedMatch =
    /https?:\/\/(?:www\.|ww\.)?(?:terabox|1024tera|1024terabox|freeterabox|mirrobox|nephobox|4funbox|momerybox|tibibox|terasharelink|teraboxapp)\.[a-z.]+\/[^\s"'<>]+/i.exec(
      pageHtml
    );
  if (embeddedMatch?.[0]) {
    const inner = extractSurlCodeFromString(embeddedMatch[0]);
    if (inner) return { ...inner, fsIdHint: '' };
  }

  // Check if wrapper page itself hosts a direct MP4/M3U8 stream
  const directVideo = /https?:\/\/[^\s"'<>]+\.(?:mp4|m3u8)(?:\?[^\s"'<>]+)?/i.exec(pageHtml);
  if (directVideo?.[0]) {
    return { directMediaUrl: directVideo[0] };
  }

  throw new AppError(
    422,
    'TERABOX_LINK_INVALID',
    'Paste a specific TeraBox share link (containing /s/... or ?surl=...) or a TeraViralHub post containing a share link.'
  );
}

function buildCookieHeaderFromSetCookies(setCookieHeaders = [], extraCookiesTxt = '') {
  const parts = [];
  for (const sc of setCookieHeaders) {
    const kv = String(sc).split(';')[0]?.trim();
    if (kv) parts.push(kv);
  }
  if (extraCookiesTxt) {
    if (extraCookiesTxt.includes('ndus=')) {
      const m = /ndus=([^\s;]+)/.exec(extraCookiesTxt);
      if (m) parts.push(`ndus=${m[1]}`);
    } else {
      for (const line of extraCookiesTxt.split('\n')) {
        if (!line || line.startsWith('#')) continue;
        const cols = line.split('\t');
        if (cols.length >= 7) parts.push(`${cols[5].trim()}=${cols[6].trim()}`);
      }
    }
  }
  return parts.join('; ');
}

export async function fetchTeraboxShareSession(rawUrl, extraCookiesTxt = '') {
  const target = await resolveTeraboxTargetInfo(rawUrl);
  if (target.directMediaUrl) {
    return { directMediaUrl: target.directMediaUrl };
  }

  const mirrorHosts = [
    runtimeEnginePreferences.preferredTeraboxHost || 'https://www.1024tera.com',
    'https://www.1024tera.com',
    'https://www.freeterabox.com',
    'https://www.terabox.app',
    'https://www.nephobox.com',
  ].filter((v, i, arr) => v && arr.indexOf(v) === i);

  let lastErr = null;
  for (const host of mirrorHosts) {
    try {
      const sharePageUrl = `${host}/sharing/link?surl=${target.rawSurl}`;
      const pageRes = await fetchSafeOutbound(sharePageUrl, {
        headers: {
          'User-Agent': UA,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          Referer: `${host}/`,
        },
        redirect: 'follow',
        signal: AbortSignal.timeout(12000),
      });

      const setCookies =
        typeof pageRes.headers.getSetCookie === 'function' ? pageRes.headers.getSetCookie() : [];
      const cookieHeader = buildCookieHeaderFromSetCookies(setCookies, extraCookiesTxt);
      const html = await pageRes.text();

      const jsTokenMatch =
        /fn%28%22([A-Fa-f0-9]+)%22%29/.exec(html) || /"jsToken"\s*:\s*"([^"]+)"/.exec(html);
      if (!jsTokenMatch?.[1]) {
        lastErr = new Error(`Could not extract jsToken from ${host}`);
        continue;
      }

      const jsToken = jsTokenMatch[1];
      const ogImage = /property="og:image"\s+content="([^"]+)"/i.exec(html)?.[1]?.replace(/&amp;/g, '&') || '';

      for (const candidateShort of [target.apiShortUrl, target.rawSurl]) {
        const infoUrl =
          `${host}/api/shorturlinfo?app_id=250528&web=1&channel=dubox&clienttype=0` +
          `&jsToken=${encodeURIComponent(jsToken)}&shorturl=${encodeURIComponent(candidateShort)}&root=1`;
        const infoRes = await fetchSafeOutbound(infoUrl, {
          headers: {
            'User-Agent': UA,
            Referer: sharePageUrl,
            ...(cookieHeader ? { Cookie: cookieHeader } : {}),
          },
          signal: AbortSignal.timeout(12000),
        });
        const info = await infoRes.json();
        if (info && info.errno === 0 && Array.isArray(info.list) && info.list.length > 0) {
          // Flatten files (if share is a folder, fetch root=0 subdir files automatically!)
          let allFiles = [];
          for (const entry of info.list) {
            if (String(entry.isdir) === '1') {
              try {
                const subUrl =
                  `${host}/share/list?app_id=250528&web=1&channel=dubox&clienttype=0` +
                  `&jsToken=${encodeURIComponent(jsToken)}&shorturl=${encodeURIComponent(candidateShort)}` +
                  `&dir=${encodeURIComponent(entry.path)}&page=1&num=50&by=name&order=asc`;
                const subRes = await fetchSafeOutbound(subUrl, {
                  headers: {
                    'User-Agent': UA,
                    Referer: sharePageUrl,
                    ...(cookieHeader ? { Cookie: cookieHeader } : {}),
                  },
                  signal: AbortSignal.timeout(10000),
                });
                const subJson = await subRes.json();
                if (Array.isArray(subJson.list)) {
                  allFiles.push(...subJson.list.filter((x) => String(x.isdir) !== '1'));
                }
              } catch {
                // ignore empty subfolder
              }
            } else {
              allFiles.push(entry);
            }
          }

          if (allFiles.length === 0) allFiles = info.list;

          return {
            host,
            rawSurl: target.rawSurl,
            apiShortUrl: candidateShort,
            fsIdHint: target.fsIdHint || '',
            jsToken,
            cookieHeader,
            uk: info.uk,
            shareid: info.shareid,
            sign: info.sign,
            timestamp: info.timestamp,
            ogImage,
            files: allFiles,
          };
        }
      }
    } catch (err) {
      lastErr = err;
    }
  }

  throw new AppError(
    422,
    'EXTRACTION_FAILED',
    `TeraBox share link expired, deleted, or unreachable (${lastErr?.message || 'upstream error'}).`
  );
}

/**
 * Parses ONE TeraBox streaming playlist chunk list.
 *
 * Real TeraBox chunk lines follow `.../<file>_<idx>_ts?...&ts_size=<bytes>&...`
 * and are preceded by an `#EXTINF:<seconds>,` line. Two rules matter:
 *  - only `_<idx>_ts` lines with a `ts_size=` are real chunks; every other
 *    non-comment line used to be invented as a 0-byte "phantom" chunk (which
 *    also collided with the real index key);
 *  - the real `#EXTINF` duration belongs to the chunk that follows it.
 */
export function parseTeraboxChunkPlaylist(m3u8Text) {
  const chunks = [];
  const lines = String(m3u8Text || '').split(/\r?\n/);
  let pendingDuration = 0;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('#EXTINF:')) {
      const seconds = Number.parseFloat(line.slice('#EXTINF:'.length).split(',')[0]);
      pendingDuration = Number.isFinite(seconds) && seconds > 0 ? seconds : 0;
      continue;
    }
    if (line.startsWith('#')) continue;

    const idxMatch = /_(\d+)_ts(?:[?/]|$)/.exec(line);
    const sizeMatch = /[?&]ts_size=(\d+)/.exec(line);
    if (!idxMatch || !sizeMatch) continue;

    const index = Number(idxMatch[1]);
    const sizeBytes = Number(sizeMatch[1]);
    if (!Number.isInteger(index) || index < 1) continue;
    if (!Number.isFinite(sizeBytes) || sizeBytes <= 0) continue;

    const fullUrl = line
      .replace(/len=\d+/, `len=${sizeBytes}`)
      .replace(/range=\d+-\d+/, `range=0-${sizeBytes - 1}`);

    chunks.push({ index, sizeBytes, durationSeconds: pendingDuration, fullUrl });
    pendingDuration = 0;
  }
  return chunks;
}

/** Verifies the chunk list is contiguous 1..n and returns it in order. */
export function assertContiguousTeraboxChunks(chunks) {
  const byIndex = new Map();
  for (const ch of chunks || []) {
    if (!byIndex.has(ch.index)) {
      byIndex.set(ch.index, { ...ch, sizeBytes: Number(ch.sizeBytes) || 0 });
    }
  }
  if (byIndex.size === 0) return { chunks: [], totalBytes: 0, complete: false };

  const sorted = Array.from(byIndex.values()).sort((a, b) => a.index - b.index);
  let contiguous = sorted[0].index === 1;
  for (let i = 1; i < sorted.length && contiguous; i += 1) {
    if (sorted[i].index !== sorted[i - 1].index + 1) contiguous = false;
  }

  // A gap in the sequence (1, 2, 5, 9) means the real stream is missing
  // chunks, so the concatenation would be corrupt: only a strictly
  // contiguous 1..n list may be used to build a full download.
  const complete = contiguous;

  return {
    chunks: sorted,
    totalBytes: sorted.reduce((acc, c) => acc + c.sizeBytes, 0),
    complete,
  };
}

// Discover ALL contiguous _<index>_ts super-chunks across the entire video (100% full duration!)
export async function discoverFullTeraboxSuperChunks(session, fsId, preferredQuality = 'M3U8_AUTO_480') {
  const { host, uk, shareid, sign, timestamp, jsToken, cookieHeader } = session;
  const qualityFallbacks = [
    preferredQuality,
    'M3U8_AUTO_1080',
    'M3U8_AUTO_720',
    'M3U8_AUTO_480',
    'M3U8_AUTO_360',
    'M3U8_FLV_264_480',
  ].filter((v, i, arr) => v && arr.indexOf(v) === i);

  let activeQuality = null;
  const superChunks = new Map();

  for (const qType of qualityFallbacks) {
    const streamEndpoint =
      `${host}/share/streaming?uk=${uk}&shareid=${shareid}&type=${qType}&fid=${fsId}` +
      `&sign=${sign}&timestamp=${timestamp}&jsToken=${encodeURIComponent(jsToken)}` +
      `&esl=1&isplayer=1&ehps=1&clienttype=0&app_id=250528&web=1&channel=dubox`;

    const firstRes = await fetchSafeOutbound(streamEndpoint, {
      headers: {
        'User-Agent': UA,
        Referer: `${host}/`,
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
      },
      signal: AbortSignal.timeout(12000),
    });
    const firstText = await firstRes.text();
    if (!firstText.includes('#EXTM3U')) {
      continue;
    }

    activeQuality = qType;
    const mergeChunks = (m3u8Text) => {
      for (const ch of parseTeraboxChunkPlaylist(m3u8Text)) {
        if (!superChunks.has(ch.index)) superChunks.set(ch.index, ch);
      }
    };

    mergeChunks(firstText);

    // Dynamically probe super-chunks in waves of 8 parallel offsets (every 30s)
    // so long videos (> 4.5 minutes, up to 4 hours) are never truncated at 270s!
    const WAVE_SIZE = 8;
    const STEP_SECONDS = 30;
    const MAX_SECONDS = 14400; // 4-hour safety cap
    let cursorSec = STEP_SECONDS;
    let emptyWaves = 0;

    while (cursorSec <= MAX_SECONDS && emptyWaves < 2) {
      const beforeCount = superChunks.size;
      const offsets = [];
      for (let i = 0; i < WAVE_SIZE && cursorSec <= MAX_SECONDS; i += 1) {
        offsets.push(cursorSec);
        cursorSec += STEP_SECONDS;
      }
      await Promise.all(
        offsets.map((sec) =>
          fetchSafeOutbound(`${streamEndpoint}&start=${sec}`, {
            headers: {
              'User-Agent': UA,
              Referer: `${host}/`,
              ...(cookieHeader ? { Cookie: cookieHeader } : {}),
            },
            signal: AbortSignal.timeout(9000),
          })
            .then((r) => r.text())
            .then((txt) => {
              if (txt.includes('#EXTM3U')) mergeChunks(txt);
            })
            .catch(() => {})
        )
      );
      if (superChunks.size === beforeCount) emptyWaves += 1;
      else emptyWaves = 0;
    }

    if (superChunks.size > 0) break;
  }

  if (!activeQuality || superChunks.size === 0) {
    throw new AppError(
      422,
      'TERABOX_STREAM_UNAVAILABLE',
      'TeraBox file has no playable video stream (it may still be transcoding or is a non-video archive).'
    );
  }

  const inspected = assertContiguousTeraboxChunks(Array.from(superChunks.values()));
  if (!inspected.complete) {
    throw new AppError(
      422,
      'TERABOX_STREAM_UNAVAILABLE',
      'TeraBox returned an incomplete or non-contiguous chunk list for this file, so a full, uncorrupted download cannot be built.'
    );
  }

  return {
    activeQuality,
    chunks: inspected.chunks,
    totalStreamBytes: inspected.totalBytes,
  };
}


/** Picks the exact requested file, skipping directories, or the first file. */
export function pickTeraboxFile(files, fsIdHint = '') {
  const list = (Array.isArray(files) ? files : []).filter(
    (f) => f && String(f.isdir) !== '1' && f.fs_id
  );
  if (list.length === 0) {
    throw new AppError(
      422,
      'TERABOX_STREAM_UNAVAILABLE',
      'This TeraBox share contains no downloadable file (empty share or folders only).'
    );
  }
  if (fsIdHint) {
    const exact = list.find((f) => String(f.fs_id) === String(fsIdHint));
    if (exact) return exact;
  }
  return list[0];
}

// Build a Full-Length Playable M3U8 Manifest for Online Browser Playback (0 Disk Bytes!)
export async function buildTeraboxLiveM3u8Manifest(rawUrl, fsIdParam = '', extraCookiesTxt = '') {
  const session = await fetchTeraboxShareSession(rawUrl, extraCookiesTxt);
  const selectedFile = pickTeraboxFile(session.files, fsIdParam);
  const { chunks } = await discoverFullTeraboxSuperChunks(session, selectedFile.fs_id);

  // Real per-chunk #EXTINF durations (never a hard-coded 60 s) and a real
  // TARGETDURATION derived from them.
  const durations = chunks.map((ch) => (Number(ch.durationSeconds) > 0 ? Number(ch.durationSeconds) : 0));
  const known = durations.filter((d) => d > 0);
  const targetDuration = known.length ? Math.ceil(Math.max(...known) + 1) : 10;
  const lines = [
    '#EXTM3U',
    '#EXT-X-VERSION:3',
    `#EXT-X-TARGETDURATION:${targetDuration}`,
    '#EXT-X-PLAYLIST-TYPE:VOD',
  ];
  chunks.forEach((ch, i) => {
    lines.push('#EXT-X-DISCONTINUITY');
    lines.push(`#EXTINF:${(durations[i] || 0).toFixed(3)},`);
    lines.push(buildSignedStreamPath('/api/v1/stream/proxy', ch.fullUrl));
  });
  lines.push('#EXT-X-ENDLIST');
  return lines.join('\n');
}

export const buildLiveTeraboxM3u8Manifest = buildTeraboxLiveM3u8Manifest;

// Analyze any TeraBox / iTeraPlay / TeraViralHub / 30+ Mirror Link into UltraDownloader Unified Schema
export async function analyzeTeraboxShareLink({ rawUrl, platform, ephemeralCookiesTxt = '' }) {
  const session = await fetchTeraboxShareSession(rawUrl, ephemeralCookiesTxt);
  if (session.directMediaUrl) {
    return { redirectToDirectUrl: session.directMediaUrl };
  }

  const chosenFile = pickTeraboxFile(session.files, session.fsIdHint);
  const fileName = chosenFile.server_filename || 'TeraBox_Video.mp4';
  const rawFileBytes = Number(chosenFile.size || 0);
  const thumb =
    chosenFile.thumbs?.url3 ||
    chosenFile.thumbs?.url2 ||
    chosenFile.thumbs?.url1 ||
    chosenFile.thumbs?.icon ||
    session.ogImage ||
    '';

  const streamProbe = await discoverFullTeraboxSuperChunks(session, chosenFile.fs_id);
  const canonicalShareUrl = `https://www.terabox.app/sharing/link?surl=${session.rawSurl}&fs_id=${chosenFile.fs_id}`;
  const liveHlsUrl = `/api/v1/stream/terabox-hls?surl=${encodeURIComponent(
    session.rawSurl
  )}&fs_id=${encodeURIComponent(chosenFile.fs_id)}`;
  const cleanBaseName =
    fileName
      .replace(/\.(mp4|mkv|mov|avi|webm|ts)$/i, '')
      .replace(/[^\p{L}\p{N}\s_.-]/gu, '')
      .trim()
      .replace(/\s+/g, '_') || 'TeraBox_Video';
  const directHdUrl = `/api/v1/stream/terabox-direct?surl=${encodeURIComponent(
    session.rawSurl
  )}&fs_id=${encodeURIComponent(chosenFile.fs_id)}&quality=M3U8_AUTO_1080&filename=${encodeURIComponent(
    `${cleanBaseName}_HD.ts`
  )}`;
  const directSdUrl = `/api/v1/stream/terabox-direct?surl=${encodeURIComponent(
    session.rawSurl
  )}&fs_id=${encodeURIComponent(chosenFile.fs_id)}&quality=M3U8_AUTO_360&filename=${encodeURIComponent(
    `${cleanBaseName}_360p.ts`
  )}`;

  const folderItems = session.files
    .filter((f) => String(f.isdir) !== '1')
    .map((f) => ({
    fsId: String(f.fs_id),
    title: f.server_filename,
    sizeBytes: Number(f.size || 0),
    thumbnailUrl: f.thumbs?.url3 || f.thumbs?.url2 || f.thumbs?.icon || thumb,
    shareUrl: `https://www.terabox.app/sharing/link?surl=${session.rawSurl}&fs_id=${f.fs_id}`,
    directDownloadUrl: `/api/v1/stream/terabox-direct?surl=${encodeURIComponent(
      session.rawSurl
    )}&fs_id=${encodeURIComponent(f.fs_id)}&quality=M3U8_AUTO_1080&filename=${encodeURIComponent(
      String(f.server_filename || 'TeraBox_Video').replace(/\.[^.]+$/, '') + '.ts'
    )}`,
  }));

  return {
    extractorTier: 'TeraPlay Direct IDM/Chrome 32x Stream Engine (0 Paid Key)',
    platform,
    canonicalUrl: canonicalShareUrl,
    media: {
      id: `tb-${chosenFile.fs_id}`,
      title: fileName.replace(/\.(mp4|mkv|mov|avi|webm|ts)$/i, ''),
      uploader: `TeraBox Cloud (${session.files.length} file${session.files.length > 1 ? 's' : ''})`,
      durationSeconds: 0,
      durationText: 'Full Cloud Video',
      viewCount: null,
      viewCountText: `Original Cloud Size ${(rawFileBytes / 1048576).toFixed(1)} MB`,
      thumbnailUrl: thumb ? buildSignedStreamPath('/api/v1/stream/proxy', thumb) : '',
      maxResolutionLabel: streamProbe.activeQuality.includes('1080')
        ? '1080p HD'
        : streamProbe.activeQuality.includes('720')
        ? '720p HD'
        : 'HD Cloud Stream',
      estimatedBestSizeBytes: streamProbe.totalStreamBytes || rawFileBytes,
      isAdult: false,
      previewPlayer: {
        mode: 'hls_teraplay_free',
        streamUrl: liveHlsUrl,
      },
    },
    streams: {
      videoAudio: [
        {
          formatId: `tb-turbo-mp4-${chosenFile.fs_id}`,
          formatSelector: 'terabox_16x_turbo:M3U8_AUTO_1080',
          label: 'Direct PC IDM / Chrome — Full HD Video + Audio',
          qualityKey: '1080p',
          qualityTitle: 'HD Fast Direct',
          qualitySub: 'IDM 32x / Chrome Direct',
          height: 720,
          fps: 30,
          formatExt: 'ts',
          hasAudio: true,
          hasVideo: true,
          requiresMux: false,
          sizeBytes: streamProbe.totalStreamBytes || rawFileBytes,
          badge: 'Direct IDM / Chrome',
          streamUrl: directHdUrl,
        },
        {
          formatId: `tb-sd-mp4-${chosenFile.fs_id}`,
          formatSelector: 'terabox_16x_turbo:M3U8_AUTO_360',
          label: 'Data Saver — Direct PC IDM / Chrome (360p)',
          qualityKey: '360p',
          qualityTitle: '360p Direct',
          qualitySub: 'IDM / Chrome Fast',
          height: 360,
          fps: 30,
          formatExt: 'ts',
          hasAudio: true,
          hasVideo: true,
          requiresMux: false,
          sizeBytes: Math.round((streamProbe.totalStreamBytes || rawFileBytes) * 0.65),
          badge: 'Fast Mobile',
          streamUrl: directSdUrl,
        },
      ],
      videoOnly: [],
      // TeraBox serves muxed MPEG-TS only: there is no separate audio rendition,
      // so an "audio only" entry here would just be a re-labelled video track.
      audioOnly: [],
      subtitles: [],
    },
    folderItems,
  };
}

// Cached virtual byte-range map so PC IDM 16-32 parallel HTTP Range sockets hit RAM in <0.5ms!
const teraboxDirectPlanCache = new Map();

async function getTeraboxDirectByteMap(sourceUrl, fsIdHint, quality) {
  const cacheKey = `${sourceUrl}::${fsIdHint || ''}::${quality || 'M3U8_AUTO_1080'}`;
  const hit = teraboxDirectPlanCache.get(cacheKey);
  if (hit && Date.now() - hit.createdAt < 4 * 60 * 1000) {
    return hit.plan;
  }

  const session = await fetchTeraboxShareSession(sourceUrl);
  const chosenFile = pickTeraboxFile(session.files, fsIdHint || session.fsIdHint);
  const { chunks } = await discoverFullTeraboxSuperChunks(
    session,
    chosenFile.fs_id,
    quality || 'M3U8_AUTO_1080'
  );

  let virtualOffset = 0;
  const segments = chunks.map((ch) => {
    const start = virtualOffset;
    const end = virtualOffset + ch.sizeBytes - 1;
    virtualOffset += ch.sizeBytes;
    return {
      index: ch.index,
      start,
      end,
      sizeBytes: ch.sizeBytes,
      fullUrl: ch.fullUrl,
      referer: `${session.host}/`,
    };
  });

  const plan = {
    fileName: chosenFile.server_filename || 'TeraBox_Video.ts',
    totalBytes: virtualOffset,
    segments,
  };
  if (teraboxDirectPlanCache.size >= 200) {
    const oldestKey = teraboxDirectPlanCache.keys().next().value;
    teraboxDirectPlanCache.delete(oldestKey);
  }
  teraboxDirectPlanCache.set(cacheKey, { createdAt: Date.now(), plan });
  return plan;
}

// TRUE HTTP 200 / 206 DIRECT DOWNLOAD STREAM FOR WINDOWS PC IDM (16-32 SOCKETS!) & GOOGLE CHROME!
export async function streamLiveTeraboxDirectDownload(req, res) {
  const surl = String(req.query.surl || '').trim();
  const fsId = String(req.query.fs_id || '').trim();
  const rawUrl =
    String(req.query.url || '').trim() ||
    `https://www.terabox.app/sharing/link?surl=${encodeURIComponent(surl)}${
      fsId ? `&fs_id=${encodeURIComponent(fsId)}` : ''
    }`;
  const quality = String(req.query.quality || 'M3U8_AUTO_1080');
  const plan = await getTeraboxDirectByteMap(rawUrl, fsId, quality);

  const requestedName =
    String(req.query.filename || plan.fileName || 'TeraBox_Video.ts')
      .replace(/["\\]/g, '')
      .trim() || 'TeraBox_Video.ts';
  const asciiFallback = requestedName.replace(/[^\x20-\x7E]/g, '_') || 'TeraBox_Video.ts';

  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Content-Type', 'video/mp2t');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodeURIComponent(requestedName)}`
  );
  // No wildcard CORS here on purpose: this response can carry bytes fetched
  // with admin vault cookies, and `*` would let any website read them.

  const totalSize = plan.totalBytes;
  const parsedRange = parseRangeHeader(req.headers.range, totalSize);
  if (parsedRange.state === 'invalid' || parsedRange.state === 'unsatisfiable') {
    res.setHeader('Content-Range', `bytes */${totalSize}`);
    return res.status(416).end();
  }
  const reqStart = parsedRange.state === 'ok' ? parsedRange.start : 0;
  const reqEnd = parsedRange.state === 'ok' ? parsedRange.end : Math.max(0, totalSize - 1);
  if (parsedRange.state === 'ok') {
    res.status(206);
    res.setHeader('Content-Range', `bytes ${reqStart}-${reqEnd}/${totalSize}`);
    res.setHeader('Content-Length', reqEnd - reqStart + 1);
  } else {
    res.status(200);
    if (totalSize > 0) res.setHeader('Content-Length', totalSize);
  }

  if (req.method === 'HEAD') {
    return res.end();
  }

  const ac = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) ac.abort();
  });

  // Track whether every requested byte was really delivered: a truncated 206
  // must abort the response instead of ending it as if it were complete.
  let streamError = null;
  let bytesWritten = 0;
  const expectedBytes = parsedRange.state === 'ok' ? reqEnd - reqStart + 1 : null;

  for (const seg of plan.segments) {
    if (ac.signal.aborted || res.writableEnded || streamError) break;
    if (seg.end < reqStart || seg.start > reqEnd) continue;

    const localStart = Math.max(0, reqStart - seg.start);
    const localEnd = Math.min(seg.sizeBytes - 1, reqEnd - seg.start);
    const sliceLen = localEnd - localStart + 1;
    const sliceUrl = seg.fullUrl
      .replace(/len=\d+/, `len=${sliceLen}`)
      .replace(/range=\d+-\d+/, `range=${localStart}-${localEnd}`);

    let upstream;
    try {
      upstream = await fetchSafeOutbound(sliceUrl, {
        headers: { 'User-Agent': UA, Referer: seg.referer },
        signal: ac.signal,
      });
    } catch (err) {
      streamError = err;
      break;
    }
    if (!upstream.ok || !upstream.body) {
      streamError = new Error(`Upstream chunk HTTP ${upstream.status}`);
      break;
    }
    try {
      for await (const chunk of upstream.body) {
        if (ac.signal.aborted || res.writableEnded) break;
        recordRxBytes(chunk.length);
        bytesWritten += chunk.length;
        if (!res.write(Buffer.from(chunk))) {
          await new Promise((resolve) => res.once('drain', resolve));
        }
      }
    } catch (err) {
      streamError = err;
      break;
    }
  }

  if (ac.signal.aborted) return;
  const short = expectedBytes !== null && bytesWritten < expectedBytes;
  if (streamError || short) {
    // Never end a partial 206 cleanly: destroy the socket so Chrome/IDM sees a
    // failed transfer instead of silently saving a truncated file.
    res.destroy(streamError || new Error('TeraBox upstream closed before the range was complete'));
    return;
  }
  if (!res.writableEnded) res.end();
}

// 16-Connection Parallel IDM-Speed Downloader (Zero external .exe required!)
export async function downloadTeraboxFullVideoTurbo({
  sourceUrl,
  outputPath,
  preferredQuality = 'M3U8_AUTO_1080',
  extraCookiesTxt = '',
  abortSignal,
  onProgress,
}) {
  const session = await fetchTeraboxShareSession(sourceUrl, extraCookiesTxt);
  const chosenFile = pickTeraboxFile(session.files, session.fsIdHint);
  const { chunks, totalStreamBytes } = await discoverFullTeraboxSuperChunks(
    session,
    chosenFile.fs_id,
    preferredQuality
  );

  const startedAt = Date.now();
  let downloadedBytes = 0;

  // Check whether every chunk has a known byte length so we can write directly
  // at exact disk offsets in parallel (constant RAM — no full-file buffering!).
  const allSizesKnown = chunks.every((ch) => Number(ch.sizeBytes) > 0);
  const PARALLEL_SOCKETS = Math.min(16, Math.max(1, runtimeEnginePreferences.idmConnections || 16));
  const outHandle = await fs.open(outputPath, 'w');

  try {
    if (allSizesKnown) {
      const tasks = [];
      let fileOffsetCursor = 0;

      for (const ch of chunks) {
        if (ch.sizeBytes > 1_500_000) {
          const sliceSize = Math.ceil(ch.sizeBytes / Math.min(8, PARALLEL_SOCKETS));
          let offset = 0;
          while (offset < ch.sizeBytes) {
            const end = Math.min(ch.sizeBytes - 1, offset + sliceSize - 1);
            const len = end - offset + 1;
            const sliceUrl = ch.fullUrl
              .replace(/len=\d+/, `len=${len}`)
              .replace(/range=\d+-\d+/, `range=${offset}-${end}`);
            tasks.push({
              url: sliceUrl,
              fileOffset: fileOffsetCursor + offset,
              expectedLen: len,
              referer: `${session.host}/`,
            });
            offset = end + 1;
          }
        } else {
          tasks.push({
            url: ch.fullUrl,
            fileOffset: fileOffsetCursor,
            expectedLen: ch.sizeBytes,
            referer: `${session.host}/`,
          });
        }
        fileOffsetCursor += ch.sizeBytes;
      }

      let cursor = 0;
      async function worker() {
        while (cursor < tasks.length) {
          if (abortSignal?.aborted) throw new Error('Download paused or cancelled');
          const idx = cursor++;
          const t = tasks[idx];
          let attempt = 0;
          while (attempt < 4) {
            try {
              const r = await fetchSafeOutbound(t.url, {
                headers: { 'User-Agent': UA, Referer: t.referer },
                signal: abortSignal,
              });
              if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
              let writePos = t.fileOffset;
              let writtenForTask = 0;
              for await (const rawChunk of r.body) {
                if (abortSignal?.aborted) throw new Error('Download paused or cancelled');
                const buf = Buffer.from(rawChunk);
                const allowed = Math.min(buf.length, Math.max(0, t.expectedLen - writtenForTask));
                if (allowed <= 0) break;
                await outHandle.write(buf, 0, allowed, writePos);
                writePos += allowed;
                writtenForTask += allowed;
                downloadedBytes += allowed;
                recordRxBytes(allowed);
              }
              if (writtenForTask < t.expectedLen) {
                throw new Error(`Short read (${writtenForTask}/${t.expectedLen})`);
              }
              const elapsedSec = Math.max(0.15, (Date.now() - startedAt) / 1000);
              const speedBps = Math.round(downloadedBytes / elapsedSec);
              const total = Math.max(totalStreamBytes, downloadedBytes);
              const pct = Math.min(97, Math.round((downloadedBytes / total) * 100));
              onProgress?.({ pct, downloadedBytes, totalBytes: total, speedBps });
              break;
            } catch (err) {
              if (abortSignal?.aborted) throw err;
              attempt += 1;
              if (attempt >= 4) throw err;
              await new Promise((res) => setTimeout(res, 350 * attempt));
            }
          }
        }
      }

      await Promise.all(
        Array.from({ length: Math.min(PARALLEL_SOCKETS, tasks.length) }, () => worker())
      );
    } else {
      // Unknown chunk sizes: stream each chunk sequentially straight to disk (zero RAM accumulation)
      let writePos = 0;
      for (const ch of chunks) {
        if (abortSignal?.aborted) throw new Error('Download paused or cancelled');
        const r = await fetchSafeOutbound(ch.fullUrl, {
          headers: { 'User-Agent': UA, Referer: `${session.host}/` },
          signal: abortSignal,
        });
        if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
        for await (const rawChunk of r.body) {
          if (abortSignal?.aborted) throw new Error('Download paused or cancelled');
          const buf = Buffer.from(rawChunk);
          await outHandle.write(buf, 0, buf.length, writePos);
          writePos += buf.length;
          downloadedBytes += buf.length;
          recordRxBytes(buf.length);
          const elapsedSec = Math.max(0.15, (Date.now() - startedAt) / 1000);
          const speedBps = Math.round(downloadedBytes / elapsedSec);
          onProgress?.({ pct: 70, downloadedBytes, totalBytes: downloadedBytes, speedBps });
        }
      }
    }
  } finally {
    await outHandle.close();
  }

  onProgress?.({ pct: 100, downloadedBytes, totalBytes: downloadedBytes, speedBps: 0 });
  const stat = await fs.stat(outputPath);
  return stat.size;
}
