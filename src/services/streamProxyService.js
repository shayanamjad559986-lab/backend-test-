import fs from 'node:fs';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { assertSafeOutboundUrl, fetchSafeOutbound, isHostnameMatch } from '../security/antiSsrfGuard.js';
import { resolveStreamTarget } from './streamTickets.js';
import { parseRangeHeader } from './fileDownloadService.js';
import { selectOptimalUpstreamUserAgent } from './idmTurboDownloader.js';
import { AppError } from '../utils/errors.js';

// Stream-proxy limits: a single proxied stream may not exceed 2 GiB, a
// manifest/subtitle text fetch is capped much lower, and every upstream
// request has a hard timeout so a hung origin cannot hold a socket forever.
export const STREAM_PROXY_MAX_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB
export const STREAM_PROXY_TIMEOUT_MS = 300000; // 5 min per upstream request
export const HLS_MANIFEST_MAX_BYTES = 10 * 1024 * 1024; // 10 MiB
export const HLS_SEGMENT_MAX_BYTES = 512 * 1024 * 1024; // 512 MiB
export const HLS_MAX_SEGMENTS = 3600;
export const SUBTITLE_MAX_BYTES = 5 * 1024 * 1024; // 5 MiB

function sanitizeStreamContentType(rawType = 'video/mp4') {
  const normalized = String(rawType || '').split(';')[0].trim().toLowerCase();
  const forbidden = new Set([
    'text/html',
    'application/xhtml+xml',
    'image/svg+xml',
    'text/javascript',
    'application/javascript',
    'application/x-javascript',
  ]);
  if (!normalized || forbidden.has(normalized)) return 'application/octet-stream';
  return rawType;
}

function byteLimitTransform(maxBytes, label) {
  let seen = 0;
  return new Transform({
    transform(chunk, _enc, cb) {
      seen += chunk.length;
      if (seen > maxBytes) cb(new Error(`${label} exceeds the ${maxBytes}-byte limit`));
      else cb(null, chunk);
    },
  });
}

function applyContentDispositionHeader(res, downloadFileName) {
  if (!downloadFileName) return;
  const asciiFallback =
    String(downloadFileName)
      .replace(/[^\x20-\x7E]/g, '_')
      .replace(/["\\]/g, '')
      .trim() || 'video.mp4';
  const utf8Encoded = encodeURIComponent(downloadFileName);
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`
  );
}

// ============================================================================
// REAL RFC-9110 HTTP 206 PARTIAL CONTENT RANGE STREAMER (LOCAL FILES ON DISK)
// ============================================================================
export function streamLocalFileWithRange(
  req,
  res,
  filePath,
  mimeType = 'video/mp4',
  downloadFileName = null
) {
  if (!fs.existsSync(filePath)) {
    throw new AppError(404, 'NOT_FOUND', 'Requested media file does not exist on disk.');
  }

  const stat = fs.statSync(filePath);
  const totalSize = stat.size;
  const rangeHeader = req.headers.range;

  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Content-Type', sanitizeStreamContentType(mimeType));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  applyContentDispositionHeader(res, downloadFileName);

  const parsedRange = parseRangeHeader(rangeHeader, totalSize);
  if (parsedRange.state === 'invalid' || parsedRange.state === 'unsatisfiable') {
    res.setHeader('Content-Range', `bytes */${totalSize}`);
    return res.status(416).end();
  }
  if (parsedRange.state === 'ok') {
    const { start, end } = parsedRange;
    const chunkSize = end - start + 1;
    res.status(206);
    res.setHeader('Content-Range', `bytes ${start}-${end}/${totalSize}`);
    res.setHeader('Content-Length', chunkSize);
    if (req.method === 'HEAD') return res.end();
    return fs.createReadStream(filePath, { start, end }).pipe(res);
  }

  res.status(200);
  res.setHeader('Content-Length', totalSize);
  if (req.method === 'HEAD') return res.end();
  return fs.createReadStream(filePath).pipe(res);
}

// ============================================================================
// ZERO-STORAGE LIVE REMOTE STREAM, M3U8 HLS PROXY & DIRECT IDM/CHROME DOWNLOADER
// Supports BOTH inline <video>/Hls.js playback AND HTTP 206 multi-connection
// attachment streaming straight into Windows PC `IDMan.exe` or Google Chrome!
// ============================================================================
export async function proxyRemoteMediaStream(req, res, { asAttachment = false } = {}) {
  // The upstream URL must be a signed stream token (or a raw URL from a
  // legitimate internal caller); the route itself is authenticated.
  const targetUrl = resolveStreamTarget(req);
  const parsed = await assertSafeOutboundUrl(targetUrl, { performDnsCheck: true });
  const customReferer = String(req.query.referer || '').trim();
  const requestedFilename = String(
    req.query.filename || req.params?.fileHint || ''
  ).trim();

  const upstreamHeaders = {
    'User-Agent': selectOptimalUpstreamUserAgent(parsed.toString()),
    Accept: '*/*',
  };

  if (customReferer && !isHostnameMatch(parsed.hostname, 'googlevideo.com')) {
    upstreamHeaders.Referer = customReferer;
  }
  if (req.headers.range) {
    upstreamHeaders.Range = req.headers.range;
  }

  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  let upstream;
  try {
    // fetchSafeOutbound re-validates EVERY redirect hop (max 5) against SSRF.
    upstream = await fetchSafeOutbound(parsed.toString(), {
      method: req.method === 'HEAD' ? 'HEAD' : 'GET',
      headers: upstreamHeaders,
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(STREAM_PROXY_TIMEOUT_MS)]),
    });
  } catch (err) {
    if (err.name === 'AbortError') return;
    if (err instanceof AppError) throw err;
    throw new AppError(502, 'UPSTREAM_ERROR', `Upstream stream unreachable: ${err.message}`);
  }

  const upstreamLength = Number(upstream.headers.get('content-length') || 0);
  if (upstreamLength > STREAM_PROXY_MAX_BYTES) {
    throw new AppError(413, 'STREAM_TOO_LARGE', 'Upstream stream exceeds the 2 GiB proxy limit.');
  }

  const contentType = upstream.headers.get('content-type') || 'video/mp4';

  if (!asAttachment && (contentType.includes('mpegurl') || parsed.pathname.endsWith('.m3u8'))) {
    const manifestText = await upstream.text();
    if (manifestText.length > HLS_MANIFEST_MAX_BYTES) {
      throw new AppError(413, 'STREAM_TOO_LARGE', 'HLS manifest exceeds the 10 MiB limit.');
    }
    const baseManifestUrl = upstream.url || parsed.toString();
    const refParam = customReferer ? `&referer=${encodeURIComponent(customReferer)}` : '';
    const wrapProxyUri = (rawUri) => {
      const resolvedSeg = new URL(rawUri, baseManifestUrl).toString();
      return `/api/v1/stream/proxy?url=${encodeURIComponent(resolvedSeg)}${refParam}`;
    };
    const rewritten = manifestText
      .split('\n')
      .map((line) => {
        const trimmed = line.trim();
        if (!trimmed) return line;
        if (trimmed.startsWith('#EXT-X-MAP:') || trimmed.startsWith('#EXT-X-MEDIA:')) {
          return line.replace(/URI="([^"]+)"/g, (_m, uri) => `URI="${wrapProxyUri(uri)}"`);
        }
        if (trimmed.startsWith('#')) return line;
        return wrapProxyUri(trimmed);
      })
      .join('\n');

    res.status(200);
    res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    return res.send(rewritten);
  }

  res.status(upstream.status);
  res.setHeader('Content-Type', sanitizeStreamContentType(contentType));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Accept-Ranges', upstream.headers.get('accept-ranges') || 'bytes');

  if (asAttachment || requestedFilename) {
    applyContentDispositionHeader(res, requestedFilename || 'UltraDownloader_Video.mp4');
  }

  const contentLength = upstream.headers.get('content-length');
  if (contentLength) res.setHeader('Content-Length', contentLength);

  const contentRange = upstream.headers.get('content-range');
  if (contentRange) res.setHeader('Content-Range', contentRange);

  if (req.method === 'HEAD' || !upstream.body) {
    return res.end();
  }

  await pipeline(
    Readable.fromWeb(upstream.body),
    byteLimitTransform(STREAM_PROXY_MAX_BYTES, 'Proxied stream'),
    res
  ).catch(() => {});
}

// ============================================================================
// INSTANT HTTP 200 / 206 ATTACHMENT STREAM FOR WINDOWS PC IDM & GOOGLE CHROME
// ============================================================================
export async function streamDirectDownloadPassThrough(req, res) {
  return proxyRemoteMediaStream(req, res, { asAttachment: true });
}

// ============================================================================
// UNIVERSAL HLS (.m3u8) -> SINGLE PLAYABLE FILE DOWNLOADER (.ts / .mp4)
// Works for any streaming-only platform: master + media playlists are parsed,
// the highest-quality variant is selected and every segment is concatenated
// into ONE attachment file streamed straight to Chrome / PC IDM.
// ============================================================================
async function fetchTextWithUa(targetUrl, extraHeaders = {}) {
  const res = await fetchSafeOutbound(targetUrl, {
    headers: {
      'User-Agent': selectOptimalUpstreamUserAgent(targetUrl),
      Accept: '*/*',
      ...extraHeaders,
    },
    timeoutMs: 20000,
  });
  if (!res.ok) throw new AppError(502, 'UPSTREAM_ERROR', `Upstream HTTP ${res.status}`);
  const text = await res.text();
  if (text.length > HLS_MANIFEST_MAX_BYTES) {
    throw new AppError(413, 'STREAM_TOO_LARGE', 'HLS manifest exceeds the 10 MiB limit.');
  }
  return { text, finalUrl: res.url || targetUrl };
}

function parseAttributeList(line) {
  const attrs = {};
  const body = line.slice(line.indexOf(':') + 1);
  body.split(',').forEach((pair) => {
    const idx = pair.indexOf('=');
    if (idx === -1) return;
    attrs[pair.slice(0, idx).trim()] = pair
      .slice(idx + 1)
      .trim()
      .replace(/^"|"$/g, '');
  });
  return attrs;
}

function pickHighestBandwidthVariant(manifestText, baseUrl) {
  const lines = manifestText.split(/\r?\n/);
  let best = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line.startsWith('#EXT-X-STREAM-INF')) continue;
    const attrs = parseAttributeList(line);
    const bandwidth = Number(attrs.BANDWIDTH || attrs['AVERAGE-BANDWIDTH'] || 0);
    const nextLine = (lines[i + 1] || '').trim();
    if (!nextLine || nextLine.startsWith('#')) continue;
    if (!best || bandwidth > best.bandwidth) {
      best = { bandwidth, url: new URL(nextLine, baseUrl).toString() };
    }
  }
  return best;
}

export async function streamHlsDownloadAsFile(req, res) {
  const targetUrl = resolveStreamTarget(req);
  const parsedTarget = await assertSafeOutboundUrl(targetUrl, { performDnsCheck: true });
  const referer = String(req.query.referer || '').trim();
  const requested =
    String(req.query.filename || req.params?.fileHint || 'UltraDownloader_Video.ts')
      .replace(/[^\p{L}\p{N}\s_.-]/gu, '')
      .trim() || 'UltraDownloader_Video.ts';
  const fileName = /\.(ts|mp4)$/i.test(requested) ? requested : `${requested}.ts`;

  const extraHeaders = referer && /^https?:\/\//i.test(referer) ? { Referer: referer } : {};
  const first = await fetchTextWithUa(parsedTarget.toString(), extraHeaders);
  let mediaManifest = first.text;
  let mediaBase = first.finalUrl;

  if (mediaManifest.includes('#EXT-X-STREAM-INF')) {
    const variant = pickHighestBandwidthVariant(mediaManifest, mediaBase);
    if (!variant) throw new AppError(422, 'STREAM_UNAVAILABLE', 'No playable HLS variant found.');
    const variantRes = await fetchTextWithUa(variant.url, extraHeaders);
    mediaManifest = variantRes.text;
    mediaBase = variantRes.finalUrl;
  }

  const lines = mediaManifest.split(/\r?\n/);
  const segments = [];
  let initSegment = '';
  let isFmp4 = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('#EXT-X-MAP')) {
      const attrs = parseAttributeList(line);
      if (attrs.URI) {
        initSegment = new URL(attrs.URI, mediaBase).toString();
        isFmp4 = true;
      }
      continue;
    }
    if (line.startsWith('#EXT-X-KEY') && /METHOD=(?!NONE)/i.test(line)) {
      throw new AppError(
        422,
        'DRM_PROTECTED',
        'This HLS stream is encrypted and cannot be downloaded.'
      );
    }
    if (line.startsWith('#')) continue;
    segments.push(new URL(line, mediaBase).toString());
  }

  if (segments.length === 0) {
    throw new AppError(422, 'STREAM_UNAVAILABLE', 'This HLS playlist contains no media segments.');
  }
  if (segments.length > HLS_MAX_SEGMENTS) {
    throw new AppError(
      413,
      'STREAM_TOO_LARGE',
      `HLS playlist exceeds the ${HLS_MAX_SEGMENTS}-segment safety cap.`
    );
  }

  res.status(200);
  res.setHeader('Content-Type', isFmp4 ? 'video/mp4' : 'video/mp2t');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Accept-Ranges', 'none');
  res.setHeader('Cache-Control', 'no-store');
  applyContentDispositionHeader(res, isFmp4 ? fileName.replace(/\.ts$/i, '.mp4') : fileName);

  if (req.method === 'HEAD') {
    return res.end();
  }

  let clientGone = false;
  res.on('close', () => {
    if (!res.writableEnded) clientGone = true;
  });

  const segmentHeaders = { ...extraHeaders };
  if (!segmentHeaders.Referer) {
    try {
      segmentHeaders.Referer = new URL(mediaBase).origin + '/';
    } catch {
      // Ignore invalid origin
    }
  }

  let totalWrittenBytes = 0;
  const writeChunk = async (chunkUrl) => {
    if (clientGone) return { ok: false, aborted: true };
    if (totalWrittenBytes >= STREAM_PROXY_MAX_BYTES) {
      return { ok: false, tooLarge: true };
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      if (clientGone) return { ok: false, aborted: true };
      try {
        const upstream = await fetchSafeOutbound(chunkUrl, {
          headers: {
            'User-Agent': selectOptimalUpstreamUserAgent(chunkUrl),
            Accept: '*/*',
            ...segmentHeaders,
          },
          timeoutMs: 45000,
        });
        if (!upstream.ok || !upstream.body) {
          if (attempt === 1) return { ok: false };
          continue;
        }
        const segLen = Number(upstream.headers.get('content-length') || 0);
        if (segLen > HLS_SEGMENT_MAX_BYTES) return { ok: false };
        const buffer = Buffer.from(await upstream.arrayBuffer());
        if (buffer.length > HLS_SEGMENT_MAX_BYTES) return { ok: false };
        if (totalWrittenBytes + buffer.length > STREAM_PROXY_MAX_BYTES) {
          return { ok: false, tooLarge: true };
        }
        if (clientGone) return { ok: false, aborted: true };
        totalWrittenBytes += buffer.length;
        if (!res.write(buffer)) {
          await new Promise((resolve) => res.once('drain', resolve));
        }
        return { ok: true };
      } catch {
        if (attempt === 1) return { ok: false };
      }
    }
    return { ok: false };
  };

  // A failed segment is retried once (inside writeChunk), then the WHOLE
  // transfer fails. Silently skipping segments produced a truncated file with
  // an HTTP 200, which Chrome/IDM saved as if it were complete.
  try {
    if (initSegment) {
      const initResult = await writeChunk(initSegment);
      if (initResult.aborted) return res.destroy();
      if (!initResult.ok) {
        throw new AppError(502, 'HLS_SEGMENT_FAILED', 'The HLS init segment could not be fetched.');
      }
    }
    for (const segmentUrl of segments) {
      if (clientGone) return res.destroy();
      const result = await writeChunk(segmentUrl);
      if (result.aborted) return res.destroy();
      if (!result.ok) {
        throw new AppError(
          502,
          'HLS_SEGMENT_FAILED',
          'An HLS segment could not be fetched after a retry — the download was aborted instead of saving a truncated file.'
        );
      }
    }
  } catch (err) {
    // Headers are already sent: destroy the socket so the client sees a
    // failed (partial) transfer rather than a clean, truncated file.
    return res.destroy(err);
  }
  if (!res.writableEnded) res.end();
}

// ============================================================================
// PURE NODE.JS LIVE PREVIEW RESOLVER (ZERO `yt-dlp.exe` DEPENDENCY!)
// ============================================================================
export async function pipeLivePureJsPreview(req, res) {
  const targetUrl = resolveStreamTarget(req);
  await assertSafeOutboundUrl(targetUrl, { performDnsCheck: true });

  const { analyzeMediaUrl } = await import('./extractorEngine.js');
  const analysis = await analyzeMediaUrl({ rawUrl: targetUrl });
  const directPreview =
    analysis?.media?.previewPlayer?.streamUrl ||
    analysis?.streams?.videoAudio?.[0]?.streamUrl ||
    '';

  if (!directPreview || directPreview.includes('/stream/live-pipe')) {
    throw new AppError(422, 'STREAM_UNAVAILABLE', 'Unable to resolve preview stream.');
  }

  // H3 — no open redirect. Only a same-origin relative /api/v1/stream/... path
  // or an absolute URL that passes the SSRF/host guard may be redirected to.
  if (String(directPreview).startsWith('/')) {
    if (!directPreview.startsWith('/api/v1/stream/') || directPreview.startsWith('//')) {
      throw new AppError(400, 'INVALID_REDIRECT', 'Preview target must be an UltraDownloader stream path.');
    }
    return res.redirect(302, directPreview);
  }
  const safePreview = await assertSafeOutboundUrl(directPreview, { performDnsCheck: true });
  return res.redirect(302, safePreview.toString());
}

// ============================================================================
// REAL SUBTITLE STREAM FETCHER (.VTT / .SRT)
// ============================================================================
export async function proxySubtitleDownload(req, res) {
  // Subtitles are also fetched by external players that cannot carry our
  // signature, so a raw URL is accepted here — but it still goes through the
  // full SSRF guard below before any bytes are returned.
  const targetUrl = resolveStreamTarget(req, { allowRaw: true });
  const lang = String(req.query.lang || 'en').replace(/[^a-zA-Z0-9_-]/g, '');
  const parsed = await assertSafeOutboundUrl(targetUrl, { performDnsCheck: true });

  const upstream = await fetchSafeOutbound(parsed.toString(), { timeoutMs: 20000 });
  if (!upstream.ok) {
    throw new AppError(502, 'UPSTREAM_ERROR', 'Unable to fetch subtitle track from source.');
  }
  const text = await upstream.text();
  if (text.length > SUBTITLE_MAX_BYTES) {
    throw new AppError(413, 'STREAM_TOO_LARGE', 'Subtitle track exceeds the 5 MiB limit.');
  }
  res.status(200);
  res.setHeader('Content-Type', 'text/vtt; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="subtitles.${lang}.vtt"`);
  res.send(text);
}
