import crypto from 'node:crypto';
import fs from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import { ENV } from '../config/env.js';
import { AppError } from '../utils/errors.js';
import { assertSafeOutboundUrl, fetchSafeOutbound } from '../security/antiSsrfGuard.js';
import { selectOptimalUpstreamUserAgent } from './idmTurboDownloader.js';
import {
  ALLOWED_DOWNLOAD_EXTENSIONS,
  MIME_BY_EXTENSION,
  FILES_ROOT,
  getLibraryEntry,
  mimeFromExtension,
} from '../data/downloadLibrary.js';

// ============================================================================
// SIGNED, SHORT-LIVED DOWNLOAD TICKETS
// - The user never receives a storage path or a storage credential.
// - A ticket is an HMAC-SHA256 signed payload with an expiry timestamp.
// - The payload carries ONLY a fileId or an upstream URL; the real file is
//   re-resolved from the registry under FILES_ROOT at serve time.
// - MIME type is derived from an extension allow-list, never from the caller.
// ============================================================================

const TICKET_SECRET = `${ENV.DOWNLOAD_TICKET_SECRET}::download-ticket::v10`;
const TICKET_TTL_SECONDS = ENV.DOWNLOAD_TICKET_TTL_SECONDS;
const MAX_TICKET_LENGTH = 4096;
const TICKET_ISSUER = 'ultradownloader';

export const REMOTE_DOWNLOAD_MAX_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB

function base64UrlEncode(value) {
  return Buffer.from(value, 'utf8').toString('base64url');
}

function base64UrlDecode(value) {
  return Buffer.from(value, 'base64url').toString('utf8');
}

function signPayload(encodedPayload) {
  return crypto.createHmac('sha256', TICKET_SECRET).update(encodedPayload).digest('base64url');
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sanitizeDownloadFileName(rawName, fallbackExt = 'bin') {
  const fallback = `UltraDownloader_File.${fallbackExt}`;
  const cleaned = String(rawName || '')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/\s+/g, '_')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 120);

  if (!cleaned) return fallback;

  const ext = cleaned.includes('.') ? cleaned.split('.').pop().toLowerCase() : '';
  if (!ALLOWED_DOWNLOAD_EXTENSIONS.includes(ext)) {
    // Never invent or rename an extension: fall back to the safe default.
    return fallback;
  }
  if (!/^[\p{L}\p{N}_.-]+$/u.test(cleaned)) return fallback;
  return cleaned;
}

function extensionOf(fileName) {
  const parts = String(fileName || '').split('.');
  return parts.length > 1 ? parts.pop().toLowerCase() : '';
}

// MIME is derived ONLY from a trusted extension allow-list.
function mimeForExtension(ext) {
  return MIME_BY_EXTENSION[String(ext || '').toLowerCase()] || 'application/octet-stream';
}

function buildContentDisposition(fileName) {
  const asciiFallback = String(fileName).replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '') || 'file';
  const encoded = encodeURIComponent(fileName);
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}

/**
 * Creates a signed ticket for either a library file (`fileId`) or an
 * authorized remote media stream (`url`). Returns a same-origin URL that
 * Chrome/Edge/IDM download natively as an attachment.
 */
export async function createDownloadTicket({
  fileId = '',
  url = '',
  fileName = '',
  sourceUrl = '',
  title = '',
  qualityLabel = '',
  user = null,
  originBaseUrl = '',
}) {
  const requestedFileId = String(fileId || '').trim();
  const requestedUrl = String(url || '').trim();

  if (!requestedFileId && !requestedUrl) {
    throw new AppError(
      400,
      'DOWNLOAD_TARGET_REQUIRED',
      'No file was selected for download. Please choose a file or a video stream first.'
    );
  }

  let target;

  if (requestedFileId) {
    const entry = getLibraryEntry(requestedFileId);
    if (!entry) {
      throw new AppError(404, 'FILE_NOT_REGISTERED', 'This file is not available for download.');
    }
    if (entry.requiresAuth && !user) {
      throw new AppError(401, 'AUTH_REQUIRED', 'Please sign in to download this protected file.');
    }
    if (!entry.exists) {
      throw new AppError(404, 'FILE_NOT_FOUND', 'This file is no longer available.');
    }

    // Only the id crosses the wire — never a storage path.
    target = {
      kind: 'local',
      fileId: entry.fileId,
      fileName: entry.fileName,
      mimeType: mimeForExtension(extensionOf(entry.fileName)),
      sizeBytes: entry.sizeBytes,
    };
  } else {
    const parsed = await assertSafeOutboundUrl(requestedUrl, { performDnsCheck: true });
    const guessedExt = extensionOf(fileName) || extensionOf(parsed.pathname) || 'mp4';
    const finalName = sanitizeDownloadFileName(
      fileName || `UltraDownloader_Download.${guessedExt}`,
      guessedExt
    );
    const finalExt = extensionOf(finalName) || guessedExt;

    target = {
      kind: 'remote',
      upstreamUrl: parsed.toString(),
      fileName: finalName,
      // Derived from the extension allow-list only (the caller cannot raise it).
      mimeType: mimeForExtension(finalExt),
      sizeBytes: 0,
      sourceUrl: String(sourceUrl || '').trim(),
      title: String(title || '').slice(0, 200),
      qualityLabel: String(qualityLabel || '').slice(0, 64),
    };
  }

  const issuedAt = Math.floor(Date.now() / 1000);
  const payload = {
    ...target,
    iss: TICKET_ISSUER,
    iat: issuedAt,
    exp: issuedAt + TICKET_TTL_SECONDS,
    jti: crypto.randomUUID(),
  };

  const encoded = base64UrlEncode(JSON.stringify(payload));
  const signature = signPayload(encoded);
  const ticket = `${encoded}.${signature}`;
  const safeName = encodeURIComponent(payload.fileName);

  return {
    ticket,
    fileName: payload.fileName,
    mimeType: payload.mimeType,
    sizeBytes: payload.sizeBytes || 0,
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    expiresInSeconds: TICKET_TTL_SECONDS,
    downloadPath: `/api/v1/files/download/${safeName}?ticket=${encodeURIComponent(ticket)}`,
    downloadUrl: originBaseUrl
      ? `${originBaseUrl}/api/v1/files/download/${safeName}?ticket=${encodeURIComponent(ticket)}`
      : `/api/v1/files/download/${safeName}?ticket=${encodeURIComponent(ticket)}`,
  };
}

export function verifyDownloadTicket(rawTicket) {
  const ticket = String(rawTicket || '').trim();
  if (!ticket || ticket.length > MAX_TICKET_LENGTH) {
    throw new AppError(400, 'INVALID_TICKET', 'This download link is incomplete. Please click Download again.');
  }

  const separatorIndex = ticket.lastIndexOf('.');
  if (separatorIndex <= 0) {
    throw new AppError(403, 'INVALID_TICKET', 'This download link is not valid. Please click Download again.');
  }

  const encoded = ticket.slice(0, separatorIndex);
  const signature = ticket.slice(separatorIndex + 1);

  if (!safeEqual(signPayload(encoded), signature)) {
    throw new AppError(
      403,
      'TICKET_SIGNATURE_INVALID',
      'This download link was modified and cannot be used. Please click Download again.'
    );
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(encoded));
  } catch {
    throw new AppError(403, 'INVALID_TICKET', 'This download link is not readable. Please click Download again.');
  }

  if (payload?.iss !== TICKET_ISSUER || !['local', 'remote'].includes(payload?.kind)) {
    throw new AppError(403, 'INVALID_TICKET', 'This download link is not supported. Please click Download again.');
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (!payload?.exp || payload.exp <= nowSeconds) {
    throw new AppError(
      410,
      'TICKET_EXPIRED',
      'This download link has expired. Please click Download again to get a fresh link.'
    );
  }

  return payload;
}

function applyAttachmentHeaders(res, fileName, mimeType, extra = {}) {
  res.setHeader('Content-Disposition', buildContentDisposition(fileName));
  res.setHeader('Content-Type', mimeType || 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Access-Control-Expose-Headers', 'Content-Range,Accept-Ranges,Content-Length,Content-Disposition');
  Object.entries(extra).forEach(([key, value]) => {
    if (value !== undefined && value !== null) res.setHeader(key, value);
  });
}

/**
 * Shared RFC 9110 Range parser (used by the local file server, the remote
 * proxy and the TeraBox engine). `bytes=-500` on a 1000-byte file is the LAST
 * 500 bytes: { start: 500, end: 999 }.
 */
export function parseRangeHeader(rangeHeader, totalSize) {
  if (!rangeHeader) return { state: 'none' };
  const match = /^bytes=(\d*)-(\d*)$/.exec(String(rangeHeader).trim());
  if (!match) return { state: 'invalid' };
  const [, rawStart, rawEnd] = match;
  if (!rawStart && !rawEnd) return { state: 'invalid' };
  if (!Number.isFinite(totalSize) || totalSize <= 0) return { state: 'unsatisfiable' };

  let start = rawStart ? Number.parseInt(rawStart, 10) : 0;
  let end = rawEnd ? Number.parseInt(rawEnd, 10) : totalSize - 1;

  if (!rawStart && rawEnd) {
    const suffixLength = Number.parseInt(rawEnd, 10);
    if (!Number.isFinite(suffixLength) || suffixLength <= 0) return { state: 'unsatisfiable' };
    start = Math.max(totalSize - suffixLength, 0);
    end = totalSize - 1;
  }

  if (Number.isNaN(start) || Number.isNaN(end) || start < 0 || start > end || start >= totalSize) {
    return { state: 'unsatisfiable' };
  }
  return { state: 'ok', start, end: Math.min(end, totalSize - 1) };
}

function assertInsideFilesRoot(pathValue) {
  const root = FILES_ROOT.endsWith('/') ? FILES_ROOT : `${FILES_ROOT}/`;
  if (!String(pathValue).startsWith(root)) {
    throw new AppError(404, 'FILE_NOT_FOUND', 'This file is no longer available on the server.');
  }
  return pathValue;
}

async function streamLocalFile(req, res, payload) {
  // Re-resolve the file from the registry (never from the ticket) and verify
  // again that the resolved path stays inside FILES_ROOT.
  const entry = getLibraryEntry(payload.fileId);
  if (!entry || !entry.absolutePath) {
    throw new AppError(404, 'FILE_NOT_FOUND', 'This file is no longer available on the server.');
  }
  assertInsideFilesRoot(entry.absolutePath);

  let stat;
  try {
    stat = fs.statSync(entry.absolutePath);
  } catch {
    throw new AppError(404, 'FILE_NOT_FOUND', 'This file is no longer available on the server.');
  }
  if (!stat.isFile()) {
    throw new AppError(404, 'FILE_NOT_FOUND', 'This file is no longer available on the server.');
  }

  const totalSize = stat.size;
  const parsedRange = parseRangeHeader(req.headers.range, totalSize);

  res.setHeader('Accept-Ranges', 'bytes');

  if (parsedRange.state === 'unsatisfiable' || parsedRange.state === 'invalid') {
    res.setHeader('Content-Range', `bytes */${totalSize}`);
    res.status(416);
    return res.end();
  }

  const mimeType = mimeForExtension(extensionOf(entry.fileName));

  if (parsedRange.state === 'ok') {
    const chunkSize = parsedRange.end - parsedRange.start + 1;
    applyAttachmentHeaders(res, entry.fileName, mimeType, {
      'Content-Range': `bytes ${parsedRange.start}-${parsedRange.end}/${totalSize}`,
      'Content-Length': String(chunkSize),
    });
    res.status(206);
    if (req.method === 'HEAD') return res.end();
    await pipeline(
      fs.createReadStream(entry.absolutePath, { start: parsedRange.start, end: parsedRange.end }),
      res
    ).catch(() => {});
    return;
  }

  applyAttachmentHeaders(res, entry.fileName, mimeType, {
    'Content-Length': String(totalSize),
  });
  res.status(200);
  if (req.method === 'HEAD') return res.end();
  await pipeline(fs.createReadStream(entry.absolutePath), res).catch(() => {});
}

async function streamRemoteFile(req, res, payload) {
  const fileName = sanitizeDownloadFileName(payload.fileName, extensionOf(payload.fileName) || 'mp4');
  const upstreamHeaders = {
    'User-Agent': selectOptimalUpstreamUserAgent(payload.upstreamUrl),
    Accept: '*/*',
  };
  if (payload.sourceUrl && /^https?:\/\//i.test(payload.sourceUrl)) {
    upstreamHeaders.Referer = payload.sourceUrl;
  }
  if (req.headers.range) upstreamHeaders.Range = req.headers.range;

  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  let upstream;
  try {
    upstream = await fetchSafeOutbound(payload.upstreamUrl, {
      method: 'GET',
      headers: upstreamHeaders,
      signal: controller.signal,
    });
  } catch (err) {
    if (err.name === 'AbortError') return;
    if (err instanceof AppError) throw err;
    throw new AppError(
      502,
      'UPSTREAM_UNAVAILABLE',
      'The media server could not be reached. Please try again in a moment.'
    );
  }

  if (!upstream.ok && upstream.status !== 206) {
    throw new AppError(
      upstream.status === 403 || upstream.status === 401 ? 403 : 502,
      'UPSTREAM_ERROR',
      upstream.status === 403 || upstream.status === 401
        ? 'The source site refused this download — the direct link expired or is protected. Click Download again: a fresh link will be extracted automatically.'
        : `The media server returned an error (HTTP ${upstream.status}).`
    );
  }

  const declaredLength = Number(upstream.headers.get('content-length') || 0);
  if (declaredLength > REMOTE_DOWNLOAD_MAX_BYTES) {
    controller.abort();
    throw new AppError(413, 'STREAM_TOO_LARGE', 'The upstream file exceeds the 2 GiB download limit.');
  }

  const contentLength = upstream.headers.get('content-length');
  const contentRange = upstream.headers.get('content-range');
  const safeMime = mimeForExtension(extensionOf(fileName));

  applyAttachmentHeaders(res, fileName, safeMime, {
    'Accept-Ranges': upstream.headers.get('accept-ranges') || 'bytes',
    'Content-Length': contentLength || undefined,
    'Content-Range': contentRange || undefined,
  });

  res.status(contentRange ? 206 : 200);

  if (req.method === 'HEAD' || !upstream.body) {
    controller.abort();
    return res.end();
  }

  let streamed = 0;
  const limiter = new TransformStream({
    transform(chunk, controllerOut) {
      streamed += chunk.byteLength;
      if (streamed > REMOTE_DOWNLOAD_MAX_BYTES) {
        controllerOut.error(new Error('REMOTE_DOWNLOAD_TOO_LARGE'));
        return;
      }
      controllerOut.enqueue(chunk);
    },
  });

  await pipeline(Readable.fromWeb(upstream.body.pipeThrough(limiter)), res).catch(() => {});
}

/**
 * Serves the actual bytes for a verified ticket. Streams, never buffers.
 * Supports HEAD (for verification) and HTTP Range (resume / IDM multi-part).
 */
export async function serveTicketDownload(req, res, rawTicket) {
  const payload = verifyDownloadTicket(rawTicket);

  if (payload.kind === 'local') {
    return streamLocalFile(req, res, payload);
  }
  if (payload.kind === 'remote') {
    return streamRemoteFile(req, res, payload);
  }
  throw new AppError(400, 'INVALID_TICKET', 'This download link is not supported.');
}

export { buildContentDisposition, mimeForExtension };
