import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { v4 as uuidv4 } from 'uuid';
import { ENV } from '../config/env.js';
import { sqlQuery } from '../db/database.js';
import { AppError } from '../utils/errors.js';
import { assertSafeOutboundUrl, normalizeCommonMirrorTypos } from '../security/antiSsrfGuard.js';
import { analyzeMediaUrl, wrapDirectPassThroughUrl } from './extractorEngine.js';
import { verifyStreamUrl } from './streamTickets.js';
import { isTeraboxEcosystemUrl, downloadTeraboxFullVideoTurbo } from './teraboxEngine.js';
import {
  downloadParallelIdmRangeStream,
  triggerLocalWindowsIdmDownload,
  generateIdmEf2Content,
} from './idmTurboDownloader.js';
import { runtimeEnginePreferences } from './trafficEngine.js';

const activeProcesses = new Map();
const liveProgressOverlay = new Map();

// Guest daily downloads are NOT persisted (guest zero-history rule), so the
// guest per-IP daily count lives in memory, keyed by IP + UTC date.
const guestDailyCounts = new Map();

function todayDateKey() {
  return new Date().toISOString().slice(0, 10);
}

// Enforce GUEST_DAILY_DOWNLOAD_LIMIT (per guest IP) / USER_DAILY_DOWNLOAD_LIMIT
// (per logged-in account, counted from today's download_jobs rows). Throws
// 429 DAILY_LIMIT_EXCEEDED when the limit is reached. Works in both MySQL
// and standby modes: users are counted from SQL rows, guests from memory.
export async function assertDailyDownloadAvailable({ userId = null, requesterIp = '' } = {}) {
  const today = todayDateKey();
  if (userId) {
    const rows = await sqlQuery(
      'SELECT COUNT(*) AS cnt FROM download_jobs WHERE user_id = ? AND created_at LIKE ?',
      [userId, `${today}%`]
    );
    const todayCount = Number(rows[0]?.cnt || 0);
    if (todayCount >= ENV.USER_DAILY_DOWNLOAD_LIMIT) {
      throw new AppError(
        429,
        'DAILY_LIMIT_EXCEEDED',
        `Daily download limit reached (${ENV.USER_DAILY_DOWNLOAD_LIMIT} downloads per day). Try again tomorrow.`
      );
    }
    return { counted: todayCount, limit: ENV.USER_DAILY_DOWNLOAD_LIMIT };
  }
  const key = `${requesterIp || 'unknown'}:${today}`;
  const used = guestDailyCounts.get(key) || 0;
  if (used >= ENV.GUEST_DAILY_DOWNLOAD_LIMIT) {
    throw new AppError(
      429,
      'DAILY_LIMIT_EXCEEDED',
      `Guest daily download limit reached (${ENV.GUEST_DAILY_DOWNLOAD_LIMIT} downloads per day). Sign in for a higher limit.`
    );
  }
  return { counted: used, limit: ENV.GUEST_DAILY_DOWNLOAD_LIMIT };
}

export async function checkAndRecordDailyDownload({ userId = null, requesterIp = '' } = {}) {
  const today = todayDateKey();
  if (userId) {
    const rows = await sqlQuery(
      'SELECT COUNT(*) AS cnt FROM download_jobs WHERE user_id = ? AND created_at LIKE ?',
      [userId, `${today}%`]
    );
    const todayCount = Number(rows[0]?.cnt || 0);
    if (todayCount >= ENV.USER_DAILY_DOWNLOAD_LIMIT) {
      throw new AppError(
        429,
        'DAILY_LIMIT_EXCEEDED',
        `Daily download limit reached (${ENV.USER_DAILY_DOWNLOAD_LIMIT} downloads per day). Try again tomorrow.`
      );
    }
    return { counted: todayCount, limit: ENV.USER_DAILY_DOWNLOAD_LIMIT };
  }
  const key = `${requesterIp || 'unknown'}:${today}`;
  const used = guestDailyCounts.get(key) || 0;
  if (used >= ENV.GUEST_DAILY_DOWNLOAD_LIMIT) {
    throw new AppError(
      429,
      'DAILY_LIMIT_EXCEEDED',
      `Guest daily download limit reached (${ENV.GUEST_DAILY_DOWNLOAD_LIMIT} downloads per day). Sign in for a higher limit.`
    );
  }
  guestDailyCounts.set(key, used + 1);
  if (guestDailyCounts.size > 10000) {
    for (const k of [...guestDailyCounts.keys()]) {
      if (!k.endsWith(today)) guestDailyCounts.delete(k);
    }
  }
  return { counted: used, limit: ENV.GUEST_DAILY_DOWNLOAD_LIMIT };
}

function pushLiveProgress(jobId, patch) {
  const prev = liveProgressOverlay.get(jobId) || {};
  const next = { ...prev, ...patch, updatedAtMs: Date.now() };
  if ((next.speedBps || 0) > (prev.peakSpeedBps || 0)) {
    next.peakSpeedBps = next.speedBps;
  }
  liveProgressOverlay.set(jobId, next);
}

function getAuthenticatedUserId(user) {
  const uid = user?.sub || user?.id || '';
  return String(uid).trim() || null;
}

export function buildCleanDownloadFileName(rawTitle, qualityLabel = 'HD', ext = 'mp4') {
  const safeExt = ['mp3', 'm4a', 'webm', 'ts', 'mp4'].includes(String(ext).toLowerCase())
    ? String(ext).toLowerCase()
    : 'mp4';
  const cleanTitle =
    String(rawTitle || 'Video')
      .replace(/[^\p{L}\p{N}\s_-]/gu, '')
      .trim()
      .replace(/\s+/g, '_')
      .slice(0, 56) || 'Video';
  const cleanQual =
    String(qualityLabel || 'HD')
      .replace(/[^\p{L}\p{N}_-]/gu, '')
      .slice(0, 18) || 'HD';
  return `${cleanTitle}_${cleanQual}.${safeExt}`;
}

// Resolve a guaranteed direct HTTP 206 attachment stream URL for PC IDM & Chrome!
export async function resolveInstantDirectStreamPayload({
  sourceUrl,
  streamUrl = '',
  title = '',
  qualityLabel = '1080p',
  formatExt = 'mp4',
  totalBytes = 0,
}) {
  const healedUrl = normalizeCommonMirrorTypos(String(sourceUrl || '').trim());
  await assertSafeOutboundUrl(healedUrl, { performDnsCheck: true });

  let resolvedTitle = title;
  let resolvedExt = String(formatExt || 'mp4').toLowerCase();
  let resolvedBytes = Number(totalBytes || 0);
  let directPassUrl = String(streamUrl || '').trim();
  let rawUpstreamUrl = '';

  if (directPassUrl) {
    if (/^https?:\/\//i.test(directPassUrl)) {
      const safeStream = await assertSafeOutboundUrl(directPassUrl, { performDnsCheck: true });
      rawUpstreamUrl = safeStream.toString();
      const fn = buildCleanDownloadFileName(resolvedTitle || 'Video', qualityLabel, resolvedExt);
      directPassUrl = wrapDirectPassThroughUrl(rawUpstreamUrl, fn, healedUrl);
    } else if (
      directPassUrl.startsWith('/api/v1/stream/proxy?') ||
      directPassUrl.startsWith('/api/v1/stream/direct-download?') ||
      directPassUrl.startsWith('/api/v1/stream/hls-download?')
    ) {
      const u = new URL(directPassUrl, 'http://127.0.0.1:4000');
      const innerRaw = u.searchParams.get('url') || '';
      if (!innerRaw) {
        throw new AppError(400, 'INVALID_STREAM_URL', 'Stream proxy URL is missing upstream url.');
      }
      // Our own stream links carry a signed `v1.…` ticket; only raw URLs are
      // verified directly (the signature already pins the upstream host).
      const innerUrl = innerRaw.startsWith('v1.') ? verifyStreamUrl(innerRaw) : innerRaw;
      if (!innerUrl) {
        throw new AppError(
          403,
          'STREAM_TICKET_INVALID',
          'This stream link is expired or was modified. Re-analyse the video to get a fresh link.'
        );
      }
      const safeInner = await assertSafeOutboundUrl(innerUrl, { performDnsCheck: true });
      rawUpstreamUrl = safeInner.toString();
      if (directPassUrl.startsWith('/api/v1/stream/proxy?')) {
        const fn = buildCleanDownloadFileName(resolvedTitle || 'Video', qualityLabel, resolvedExt);
        directPassUrl = wrapDirectPassThroughUrl(rawUpstreamUrl, fn, healedUrl);
      }
    } else if (directPassUrl.startsWith('/api/v1/terabox/stream?')) {
      // Authorized internal TeraBox stream proxy path
    } else {
      throw new AppError(
        400,
        'INVALID_STREAM_URL',
        'streamUrl must be an external http(s) URL or a valid UltraDownloader stream endpoint.'
      );
    }
  } else {
    const analyzed = await analyzeMediaUrl({ rawUrl: healedUrl });
    resolvedTitle = resolvedTitle || analyzed?.media?.title || 'Video';
    const pool =
      resolvedExt === 'mp3' || resolvedExt === 'm4a'
        ? [...(analyzed?.streams?.audioOnly || []), ...(analyzed?.streams?.videoAudio || [])]
        : [...(analyzed?.streams?.videoAudio || []), ...(analyzed?.streams?.audioOnly || [])];

    // Quality is honoured or the request FAILS — falling back to pool[0]
    // silently downloaded a different resolution than the user picked.
    const want = String(qualityLabel || '').trim().toLowerCase();
    const wantHeight = /(\d{3,4})\s*p/.exec(want)?.[1] || '';
    const exact = pool.find(
      (s) =>
        String(s.qualityTitle || '').toLowerCase() === want ||
        String(s.qualityKey || '').toLowerCase() === want
    );
    const byHeight = wantHeight
      ? pool.find((s) => Number(s.height) === Number(wantHeight))
      : null;
    const matched = exact || byHeight;

    if (!matched?.streamUrl) {
      const available = pool
        .map((s) => s.qualityTitle || s.qualityKey)
        .filter(Boolean)
        .slice(0, 8);
      throw new AppError(
        422,
        'QUALITY_NOT_AVAILABLE',
        `The requested quality "${qualityLabel}" is not available for this video.${
          available.length ? ` Available: ${available.join(', ')}.` : ''
        }`,
        { availableQualities: available }
      );
    }
    if (want && matched && String(matched.qualityTitle || '').toLowerCase() !== want) {
      // Return the ACTUALLY matched quality so the UI can never show a
      // different label than what is being downloaded.
      qualityLabel = String(matched.qualityTitle || matched.qualityKey || qualityLabel);
    }
    resolvedExt = matched.formatExt || resolvedExt;
    resolvedBytes = resolvedBytes || Number(matched.sizeBytes || 0);
    rawUpstreamUrl = matched.directCdnUrl || '';
    directPassUrl = matched.streamUrl;

    if (rawUpstreamUrl && directPassUrl.startsWith('/api/v1/stream/direct-download')) {
      const fn = buildCleanDownloadFileName(resolvedTitle, qualityLabel, resolvedExt);
      directPassUrl = wrapDirectPassThroughUrl(rawUpstreamUrl, fn, healedUrl);
    }
  }

  const fileName = buildCleanDownloadFileName(resolvedTitle || 'Video', qualityLabel, resolvedExt);
  return {
    healedUrl,
    title: resolvedTitle || 'Video',
    fileName,
    formatExt: resolvedExt,
    totalBytes: resolvedBytes,
    rawUpstreamUrl,
    directDownloadPath: directPassUrl,
  };
}

// Optional background local disk cache for API consumers calling GET /api/v1/downloads/:id/file
async function cacheLocalFileIfRequested(jobId, rawUpstreamUrl, healedUrl, fileName) {
  await fs.mkdir(ENV.TEMP_EPHEMERAL_DIR, { recursive: true });
  const outputPath = path.join(ENV.TEMP_EPHEMERAL_DIR, `${jobId}_${fileName}`);
  const ac = new AbortController();
  activeProcesses.set(jobId, { abortController: ac, outputPath });

  try {
    const isTerabox = isTeraboxEcosystemUrl(healedUrl);
    if (!isTerabox && !rawUpstreamUrl) {
      // Nothing to download: without a TeraBox share and without a direct
      // upstream URL this job used to "complete" a 0-byte file.
      throw new AppError(
        422,
        'STREAM_UNAVAILABLE',
        'No downloadable upstream was resolved for this job — the server-side cache cannot start.'
      );
    }

    let size = 0;
    if (isTerabox) {
      size = await downloadTeraboxFullVideoTurbo({
        sourceUrl: healedUrl,
        outputPath,
        abortSignal: ac.signal,
        onProgress: ({ pct, downloadedBytes, totalBytes, speedBps }) => {
          pushLiveProgress(jobId, { status: 'downloading', pct, downloadedBytes, totalBytes, speedBps });
        },
      });
    } else {
      size = await downloadParallelIdmRangeStream({
        url: rawUpstreamUrl,
        referer: healedUrl,
        destPath: outputPath,
        abortSignal: ac.signal,
        threads: runtimeEnginePreferences.idmConnections || 32,
        onProgress: ({ pct, downloadedBytes, totalBytes, speedBps, etaSeconds, activeThreads }) => {
          pushLiveProgress(jobId, {
            status: 'downloading',
            pct,
            downloadedBytes,
            totalBytes,
            speedBps,
            etaSeconds,
            activeThreads,
          });
        },
      });
    }

    const stat = fsSync.existsSync(outputPath) ? await fs.stat(outputPath) : { size };
    if (!Number(stat.size) || stat.size <= 0) {
      throw new AppError(502, 'EMPTY_DOWNLOAD', 'The upstream produced an empty (0-byte) file.');
    }
    activeProcesses.delete(jobId);
    pushLiveProgress(jobId, {
      status: 'completed',
      pct: 100,
      downloadedBytes: stat.size,
      totalBytes: stat.size,
      speedBps: 0,
      etaSeconds: 0,
    });
    await sqlQuery(
      `UPDATE download_jobs
       SET status = 'completed', progress_pct = 100, local_output_path = ?,
           bytes_downloaded = ?, total_bytes = ?, speed_bps = 0, eta_seconds = 0
       WHERE id = ?`,
      [outputPath, stat.size, stat.size, jobId]
    ).catch(() => {});
  } catch (err) {
    activeProcesses.delete(jobId);
    await fs.unlink(outputPath).catch(() => {});
    // A pause/cancel/delete that raced this transfer OWNS the status: the catch
    // must never overwrite it with `failed`, and a deleted job must not get a
    // progress overlay re-created.
    const current = await sqlQuery('SELECT status FROM download_jobs WHERE id = ?', [jobId]).catch(
      () => []
    );
    const currentStatus = current[0]?.status;
    if (currentStatus === 'paused' || currentStatus === 'cancelled') {
      return;
    }
    if (currentStatus === undefined) {
      // Row is gone (delete won the race) — do not resurrect an overlay.
      return;
    }
    pushLiveProgress(jobId, { status: 'failed', speedBps: 0 });
    await sqlQuery(
      `UPDATE download_jobs SET status = 'failed', speed_bps = 0, error_message = ? WHERE id = ?`,
      [err.message || 'Stream transfer interrupted', jobId]
    ).catch(() => {});
  }
}

// ============================================================================
// CREATE / TRIGGER DIRECT PC IDM OR CHROME BROWSER DOWNLOAD
// STRICT RULE:
// - If NO user is logged in (`!userId`): `0` rows saved to MySQL `download_jobs`!
//   Returns instant PC IDM launch + Chrome direct stream URL immediately!
// - If a user IS logged in (`userId` present): Stores strictly under `user_id`!
// ============================================================================
export async function createManagedDownloadJob({
  requesterIp,
  user = null,
  originBaseUrl = `http://127.0.0.1:${ENV.PORT}`,
  deliveryMode = 'auto', // 'auto' | 'idm' | 'chrome' | 'server_cache'
  title,
  sourceUrl,
  formatSelector = 'direct_idm_stream',
  streamUrl = '',
  thumbnailUrl = '',
  platformId = 'youtube',
  qualityLabel = '1080p',
  formatExt = 'mp4',
  totalBytes = 0,
}) {
  // Quota is CHECKED first (a hard stop) but RECORDED only after the resolve
  // actually produced a real download target, so a failed analysis never
  // burns a guest's or user's daily allowance.
  const userId = getAuthenticatedUserId(user);
  await assertDailyDownloadAvailable({ userId, requesterIp: requesterIp || '' });

  const resolved = await resolveInstantDirectStreamPayload({
    sourceUrl,
    streamUrl,
    title,
    qualityLabel,
    formatExt,
    totalBytes,
  });

  // The resolve succeeded: this download is real, so consume one quota unit.
  await checkAndRecordDailyDownload({ userId, requesterIp: requesterIp || '' });

  const absoluteDirectUrl = resolved.directDownloadPath.startsWith('http')
    ? resolved.directDownloadPath
    : `${originBaseUrl}${resolved.directDownloadPath}`;

  // Trigger Windows PC Internet Download Manager (`IDMan.exe`) when requested
  // (`deliveryMode === 'idm'`) or when autoLaunchWindowsIdm preference is enabled
  const shouldLaunchIdm =
    deliveryMode === 'idm' ||
    (deliveryMode === 'auto' && Boolean(runtimeEnginePreferences.autoLaunchWindowsIdm));
  const idmResult = shouldLaunchIdm
    ? triggerLocalWindowsIdmDownload(absoluteDirectUrl, resolved.fileName)
    : { launchedDesktopIdm: false, idmBinaryPath: null, fallbackMode: 'chrome_browser' };

  const ef2Content = generateIdmEf2Content({
    downloadUrl: absoluteDirectUrl,
    referer: resolved.healedUrl,
  });

  // ==========================================================================
  // STRICT GUEST ZERO-HISTORY MANDATE:
  // No user logged in -> SAVE ZERO ROWS TO MYSQL `download_jobs`!
  // ==========================================================================
  if (!userId) {
    return {
      id: `guest-ephemeral-${uuidv4().slice(0, 8)}`,
      savedToHistory: false,
      guestZeroHistoryMode: true,
      userId: null,
      title: resolved.title,
      fileName: resolved.fileName,
      sourceUrl: resolved.healedUrl,
      streamUrl: resolved.directDownloadPath,
      directDownloadUrl: resolved.directDownloadPath,
      absoluteDirectUrl,
      thumbnailUrl,
      platformId,
      qualityLabel,
      formatExt: resolved.formatExt,
      // Nothing has been transferred yet: dispatched at 0%, not "completed 100%".
      status: 'dispatched',
      progressPct: 0,
      progressPercent: 0,
      downloadedBytes: 0,
      totalBytes: resolved.totalBytes,
      launchedDesktopIdm: idmResult.launchedDesktopIdm,
      idmBinaryPath: idmResult.idmBinaryPath,
      deliveryTarget: idmResult.launchedDesktopIdm ? 'pc_idm' : 'chrome_browser',
      ef2Content,
      createdAt: new Date().toISOString(),
    };
  }

  // ==========================================================================
  // LOGGED-IN USER MANDATE:
  // Store strictly bound to `user_id` so ONLY this logged-in user can see/manage it!
  // ==========================================================================
  const id = `dl-${uuidv4().slice(0, 10)}`;
  const now = new Date().toISOString();
  // A download that has not been executed yet is `dispatched` at 0%, never
  // `completed` at 100% (that was a capability lie when IDM/Chrome got the URL).
  const initialStatus = deliveryMode === 'server_cache' ? 'downloading' : 'dispatched';
  const initialPct = 0;

  await sqlQuery(
    `INSERT INTO download_jobs (
      id, requester_ip, user_id, title, file_name, source_url, format_selector, stream_url,
      thumbnail_url, platform_id, quality_label, format_ext, status,
      progress_pct, bytes_downloaded, total_bytes, speed_bps, eta_seconds, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`,
    [
      id,
      requesterIp || '0.0.0.0',
      userId,
      resolved.title,
      resolved.fileName,
      resolved.healedUrl,
      formatSelector,
      resolved.directDownloadPath,
      thumbnailUrl,
      platformId,
      qualityLabel,
      resolved.formatExt,
      initialStatus,
      initialPct,
      0,
      resolved.totalBytes,
      now,
    ]
  );

  if (deliveryMode === 'server_cache') {
    cacheLocalFileIfRequested(
      id,
      resolved.rawUpstreamUrl,
      resolved.healedUrl,
      resolved.fileName
    ).catch(() => {});
  }

  const savedJob = await getDownloadJobById(id, userId);
  return {
    ...savedJob,
    savedToHistory: true,
    guestZeroHistoryMode: false,
    directDownloadUrl: resolved.directDownloadPath,
    absoluteDirectUrl,
    launchedDesktopIdm: idmResult.launchedDesktopIdm,
    idmBinaryPath: idmResult.idmBinaryPath,
    deliveryTarget: idmResult.launchedDesktopIdm ? 'pc_idm' : 'chrome_browser',
    ef2Content,
  };
}

export async function getDownloadJobById(id, userId = null) {
  const rows = userId
    ? await sqlQuery('SELECT * FROM download_jobs WHERE id = ? AND user_id = ?', [id, userId])
    : await sqlQuery('SELECT * FROM download_jobs WHERE id = ?', [id]);
  if (!rows[0]) throw new AppError(404, 'NOT_FOUND', 'Download history item not found.');
  return mapDownloadRow(rows[0]);
}

export async function getDownloadJobRawRow(id, userId = null) {
  const rows = userId
    ? await sqlQuery('SELECT * FROM download_jobs WHERE id = ? AND user_id = ?', [id, userId])
    : await sqlQuery('SELECT * FROM download_jobs WHERE id = ?', [id]);
  if (!rows[0]) throw new AppError(404, 'NOT_FOUND', 'Download history item not found.');
  return rows[0];
}

// STRICT USER-ONLY HISTORY QUERY: Returns [] when no user is logged in!
export async function listDownloadJobsForUser(user = null) {
  const userId = getAuthenticatedUserId(user);
  if (!userId) {
    return [];
  }
  const rows = await sqlQuery(
    'SELECT * FROM download_jobs WHERE user_id = ? ORDER BY created_at DESC LIMIT 100',
    [userId]
  );
  return rows.map(mapDownloadRow);
}

// Keep legacy alias forwarding cleanly to strict user-scoped query
export const listDownloadJobsForRequester = (_requesterIp, user = null) =>
  listDownloadJobsForUser(user);

export async function controlManagedDownloadJob(id, action, user = null) {
  const userId = getAuthenticatedUserId(user);
  if (!userId) {
    throw new AppError(401, 'AUTH_REQUIRED', 'Please sign in to manage your download history.');
  }

  const existing = await sqlQuery(
    'SELECT * FROM download_jobs WHERE id = ? AND user_id = ?',
    [id, userId]
  );
  if (!existing[0]) {
    throw new AppError(404, 'NOT_FOUND', 'Download history item not found for this user.');
  }

  const entry = activeProcesses.get(id);

  if (action === 'pause') {
    pushLiveProgress(id, { status: 'paused', speedBps: 0 });
    await sqlQuery(
      "UPDATE download_jobs SET status = 'paused', speed_bps = 0 WHERE id = ? AND user_id = ?",
      [id, userId]
    );
    entry?.abortController?.abort();
    activeProcesses.delete(id);
  } else if (action === 'resume') {
    if (!entry) {
      const row = existing[0];
      pushLiveProgress(id, { status: 'downloading', speedBps: 0 });
      await sqlQuery(
        "UPDATE download_jobs SET status = 'downloading' WHERE id = ? AND user_id = ?",
        [id, userId]
      );
      let rawUpstream = '';
      if (row.stream_url) {
        try {
          const parsed = new URL(row.stream_url, 'http://127.0.0.1:4000');
          rawUpstream =
            parsed.searchParams.get('url') ||
            (row.stream_url.startsWith('http') ? row.stream_url : '');
        } catch {
          rawUpstream = '';
        }
      }
      if (rawUpstream || isTeraboxEcosystemUrl(row.source_url)) {
        cacheLocalFileIfRequested(id, rawUpstream, row.source_url, row.file_name).catch(() => {});
      }
    }
  } else if (action === 'cancel' || action === 'delete') {
    entry?.abortController?.abort();
    activeProcesses.delete(id);
    liveProgressOverlay.delete(id);
    if (existing[0].local_output_path) {
      await fs.unlink(existing[0].local_output_path).catch(() => {});
    }
    if (action === 'delete') {
      await sqlQuery('DELETE FROM download_jobs WHERE id = ? AND user_id = ?', [id, userId]);
      return { id, status: 'deleted', deleted: true };
    }
    await sqlQuery(
      "UPDATE download_jobs SET status = 'cancelled', speed_bps = 0 WHERE id = ? AND user_id = ?",
      [id, userId]
    );
  } else {
    throw new AppError(400, 'INVALID_ACTION', 'Action must be pause, resume, cancel, or delete.');
  }

  return getDownloadJobById(id, userId);
}

export async function clearCompletedJobsGlobally() {
  const rows = await sqlQuery(
    "SELECT id, status, local_output_path FROM download_jobs WHERE status IN ('completed', 'cancelled', 'dispatched')"
  );
  for (const r of rows) {
    if (r.local_output_path) {
      await fs.unlink(r.local_output_path).catch(() => {});
    }
    liveProgressOverlay.delete(r.id);
  }
  await sqlQuery(
    "DELETE FROM download_jobs WHERE status IN ('completed', 'cancelled', 'dispatched')"
  );
  return rows.length;
}

export async function batchControlDownloadJobs(user = null, action = 'delete_all') {
  const userId = getAuthenticatedUserId(user);
  if (!userId) {
    return [];
  }

  const rows = await sqlQuery(
    'SELECT id, status, local_output_path FROM download_jobs WHERE user_id = ? ORDER BY created_at DESC',
    [userId]
  );

  if (action === 'delete_all' || action === 'clean') {
    for (const r of rows) {
      activeProcesses.get(r.id)?.abortController?.abort();
      activeProcesses.delete(r.id);
      liveProgressOverlay.delete(r.id);
      if (r.local_output_path) {
        await fs.unlink(r.local_output_path).catch(() => {});
      }
    }
    await sqlQuery('DELETE FROM download_jobs WHERE user_id = ?', [userId]);
    return [];
  }

  if (action === 'delete_completed') {
    for (const r of rows) {
      if (['completed', 'cancelled', 'dispatched'].includes(r.status)) {
        if (r.local_output_path) {
          await fs.unlink(r.local_output_path).catch(() => {});
        }
        liveProgressOverlay.delete(r.id);
      }
    }
    await sqlQuery(
      "DELETE FROM download_jobs WHERE user_id = ? AND status IN ('completed', 'cancelled', 'dispatched')",
      [userId]
    );
  }

  return listDownloadJobsForUser(user);
}

function mapDownloadRow(r) {
  const live = liveProgressOverlay.get(r.id);
  const status = live?.status || r.status;
  const pct = live?.pct !== undefined ? Number(live.pct) : Number(r.progress_pct);
  const dlBytes =
    live?.downloadedBytes !== undefined ? Number(live.downloadedBytes) : Number(r.bytes_downloaded);
  const totBytes = live?.totalBytes ? Number(live.totalBytes) : Number(r.total_bytes || 0);
  const spd = live?.speedBps !== undefined ? Number(live.speedBps) : Number(r.speed_bps);
  const threads = live?.activeThreads || runtimeEnginePreferences.idmConnections || 32;

  const isTera = isTeraboxEcosystemUrl(r.source_url);
  const engineLabel = isTera
    ? `TeraPlay IDM ${threads}x Direct`
    : `PC IDM / Chrome ${threads}x Direct`;

  const category =
    r.format_ext === 'mp3' || r.format_ext === 'm4a'
      ? 'music'
      : isTera
      ? 'cloud'
      : 'video';

  return {
    id: r.id,
    userId: r.user_id,
    title: r.title,
    fileName: r.file_name,
    sourceUrl: r.source_url,
    streamUrl: r.stream_url || '',
    directDownloadUrl: r.stream_url || `/api/v1/downloads/${r.id}/file`,
    thumbnailUrl: r.thumbnail_url,
    platformId: r.platform_id,
    qualityLabel: r.quality_label,
    formatExt: r.format_ext,
    category,
    status,
    progressPct: pct,
    progressPercent: pct,
    downloadedBytes: dlBytes,
    totalBytes: totBytes,
    speedBytesPerSec: status === 'downloading' ? spd : 0,
    peakSpeedBytesPerSec: live?.peakSpeedBps || spd,
    activeThreads: threads,
    etaSeconds:
      status === 'downloading'
        ? Math.max(0, Number(live?.etaSeconds ?? r.eta_seconds ?? 0))
        : 0,
    errorMessage: r.error_message || '',
    engineLabel,
    idmExportUrl: `/api/v1/downloads/${r.id}/idm-export`,
    directFileUrl: r.local_output_path
      ? `/api/v1/downloads/${r.id}/file`
      : r.stream_url || `/api/v1/downloads/${r.id}/file`,
    createdAt: r.created_at,
  };
}
