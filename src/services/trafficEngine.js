// ============================================================================
// HIGH-TRAFFIC ENTERPRISE ENGINE V9.0:
// 1. Real-Time Backend TX (Sending) & RX (Receiving) Byte/Packet Telemetry Bus
// 2. Single-Flight Promise Coalescing (5,000 simultaneous hits = 1 upstream call!)
// 3. L1 Ultra-Fast TTL Read Cache (Protects XAMPP MySQL from query storms)
// 4. Non-Blocking Write-Behind Batch Buffer Queue
// 5. Runtime 200MB/s IDM Turbo, Speed Limiter, Proxy/DoH & Engine Settings Store
// ============================================================================

import fs from 'node:fs';
import path from 'node:path';

const cacheStore = new Map();
const inFlightPromises = new Map();
const analyticsBatchQueue = [];
let flushTimer = null;
let lastFlushBatchFn = null;
let writeBatchFlushesCount = 0;

let totalRxBytes = 0;
let totalTxBytes = 0;
let totalRequests = 0;
let totalCacheHits = 0;
let totalCoalescedHits = 0;
let activeHttpConnections = 0;
let peakTxBps = 0;
let peakRxBps = 0;
let emaLatencyMs = 0;
let latencySamples = 0;
let tempCleanerTimer = null;

const BUCKET_COUNT = 30;
const buckets = Array.from({ length: BUCKET_COUNT }, () => ({
  sec: 0,
  rxBytes: 0,
  txBytes: 0,
  reqs: 0,
}));

function currentBucket() {
  const nowSec = Math.floor(Date.now() / 1000);
  const slot = buckets[nowSec % BUCKET_COUNT];
  if (slot.sec !== nowSec) {
    slot.sec = nowSec;
    slot.rxBytes = 0;
    slot.txBytes = 0;
    slot.reqs = 0;
  }
  return slot;
}

export function recordRxBytes(bytes = 0) {
  const n = Math.max(0, Number(bytes) || 0);
  totalRxBytes += n;
  const b = currentBucket();
  b.rxBytes += n;
  if (b.rxBytes > peakRxBps) peakRxBps = b.rxBytes;
}

export function recordTxBytes(bytes = 0) {
  const n = Math.max(0, Number(bytes) || 0);
  totalTxBytes += n;
  const b = currentBucket();
  b.txBytes += n;
  if (b.txBytes > peakTxBps) peakTxBps = b.txBytes;
}

export function trackBackendTxRxMiddleware(req, res, next) {
  const startedAtNs = process.hrtime.bigint();
  totalRequests += 1;
  activeHttpConnections += 1;
  currentBucket().reqs += 1;

  // Only REAL, declared request bytes are counted. An unknown request body is
  // 0 bytes, never an invented 380-byte average.
  const declaredIn = Number(req.headers['content-length'] || 0);
  if (Number.isFinite(declaredIn) && declaredIn > 0) recordRxBytes(declaredIn);

  const origWrite = res.write.bind(res);
  const origEnd = res.end.bind(res);

  res.write = function patchedWrite(chunk, ...rest) {
    if (chunk) {
      recordTxBytes(Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk)));
    }
    return origWrite(chunk, ...rest);
  };

  res.end = function patchedEnd(chunk, ...rest) {
    // Only bytes that are actually written are counted (no invented 240 B).
    if (chunk && typeof chunk !== 'function') {
      recordTxBytes(Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk)));
    }
    return origEnd(chunk, ...rest);
  };

  let closed = false;
  const onDone = () => {
    if (!closed) {
      closed = true;
      activeHttpConnections = Math.max(0, activeHttpConnections - 1);
      const elapsedMs = Number(process.hrtime.bigint() - startedAtNs) / 1e6;
      if (Number.isFinite(elapsedMs) && elapsedMs >= 0) {
        latencySamples += 1;
        emaLatencyMs = latencySamples === 1 ? elapsedMs : emaLatencyMs * 0.85 + elapsedMs * 0.15;
      }
    }
  };
  res.on('finish', onDone);
  res.on('close', onDone);

  next();
}

export async function cachedOrCoalesced(key, ttlMs, loaderFn) {
  const now = Date.now();
  const cached = cacheStore.get(key);
  if (cached && cached.expiresAt > now) {
    totalCacheHits += 1;
    return cached.value;
  }

  if (inFlightPromises.has(key)) {
    totalCoalescedHits += 1;
    return inFlightPromises.get(key);
  }

  const p = (async () => {
    try {
      const result = await loaderFn();
      if (ttlMs > 0 && result !== undefined) {
        if (cacheStore.size > 2000) {
          const oldestKey = cacheStore.keys().next().value;
          cacheStore.delete(oldestKey);
        }
        cacheStore.set(key, { value: result, expiresAt: Date.now() + ttlMs });
      }
      return result;
    } finally {
      inFlightPromises.delete(key);
    }
  })();

  inFlightPromises.set(key, p);
  return p;
}

export function clearReadThroughCache(prefix = '') {
  if (!prefix) {
    const cleared = cacheStore.size;
    cacheStore.clear();
    return cleared;
  }
  let cleared = 0;
  for (const k of Array.from(cacheStore.keys())) {
    if (k.startsWith(prefix)) {
      cacheStore.delete(k);
      cleared += 1;
    }
  }
  return cleared;
}

export function enqueueHighTrafficAnalytics(flushBatchFn, tuple) {
  lastFlushBatchFn = flushBatchFn;
  analyticsBatchQueue.push(tuple);
  if (analyticsBatchQueue.length >= 40) {
    const batch = analyticsBatchQueue.splice(0, 80);
    flushBatchFn(batch).catch(() => {});
    return;
  }
  if (!flushTimer) {
    flushTimer = setTimeout(() => {
      flushTimer = null;
      if (analyticsBatchQueue.length > 0) {
        const batch = analyticsBatchQueue.splice(0, 120);
        flushBatchFn(batch).catch(() => {});
      }
    }, 1200);
    flushTimer.unref?.();
  }
}

export async function flushAnalyticsQueueNow() {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  if (!lastFlushBatchFn || analyticsBatchQueue.length === 0) return 0;
  let flushed = 0;
  while (analyticsBatchQueue.length > 0) {
    const batch = analyticsBatchQueue.splice(0, 120);
    await lastFlushBatchFn(batch).catch(() => {});
    flushed += batch.length;
  }
  return flushed;
}

export function cleanExpiredTempFiles(tmpDir) {
  if (!tmpDir || !fs.existsSync(tmpDir)) return 0;
  const maxAgeMs = Math.max(1, Number(runtimeEnginePreferences.autoCleanTempHours) || 12) * 3600 * 1000;
  const cutoff = Date.now() - maxAgeMs;
  let removed = 0;
  try {
    const entries = fs.readdirSync(tmpDir, { withFileTypes: true });
    for (const ent of entries) {
      if (!ent.isFile() || ent.name === '.gitkeep') continue;
      const fullPath = path.join(tmpDir, ent.name);
      try {
        const st = fs.statSync(fullPath);
        if (st.mtimeMs < cutoff) {
          fs.unlinkSync(fullPath);
          removed += 1;
        }
      } catch {
        // Ignore race condition on in-flight file
      }
    }
  } catch {
    // Non-fatal cleanup helper
  }
  return removed;
}

export function startTempCleaner(tmpDir, intervalMs = 15 * 60 * 1000) {
  stopTempCleaner();
  cleanExpiredTempFiles(tmpDir);
  tempCleanerTimer = setInterval(() => {
    cleanExpiredTempFiles(tmpDir);
  }, intervalMs);
  tempCleanerTimer.unref?.();
}

export function stopTempCleaner() {
  if (tempCleanerTimer) {
    clearInterval(tempCleanerTimer);
    tempCleanerTimer = null;
  }
}

export function enqueueAnalyticsWrite(sqlQueryFn, websiteId, eventName, platformId = null, meta = {}) {
  const rowTuple = [
    websiteId || 'site_main_clean',
    String(eventName || 'page_view').slice(0, 64),
    platformId ? String(platformId).slice(0, 64) : null,
    JSON.stringify(meta || {}),
    new Date().toISOString(),
  ];
  enqueueHighTrafficAnalytics(async (batch) => {
    writeBatchFlushesCount += 1;
    const placeholders = batch.map(() => '(?, ?, ?, ?, ?)').join(', ');
    const flatParams = batch.flat();
    await sqlQueryFn(
      `INSERT INTO analytics_events (website_id, event_name, platform_id, meta_json, created_at) VALUES ${placeholders}`,
      flatParams
    );
  }, rowTuple);
}

export const DEFAULT_ENGINE_PREFERENCES = {
  idmConnections: 32, // Full 32x IDM multi-thread hardware saturation (200 MB/s+ ready!)
  writeBufferMb: 4, // 4 MB RAM slab per worker (eliminates small-chunk disk syscalls)
  speedLimiterEnabled: false, // Default OFF = 100% Unlimited Full PC Internet Speed (200+ MB/s)
  maxSpeedKBps: 500, // Configurable single-file KB/s cap just like IDM 6.43 Speed Limiter
  alwaysLimitOnStartup: false, // Matches "Always turn on Speed Limiter on IDM startup"
  autoSaveToBrowser: true, // Auto-delivers finished file straight to Windows Downloads folder
  autoLaunchWindowsIdm: false,
  customWindowsIdmPath: '',
  dnsOverHttpsBypass: true,
  dohProvider: 'cloudflare', // 'cloudflare' | 'google' | 'quad9'
  outboundProxyUrl: '',
  preferredTeraboxHost: 'https://www.1024tera.com',
  autoUnwrapIteraplay: true,
  browserCookieSource: 'auto', // 'auto' | 'chrome' | 'edge' | 'firefox' | 'brave' | 'none'
  defaultVideoQuality: '1080p',
  showAdultVaultTab: true,
  autoCleanTempHours: 12,
};

export const runtimeEnginePreferences = { ...DEFAULT_ENGINE_PREFERENCES };

// Fields that expose server deployment detail (a filesystem path or an
// internal proxy URL). They are admin-only and MUST be stripped from every
// public response (M6).
export const SENSITIVE_ENGINE_PREFERENCE_KEYS = Object.freeze([
  'customWindowsIdmPath',
  'outboundProxyUrl',
  'preferredTeraboxHost',
  'browserCookieSource',
]);

/** Public-safe copy of the runtime engine preferences (no paths/proxies). */
export function getPublicEnginePreferences() {
  const out = { ...runtimeEnginePreferences };
  for (const key of SENSITIVE_ENGINE_PREFERENCE_KEYS) delete out[key];
  return out;
}

export function updateRuntimeEnginePreferences(patch = {}, { fromStartupHydration = false } = {}) {
  if (patch.idmConnections !== undefined) {
    runtimeEnginePreferences.idmConnections = Math.min(32, Math.max(1, Number(patch.idmConnections) || 32));
  }
  if (patch.writeBufferMb !== undefined) {
    runtimeEnginePreferences.writeBufferMb = Math.min(16, Math.max(1, Number(patch.writeBufferMb) || 4));
  }
  if (patch.maxSpeedKBps !== undefined) {
    runtimeEnginePreferences.maxSpeedKBps = Math.min(2_000_000, Math.max(10, Math.round(Number(patch.maxSpeedKBps) || 500)));
  }
  if (patch.alwaysLimitOnStartup !== undefined) {
    runtimeEnginePreferences.alwaysLimitOnStartup = Boolean(patch.alwaysLimitOnStartup);
  }
  if (fromStartupHydration) {
    runtimeEnginePreferences.speedLimiterEnabled = Boolean(runtimeEnginePreferences.alwaysLimitOnStartup);
  } else if (patch.speedLimiterEnabled !== undefined) {
    runtimeEnginePreferences.speedLimiterEnabled = Boolean(patch.speedLimiterEnabled);
  }
  if (patch.autoSaveToBrowser !== undefined) {
    runtimeEnginePreferences.autoSaveToBrowser = Boolean(patch.autoSaveToBrowser);
  }
  if (patch.autoLaunchWindowsIdm !== undefined) {
    runtimeEnginePreferences.autoLaunchWindowsIdm = Boolean(patch.autoLaunchWindowsIdm);
  }
  if (patch.customWindowsIdmPath !== undefined) {
    runtimeEnginePreferences.customWindowsIdmPath = String(patch.customWindowsIdmPath || '').trim();
  }
  if (patch.dnsOverHttpsBypass !== undefined) {
    runtimeEnginePreferences.dnsOverHttpsBypass = Boolean(patch.dnsOverHttpsBypass);
  }
  if (patch.dohProvider !== undefined) {
    const p = String(patch.dohProvider || 'cloudflare').toLowerCase();
    runtimeEnginePreferences.dohProvider = ['cloudflare', 'google', 'quad9'].includes(p) ? p : 'cloudflare';
  }
  if (patch.outboundProxyUrl !== undefined) {
    runtimeEnginePreferences.outboundProxyUrl = String(patch.outboundProxyUrl || '').trim();
  }
  if (patch.preferredTeraboxHost !== undefined) {
    runtimeEnginePreferences.preferredTeraboxHost = String(patch.preferredTeraboxHost || 'https://www.1024tera.com').trim();
  }
  if (patch.autoUnwrapIteraplay !== undefined) {
    runtimeEnginePreferences.autoUnwrapIteraplay = Boolean(patch.autoUnwrapIteraplay);
  }
  if (patch.browserCookieSource !== undefined) {
    runtimeEnginePreferences.browserCookieSource = String(patch.browserCookieSource || 'auto');
  }
  if (patch.defaultVideoQuality !== undefined) {
    runtimeEnginePreferences.defaultVideoQuality = String(patch.defaultVideoQuality || '1080p');
  }
  if (patch.showAdultVaultTab !== undefined) {
    runtimeEnginePreferences.showAdultVaultTab = Boolean(patch.showAdultVaultTab);
  }
  if (patch.autoCleanTempHours !== undefined) {
    runtimeEnginePreferences.autoCleanTempHours = Math.min(168, Math.max(1, Number(patch.autoCleanTempHours) || 12));
  }
  return { ...runtimeEnginePreferences };
}

export function resetRuntimeEnginePreferences() {
  Object.assign(runtimeEnginePreferences, DEFAULT_ENGINE_PREFERENCES);
  return { ...runtimeEnginePreferences };
}

export function getLiveTrafficTelemetry(dbHealth = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  let recentRx = 0;
  let recentTx = 0;
  let recentReqs = 0;
  const history = [];

  for (let i = 14; i >= 0; i--) {
    const targetSec = nowSec - i;
    const match = buckets.find((b) => b.sec === targetSec);
    const rx = match ? match.rxBytes : 0;
    const tx = match ? match.txBytes : 0;
    const rq = match ? match.reqs : 0;
    if (i < 3) {
      recentRx += rx;
      recentTx += tx;
      recentReqs += rq;
    }
    history.push({
      secondOffset: -i,
      rxBytesPerSec: rx,
      txBytesPerSec: tx,
      requestsPerSec: rq,
    });
  }

  return {
    rxBytesPerSec: Math.round(recentRx / 3),
    txBytesPerSec: Math.round(recentTx / 3),
    requestsPerSec: Number((recentReqs / 3).toFixed(1)),
    peakTxBytesPerSec: peakTxBps,
    peakRxBytesPerSec: peakRxBps,
    totalRxBytes,
    totalTxBytes,
    totalRequests,
    activeHttpConnections,
    inFlightCoalescedTasks: inFlightPromises.size,
    totalCoalescedHits,
    cacheEntriesCount: cacheStore.size,
    totalCacheHits,
    queuedBatchWrites: analyticsBatchQueue.length,
    databasePool: dbHealth,
    // Public telemetry must not leak server paths / proxy config either.
    enginePreferences: getPublicEnginePreferences(),
    timeline: history,
    timestamp: new Date().toISOString(),
  };
}

export function getBackendTrafficSnapshot(dbHealth = {}) {
  const tel = getLiveTrafficTelemetry(dbHealth);
  return {
    ...tel,
    rxMbps: Number(((tel.rxBytesPerSec * 8) / 1_000_000).toFixed(2)),
    txMbps: Number(((tel.txBytesPerSec * 8) / 1_000_000).toFixed(2)),
    rxMBps: Number((tel.rxBytesPerSec / (1024 * 1024)).toFixed(2)),
    txMBps: Number((tel.txBytesPerSec / (1024 * 1024)).toFixed(2)),
    cacheHits: tel.totalCacheHits,
    coalescedHits: tel.totalCoalescedHits,
    cacheEntries: tel.cacheEntriesCount,
    writeBatchFlushes: writeBatchFlushesCount,
    // Real measured request latency only; `null` until at least one request
    // has actually completed (0 would look like a fabricated "perfect" number).
    avgLatencyMs: latencySamples > 0 ? Number(emaLatencyMs.toFixed(2)) : null,
  };
}
