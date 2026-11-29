// ============================================================================
// MULTI-PLATFORM KEYWORD SEARCH — real public endpoints, fault-isolated.
// ============================================================================
//
// One search query is fanned out to every source that genuinely offers a
// PUBLIC keyword search (no API key, no login):
//
//   youtube    -> yt-search (already in this repo)          — handled in extractorEngine
//   dailymotion-> api.dailymotion.com/videos?search=        (documented open API)
//   peertube   -> sepiasearch.org/api/v1/search/videos      (Framasoft's global index)
//   archiveorg -> archive.org/advancedsearch.php            (public JSON)
//   reddit     -> www.reddit.com/search.json                (public listing; often 403s)
//
// IMPORTANT HONESTY NOTE
// Most of the 222 platforms in platformDefinitions.js do NOT expose a public
// keyword-search API at all (Instagram, Facebook, TikTok, X, OnlyFans, ...).
// There is no legitimate way to keyword-search those without an account or a
// paid API, so this engine does not pretend to. `SEARCH_SOURCES` below is the
// real, complete list of what a keyword search covers, and every response
// carries a per-source status so the UI can show exactly what answered.
//
// Design rules:
//  - every provider is independently timed out and failure-isolated
//  - a partial outage still returns real results (with `sources` explaining)
//  - ALL providers failing is an ERROR (never a fake success with 0 items)
//  - mappers are pure functions so they can be unit-tested with fixtures

const SEARCH_SOURCE_TIMEOUT_MS = 7000;
const SEARCH_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ' +
  'Chrome/124.0.0.0 Safari/537.36 UltraDownloader/10.1 (+https://ultradownloader.pro)';

// Test seam: lets the suite stub outbound HTTP without touching global fetch.
let fetchImpl = (...args) => globalThis.fetch(...args);
export function setSearchFetchForTests(fn) {
  fetchImpl = typeof fn === 'function' ? fn : (...args) => globalThis.fetch(...args);
}

function formatDuration(totalSeconds) {
  const s = Math.max(0, Math.floor(Number(totalSeconds) || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const pad = (n) => String(n).padStart(2, '0');
  return h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${m}:${pad(sec)}`;
}

function formatViews(count) {
  const n = Number(count);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}B views`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M views`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K views`;
  return `${n.toLocaleString()} views`;
}

// ---------------------------------------------------------------------------
// Pure mappers — one per source. Each returns [] for anything unusable so a
// malformed row can never corrupt the merged list.
// ---------------------------------------------------------------------------

export function mapDailymotionPayload(payload, query) {
  const list = Array.isArray(payload?.list) ? payload.list : [];
  return list
    .filter((v) => v && v.id && (v.title || v.url))
    .map((v) => ({
      id: `dm_${v.id}`,
      title: String(v.title || query),
      url: v.url || `https://www.dailymotion.com/video/${v.id}`,
      durationSeconds: Number(v.duration || 0),
      durationText: formatDuration(v.duration),
      uploader: v['owner.screenname'] || v.owner?.screenname || 'Unknown creator',
      channelName: v['owner.screenname'] || v.owner?.screenname || 'Unknown creator',
      viewCount: Number(v.views_total || 0),
      viewCountText: formatViews(v.views_total),
      thumbnailUrl: v.thumbnail_360_url || v.thumbnail_url || '',
      platformId: 'dailymotion',
      platformName: 'Dailymotion',
      source: 'dailymotion',
    }));
}

export function mapPeertubePayload(payload, query) {
  const list = Array.isArray(payload?.data) ? payload.data : [];
  return list
    .filter((v) => v && (v.uuid || v.url) && (v.name || v.url))
    .map((v) => ({
      id: `pt_${v.uuid || v.shortUUID || v.url}`,
      title: String(v.name || query),
      url: v.url || '',
      durationSeconds: Number(v.duration || 0),
      durationText: formatDuration(v.duration),
      uploader: v.channel?.displayName || v.account?.displayName || 'Unknown creator',
      channelName: v.channel?.displayName || v.account?.displayName || 'Unknown creator',
      viewCount: Number(v.views || 0),
      viewCountText: formatViews(v.views),
      thumbnailUrl: v.thumbnailUrl || v.previewUrl || '',
      platformId: 'peertube',
      platformName: 'PeerTube',
      source: 'peertube',
    }));
}

export function mapArchiveOrgPayload(payload, query) {
  const docs = Array.isArray(payload?.response?.docs) ? payload.response.docs : [];
  return docs
    .filter((d) => d && d.identifier)
    .map((d) => {
      const runtime = String(d.runtime || '');
      // archive.org reports runtime as "MM:SS" or "H:MM:SS" text, not seconds.
      const parts = runtime.split(':').map((n) => Number(n) || 0);
      const seconds =
        parts.length === 3
          ? parts[0] * 3600 + parts[1] * 60 + parts[2]
          : parts.length === 2
          ? parts[0] * 60 + parts[1]
          : 0;
      const title = Array.isArray(d.title) ? d.title[0] : d.title;
      return {
        id: `ia_${d.identifier}`,
        title: String(title || d.identifier),
        url: `https://archive.org/details/${d.identifier}`,
        durationSeconds: seconds,
        durationText: seconds ? formatDuration(seconds) : '',
        uploader: Array.isArray(d.creator) ? d.creator[0] : d.creator || 'Unknown creator',
        channelName: Array.isArray(d.creator) ? d.creator[0] : d.creator || 'Unknown creator',
        viewCount: Number(d.downloads || 0),
        viewCountText: formatViews(d.downloads),
        thumbnailUrl: `https://archive.org/services/img/${d.identifier}`,
        // The registry id for archive.org is `archive_cinema`.
        platformId: 'archive_cinema',
        platformName: 'Internet Archive',
        source: 'archiveorg',
      };
    });
}

export function mapRedditPayload(payload, query) {
  const children = payload?.data?.children;
  if (!Array.isArray(children)) return [];
  return children
    .map((c) => c?.data)
    .filter((d) => d && d.permalink && (d.title || d.url))
    .map((d) => ({
      id: `rd_${d.id || d.permalink}`,
      title: String(d.title || query),
      url: `https://www.reddit.com${d.permalink}`,
      durationSeconds: Number(d.media?.reddit_video?.duration || 0),
      durationText: d.media?.reddit_video?.duration
        ? formatDuration(d.media.reddit_video.duration)
        : '',
      uploader: d.subreddit_name_prefixed || d.author || 'Unknown creator',
      channelName: d.subreddit_name_prefixed || d.author || 'Unknown creator',
      viewCount: Number(d.score || 0),
      viewCountText: formatViews(d.score).replace('views', 'points'),
      thumbnailUrl: /^https?:\/\//.test(String(d.thumbnail || '')) ? d.thumbnail : '',
      platformId: 'reddit',
      platformName: 'Reddit',
      source: 'reddit',
    }));
}

// ---------------------------------------------------------------------------
// Provider table. `buildUrl` is pure so it can be asserted in tests.
// ---------------------------------------------------------------------------

export const SEARCH_PROVIDERS = [
  {
    id: 'dailymotion',
    label: 'Dailymotion',
    platformId: 'dailymotion',
    buildUrl: (query, limit) =>
      'https://api.dailymotion.com/videos?' +
      new URLSearchParams({
        search: query,
        fields: 'id,title,url,thumbnail_360_url,duration,views_total,owner.screenname',
        limit: String(limit),
        page: '1',
      }).toString(),
    map: mapDailymotionPayload,
    // Dailymotion wraps everything in { list: [...] }.
    unwrap: (json) => (Array.isArray(json?.list) ? json.list.length : 0),
  },
  {
    id: 'peertube',
    label: 'PeerTube',
    platformId: 'peertube',
    buildUrl: (query, limit) =>
      'https://sepiasearch.org/api/v1/search/videos?' +
      new URLSearchParams({
        search: query,
        count: String(limit),
        start: '0',
        sort: '-match',
      }).toString(),
    map: mapPeertubePayload,
    unwrap: (json) => (Array.isArray(json?.data) ? json.data.length : 0),
  },
  {
    id: 'archiveorg',
    label: 'Internet Archive',
    platformId: 'archive_cinema',
    buildUrl: (query, limit) => {
      const qs = new URLSearchParams();
      qs.set('q', `${query} AND mediatype:(movies)`);
      for (const field of ['identifier', 'title', 'creator', 'downloads', 'runtime']) {
        qs.append('fl[]', field);
      }
      qs.set('rows', String(limit));
      qs.set('page', '1');
      qs.set('output', 'json');
      return `https://archive.org/advancedsearch.php?${qs.toString()}`;
    },
    map: mapArchiveOrgPayload,
    unwrap: (json) => (Array.isArray(json?.response?.docs) ? json.response.docs.length : 0),
  },
  {
    id: 'reddit',
    label: 'Reddit',
    platformId: 'reddit',
    buildUrl: (query, limit) =>
      `https://www.reddit.com/search.json?` +
      new URLSearchParams({
        q: query,
        limit: String(Math.min(limit, 100)),
        type: 'link',
        raw_json: '1',
      }).toString(),
    map: mapRedditPayload,
    unwrap: (json) => (Array.isArray(json?.data?.children) ? json.data.children.length : 0),
  },
];

// The complete, truthful list of what a keyword search covers.
export const SEARCH_SOURCES = [
  { id: 'youtube', label: 'YouTube' },
  ...SEARCH_PROVIDERS.map((p) => ({ id: p.id, label: p.label })),
];

function withTimeout(promise, ms, label) {
  let timer;
  const guard = new Promise((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`)),
      ms
    );
    timer.unref?.();
  });
  return Promise.race([promise, guard]).finally(() => clearTimeout(timer));
}

// Runs ONE provider. Never throws: returns { id, ok, items, count, error }.
export async function runProvider(provider, { query, limit, timeoutMs = SEARCH_SOURCE_TIMEOUT_MS }) {
  const startedAt = Date.now();
  try {
    const url = provider.buildUrl(query, limit);
    const res = await withTimeout(
      fetchImpl(url, {
        method: 'GET',
        headers: { 'User-Agent': SEARCH_UA, Accept: 'application/json' },
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
      }),
      timeoutMs,
      `${provider.label} search`
    );

    if (!res || typeof res.ok !== 'boolean' || !res.ok) {
      const status = res?.status || 0;
      // 401/403 usually means the source refuses datacenter/automated clients.
      throw new Error(
        status === 403 || status === 401
          ? `${provider.label} refused the request (HTTP ${status}) — it blocks automated clients`
          : `${provider.label} answered HTTP ${status || 'unknown'}`
      );
    }

    // A malformed JSON body from ONE provider must not blow up the search.
    const json = await res.json().catch(() => null);
    if (!json) throw new Error(`${provider.label} returned an unreadable JSON body`);
    const items = provider.map(json, query).filter((item) => item && item.url);
    return {
      id: provider.id,
      label: provider.label,
      ok: true,
      items,
      count: items.length,
      rawCount: provider.unwrap(json),
      ms: Date.now() - startedAt,
    };
  } catch (err) {
    return {
      id: provider.id,
      label: provider.label,
      ok: false,
      items: [],
      count: 0,
      rawCount: 0,
      error: String(err?.message || err).split('\n')[0].slice(0, 200),
      ms: Date.now() - startedAt,
    };
  }
}

// Runs every provider in parallel. Order of failures is preserved for logs.
export async function runAllProviders({ query, limit, providers = SEARCH_PROVIDERS }) {
  const settled = await Promise.all(
    providers.map((p) => runProvider(p, { query, limit }))
  );
  return settled;
}

// Merges item lists, de-duplicating by canonical URL and by id.
export function mergeSearchResults(lists) {
  const seen = new Set();
  const merged = [];
  for (const list of lists) {
    for (const item of list || []) {
      const key = String(item?.url || item?.id || '').toLowerCase().replace(/\/+$/, '');
      if (!key || seen.has(key)) continue;
      seen.add(key);
      merged.push(item);
    }
  }
  return merged;
}

export function sortSearchResults(items, sort) {
  const out = [...items];
  if (sort === 'views') {
    out.sort((a, b) => Number(b.viewCount || 0) - Number(a.viewCount || 0));
  } else if (sort === 'duration_desc') {
    out.sort((a, b) => Number(b.durationSeconds || 0) - Number(a.durationSeconds || 0));
  }
  return out;
}

export const __testing = { formatDuration, formatViews, withTimeout };
