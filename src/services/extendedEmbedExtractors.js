// ============================================================================
// EXTENDED EMBED & CLOUD-HOST EXTRACTORS
// Dedicated extractors for platforms that require custom JSON/oEmbed/HTML APIs
// (Reddit, OK.ru, BitChute, VK, Bilibili, Odysee, plus the 14 dedicated cloud
// file/video hosts: OneDrive, Dropbox, MediaFire, Mega, pCloud, PixelDrain,
// GoFile, Bunkr, Cyberdrop, Streamtape, DoodStream, Voe, MixDrop, Filemoon).
// Every function is best-effort: it returns `null` on failure so the universal
// deep HTML sniffer can still attempt resolution afterwards.
// ============================================================================
import { AppError } from '../utils/errors.js';
import { buildSignedStreamPath } from './streamTickets.js';
import { fetchSafeOutbound, isHostnameMatch } from '../security/antiSsrfGuard.js';

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const BROWSER_HEADERS = {
  'User-Agent': UA,
  Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9',
};

async function fetchJson(url, extraHeaders = {}, cookieHeader = '') {
  try {
    const res = await fetchSafeOutbound(url, {
      headers: {
        ...BROWSER_HEADERS,
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
        ...extraHeaders,
      },
      redirect: 'follow',
      signal: AbortSignal.timeout(12000),
    });
    if (!res.ok) return null;
    const text = await res.text();
    try {
      return JSON.parse(text);
    } catch {
      return null;
    }
  } catch {
    return null;
  }
}

async function fetchHtml(url, extraHeaders = {}, cookieHeader = '') {
  try {
    const res = await fetchSafeOutbound(url, {
      headers: {
        ...BROWSER_HEADERS,
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
        ...extraHeaders,
      },
      redirect: 'follow',
      signal: AbortSignal.timeout(12000),
    });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  }
}

function decodeEscapes(value) {
  return String(value || '')
    .replace(/\\u002[fF]/g, '/')
    .replace(/\\u0026/g, '&')
    .replace(/\\\//g, '/')
    .replace(/&amp;/g, '&')
    .trim();
}

// Builds the standard analysis shape from media + optional audio-only tracks.
function buildResult({
  platform,
  canonicalUrl,
  title,
  thumbnailUrl,
  sources,
  audioSources = [],
  extractorTier,
}) {
  const usable = (sources || []).filter((s) => s && /^https?:\/\//i.test(s.url || ''));
  if (usable.length === 0) return null;

  const safeName =
    String(title || 'Video')
      .replace(/[^\p{L}\p{N}\s_-]/gu, '')
      .trim()
      .slice(0, 60) || 'Video';

  const mappedStreams = usable.map((source, index) => {
    const isHls = /\.m3u8(\?|#|$)/i.test(source.url);
    const ext = isHls ? 'ts' : source.ext || 'mp4';
    const qualityTitle = source.label || (index === 0 ? 'HD' : `Source ${index + 1}`);
    const encodedName = encodeURIComponent(`${safeName.replace(/\s+/g, '_')}_${qualityTitle}.${ext}`);
    const hasAudio = source.hasAudio !== undefined ? Boolean(source.hasAudio) : true;
    return {
      formatId: `ext-${index}`,
      formatSelector: 'direct_idm_stream',
      qualityKey: qualityTitle,
      qualityTitle,
      qualitySub: isHls
        ? 'HLS Stream'
        : hasAudio
        ? `Direct ${ext.toUpperCase()}`
        : `Video-only ${ext.toUpperCase()}`,
      formatExt: ext,
      hasVideo: true,
      hasAudio,
      requiresMux: !hasAudio,
      sizeBytes: Number(source.sizeBytes || 0),
      directCdnUrl: source.url,
      streamUrl: buildSignedStreamPath(
        isHls
          ? `/api/v1/stream/hls-download/${encodedName}`
          : `/api/v1/stream/direct-download/${encodedName}`,
        source.url,
        canonicalUrl ? { referer: canonicalUrl } : {}
      ),
    };
  });

  const videoAudio = mappedStreams.filter((s) => s.hasAudio);
  const videoOnly = mappedStreams.filter((s) => !s.hasAudio);
  // Ensure primary list is non-empty for consumers if upstream only provides video-only DASH
  const primaryList = videoAudio.length > 0 ? videoAudio : videoOnly;

  const audioOnly = (audioSources || [])
    .filter((a) => a && /^https?:\/\//i.test(a.url || ''))
    .map((audio, index) => {
      const ext = audio.ext || 'm4a';
      const label = audio.label || `Audio ${index + 1}`;
      const encodedName = encodeURIComponent(`${safeName.replace(/\s+/g, '_')}_${label}.${ext}`);
      return {
        formatId: `ext-audio-${index}`,
        formatSelector: 'direct_idm_stream',
        qualityKey: label,
        qualityTitle: label,
        qualitySub: `Direct ${ext.toUpperCase()} Audio`,
        formatExt: ext,
        hasVideo: false,
        hasAudio: true,
        requiresMux: false,
        sizeBytes: Number(audio.sizeBytes || 0),
        directCdnUrl: audio.url,
        streamUrl: buildSignedStreamPath(
          `/api/v1/stream/direct-download/${encodedName}`,
          audio.url,
          canonicalUrl ? { referer: canonicalUrl } : {}
        ),
      };
    });

  const first = primaryList[0];
  const isFirstHls = /\.m3u8(\?|#|$)/i.test(first.directCdnUrl);
  const previewStreamUrl = buildSignedStreamPath(
    '/api/v1/stream/proxy',
    first.directCdnUrl,
    canonicalUrl ? { referer: canonicalUrl } : {}
  );

  return {
    platform,
    canonicalUrl,
    extractorTier: extractorTier || 'extended_embed',
    media: {
      title: String(title || 'Video').slice(0, 180),
      thumbnailUrl: thumbnailUrl || '',
      durationText: 'Video',
      maxResolutionLabel: first.qualityTitle || 'HD',
      estimatedBestSizeBytes: Number(first.sizeBytes || 0),
      isAdult: Boolean(platform?.isAdult),
      subtitles: [],
      previewPlayer: {
        mode: isFirstHls ? 'hls_proxy' : 'direct_range_proxy',
        streamUrl: previewStreamUrl,
      },
      streams: {
        videoWithAudio: primaryList,
        videoOnly,
        audioOnly,
      },
    },
    streams: {
      videoAudio: primaryList,
      videoOnly,
      audioOnly,
    },
  };
}

// ---------------------------------------------------------------- Reddit
async function extractReddit(parsed, platform, cookieHeader) {
  if (!isHostnameMatch(parsed.hostname, 'reddit.com')) return null;
  const match = /\/r\/[^/]+\/comments\/([a-z0-9]+)/i.exec(parsed.pathname);
  if (!match) return null;
  const postId = match[1];

  const endpoints = [
    `https://www.reddit.com/comments/${postId}.json?limit=1&raw_json=1`,
    `https://old.reddit.com/comments/${postId}.json?limit=1&raw_json=1`,
    `https://api.reddit.com/comments/${postId}?limit=1&raw_json=1`,
  ];

  for (const endpoint of endpoints) {
    const data = await fetchJson(endpoint, { Accept: 'application/json' }, cookieHeader);
    const post = data?.[0]?.data?.children?.[0]?.data;
    if (!post) continue;

    const redditVideo = post.secure_media?.reddit_video || post.media?.reddit_video || null;
    const sources = [];
    const audioSources = [];
    // HLS playlist on Reddit carries muxed/paired audio, whereas DASH fallback_url is video-only!
    if (redditVideo?.hls_url) {
      sources.push({ url: redditVideo.hls_url, label: 'HLS (Video + Audio)', hasAudio: true });
    }
    if (redditVideo?.fallback_url) {
      sources.push({
        url: redditVideo.fallback_url,
        label: redditVideo.height ? `${redditVideo.height}p MP4` : 'HD MP4',
        hasAudio: false,
      });
      if (!redditVideo.is_gif) {
        const audioUrl = redditVideo.fallback_url.replace(/DASH_\d+\.mp4/i, 'DASH_AUDIO_128.mp4');
        if (audioUrl !== redditVideo.fallback_url) {
          audioSources.push({ url: audioUrl, label: 'Reddit Audio', ext: 'm4a' });
        }
      }
    }

    if (sources.length === 0) {
      const direct = /\.(mp4|webm|gif)(\?|$)/i.exec(post.url_overridden_by_dest || post.url || '');
      if (direct) {
        sources.push({
          url: post.url_overridden_by_dest || post.url,
          label: 'Original',
          ext: direct[1].toLowerCase(),
          hasAudio: direct[1].toLowerCase() !== 'gif',
        });
      }
    }

    const built = buildResult({
      platform,
      canonicalUrl: `https://www.reddit.com${parsed.pathname}`,
      title: post.title,
      thumbnailUrl: post.thumbnail && post.thumbnail.startsWith('http') ? post.thumbnail : '',
      sources,
      audioSources,
      extractorTier: 'reddit_json',
    });
    if (built) return built;
  }
  return null;
}

// ---------------------------------------------------------------- OK.ru
async function extractOkRu(parsed, platform, cookieHeader) {
  if (
    !isHostnameMatch(parsed.hostname, 'ok.ru') &&
    !isHostnameMatch(parsed.hostname, 'odnoklassniki.ru')
  ) {
    return null;
  }
  const match = /\/(?:video|videoembed)\/(\d+)/.exec(parsed.pathname);
  if (!match) return null;

  const html = await fetchHtml(
    `https://m.ok.ru/video/${match[1]}`,
    {
      'User-Agent':
        'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
    },
    cookieHeader
  );
  if (!html) return null;

  const decoded = decodeEscapes(html);
  const sources = [];
  const dataOptionsMatch = /data-options="([^"]+)"/.exec(html);
  if (dataOptionsMatch?.[1]) {
    try {
      const optionsJson = JSON.parse(dataOptionsMatch[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&'));
      const meta =
        typeof optionsJson?.flashvars?.metadata === 'string'
          ? JSON.parse(optionsJson.flashvars.metadata)
          : optionsJson?.flashvars?.metadata;
      if (meta?.hlsManifestUrl) sources.push({ url: meta.hlsManifestUrl, label: 'HLS' });
      (meta?.videos || []).forEach((v, i) => {
        if (v?.url) sources.push({ url: v.url, label: v.name || (i === 0 ? 'HD MP4' : `MP4 ${i + 1}`) });
      });
    } catch {
      // Fall through to regex extraction below
    }
  }
  if (sources.length === 0) {
    const hls = /"hlsManifestUrl"\s*:\s*"([^"]+)"/.exec(decoded);
    if (hls) sources.push({ url: hls[1], label: 'HLS' });
    const videos = [...decoded.matchAll(/"url"\s*:\s*"(https?:[^"]+?\.mp4[^"]*)"/g)].slice(0, 6);
    videos.forEach((m, i) => sources.push({ url: m[1], label: i === 0 ? 'HD MP4' : `MP4 ${i + 1}` }));
  }

  const title = (/"videoName"\s*:\s*"([^"]+)"/.exec(decoded)?.[1] || 'OK.ru Video').trim();
  return buildResult({
    platform,
    canonicalUrl: `https://ok.ru/video/${match[1]}`,
    title,
    thumbnailUrl: '',
    sources,
    extractorTier: 'okru_metadata',
  });
}

// --------------------------------------------------------------- Bitchute
async function extractBitchute(parsed, platform, cookieHeader) {
  if (!isHostnameMatch(parsed.hostname, 'bitchute.com')) return null;
  const match = /\/video\/([a-zA-Z0-9]{8,})/.exec(parsed.pathname);
  if (!match) return null;

  const api = await fetchJson(
    `https://www.bitchute.com/api/video/${match[1]}`,
    { Accept: 'application/json' },
    cookieHeader
  );
  const html = api ? null : await fetchHtml(`https://www.bitchute.com/video/${match[1]}/`, {}, cookieHeader);
  const haystack = api ? JSON.stringify(api) : decodeEscapes(html || '');
  if (!haystack) return null;

  const sources = [];
  const mp4 = /(https?:[^"'\\\s]+?\/video\/[^"'\\\s]+?\.mp4)/.exec(haystack);
  if (mp4) sources.push({ url: mp4[1], label: 'MP4' });
  const hls = /(https?:[^"'\\\s]+?\.m3u8[^"'\\\s]*)/.exec(haystack);
  if (hls) sources.push({ url: hls[1], label: 'HLS' });

  const title = (
    api?.video_name ||
    /"video_name"\s*:\s*"([^"]+)"/.exec(haystack)?.[1] ||
    'BitChute Video'
  ).trim();
  return buildResult({
    platform,
    canonicalUrl: `https://www.bitchute.com/video/${match[1]}/`,
    title,
    thumbnailUrl: '',
    sources,
    extractorTier: 'bitchute_api',
  });
}

// ------------------------------------------------------------------- VK
async function extractVk(parsed, platform, cookieHeader) {
  if (!isHostnameMatch(parsed.hostname, 'vk.com') && !isHostnameMatch(parsed.hostname, 'vkvideo.ru')) {
    return null;
  }

  // VK puts the ids in the PATH (/video-123_456, /clip-123_456, /video_ext.php?oid=&id=
  // still carries them in the query). The pathname is authoritative; the query
  // string is only a fallback (it also carries unrelated parameters).
  const pathMatch = /(?:^|\/)(?:video|clip)(-?\d+)_(\d+)/i.exec(parsed.pathname);
  const searchMatch = /(?:^|&)(?:z=)?(?:video|clip)(-?\d+)_(\d+)/i.exec(parsed.search);
  const oid = pathMatch?.[1] || parsed.searchParams.get('oid') || searchMatch?.[1] || '';
  const videoId = pathMatch?.[2] || parsed.searchParams.get('id') || searchMatch?.[2] || '';
  if (!oid || !videoId) return null;

  const html = await fetchHtml(
    `https://vk.com/video_ext.php?oid=${encodeURIComponent(oid)}&id=${encodeURIComponent(videoId)}&hd=2`,
    { Referer: 'https://vk.com/' },
    cookieHeader
  );
  if (!html) return null;

  const decoded = decodeEscapes(html);
  const sources = [];
  const hls = /"hls"\s*:\s*"([^"]+)"/.exec(decoded);
  if (hls) sources.push({ url: hls[1], label: 'HLS' });
  ['2160', '1440', '1080', '720', '480', '360'].forEach((quality) => {
    const match = new RegExp(`"(?:url)?${quality}"\\s*:\\s*"(https?:[^"]+)"`).exec(decoded);
    if (match) sources.push({ url: match[1], label: `${quality}p MP4` });
  });

  return buildResult({
    platform,
    canonicalUrl: `https://vk.com/video${oid}_${videoId}`,
    title: (/"md_title"\s*:\s*"([^"]+)"/.exec(decoded)?.[1] || 'VK Video').trim(),
    thumbnailUrl: '',
    sources,
    extractorTier: 'vk_video_ext',
  });
}

// ------------------------------------------------------------- Bilibili
async function extractBilibili(parsed, platform, cookieHeader) {
  if (!isHostnameMatch(parsed.hostname, 'bilibili.com')) return null;
  const bv = /\/(BV[a-zA-Z0-9]{8,})/.exec(parsed.pathname)?.[1];
  if (!bv) return null;

  const view = await fetchJson(
    `https://api.bilibili.com/x/web-interface/view?bvid=${bv}`,
    { Referer: 'https://www.bilibili.com/' },
    cookieHeader
  );
  const data = view?.data;
  if (!data?.cid) return null;

  const play = await fetchJson(
    `https://api.bilibili.com/x/player/playurl?bvid=${bv}&cid=${data.cid}&qn=80&fnval=16&fourk=1`,
    { Referer: `https://www.bilibili.com/video/${bv}/` },
    cookieHeader
  );

  const durl = play?.data?.durl || [];
  const dash = play?.data?.dash || null;
  const sources = [];
  const audioSources = [];

  durl.forEach((item, i) => {
    if (item?.url) {
      sources.push({
        url: item.url,
        label: i === 0 ? 'HD MP4' : `MP4 ${i + 1}`,
        hasAudio: true,
        sizeBytes: Number(item.size || 0),
      });
    }
  });
  if (sources.length === 0 && dash) {
    (dash.video || []).slice(0, 4).forEach((v) => {
      const vUrl = v.baseUrl || v.base_url;
      if (vUrl) {
        sources.push({
          url: vUrl,
          label: `${v.height || 720}p MP4`,
          hasAudio: false,
        });
      }
    });
    (dash.audio || []).slice(0, 2).forEach((a, i) => {
      const aUrl = a.baseUrl || a.base_url;
      if (aUrl) {
        audioSources.push({
          url: aUrl,
          label: i === 0 ? 'Bilibili Audio HQ' : `Bilibili Audio ${i + 1}`,
          ext: 'm4a',
        });
      }
    });
  }

  return buildResult({
    platform,
    canonicalUrl: `https://www.bilibili.com/video/${bv}`,
    title: data.title || 'Bilibili Video',
    thumbnailUrl: data.pic || '',
    sources,
    audioSources,
    extractorTier: 'bilibili_playurl',
  });
}

// --------------------------------------------------------- Odysee / LBRY
// Real Odysee URLs carry the claim in the PATH, not a query parameter:
//   https://odysee.com/@channel:hash/video-claim:hash
//   https://odysee.com/$/embed/@channel:hash/video-claim:hash
//   https://odysee.com/video-claim:hash
// lbry://@channel#hash/video-claim#hash URIs are accepted as well.
export function parseOdyseeClaim(rawUrl) {
  const raw = String(rawUrl || '').trim();
  if (!raw) return '';

  if (/^lbry:\/\//i.test(raw)) {
    return raw.replace(/^lbry:\/\//i, '').replace(/^\/+/, '');
  }

  let path = '';
  try {
    const parsed = new URL(raw);
    // Odysee uses `#` as its claim-id separator, which the URL parser treats as
    // the start of the FRAGMENT: `odysee.com/@Chan#abc/video#def` has
    // pathname `@Chan` and hash `abc/video#def`. Re-join them, or every real
    // Odysee URL would lose its claim.
    const fragment = String(parsed.hash || '').replace(/^#/, '');
    path = `${parsed.pathname || ''}${fragment ? `#${fragment}` : ''}`;
  } catch {
    return '';
  }

  // Strip the /$/embed/ or /$/download/ prefixes and any trailing slash.
  path = path
    .replace(/^\/\$\/(?:embed|download|view|report)\//i, '/')
    .replace(/^\/+|\/+$/g, '');
  if (!path) return '';
  // Real Odysee URLs use `#<claimId>` separators
  // (odysee.com/@Channel#abc123/my-video#def456); LBRY URIs may use `:`.
  // Accept either form, and require at least one claim id.
  if (!/[a-zA-Z0-9]:[a-fA-F0-9]{6,}/.test(path) && !/#[a-fA-F0-9]{6,}/.test(path)) {
    return '';
  }

  return path.replace(/:/g, '#').replace(/#{2,}/g, '#');
}

async function extractOdysee(parsed, platform) {
  if (!isHostnameMatch(parsed.hostname, 'odysee.com')) return null;

  const queryClaim =
    parseOdyseeClaim(parsed.searchParams.get('claim') || parsed.searchParams.get('v') || '') ||
    parsed.searchParams.get('claim') ||
    parsed.searchParams.get('v') ||
    '';
  // The path is authoritative for real Odysee URLs; a `?claim=`/`?v=` value is
  // the fallback for share links that wrap the claim in a query parameter.
  const pathClaim = parseOdyseeClaim(parsed.toString());
  const claim = pathClaim || queryClaim;
  if (!claim) return null;

  // Prefer the Odysee resolver (it knows channel claims the public API lacks).
  const resolveRes = await fetchSafeOutbound(
    `https://odysee.com/$/api/resolve?uri=${encodeURIComponent(claim)}`,
    { headers: BROWSER_HEADERS, signal: AbortSignal.timeout(12000) }
  ).catch(() => null);
  const resolved = resolveRes?.ok ? await resolveRes.json().catch(() => null) : null;
  const resolvedClaimId = resolved?.[0]?.claim_id || '';

  const body = {
    jsonrpc: '2.0',
    method: 'get',
    params: { uri: resolvedClaimId ? `lbry://${resolvedClaimId}` : claim, save_file: false },
  };

  const res = await fetchSafeOutbound('https://api.na-backend.odysee.com/api/v1/proxy?m=claim_search', {
    method: 'POST',
    headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      method: 'claim_search',
      params: resolvedClaimId
        ? { claim_ids: [resolvedClaimId], page_size: 1 }
        : { claim_name: String(claim).split('#')[0].split('/').pop(), page_size: 1 },
    }),
    signal: AbortSignal.timeout(12000),
  }).catch(() => null);
  const searchJson = res?.ok ? await res.json().catch(() => null) : null;
  const item = searchJson?.result?.items?.[0];

  // Fall back to the classic `get` proxy when claim_search has nothing.
  const getRes = item
    ? null
    : await fetchSafeOutbound('https://api.na-backend.odysee.com/api/v1/proxy?m=get', {
        method: 'POST',
        headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(12000),
      }).catch(() => null);
  const getJson = getRes?.ok ? await getRes.json().catch(() => null) : null;

  const streamingUrl = item?.value?.source_url || getJson?.result?.streaming_url;
  if (!streamingUrl) return null;

  return buildResult({
    platform,
    canonicalUrl: parsed.toString(),
    title: item?.value?.title || getJson?.result?.title || 'Odysee Video',
    thumbnailUrl: item?.value?.thumbnail?.url || getJson?.result?.thumbnail?.url || '',
    sources: [{ url: streamingUrl, label: 'Original Stream' }],
    extractorTier: 'odysee_lbry_api',
  });
}

// --------------------------------------------------------- Cloud Host Extractors
// Dedicated resolvers for the 14 non-TeraBox cloud hosts marked `dedicated`:
// PixelDrain, Dropbox, OneDrive, MediaFire, GoFile, pCloud, Mega,
// Bunkr, Cyberdrop, Streamtape, DoodStream, Voe, MixDrop, Filemoon.

async function extractPixeldrain(parsed, platform, cookieHeader) {
  if (!isHostnameMatch(parsed.hostname, 'pixeldrain.com')) return null;
  const match = /\/(?:u|file|api\/file)\/([a-zA-Z0-9_-]+)/.exec(parsed.pathname);
  if (!match) return null;
  const fileId = match[1];
  const info = await fetchJson(`https://pixeldrain.com/api/file/${fileId}/info`, {}, cookieHeader);
  const name = info?.name || `PixelDrain_${fileId}.mp4`;
  const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : 'mp4';
  return buildResult({
    platform,
    canonicalUrl: `https://pixeldrain.com/u/${fileId}`,
    title: name,
    thumbnailUrl: `https://pixeldrain.com/api/file/${fileId}/thumbnail`,
    sources: [
      {
        url: `https://pixeldrain.com/api/file/${fileId}?download`,
        label: 'Original File',
        ext,
        sizeBytes: Number(info?.size || 0),
      },
    ],
    extractorTier: 'pixeldrain_api',
  });
}

async function extractDropbox(parsed, platform) {
  if (
    !isHostnameMatch(parsed.hostname, 'dropbox.com') &&
    !isHostnameMatch(parsed.hostname, 'dropboxusercontent.com')
  ) {
    return null;
  }
  const direct = new URL(parsed.toString());
  direct.searchParams.set('dl', '1');
  const rawName = decodeURIComponent(parsed.pathname.split('/').pop() || 'Dropbox_Media.mp4');
  const ext = rawName.includes('.') ? rawName.split('.').pop().toLowerCase() : 'mp4';
  return buildResult({
    platform,
    canonicalUrl: parsed.toString(),
    title: rawName,
    thumbnailUrl: '',
    sources: [{ url: direct.toString(), label: 'Dropbox Direct', ext }],
    extractorTier: 'dropbox_direct',
  });
}

async function extractOneDrive(parsed, platform) {
  if (
    !isHostnameMatch(parsed.hostname, 'onedrive.live.com') &&
    !isHostnameMatch(parsed.hostname, '1drv.ms')
  ) {
    return null;
  }
  const shareUrl = parsed.toString();
  const base64 = Buffer.from(shareUrl, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  const apiUrl = `https://api.onedrive.com/v1.0/shares/u!${base64}/root`;
  const meta = await fetchJson(apiUrl, { Accept: 'application/json' });
  const downloadUrl = meta?.['@microsoft.graph.downloadUrl'];
  if (!downloadUrl) return null;
  const name = meta?.name || 'OneDrive_Media.mp4';
  const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : 'mp4';
  return buildResult({
    platform,
    canonicalUrl: shareUrl,
    title: name,
    thumbnailUrl: '',
    sources: [{ url: downloadUrl, label: 'OneDrive Original', ext, sizeBytes: Number(meta?.size || 0) }],
    extractorTier: 'onedrive_share_api',
  });
}

async function extractMediafire(parsed, platform, cookieHeader) {
  if (!isHostnameMatch(parsed.hostname, 'mediafire.com')) return null;
  const html = await fetchHtml(parsed.toString(), {}, cookieHeader);
  if (!html) return null;
  const dlMatch =
    /aria-label="Download file"[^>]+href="(https?:\/\/download\d*\.mediafire\.com\/[^"]+)"/i.exec(html) ||
    /href="(https?:\/\/download\d*\.mediafire\.com\/[^"]+)"/i.exec(html);
  if (!dlMatch?.[1]) return null;
  const fileName = decodeURIComponent(dlMatch[1].split('/').pop() || 'MediaFire_File.mp4');
  const ext = fileName.includes('.') ? fileName.split('.').pop().toLowerCase() : 'mp4';
  return buildResult({
    platform,
    canonicalUrl: parsed.toString(),
    title: fileName,
    thumbnailUrl: '',
    sources: [{ url: dlMatch[1], label: 'MediaFire Direct', ext }],
    extractorTier: 'mediafire_html',
  });
}

async function extractGofile(parsed, platform) {
  if (!isHostnameMatch(parsed.hostname, 'gofile.io')) return null;
  const match = /\/d\/([a-zA-Z0-9]+)/.exec(parsed.pathname);
  if (!match) return null;
  const contentId = match[1];
  const accountRes = await fetchSafeOutbound('https://api.gofile.io/accounts', {
    method: 'POST',
    headers: BROWSER_HEADERS,
    signal: AbortSignal.timeout(10000),
  }).catch(() => null);
  const accountJson = accountRes?.ok ? await accountRes.json().catch(() => null) : null;
  const token = accountJson?.data?.token;
  if (!token) return null;

  const content = await fetchJson(`https://api.gofile.io/contents/${contentId}?wt=4fd6sg89d7s6`, {
    Authorization: `Bearer ${token}`,
  });
  const children = Object.values(content?.data?.children || {});
  const sources = children
    .filter((item) => item?.link && /^https?:\/\//i.test(item.link))
    .slice(0, 6)
    .map((item, idx) => ({
      url: item.link,
      label: item.name || `File ${idx + 1}`,
      ext: item.name?.includes('.') ? item.name.split('.').pop().toLowerCase() : 'mp4',
      sizeBytes: Number(item.size || 0),
    }));
  return buildResult({
    platform,
    canonicalUrl: `https://gofile.io/d/${contentId}`,
    title: children[0]?.name || content?.data?.name || `GoFile_${contentId}`,
    thumbnailUrl: '',
    sources,
    extractorTier: 'gofile_api',
  });
}

async function extractPcloudAndMega(parsed, platform, cookieHeader) {
  if (isHostnameMatch(parsed.hostname, 'pcloud.link') || isHostnameMatch(parsed.hostname, 'pcloud.com')) {
    const code = parsed.searchParams.get('code') || '';
    if (!code) return null;
    const pub = await fetchJson(
      `https://api.pcloud.com/getpublinkdownload?code=${encodeURIComponent(code)}`,
      {},
      cookieHeader
    );
    const host = pub?.hosts?.[0];
    const filePath = pub?.path;
    if (!host || !filePath) return null;
    const fileName = decodeURIComponent(filePath.split('/').pop() || 'pCloud_Media.mp4');
    const ext = fileName.includes('.') ? fileName.split('.').pop().toLowerCase() : 'mp4';
    return buildResult({
      platform,
      canonicalUrl: parsed.toString(),
      title: fileName,
      thumbnailUrl: '',
      sources: [{ url: `https://${host}${filePath}`, label: 'pCloud Direct', ext }],
      extractorTier: 'pcloud_api',
    });
  }

  if (isHostnameMatch(parsed.hostname, 'mega.nz')) {
    // Mega files are end-to-end encrypted in the URL fragment (#key); surface a clear guidance error
    throw new AppError(
      422,
      'MEGA_E2EE_UNSUPPORTED',
      'Mega.nz links use client-side end-to-end encryption in the URL fragment; open the Mega link in your browser or Mega client to decrypt.'
    );
  }
  return null;
}

async function extractCloudVideoEmbedHosts(parsed, platform, cookieHeader) {
  const host = parsed.hostname.toLowerCase();
  const isTarget =
    isHostnameMatch(host, 'bunkr.sk') ||
    isHostnameMatch(host, 'bunkr.si') ||
    isHostnameMatch(host, 'bunkr.cr') ||
    isHostnameMatch(host, 'cyberdrop.me') ||
    isHostnameMatch(host, 'streamtape.com') ||
    isHostnameMatch(host, 'doodstream.com') ||
    isHostnameMatch(host, 'dood.to') ||
    isHostnameMatch(host, 'ds2play.com') ||
    isHostnameMatch(host, 'voe.sx') ||
    isHostnameMatch(host, 'mixdrop.co') ||
    isHostnameMatch(host, 'mixdrop.ag') ||
    isHostnameMatch(host, 'filemoon.sx');

  if (!isTarget) return null;

  const html = await fetchHtml(parsed.toString(), { Referer: `${parsed.origin}/` }, cookieHeader);
  if (!html) return null;
  const decoded = decodeEscapes(html);
  const sources = [];

  // Voe / Filemoon HLS or MP4 player vars
  const hlsMatch =
    /['"]hls['"]\s*:\s*['"](https?:\/\/[^'"]+\.m3u8[^'"]*)['"]/i.exec(decoded) ||
    /(https?:\/\/[^\s"'<>\\]+\.m3u8(?:\?[^\s"'<>\\]*)?)/i.exec(decoded);
  if (hlsMatch?.[1]) sources.push({ url: hlsMatch[1], label: 'HLS Stream' });

  // Direct MP4 / CDN video link (Bunkr, Cyberdrop, Voe, Streamtape)
  const mp4Match =
    /<(?:video|source)[^>]+src=["'](https?:\/\/[^"']+\.(?:mp4|webm|mkv)[^"']*)["']/i.exec(decoded) ||
    /['"](?:mp4|file|source)['"]\s*:\s*['"](https?:\/\/[^'"]+\.(?:mp4|webm)[^'"]*)['"]/i.exec(decoded);
  if (mp4Match?.[1]) sources.push({ url: mp4Match[1], label: 'HD MP4' });

  // Streamtape token link assembly
  if (isHostnameMatch(host, 'streamtape.com') && sources.length === 0) {
    const tokenPart = /get_video\?id=([^'"&\s]+[^'"\s]*)/i.exec(decoded);
    if (tokenPart?.[0]) {
      sources.push({ url: `https://streamtape.com/${tokenPart[0]}&stream=1`, label: 'Streamtape MP4' });
    }
  }

  if (sources.length === 0) return null;
  const titleMatch = /<title[^>]*>([^<]+)<\/title>/i.exec(decoded);
  return buildResult({
    platform,
    canonicalUrl: parsed.toString(),
    title: titleMatch?.[1]?.trim() || `${platform?.name || 'Cloud'} Video`,
    thumbnailUrl: '',
    sources,
    extractorTier: 'cloud_video_embed',
  });
}

/**
 * Tries every extended platform and cloud-host extractor. Returns null when none applies.
 */
export async function tryExtendedEmbedExtractors(healedUrl, platform, cookieHeader = '') {
  let parsed;
  try {
    parsed = new URL(healedUrl);
  } catch {
    return null;
  }

  const chain = [
    extractReddit,
    extractOkRu,
    extractBitchute,
    extractVk,
    extractBilibili,
    extractOdysee,
    extractPixeldrain,
    extractDropbox,
    extractOneDrive,
    extractMediafire,
    extractGofile,
    extractPcloudAndMega,
    extractCloudVideoEmbedHosts,
  ];

  for (const extractor of chain) {
    try {
      const result = await extractor(parsed, platform, cookieHeader);
      if (result) return result;
    } catch (err) {
      if (err instanceof AppError) throw err;
      // swallow and continue with the next extractor
    }
  }
  return null;
}
