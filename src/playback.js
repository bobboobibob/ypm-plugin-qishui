// SPDX-License-Identifier: AGPL-3.0-or-later
import { credentials } from "./auth.js";
import { request, signedPCRequest, UA_BROWSER } from "./http.js";
import { decodePlayAuthKey, decryptMp4InPlace } from "./mp4-decrypt.js";
import { fail, isAllowedMediaUrl, num, str, t } from "./utils.js";

export const MAX_JS_DECRYPT_BYTES = 24 * 1024 * 1024;
export const MAX_NATIVE_DECRYPT_BYTES = 256 * 1024 * 1024;
const NATIVE_HELPER_PATH = "bin/darwin-arm64/qishui-login";
const MAX_CACHED_AUDIO_FILES = 20;
const AUDIO_CACHE_KEY = "audioCacheIndex";
const LYRICS_TTL_MS = 60000;
const MAX_LYRICS_ENTRIES = 16;

let recentLyrics = new Map();
let recentSignedBodies = new Map();
let pendingSignedTracks = new Map();
const pendingPublicMetadata = new Map();
let cachedAudioDirHost = null;
let cachedAudioDir = "";
let proxyState = null;
let proxyReqSeq = 0;

function lyricKey(id, cookie) {
  return (cookie ? host.crypto.md5(cookie) : "anon") + ":" + id;
}

function rememberLyrics(cache, key, body) {
  const fields = extractLyricFields(body);
  if (!fields.original && !fields.instrumental) return;
  cache.delete(key);
  cache.set(key, { fields, until: Date.now() + LYRICS_TTL_MS });
  if (cache.size > MAX_LYRICS_ENTRIES) cache.delete(cache.keys().next().value);
}

function signedTrackBody(id, cookie) {
  const key = lyricKey(id, cookie);
  const cached = recentSignedBodies.get(key);
  if (cached && cached.until > Date.now()) return Promise.resolve(cached.body);
  const pending = pendingSignedTracks.get(key);
  if (pending) return pending;
  const bodyCache = recentSignedBodies;
  const lyricCache = recentLyrics;
  const inflight = pendingSignedTracks;
  const req = signedPCRequest({
    path: "/luna/pc/track_v2",
    payload: {
      track_id: String(id),
      media_type: "track",
      queue_type: "favorite_track_playlist",
      scene_name: "library"
    },
    cookie,
    retry: true
  }).then(res => {
    rememberLyrics(lyricCache, key, res.body);
    bodyCache.delete(key);
    bodyCache.set(key, { body: res.body, until: Date.now() + LYRICS_TTL_MS });
    if (bodyCache.size > MAX_LYRICS_ENTRIES) bodyCache.delete(bodyCache.keys().next().value);
    return res.body;
  }).finally(() => {
    if (inflight.get(key) === req) inflight.delete(key);
  });
  inflight.set(key, req);
  return req;
}

function publicMetadata(id) {
  const key = String(id);
  const pending = pendingPublicMetadata.get(key);
  if (pending) return pending;
  const read = request({
    host: "app", path: "/luna/h5/seo_track",
    query: { track_id: key, device_platform: "web" }, userAgent: UA_BROWSER
  }).finally(() => {
    if (pendingPublicMetadata.get(key) === read) pendingPublicMetadata.delete(key);
  });
  pendingPublicMetadata.set(key, read);
  return read;
}

function timeTag(ms) {
  return "[" + String(Math.floor(ms / 60000)).padStart(2, "0") + ":" +
    ((ms % 60000) / 1000).toFixed(3).padStart(6, "0") + "]";
}

export function parseLyrics(content, translation = "") {
  if (!content) return {};
  const lines = [];
  for (const row of content.split(/\r?\n/)) {
    const head = /^\[(\d+),(\d+)\]/.exec(row);
    if (!head) continue;
    const start = Number(head[1]);
    const words = Array.from(row.matchAll(/<(\d+),(\d+),\d+>([^<]*)/g), match => ({
      start: start + Number(match[1]), end: start + Number(match[1]) + Number(match[2]), text: match[3]
    }));
    const text = words.length ? words.map(word => word.text).join("") : row.slice(head[0].length);
    if (text.trim()) lines.push({ start, end: start + Number(head[2]), words, text });
  }
  if (!lines.length) return { lrc: content, translation };
  const translated = [];
  for (const match of translation.matchAll(/^\[(\d+):(\d+(?:\.\d+)?)\](.+)$/gm)) {
    translated.push({ ms: Number(match[1]) * 60000 + Math.round(Number(match[2]) * 1000), text: match[3].trim() });
  }
  if (translated.length) {
    translated.sort((a, b) => a.ms - b.ms);
    let cursor = 0;
    for (const line of lines) {
      while (cursor + 1 < translated.length &&
        Math.abs(translated[cursor + 1].ms - line.start) < Math.abs(translated[cursor].ms - line.start)) cursor++;
      if (Math.abs(translated[cursor].ms - line.start) <= 500) line.translation = translated[cursor].text;
    }
  } else {
    const language = /^\[language:([A-Za-z0-9+/=]+)\]/m.exec(content);
    if (language) {
      try {
        const json = new TextDecoder().decode(Uint8Array.from(atob(language[1]), c => c.charCodeAt(0)));
        const rows = JSON.parse(json).content?.find(group => group.type === 1)?.lyricContent;
        lines.forEach((line, index) => { if (Array.isArray(rows?.[index])) line.translation = rows[index].join(""); });
      } catch { /* An invalid optional translation still leaves the original lyrics usable. */ }
    }
  }
  return { lines, lrc: lines.map(line => timeTag(line.start) + line.text).join("\n"), translation };
}

function extractLyricFields(body) {
  const track = body?.seo_track?.track ?? body?.track;
  const instrumental = num(track?.vocal) === 2;
  const lyric = body?.lyric ?? body?.seo_track?.lyric ?? track?.lyric;
  const original = lyric?.content || "";
  const rawTranslation = lyric?.translations?.cn ?? lyric?.lang_translations?.CHINESE?.content;
  const translation = typeof rawTranslation === "string" ? rawTranslation : rawTranslation?.content || "";
  return { instrumental, original, translation };
}

export async function lyrics({ id }) {
  const cookie = credentials();
  const key = lyricKey(id, cookie);
  const cached = recentLyrics.get(key);
  if (cached && cached.until > Date.now()) {
    const { instrumental, original, translation } = cached.fields;
    if (original) return parseLyrics(original, translation);
    return instrumental ? { lrc: "[00:00.00]" + t("纯音乐，请欣赏") } : {};
  }
  const lyricCache = recentLyrics;
  let fields = null;
  let primaryError = null;
  if (cookie) {
    try {
      const body = await signedTrackBody(id, cookie);
      const extracted = extractLyricFields(body);
      if (extracted.original || extracted.instrumental) fields = extracted;
    } catch (error) {
      primaryError = error;
    }
  }
  if (!fields) {
    try {
      const { body } = await publicMetadata(id);
      rememberLyrics(lyricCache, key, body);
      fields = extractLyricFields(body);
    } catch (error) {
      throw primaryError ?? error;
    }
  }
  if (fields.original) return parseLyrics(fields.original, fields.translation);
  return fields.instrumental ? { lrc: "[00:00.00]" + t("纯音乐，请欣赏") } : {};
}

function trackIn(body) {
  const seo = body?.seo_track;
  return [body?.track, body?.track_info, seo?.track].find(x => x && typeof x === "object" && Object.keys(x).length) || {};
}

function rankOf(format, qualityName, bitRate) {
  const combined = (format + " " + qualityName).toLowerCase();
  if (/flac|alac|lossless|hires/.test(combined)) return 2;
  if (/highest|higher/.test(combined) || bitRate >= 160000) return 1;
  return 0;
}

export function extractStreams(body, fallbackDuration = 0) {
  const track = trackIn(body);
  const player = body?.track_player ?? body?.seo_track?.track_player ?? {};
  const full = num(track.duration) || fallbackDuration;
  if (!full) throw fail("unavailable", "汽水音乐当前未提供可用的完整音频。");

  const expiry = num(player.expire_at);
  if (expiry > 0 && expiry <= Date.now() / 1000) {
    throw fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
  }

  let model = player.video_model;
  for (let i = 0; typeof model === "string" && i < 3; i++) {
    try { model = JSON.parse(model); } catch { model = null; }
  }

  const range = track.playable_range ?? {};
  const playableMs = num(range.duration);
  const restricted = num(range.start) > 0 || (playableMs > 0 && playableMs < full - 1000);
  const candidates = [];
  let preview = false;

  const urlFields = ["main_url", "main_play_url", "MainPlayUrl", "MainUrl", "url",
    "backup_url", "backup_play_url", "BackupPlayUrl", "BackupUrl", "backup_url_1"];

  function collect(node, durationMs, inheritedAuth, depth) {
    if (!node || typeof node !== "object" || depth >= 12) return;
    if (Array.isArray(node)) {
      for (const item of node) collect(item, durationMs, inheritedAuth, depth + 1);
      return;
    }
    const meta = node.video_meta && typeof node.video_meta === "object" ? node.video_meta : {};
    const enc = node.encrypt_info ?? node.EncryptInfo ?? node.encryptInfo ?? {};
    const ownAuth = [
      node.play_auth, node.PlayAuth, node.spade_a,
      enc.spade_a, enc.SpadeA, enc.spadeA, enc.PlayAuth, enc.play_auth
    ].map(str).find(Boolean) || inheritedAuth;

    const rawDur = num(node.video_duration ?? node.duration ?? node.Duration ?? meta.duration);
    const ms = rawDur > 0 ? (rawDur > 1000 ? rawDur : rawDur * 1000) : durationMs;

    const urls = [];
    for (const field of urlFields) {
      const value = node[field];
      const list = Array.isArray(value) ? value : [value];
      for (const addr of list) {
        if (isAllowedMediaUrl(addr) && !urls.includes(addr)) urls.push(addr);
      }
    }

    if (urls.length) {
      if (restricted || (ms > 0 && ms < full - 1000)) {
        preview = true;
      } else {
        const rawRate = [node.bitrate, node.Bitrate, node.BitRate, meta.bitrate, meta.real_bitrate].map(num).find(x => x > 0) || 0;
        const bitRate = rawRate > 0 && rawRate < 2000 ? rawRate * 1000 : rawRate;
        const size = num(node.size ?? node.Size ?? node.file_size ?? meta.size);
        const qualityName = str(node.quality ?? node.Quality ?? node.definition ?? meta.quality ?? node.gear_des_key);
        const format = [node.codec_type, meta.codec_type, node.format, node.Format, node.vtype, meta.format]
          .map(v => str(v).toLowerCase()).find(Boolean) || "m4a";
        const rank = rankOf(format, qualityName, bitRate);
        candidates.push({
          rank,
          url: urls[0],
          backupUrls: urls.slice(1),
          type: /flac/.test(format) ? "flac" : /mp3/.test(format) ? "mp3" : "m4a",
          bitRate,
          size,
          quality: ["standard", "high", "lossless"][rank],
          qualityName,
          playAuth: ownAuth
        });
      }
    }

    for (const child of Object.values(node)) {
      if (child && typeof child === "object") collect(child, ms, ownAuth, depth + 1);
    }
  }

  collect(model, 0, str(player.play_auth), 0);
  if (!candidates.length) {
    throw preview
      ? fail("unavailable", "这首歌当前仅提供试听，请在汽水音乐中收听。")
      : fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
  }
  return candidates;
}

async function resolveStreamsFromBody(body, fallbackDuration = 0) {
  try {
    return extractStreams(body, fallbackDuration);
  } catch (error) {
    const player = body?.track_player ?? body?.seo_track?.track_player ?? {};
    const infoUrl = str(player.url_player_info);
    if (!isAllowedMediaUrl(infoUrl)) throw error;
    const res = await fetch(infoUrl, {
      headers: { "User-Agent": UA_BROWSER },
      redirect: "error",
      signal: AbortSignal.timeout(15000)
    });
    if (!res.ok) throw error;
    const infoBody = await res.json();
    const result = infoBody?.Result ?? infoBody?.result;
    const data = result?.Data ?? result?.data;
    if (!data) throw error;
    const synthetic = {
      track: trackIn(body),
      track_player: {
        video_model: {
          video_list: data.PlayInfoList ?? data.play_info_list ?? [],
          video_duration: data.Duration ?? data.duration ?? 0
        }
      }
    };
    return extractStreams(synthetic, fallbackDuration);
  }
}

export function rankCandidates(streams, quality = "high") {
  const target = Math.max(0, ["standard", "high", "lossless"].indexOf(quality));
  const score = rank => (rank <= target ? target - rank : 3 + rank - target);
  return [...streams].sort((a, b) =>
    score(a.rank) - score(b.rank) ||
    Number(Boolean(a.playAuth)) - Number(Boolean(b.playAuth)) ||
    b.bitRate - a.bitRate ||
    b.size - a.size
  );
}

export function chooseStream(body, quality = "high") {
  const streams = extractStreams(body).filter(s => !s.playAuth);
  if (!streams.length) throw fail("unavailable", "汽水音乐当前未提供可直接播放的完整音频。");
  const { rank, backupUrls, qualityName, playAuth, ...picked } = rankCandidates(streams, quality)[0];
  return picked;
}

function trackCacheKey(trackId, preferred, cookie) {
  return host.crypto.md5([
    cookie ? host.crypto.md5(cookie) : "anon",
    String(trackId),
    String(preferred || "high")
  ].join("|"));
}

function touchAudioCache(name, meta = null) {
  let index = host.storage.get(AUDIO_CACHE_KEY);
  if (!Array.isArray(index)) index = [];
  const prev = index.find(item => item && item.name === name) || {};
  index = index.filter(item => item && typeof item.name === "string" && item.name !== name);
  index.push({ ...prev, ...(meta || {}), name, at: Date.now() });
  while (index.length > MAX_CACHED_AUDIO_FILES) {
    const oldest = index.shift();
    if (oldest?.name) {
      try { host.files.remove(oldest.name); } catch {}
    }
  }
  host.storage.set(AUDIO_CACHE_KEY, index);
}

function lookupCachedTrack(trackKey) {
  const index = host.storage.get(AUDIO_CACHE_KEY);
  if (!Array.isArray(index)) return null;
  for (let i = index.length - 1; i >= 0; i--) {
    const item = index[i];
    if (!item || item.trackKey !== trackKey || typeof item.name !== "string") continue;
    const url = host.files.url(item.name);
    if (!url) continue;
    touchAudioCache(item.name);
    return {
      url,
      type: item.type || "m4a",
      bitRate: item.bitRate || undefined,
      size: item.size || undefined,
      quality: item.quality || undefined
    };
  }
  return null;
}

export function clearAudioCache() {
  stopProxy(true);
  const index = host.storage.get(AUDIO_CACHE_KEY);
  if (Array.isArray(index)) {
    for (const item of index) {
      if (item?.name) {
        try { host.files.remove(item.name); } catch {}
      }
    }
  }
  host.storage.remove(AUDIO_CACHE_KEY);
  recentLyrics = new Map();
  recentSignedBodies = new Map();
  pendingSignedTracks = new Map();
  pendingPublicMetadata.clear();
  cachedAudioDirHost = null;
  cachedAudioDir = "";
}

function stopProxy(sendClear = false) {
  const state = proxyState;
  proxyState = null;
  if (!state) return;
  state.closed = true;
  if (sendClear) {
    try { state.proc.write(JSON.stringify({ type: "clear", id: "c" + (++proxyReqSeq) }) + "\n"); } catch {}
  }
  if (state.readyReject) {
    clearTimeout(state.readyTimer);
    const rej = state.readyReject;
    state.readyReject = null;
    state.readyResolve = null;
    rej(new Error("proxy_closed"));
  }
  for (const waiter of state.pending.values()) {
    clearTimeout(waiter.timer);
    waiter.reject(new Error("proxy_closed"));
  }
  state.pending.clear();
  try { state.proc.closeStdin?.(); } catch {}
  try { state.proc.kill?.(); } catch {}
}

async function pumpProxyLines(state) {
  try {
    for (;;) {
      const line = await state.proc.readLine();
      if (line === null) break;
      let event;
      try { event = JSON.parse(line); } catch { continue; }
      if (!event || typeof event !== "object") continue;
      if (event.type === "ready" && Number(event.port) > 0) {
        if (state.readyResolve) {
          clearTimeout(state.readyTimer);
          const res = state.readyResolve;
          state.readyResolve = null;
          state.readyReject = null;
          res(state);
        }
        continue;
      }
      if (typeof event.id === "string" && state.pending.has(event.id)) {
        const waiter = state.pending.get(event.id);
        state.pending.delete(event.id);
        clearTimeout(waiter.timer);
        waiter.resolve(event);
      }
    }
  } catch {
    // Proxy exited or readLine failed; clean up pending callers below.
  }
  state.closed = true;
  if (proxyState === state) proxyState = null;
  if (state.readyReject) {
    clearTimeout(state.readyTimer);
    const rej = state.readyReject;
    state.readyReject = null;
    state.readyResolve = null;
    rej(new Error("proxy_exited"));
  }
  for (const waiter of state.pending.values()) {
    clearTimeout(waiter.timer);
    waiter.reject(new Error("proxy_exited"));
  }
  state.pending.clear();
}

async function ensureProxyReady() {
  if (proxyState && !proxyState.closed && proxyState.spawnRef === host.spawn) {
    return proxyState.readyPromise;
  }
  if (proxyState && proxyState.spawnRef !== host.spawn) {
    stopProxy(false);
  }
  let proc;
  try {
    proc = host.spawn(NATIVE_HELPER_PATH, ["--proxy"]);
  } catch (error) {
    const msg = String(error?.message || error || "");
    if (/not allowed|allow it|permission|not found/i.test(msg)) {
      return { permissionDenied: true };
    }
    throw error;
  }
  const state = {
    spawnRef: host.spawn,
    proc,
    pending: new Map(),
    closed: false,
    readyResolve: null,
    readyReject: null,
    readyTimer: null,
    readyPromise: null
  };
  state.readyPromise = new Promise((resolve, reject) => {
    state.readyResolve = resolve;
    state.readyReject = reject;
    state.readyTimer = setTimeout(() => {
      if (proxyState === state) stopProxy(false);
      else reject(new Error("proxy_timeout"));
    }, 5000);
  });
  proxyState = state;
  pumpProxyLines(state);
  return state.readyPromise;
}

async function proxyRegisterCandidate({ urls, playAuth, expectedSize }) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    let state;
    try {
      state = await ensureProxyReady();
    } catch {
      if (attempt === 1) {
        stopProxy(false);
        continue;
      }
      return { fallback: true, permissionDenied: false };
    }
    if (state?.permissionDenied) {
      return { fallback: true, permissionDenied: true };
    }
    const id = "r" + (++proxyReqSeq);
    try {
      const response = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          state.pending.delete(id);
          reject(new Error("proxy_register_timeout"));
        }, 12000);
        state.pending.set(id, { resolve, reject, timer });
        try {
          state.proc.write(JSON.stringify({
            type: "register",
            id,
            urls,
            playAuth,
            expectedSize: Number(expectedSize) || 0,
            userAgent: UA_BROWSER
          }) + "\n");
        } catch (err) {
          state.pending.delete(id);
          clearTimeout(timer);
          reject(err);
        }
      });
      if (response && response.ok === true &&
          typeof response.url === "string" && response.url.startsWith("http://127.0.0.1:")) {
        return {
          fallback: false,
          permissionDenied: false,
          url: response.url,
          size: Number(response.size) || 0,
          format: str(response.format)
        };
      }
      return { fallback: true, permissionDenied: false, code: str(response?.code) };
    } catch {
      if (proxyState === state) stopProxy(false);
      if (attempt === 1) continue;
      return { fallback: true, permissionDenied: false };
    }
  }
  return { fallback: true, permissionDenied: false };
}

function usesNativeAudioHelper() {
  return host.platform === "darwin" && host.arch === "arm64" && typeof host.spawn === "function";
}

function fileUrlToLocalPath(fileUrl) {
  if (typeof fileUrl !== "string" || !fileUrl.startsWith("file://")) return "";
  let raw = fileUrl.slice("file://".length);
  if (raw.startsWith("localhost/")) raw = raw.slice("localhost".length);
  try { return decodeURIComponent(raw); } catch { return raw; }
}

function resolveAudioDirPath() {
  if (cachedAudioDir && cachedAudioDirHost === host.files) return cachedAudioDir;
  const probeName = "audio/.probe";
  let url = host.files.url(probeName);
  let created = false;
  if (!url) {
    url = host.files.write(probeName, "");
    created = true;
  }
  const fullPath = fileUrlToLocalPath(url);
  if (created) {
    try { host.files.remove(probeName); } catch {}
  }
  const slash = fullPath.lastIndexOf("/");
  if (slash <= 0) return "";
  cachedAudioDirHost = host.files;
  cachedAudioDir = fullPath.slice(0, slash);
  return cachedAudioDir;
}

async function nativeDownloadAndDecrypt({ urls, playAuth, outputPath, expectedSize }) {
  let proc;
  try {
    proc = host.spawn(NATIVE_HELPER_PATH, ["--decrypt"]);
  } catch (error) {
    const msg = String(error?.message || error || "");
    if (/not allowed|allow it|permission|not found/i.test(msg)) {
      return { fallback: true };
    }
    throw error;
  }
  try {
    proc.write(JSON.stringify({
      urls,
      playAuth,
      outputPath,
      expectedSize: Number(expectedSize) || 0,
      userAgent: UA_BROWSER,
      timeoutMs: 35000
    }) + "\n");
    const line = await proc.readLine();
    if (line === null) {
      throw fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
    }
    let result;
    try { result = JSON.parse(line); } catch {
      throw fail("unavailable", "汽水音乐返回的音频密钥或加密文件无法读取。");
    }
    if (!result || result.ok !== true) {
      throw fail("unavailable", "汽水音乐返回的音频密钥或加密文件无法读取。");
    }
    return { fallback: false, size: Number(result.size) || 0, format: str(result.format) };
  } finally {
    try { proc.kill?.(); } catch {}
  }
}

async function downloadEncryptedBytes(urls) {
  let lastError = fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
  for (const url of urls) {
    if (!isAllowedMediaUrl(url)) continue;
    try {
      const res = await fetch(url, {
        headers: { "User-Agent": UA_BROWSER },
        redirect: "follow",
        signal: AbortSignal.timeout(35000)
      });
      if (!res.ok) continue;
      const contentLength = Number(res.headers.get("content-length") || 0);
      if (contentLength > MAX_JS_DECRYPT_BYTES) {
        lastError = fail("unavailable", "加密音频体积超出纯 JS 解密上限。");
        continue;
      }
      const bytes = new Uint8Array(await res.arrayBuffer());
      if (!bytes.byteLength || bytes.byteLength > MAX_JS_DECRYPT_BYTES) {
        lastError = fail("unavailable", "加密音频体积超出纯 JS 解密上限。");
        continue;
      }
      return bytes;
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError;
}

async function prepareCandidate(candidate, trackId, cookie, trackKey) {
  if (!candidate.playAuth) {
    return {
      url: candidate.url,
      type: candidate.type,
      bitRate: candidate.bitRate || undefined,
      size: candidate.size || undefined,
      quality: candidate.quality,
      headers: { "User-Agent": UA_BROWSER }
    };
  }
  const key = decodePlayAuthKey(candidate.playAuth);
  const pathname = new URL(candidate.url).pathname;
  const hash = host.crypto.md5([
    cookie ? host.crypto.md5(cookie) : "anon",
    String(trackId),
    pathname,
    candidate.qualityName || candidate.quality,
    String(candidate.size),
    candidate.playAuth
  ].join("|"));
  const fileName = "audio/" + hash + ".m4a";
  const candidateType = candidate.type === "flac" ? "flac" : "m4a";
  const meta = {
    trackKey,
    type: candidateType,
    bitRate: candidate.bitRate || undefined,
    size: candidate.size || undefined,
    quality: candidate.quality
  };
  const existing = host.files.url(fileName);
  if (existing) {
    touchAudioCache(fileName, meta);
    return {
      url: existing,
      type: candidateType,
      bitRate: candidate.bitRate || undefined,
      size: candidate.size || undefined,
      quality: candidate.quality
    };
  }

  const urls = [candidate.url, ...candidate.backupUrls].filter(isAllowedMediaUrl);
  if (!urls.length) {
    throw fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
  }

  if (usesNativeAudioHelper() && candidate.size <= MAX_NATIVE_DECRYPT_BYTES) {
    const proxyRes = await proxyRegisterCandidate({
      urls,
      playAuth: candidate.playAuth,
      expectedSize: candidate.size
    });
    if (!proxyRes.fallback) {
      const finalType = proxyRes.format === "fLaC" ? "flac" : candidateType;
      const finalSize = proxyRes.size || candidate.size || undefined;
      return {
        url: proxyRes.url,
        type: finalType,
        bitRate: candidate.bitRate || undefined,
        size: finalSize,
        quality: candidate.quality
      };
    }
    if (!proxyRes.permissionDenied) {
      const audioDir = resolveAudioDirPath();
      if (audioDir) {
        const nativeRes = await nativeDownloadAndDecrypt({
          urls,
          playAuth: candidate.playAuth,
          outputPath: audioDir + "/" + hash + ".m4a",
          expectedSize: candidate.size
        });
        if (!nativeRes.fallback) {
          const fileUrl = host.files.url(fileName);
          if (!fileUrl) {
            throw fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
          }
          const finalType = nativeRes.format === "fLaC" ? "flac" : candidateType;
          const finalSize = nativeRes.size || candidate.size || undefined;
          touchAudioCache(fileName, { ...meta, type: finalType, size: finalSize });
          return {
            url: fileUrl,
            type: finalType,
            bitRate: candidate.bitRate || undefined,
            size: finalSize,
            quality: candidate.quality
          };
        }
      }
    }
  }

  if (candidate.size > MAX_JS_DECRYPT_BYTES) {
    throw fail("unavailable", "加密音频体积超出纯 JS 解密上限。");
  }
  const bytes = await downloadEncryptedBytes(urls);
  const decrypted = decryptMp4InPlace(bytes, key);
  const finalType = decrypted.format === "fLaC" ? "flac" : candidateType;
  const fileUrl = host.files.write(fileName, bytes);
  touchAudioCache(fileName, { ...meta, type: finalType, size: bytes.byteLength });
  return {
    url: fileUrl,
    type: finalType,
    bitRate: candidate.bitRate || undefined,
    size: bytes.byteLength,
    quality: candidate.quality
  };
}

export async function stream({ id, quality = "high" }) {
  const cookie = credentials();
  const preferred = host.setting("quality") || quality || "high";
  const cacheKey = trackCacheKey(id, preferred, cookie);
  const cached = lookupCachedTrack(cacheKey);
  if (cached) return cached;

  const lyricCache = recentLyrics;
  const key = lyricKey(id, cookie);
  let allStreams = [];
  let lastError = null;

  if (cookie) {
    try {
      const body = await signedTrackBody(id, cookie);
      allStreams = await resolveStreamsFromBody(body);
    } catch (error) {
      lastError = error;
    }
  }

  if (!allStreams.length) {
    try {
      const { body } = await publicMetadata(id);
      rememberLyrics(lyricCache, key, body);
      allStreams = await resolveStreamsFromBody(body, num(trackIn(body).duration));
    } catch (error) {
      lastError ??= error;
    }
  }

  if (!allStreams.length) {
    throw lastError ?? fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
  }

  const ordered = rankCandidates(allStreams, preferred);
  let prepareError = lastError;
  for (const candidate of ordered) {
    try {
      return await prepareCandidate(candidate, id, cookie, cacheKey);
    } catch (error) {
      prepareError = error;
    }
  }
  throw prepareError ?? fail("unavailable", "汽水音乐当前未提供可用的完整音频。");
}
