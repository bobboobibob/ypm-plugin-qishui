// SPDX-License-Identifier: AGPL-3.0-or-later
export function t(text) {
  return globalThis.host?.t?.(text) ?? text;
}

export function fail(code, message) {
  return Object.assign(new Error(t(message)), { code });
}

export function str(value) {
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

export function num(value) {
  const n = Number(str(value));
  return Number.isFinite(n) ? n : 0;
}

export function bool(value) {
  return value === true || value === 1 || /^(true|1)$/i.test(str(value));
}

export function sortedJsonStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + Array.from(value, v => sortedJsonStringify(v) ?? "null").join(",") + "]";
  }
  const fields = [];
  for (const key of Object.keys(value).sort()) {
    const encoded = sortedJsonStringify(value[key]);
    if (encoded !== undefined) fields.push(JSON.stringify(key) + ":" + encoded);
  }
  return "{" + fields.join(",") + "}";
}

const accountKeys = new Set([
  "sessionid", "sessionid_ss", "sid_guard", "sid_tt", "uid_tt", "uid_tt_ss",
  "ssid_ucp_v1", "session_tlb_tag", "passport_csrf_token", "passport_csrf_token_default"
]);

export function validSessionID(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 4096 &&
    !/[\s;\x00-\x1f\x7f]/u.test(value) && new TextEncoder().encode(value).length <= 4096;
}

export function parseCookieHeader(raw) {
  const result = Object.create(null);
  if (typeof raw !== "string" || /[\r\n]/.test(raw)) return result;
  for (const part of raw.split(";")) {
    const split = part.indexOf("=");
    if (split > 0) result[part.slice(0, split).trim()] = part.slice(split + 1).trim();
  }
  return result;
}

export function filterAccountCookies(cookies) {
  return Object.fromEntries(Object.entries(cookies).filter(([key, value]) =>
    accountKeys.has(key) && validSessionID(value)));
}

export function formatCookieHeader(cookies) {
  return Object.keys(cookies).sort().map(key => key + "=" + cookies[key]).join("; ");
}

export function redactSecrets(message, secrets = []) {
  let result = str(message);
  for (const secret of secrets.filter(s => typeof s === "string" && s.length >= 4)
                              .sort((a, b) => b.length - a.length)) {
    result = result.split(secret).join("[已隐藏]");
  }
  return result.replace(/https?:\/\/\S+/gi, "[链接已隐藏]")
    .replace(/\b(cookie|authorization)\s*[:=][^\r\n]*/gi, "$1=[已隐藏]")
    .replace(/\b(sessionid(?:_ss)?|token)\s*[:=]\s*[^\s;,]+/gi, "$1=[已隐藏]")
    .slice(0, 180);
}

const mediaDomains = [
  "douyin.com", "qishui.com", "douyinvod.com", "bytedance.com", "bytedance.net",
  "bytecdn.cn", "bytecdntp.com", "snssdk.com", "byted.org", "bytevcloud.com",
  "bytedanceapi.com", "zijieapi.com", "volccdn.com", "douyincdn.com", "toutiaovod.com",
  "byteimg.com", "pstatp.com", "ixigua.com", "douyinpic.com"
];

export function isAllowedMediaUrl(raw) {
  if (typeof raw !== "string" || /[\s\\\x00-\x1f\x7f]/u.test(raw)) return false;
  try {
    const url = new URL(raw);
    return url.protocol === "https:" && !url.username && !url.password && !url.port &&
      mediaDomains.some(domain => url.hostname === domain || url.hostname.endsWith("." + domain));
  } catch {
    return false;
  }
}

export function imageUrl(value) {
  if (typeof value === "string") return value.trim().replace(/^http:\/\//i, "https://");
  if (Array.isArray(value)) return value.map(imageUrl).find(Boolean) || "";
  if (!value || typeof value !== "object") return "";
  const uri = str(value.uri);
  if (uri && value.template_prefix && !uri.includes("://")) {
    return "https://p3-luna.douyinpic.com/img/" + uri + "~" + value.template_prefix + "-resize:960:960.png";
  }
  const first = imageUrl(value.urls);
  if (first) return uri && first.endsWith("/") && !first.includes(uri) ? first + uri : first;
  return imageUrl(value.url || uri);
}

export function profileAvatar(profile) {
  const keys = ["medium_avatar_url", "large_avatar_url", "avatar_url", "avatar_medium",
    "avatar_larger", "avatar_large", "thumb_avatar_url", "avatar_thumb", "url_avatar", "avatar"];
  for (const key of [...keys, ...Object.keys(profile).filter(key => key.includes("avatar"))]) {
    const url = imageUrl(profile[key]);
    if (url) return url;
  }
  return "";
}

export function releaseDateOf(raw) {
  const time = num(raw);
  if (time <= 0) return undefined;
  const date = new Date((time < 1e10 ? time * 1000 : time) + 8 * 3600000);
  return Number.isFinite(date.getTime()) ? date.toISOString().slice(0, 10) : undefined;
}

export function trackEntity(raw) {
  const entity = raw?.entity;
  return entity?.track_wrapper?.track ?? entity?.track ?? raw?.track_wrapper?.track ?? raw?.track ?? raw;
}

export function artistOf(raw) {
  const id = str(raw?.id);
  const name = str(raw?.name || raw?.simple_display_name || raw?.user_info?.nickname);
  if (!id || !name) return null;
  return { id, name, imageUrl: imageUrl(raw.url_avatar ?? raw.avatar_url) };
}

function artistsOf(raw) {
  return Array.isArray(raw) ? raw.map(artistOf).filter(Boolean) : [];
}

export function albumOf(raw) {
  if (!raw) return null;
  return { id: str(raw.id), name: str(raw.name), artists: artistsOf(raw.artists),
    imageUrl: imageUrl(raw.url_cover ?? raw.cover_url), released: releaseDateOf(raw.release_date),
    trackCount: num(raw.count_tracks) };
}

export function trackOf(resource) {
  const raw = trackEntity(resource);
  const id = str(raw?.id);
  if (!id) return null;
  const album = albumOf(raw.album) ?? { id: "", name: "" };
  album.imageUrl ||= imageUrl(raw.url_cover ?? raw.cover_url);
  return { id, name: str(raw.name), artists: artistsOf(raw.artists), album,
    duration: num(raw.duration ?? raw.duration_ms),
    url: "https://music.douyin.com/qishui/share/track?track_id=" + encodeURIComponent(id) };
}

export function playlistOf(raw, { myUserId = "" } = {}) {
  const id = str(raw?.id);
  if (!id) return null;
  const fixed = num(raw.type ?? raw.playlist_type) === 1;
  return { id, name: str(raw.public_title || raw.title || raw.name),
    imageUrl: imageUrl(raw.url_cover ?? raw.cover_url), description: str(raw.description),
    owner: str(raw.owner?.nickname || raw.owner?.name), trackCount: num(raw.count_tracks ?? raw.track_count),
    plays: num(raw.count_played ?? raw.play_count), fixed,
    mine: fixed || Boolean(myUserId && str(raw.owner?.id) === myUserId) };
}

function randomDigits(length) {
  let out = String(1 + Math.floor(Math.random() * 8));
  while (out.length < length) out += String(Math.floor(Math.random() * 10));
  return out;
}

function randomUuid() {
  const hex = () => Math.floor(Math.random() * 16).toString(16);
  const block = n => Array.from({ length: n }, hex).join("");
  return `${block(8)}-${block(4)}-4${block(3)}-${"89ab"[Math.floor(Math.random() * 4)]}${block(3)}-${block(12)}`;
}

export function passportIdentity() {
  const storage = globalThis.host?.storage;
  const saved = storage?.get?.("passportIdentity");
  if (saved && /^\d{16}$/.test(saved.deviceId || "") && /^\d{15}$/.test(saved.installId || "") &&
      typeof saved.portraitId === "string" && saved.portraitId.endsWith(".login")) {
    return saved;
  }
  const created = {
    deviceId: randomDigits(16),
    installId: randomDigits(15),
    portraitId: randomUuid() + ".login"
  };
  try { storage?.set?.("passportIdentity", created); } catch {}
  return created;
}
