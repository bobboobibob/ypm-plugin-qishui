// SPDX-License-Identifier: AGPL-3.0-or-later
import { request, signedPCRequest } from "./http.js";
import { credentials, requireCookie } from "./auth.js";
import { albumOf, artistOf, bool, fail, imageUrl, num, playlistOf, profileAvatar, str, trackOf } from "./utils.js";

export const common = { aid: "386088", app_name: "luna_pc", device_platform: "windows", version_code: "30030000", region: "cn" };
export async function read(path, query = {}, cookie = "") {
  const response = await request({ path, query: { ...common, ...query }, cookie });
  if (cookie && cookie !== credentials()) throw fail("signIn", "账号已更改，请刷新。");
  return response.body;
}
export function numeric(id) {
  if (!/^\d{1,24}$/.test(str(id))) throw fail("unavailable", "资源编号无效。");
  return str(id);
}
function formatError() { return fail("failed", "汽水音乐返回的数据格式异常。"); }
function unique(rows) {
  const seen = new Set();
  return rows.filter(row => row?.id && !seen.has(row.id) && seen.add(row.id));
}
const pageCache = new Map();
// A pending read is shared immediately. Its TTL begins when the load finishes.
function libraryCache(ttl, load) {
  let entry;
  async function get(cookie) {
    const key = host.crypto.md5(cookie);
    if (entry?.key === key && entry.until > Date.now()) return entry.promise;
    const current = { key, until: Infinity };
    entry = current;
    current.promise = load(cookie, () => current === entry).then(value => {
      if (cookie !== credentials()) throw fail("signIn", "账号已更改，请刷新。");
      if (entry !== current) return get(cookie);
      current.until = Date.now() + ttl;
      return value;
    }).catch(error => {
      if (entry === current) entry = undefined;
      throw error;
    });
    return current.promise;
  }
  return { get, clear() { entry = undefined; } };
}
const playlistCache = libraryCache(15000, loadPlaylists);
const likesCache = libraryCache(300000, loadLikedTracks);

export function clearCatalogCaches() {
  playlistCache.clear();
  likesCache.clear();
  pageCache.clear();
}

async function paginate(load, { key, offset = 0, limit = Infinity, maxPages = 200, first = "" } = {}) {
  offset = Math.max(0, Math.trunc(num(offset)));
  let state = offset > 0 && key ? pageCache.get(key) : null;
  if (!state) state = { cursor: first, visited: new Set(), items: [], seen: new Set(), more: true, total: 0 };
  const current = { ...state, visited: new Set(state.visited), seen: new Set(state.seen), items: [...state.items] };
  while (current.more && current.items.length < offset + limit) {
    if (current.visited.has(current.cursor) || current.visited.size >= 200) throw formatError();
    current.visited.add(current.cursor);
    const page = await load(current.cursor);
    if (!Array.isArray(page.items)) throw formatError();
    for (const item of page.items) {
      if (item?.id && !current.seen.has(item.id)) { current.seen.add(item.id); current.items.push(item); }
    }
    current.cursor = str(page.cursor);
    current.more = bool(page.more);
    if (current.more && (!current.cursor || current.visited.has(current.cursor))) throw formatError();
    current.total = Math.max(current.total, num(page.total));
    if (current.visited.size >= maxPages && maxPages < 200) break;
  }
  if (key) {
    pageCache.delete(key);
    pageCache.set(key, current);
    if (pageCache.size > 30) pageCache.delete(pageCache.keys().next().value);
  }
  return { items: current.items.slice(offset, offset + limit),
    more: current.more || current.items.length > offset + limit, total: current.total };
}

function keywords(rows, limit, query = "") {
  return [...new Set((rows || []).map(x => str(x.suggestion || x.keyword || x.word || x.text).trim())
    .filter(x => x && x !== query && x.length <= 40))].slice(0, limit);
}
async function suggestions(query) {
  const body = await read("/luna/pc/sug", { q: query, sug_scene: "main" });
  if (!Array.isArray(body.sugs) && !body.status_info) throw formatError();
  return body.sugs || [];
}
export async function hotSearches() {
  const body = await read("/luna/suggest-words/default");
  return keywords(body.suggest_words, 12);
}
export async function suggest({ query = "" }) {
  return query.trim() ? keywords(await suggestions(query.trim()), 8, query.trim()) : [];
}
const kinds = { tracks: ["track", trackOf], artists: ["artist", artistOf], albums: ["album", albumOf], playlists: ["playlist", playlistOf] };
export async function search({ query = "", kind = "tracks", offset = 0 }) {
  const q = query.trim();
  if (!q || !Object.hasOwn(kinds, kind)) return { [kind]: [], more: false };
  const [type, map] = kinds[kind];
  const result = await paginate(async cursor => {
    let groups;
    try {
      const { body } = await signedPCRequest({ path: "/luna/pc/search/" + type, parameters: { q, cursor, count: "20" }, cookie: credentials() });
      if (!Array.isArray(body.result_groups)) throw formatError();
      groups = body.result_groups;
    } catch (error) {
      if (cursor !== "0" || error.code === "signIn") throw error;
      const rows = await suggestions(q);
      const items = rows.filter(row => row.entity?.[type]).map(row => {
        const entity = row.entity[type];
        return map({ ...entity, name: entity.name || row.suggestion });
      });
      return { items, more: false };
    }
    const rows = groups.flatMap(group => group.data || []);
    const page = groups.find(group => bool(group.has_more)) ?? groups[0] ?? {};
    return { items: rows.map(row => type === "track" ? trackOf(row) : map((row.entity ?? row)[type])),
      cursor: page.next_cursor, more: page.has_more, total: page.total };
  }, { key: JSON.stringify(["search",type,q]), offset, limit: 20, first: "0" });
  return { [kind]: result.items, more: result.more, total: result.total || undefined };
}

function listPage(body, key, map) {
  const rows = body[key];
  if (!Array.isArray(rows) && (rows != null || bool(body.has_more) || !body.status_info)) throw formatError();
  return { items: (rows || []).map(map), more: body.has_more, cursor: body.next_cursor };
}
function collected(type, cookie) {
  return paginate(async cursor => {
    const body = await read("/luna/me/collection/mixed", { cursor, count: "100", item_types: type }, cookie);
    return listPage(body, "mixed_collections", row => {
      const item = type === "album" ? albumOf(row.album) : playlistOf(row.playlist);
      return item && { ...item, saved: true };
    });
  });
}
async function loadPlaylists(cookie) {
  const [mine, saved] = await Promise.all([
    paginate(async cursor => listPage(await read("/luna/pc/me/playlist", { cursor, count: "50" }, cookie), "playlists",
      row => ({ ...playlistOf(row), mine: true }))),
    collected("playlist", cookie)
  ]);
  return unique([...mine.items, ...saved.items]);
}
export async function playlists() {
  return [...await playlistCache.get(requireCookie())];
}

function tracksIn(rows) {
  return unique((rows || []).filter(row => !row?.entity?.video && !row?.entity?.ugc_video).map(trackOf));
}
export async function playlist({ id }) {
  if (String(id).startsWith("chart:")) {
    const { chart } = await read("/luna/pc/charts/" + numeric(id.slice(6)));
    if (!chart || !Array.isArray(chart.track_ranks)) throw formatError();
    return { id, name: str(chart.title), imageUrl: imageUrl(chart.style?.bg_url), description: str(chart.style?.desc),
      trackCount: num(chart.count_tracks), tracks: tracksIn(chart.track_ranks) };
  }
  const pid = numeric(id), cookie = credentials();
  async function detail(app) {
    let info;
    const result = await paginate(async cursor => {
      const query = { playlist_id: pid, count: "50", cursor };
      const raw = app ? (await request({ host: "app", path: "/luna/playlist/detail", payload: { ...query, count: 50 }, cookie })).body :
        await read("/luna/pc/playlist/detail", query, cookie);
      if (cookie && credentials() !== cookie) throw fail("signIn", "账号已更改，请刷新。");
      const body = raw.data ?? raw;
      info ??= playlistOf(body.playlist);
      if (!info || info.id !== pid || (!Array.isArray(body.media_resources) && (bool(body.has_more) || (!cursor && info.trackCount)))) throw formatError();
      return { items: tracksIn(body.media_resources), more: body.has_more, cursor: body.next_cursor };
    });
    return { ...info, tracks: result.items };
  }
  try { return await detail(false); } catch (e) { if (e.code === "signIn") throw e; return detail(true); }
}

async function loadLikedTracks(cookie, isCurrent) {
  const result = await playlistCache.get(cookie);
  if (credentials() !== cookie) throw fail("signIn", "账号已更改，请刷新。");
  if (!isCurrent()) return likesCache.get(cookie);
  const fixed = result.find(row => row.fixed && row.mine);
  const tracks = fixed ? (await playlist({ id: fixed.id })).tracks : [];
  return { tracks, ids: new Set(tracks.map(row => row.id)) };
}
export async function liked({ offset = 0 }) {
  const { tracks } = await likesCache.get(requireCookie());
  return { tracks: tracks.slice(offset, offset + 100), more: tracks.length > offset + 100 };
}
export async function isLiked({ ids = [] }) {
  const cookie = credentials();
  if (!cookie) return Object.fromEntries(ids.map(id => [id, false]));
  const liked = await likesCache.get(cookie);
  return Object.fromEntries(ids.map(id => [id, liked.ids.has(str(id))]));
}
export async function savedAlbums({ offset = 0 }) {
  const { items } = await collected("album", requireCookie());
  return { albums: items.slice(offset, offset + 100), more: items.length > offset + 100 };
}
export async function album({ id }) {
  const data = await read("/luna/pc/albums/" + numeric(id));
  if (!data.album_info || !Array.isArray(data.tracks)) throw formatError();
  return { album: albumOf(data.album_info), tracks: tracksIn(data.tracks.map(row => ({ ...row, album: row.album ?? data.album_info }))) };
}
export async function artist({ id }) {
  const path = "/luna/pc/artists/" + numeric(id);
  const [info,tracks,albums] = await Promise.all([read(path), read(path + "/tracks", { cursor: "", count: "50" }),
    read(path + "/albums", { cursor: "", count: "50" })]);
  if (!info.artist_info) throw formatError();
  return { artist: artistOf(info.artist_info), tracks: tracksIn([...(info.hot_tracks || []), ...(tracks.tracks || [])]),
    albums: unique((albums.albums || []).map(albumOf)), related: [] };
}
export async function comments({ id, sort = "hot", offset = 0 }) {
  const result = await paginate(async cursor => {
    const data = await read("/luna/pc/comments", { group_id: numeric(id), group_type: "0", sort_type: sort === "new" ? "time" : "hot",
      image_strategy: "2", cursor, count: "20" });
    const { items } = listPage(data, "comments", row => ({ id: str(row.id), text: str(row.content),
      user: { id: str(row.user?.id), name: str(row.user?.nickname), imageUrl: profileAvatar(row.user || {}) },
      time: num(row.time_created) * 1000, likes: num(row.count_digged), liked: bool(row.user_digged) }));
    return { items, cursor: data.cursor, more: data.has_more, total: data.count };
  }, { key: JSON.stringify(["comments",id,sort]), offset, limit: 20 });
  return { comments: result.items, total: result.total, more: result.more };
}
export async function recent() {
  const cookie = credentials();
  if (!cookie) return [];
  const result = await paginate(async cursor => listPage(await read("/luna/pc/me/recently-played-media",
    { cursor, count: "50", media_type: "track", scene: "" }, cookie), "media", trackOf), { maxPages: 2 });
  return result.items;
}
