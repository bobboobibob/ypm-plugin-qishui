// SPDX-License-Identifier: AGPL-3.0-or-later
import { request, signedPCRequest } from "./http.js";
import { common, numeric } from "./catalog.js";
import { credentials, requireCookie } from "./auth.js";
import { bool, fail, imageUrl, num, playlistOf, str, t, trackOf } from "./utils.js";

const known = [["7036274230471712007","热歌榜"],["7060812597884869927","新歌榜"],
  ["7061475546400005410","欧美榜"],["7415959718721494311","音乐人歌曲榜"]];
const sessions = new Map();
export function clearSessions() { sessions.clear(); }
async function post(path, payload, cookie, signed = false) {
  const { body } = signed
    ? await signedPCRequest({ path, payload, cookie })
    : await request({ path, payload, cookie, query: common });
  if (cookie && credentials() !== cookie) throw fail("signIn", "账号已更改，请刷新。");
  return body;
}
async function mix(channel) {
  const body = await post("/luna/pc/discover/mix", { block_type:"discover_playlist_mix",
    sub_channel_id:channel, exposure_radio_list:[] });
  if (!Array.isArray(body.inner_block)) throw fail("failed", "汽水音乐返回的数据格式异常。");
  return body.inner_block.flatMap(block => block.resources || []);
}
function charts(blocks) {
  const out = new Map();
  for (const block of blocks) {
    if (block.type !== "discover_top_song_list") continue;
    for (const row of block.inner_block || []) {
      if (!row.inner_block_id || !row.title) continue;
      const tracks = (row.resources || []).slice(0,3).map(x => trackOf(x.entity?.ranked_track?.track)).filter(Boolean);
      out.set(row.inner_block_id, { id:"chart:" + row.inner_block_id, name:row.title,
        tracks, imageUrl:tracks[0]?.album?.imageUrl || "" });
    }
  }
  for (const [id,title] of known) if (!out.has(id)) out.set(id, { id:"chart:" + id, name:t(title) });
  return [...out.values()];
}
async function sceneModes() {
  const modes = [{ title:t("默认推荐"),station:"scene:default" },{ title:t("熟悉模式"),station:"scene:familiar" },
    { title:t("新鲜模式"),station:"scene:fresh" }];
  const cookie = credentials();
  if (!cookie) return modes;
  const body = await post("/luna/pc/feed/mode", {}, cookie, true);
  for (const group of body.feed_mode_block || []) {
    for (const item of group.feed_mode || []) {
      const id = str(item.entity?.feed_scene_mode?.scene_mode_id);
      if (/^\d+$/.test(id) && item.text) modes.push({ title:item.text,station:"sceneId:" + id });
    }
  }
  return modes;
}
function radios(rows) {
  return rows.flatMap(row => {
    if (row.type !== "radio" || !row.style?.title) return [];
    const params = new URLSearchParams(str(row.style.link).split("?")[1] || "");
    const id = str(row.resource_id || params.get("queue_id"));
    if (!/^\d+$/.test(id)) return [];
    return [{ title:row.style.title, imageUrl:imageUrl(row.style.cover_url_list), station:"radio:" + id + ":" +
      (num(params.get("flow_type")) || 2) + ":" + encodeURIComponent(params.get("trigger_info") || "") }];
  });
}
const discover = () => post("/luna/pc/discover",{});
async function sections() {
  const [feed,radio,modes] = await Promise.allSettled([discover(),mix(-2),sceneModes()]);
  const blocks = feed.value?.blocks || [];
  const playlists = blocks.filter(x => x.type === "discover_feed_playlist").flatMap(b =>
    (b.inner_block || []).flatMap(row => (row.resources || []).map(x => playlistOf(x.entity?.playlist)).filter(Boolean)));
  const sections = [];
  if (modes.value?.length) sections.push({ title:t("场景电台"),style:"modes",modes:modes.value.slice(0,9) });
  if (playlists.length) sections.push({ title:t("推荐歌单"),style:"shelf",playlists,morePage:"playlists" });
  const stations = radios(radio.value || []);
  if (stations.length) sections.push({ title:t("精选电台"),style:"modes",modes:stations });
  sections.push({ title:t("排行榜"),style:"charts",playlists:charts(blocks),morePage:"charts" });
  return sections;
}
export async function home() { return { title:t("汽水音乐"), sections:await sections() }; }
export async function browse({ page = "" }) {
  const tabs = [["","精选"],["charts","排行榜"],["playlists","歌单"]].map(([id,title]) => ({ page:id,title:t(title),selected:page === id }));
  if (page === "charts") {
    const data = await discover().catch(() => ({ blocks:[] }));
    return { title:t("排行榜"),tabs,sections:[{ style:"charts",playlists:charts(data.blocks || []) }] };
  }
  if (page === "playlists") {
    const rows = await mix(0);
    return { title:t("歌单"),tabs,sections:[{ style:"grid",playlists:rows.map(x => playlistOf(x.entity?.playlist)).filter(Boolean) }] };
  }
  return { title:t("发现"),tabs,sections:await sections() };
}
export async function station({ id, seed = "" }) {
  const cookie = requireCookie();
  const key = host.crypto.md5(cookie) + "/" + id;
  const state = (seed && sessions.get(key)) || { start:Math.floor(Date.now()/1000),count:0,cursor:"",seen:new Set() };
  const radio = /^radio:(\d+):(\d+):(.*)$/.exec(id);
  if (!radio && !/^scene:(default|fresh|familiar)$|^sceneId:\d+$/.test(id)) throw fail("unavailable", "电台编号无效。");
  for (let i=0; i<3; i++) {
    const payload = { played_media:[] };
    if (radio) Object.assign(payload, { radio_id:radio[1],cursor:state.cursor,flow_type:Number(radio[2]),trigger_info:decodeURIComponent(radio[3]) });
    else {
      Object.assign(payload, { did_first_use_time:state.start,is_first_request:!state.count,is_did_first_request:!state.count,
        feed_counts:{ mix_session_count:state.count + 1 } });
      if (id.startsWith("sceneId:")) payload.feed_preference = { scene_mode_id:Number(numeric(id.slice(8))) };
      else if (id !== "scene:default") payload.feed_preference = { preference_mode:id.slice(6) };
    }
    const body = await post(radio ? "/luna/pc/feed/radio/tracks" : "/luna/pc/feed/song-tab", payload, cookie, true);
    if (!Array.isArray(body.items)) throw fail("failed","电台暂时无法提供歌曲。");
    state.count++;
    const next = str(body.next_cursor ?? body.cursor);
    const more = (body.has_more == null || bool(body.has_more)) && (!radio || Boolean(next && next !== state.cursor));
    state.cursor = next;
    const tracks = body.items.map(trackOf).filter(x => x && x.id !== seed && !state.seen.has(x.id) && state.seen.add(x.id));
    while (state.seen.size > 500) state.seen.delete(state.seen.values().next().value);
    sessions.delete(key);
    sessions.set(key,state);
    if (sessions.size > 16) sessions.delete(sessions.keys().next().value);
    if (tracks.length || !more) return { tracks,more };
  }
  return { tracks:[],more:false };
}
