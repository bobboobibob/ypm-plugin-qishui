// SPDX-License-Identifier: AGPL-3.0-or-later
import { credentials, requireCookie } from "./auth.js";
import { common, numeric, clearCatalogCaches } from "./catalog.js";
import { request, signedPCRequest, mutationSucceeded } from "./http.js";
import { fail, playlistOf, str } from "./utils.js";

async function write(path,payload,paths) {
  const cookie = requireCookie();
  const { body } = await signedPCRequest({ path, payload, cookie });
  if (!mutationSucceeded(body)) throw fail("failed","汽水音乐未确认这次更改，请刷新后查看。");
  clearCatalogCaches();
  try { host.cache?.invalidate?.(paths); } catch { /* The remote write already succeeded. */ }
  return body;
}
export async function like({ id,on }) {
  const media = [{ id:numeric(id),type:"track" }];
  await write("/luna/pc/me/collection/media" + (on ? "" : "/delete"),on ? { media,scene:"" } : { media },["library","library/tracks"]);
}
function collection(kind,{ id,on }) {
  return write("/luna/pc/me/collection/" + kind + (on ? "" : "/delete"),{ [kind + "_ids"]:[numeric(id)] },["library",kind + "/" + id]);
}
export async function saveAlbum(args) { await collection("album",args); }
export async function followArtist(args) { await collection("artist",args); }
export async function savePlaylist(args) { await collection("playlist",args); }
function title(name) {
  if (typeof name !== "string" || !name.trim() || [...name.trim()].length > 30) throw fail("failed","歌单名称须为 1 到 30 个字符。");
  return name.trim();
}
export async function createPlaylist({ name }) {
  const trimmed = title(name);
  const body = await write("/luna/pc/me/playlist",{ name:trimmed,is_private:false },["library/playlists"]);
  const fields = body.data?.playlist ?? body.playlist ?? {};
  const id = str(fields.id ?? body.data?.playlist_id ?? body.data?.id ?? body.playlist_id);
  if (!id || id === "0") throw fail("failed","汽水音乐未返回歌单编号，请刷新歌单列表。");
  return { ...playlistOf({ ...fields,id,title:fields.title || trimmed }),mine:true };
}
export async function renamePlaylist({ id,name }) {
  await write("/luna/pc/me/playlist/update",{ playlist_id:numeric(id),name:title(name) },["library/playlists","playlist/" + id]);
}
export async function deletePlaylist({ id }) {
  await write("/luna/pc/me/playlist/delete",{ playlist_ids:[numeric(id)] },["library/playlists","playlist/" + id]);
}
function changeTracks(action,{ id,trackIds }) {
  if (!Array.isArray(trackIds) || !trackIds.length) throw fail("failed","请先选择歌曲。");
  const media = [...new Set(trackIds.map(numeric))].map(id => ({ id,type:"track" }));
  return write("/luna/pc/me/playlist/media/" + action,{ playlist_id:numeric(id),media },["playlist/" + id]);
}
export async function addToPlaylist(args) { await changeTracks("append",args); }
export async function removeFromPlaylist(args) { await changeTracks("delete",args); }
export async function played({ id }) {
  const cookie = credentials();
  if (cookie && /^\d+$/.test(str(id))) {
    await request({ path:"/luna/pc/me/recently-played-media",query:common,payload:{ media:[{ id:str(id),type:"track" }] },cookie });
  }
}
