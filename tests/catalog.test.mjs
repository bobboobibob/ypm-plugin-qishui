import assert from "node:assert/strict";
import test from "node:test";
import { clearCatalogCaches, comments, isLiked, liked, playlist, playlists, recent, search } from "../src/catalog.js";
import { installHost } from "./helpers/mock-host.mjs";

test("搜索空响应时使用官方联想中的真实实体", async t => {
  installHost(t, [
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    new Response(""),
    Response.json({ sugs: [{ suggestion: "山", entity: { track: { id: "42" } } }] })
  ]);
  const page = await search({ query: "山" });
  assert.equal(page.tracks[0].name, "山");
  assert.equal(page.more, false);
});
test("排行榜剥离命名空间，保留歌曲和毫秒", async t => {
  const { calls } = installHost(t, [Response.json({ chart: { title:"榜", track_ranks:[{ track:{id:"1",duration:8000} }] } })]);
  assert.equal((await playlist({ id:"chart:123" })).tracks[0].duration,8000);
  assert.match(calls[0].url,/\/charts\/123\?/);
});
test("游标循环报错；匿名最近播放为空", async t => {
  const page = { comments:[{ id:"1", content:"好听" }], cursor:"1",has_more:true };
  installHost(t, [Response.json(page),Response.json(page)]);
  await assert.rejects(comments({ id:"3" }),/格式异常/);
  assert.deepEqual(await recent(),[]);
});

const ownList = id => Response.json({ playlists: [{ id, title: "喜欢", type: 1 }] });
const savedList = () => Response.json({ mixed_collections: [] });
const detail = (id, songs) => Response.json({ playlist: { id, count_tracks: songs.length },
  media_resources: songs.map(song => ({ entity: { track: { id: song, name: song } } })) });

test("并发的歌单、喜欢页与五次红心查询只拉一轮数据", async t => {
  clearCatalogCaches();
  const { calls } = installHost(t, [ownList("7"), savedList(), detail("7", ["1","3","5"])], {cookie:"account-a"});
  const ids = ["1","2","3","4","5"];
  const [lists, page, ...flags] = await Promise.all([playlists(), liked({}), ...ids.map(id => isLiked({ids:[id]}))]);
  assert.deepEqual(page.tracks.map(row => row.id), ["1","3","5"]);
  assert.deepEqual(flags, [{1:true},{2:false},{3:true},{4:false},{5:true}]);
  lists.length = 0;
  assert.equal((await playlists())[0].id, "7");
  assert.deepEqual(calls.map(call => new URL(call.url).pathname),
    ["/luna/pc/me/playlist","/luna/me/collection/mixed","/luna/pc/playlist/detail"]);
});

test("首次读取失败后可重试，切换账号后不复用旧歌单和红心", async t => {
  clearCatalogCaches();
  const settings = {cookie:"account-a"};
  const { calls } = installHost(t, [new Response("",{status:503}), savedList(),
    ownList("7"), savedList(), detail("7",["1"]), ownList("8"), savedList(), detail("8",["2"])], settings);
  await assert.rejects(isLiked({ids:["1"]}));
  assert.deepEqual(await isLiked({ids:["1"]}), {1:true});
  settings.cookie = "account-b";
  assert.deepEqual(await isLiked({ids:["1","2"]}), {1:false,2:true});
  assert.equal((await playlists())[0].id, "8");
  assert.equal(calls.length, 8);
});

test("清缓存后旧请求晚到也不会覆盖新结果", async t => {
  clearCatalogCaches();
  let finish;
  const slow = new Promise(resolve => { finish = resolve; });
  const { calls } = installHost(t, [slow, savedList(), ownList("8"), savedList(), detail("8",["2"])], {cookie:"account-a"});
  const first = liked({});
  clearCatalogCaches();
  assert.deepEqual(await isLiked({ids:["2"]}), {2:true});
  finish(ownList("7"));
  assert.deepEqual((await first).tracks.map(row => row.id), ["2"]);
  assert.deepEqual(await isLiked({ids:["1","2"]}), {1:false,2:true});
  assert.equal((await playlists())[0].id, "8");
  assert.equal(calls.length, 5);
});
