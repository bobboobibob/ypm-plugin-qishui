import test from "node:test";
import assert from "node:assert/strict";
import { home, station } from "../src/discovery.js";
import { createPlaylist, like } from "../src/mutations.js";
import { installHost } from "./helpers/mock-host.mjs";

test("一个推荐接口失败时仍有可进入的榜单，匿名电台提示登录", async t => {
  installHost(t,[Response.json({blocks:[]}),new Response("",{status:503})]);
  const result = await home();
  assert.ok(result.sections.flatMap(x => x.playlists || []).some(x => x.id === "chart:7061475546400005410"));
  await assert.rejects(station({ id:"scene:default" }),{ code:"signIn" });
});
test("写入只发往官方接口，核验服务端结果", async t => {
  const okSign = () => Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } });
  const { calls } = installHost(t, [
    okSign(), Response.json({ status_info: {}, playlist_id: "77" }),
    okSign(), Response.json({})
  ], { cookie: "test-account" });
  await assert.rejects(createPlaylist({ name: "文".repeat(31) }), /30/);
  assert.equal((await createPlaylist({ name: "测试" })).id, "77");
  await assert.rejects(like({ id: "2", on: true }), /未确认/);
  assert.equal(new URL(calls[1].url).origin, "https://api.qishui.com");
  assert.equal(calls[1].options.headers["x-helios"], "h1");
  assert.equal(host.cache.invalidate.mock.callCount(), 1);
});
