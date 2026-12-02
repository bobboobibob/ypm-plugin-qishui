import assert from "node:assert/strict";
import test from "node:test";
import { testConnection } from "../index.js";
import { request, signedPCRequest, validateBusiness, mutationSucceeded } from "../src/http.js";
import { validSessionID, parseCookieHeader, filterAccountCookies, formatCookieHeader, redactSecrets,
  imageUrl, isAllowedMediaUrl, trackOf, playlistOf, profileAvatar, sortedJsonStringify } from "../src/utils.js";
import { installHost } from "./helpers/mock-host.mjs";

test("规范 JSON 保留数组顺序并排序嵌套字段", () => {
  assert.equal(sortedJsonStringify({ 2: true, 10: false }), '{"10":false,"2":true}');
  assert.equal(sortedJsonStringify({ z: [2, { b: true, a: "/" }], a: null }),
    '{"a":null,"z":[2,{"a":"/","b":true}]}');
});

test("凭据过滤保留值内等号，拒绝超长及换行", () => {
  const cookies = filterAccountCookies(parseCookieHeader("sessionid=ab==; ignored=1; uid_tt=user"));
  assert.equal(formatCookieHeader(cookies), "sessionid=ab==; uid_tt=user");
  assert.equal(validSessionID("甲".repeat(1400)), false);
  assert.equal(validSessionID("x\r\nz"), false);
  assert.equal(formatCookieHeader(parseCookieHeader("sessionid=x\r\nextra=x")), "");
});
test("错误消息遮盖认证头、完整 URL 和单独出现的凭据", () => {
  const msg = redactSecrets("https://example.com/path sessionid=secret\nAuthorization: Bearer bearerSecret\nexplicit", ["explicit"]);
  assert.doesNotMatch(msg, /example|secret|bearerSecret|explicit/);
});
test("媒体地址只接受符合域名边界的 HTTPS", () => {
  assert.ok(isAllowedMediaUrl("https://p3.douyinpic.com/a"));
  for (const url of ["http://p3.douyinpic.com", "https://evildouyinpic.com", "https://a@douyinpic.com", "file:///foo"]) {
    assert.equal(isAllowedMediaUrl(url), false);
  }
});
test("歌单、艺人、专辑和歌曲映射保留原始 ID、毫秒和封面", () => {
  const cover = { uri: "cover-id", template_prefix: "tpl" };
  const track = trackOf({ entity: { track_wrapper: { track: { id: "7000000000000000001", name: "曲目",
    artists: [{ id: "2", simple_display_name: "艺人" }], album: { id: "3", name: "专辑" },
    url_cover: cover, duration: 123456 } } } });
  assert.equal(track.id, "7000000000000000001");
  assert.equal(track.duration, 123456);
  assert.equal(track.artists[0].name, "艺人");
  assert.equal(track.album.id, "3");
  assert.equal(track.album.imageUrl, "https://p3-luna.douyinpic.com/img/cover-id~tpl-resize:960:960.png");
  assert.equal(imageUrl({ urls: ["", "http://example.com/"], uri: "cover" }), "https://example.com/cover");
  assert.equal(profileAvatar({ avatar_thumb: { url: "http://example.com/a" } }), "https://example.com/a");
  assert.equal(playlistOf({ id: "4", type: 1 }).fixed, true);
  assert.equal(playlistOf({ id: "4", owner: { id: "9" } }, { myUserId: "9" }).mine, true);
});
test("测试连接检查发现页结构与签名服务，支持未保存的自定义签名配置", async t => {
  const { calls } = installHost(t, [
    Response.json({ blocks: [{ type: "discover_feed_playlist" }] }),
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    Response.json({ blocks: [{ type: "discover_feed_playlist" }] }),
    Response.json({ ok: true, headers: { "x-helios": "h2", "x-medusa": "m2" } }),
    Response.json({ blocks: [{ type: "discover_feed_playlist" }] }),
    new Response("", { status: 502 })
  ]);
  assert.equal(await testConnection(), "已连接汽水音乐发现服务与签名服务。");
  assert.equal(new URL(calls[0].url).origin, "https://api.qishui.com");
  assert.equal(calls[0].options.headers.Cookie, undefined);
  assert.equal(new URL(calls[1].url).hostname, "103.236.75.83");
  assert.equal(
    await testConnection({ settings: { signerUrl: "http://127.0.0.1:9999/sign", signerToken: "custom-tok" } }),
    "已连接汽水音乐发现服务与签名服务。"
  );
  assert.equal(calls[3].url, "http://127.0.0.1:9999/sign");
  assert.equal(calls[3].options.headers.Authorization, "Bearer custom-tok");
  await assert.rejects(() => testConnection(), /请求签名失败/);
});
test("空响应、HTTP 拒绝、异常结构与网络错误不会误报连通", async t => {
  installHost(t, [new Response(""), new Response("", { status: 403 }),
    Response.json({ status_code: 0 }), new Error("https://example.com/?token=secret")]);
  await assert.rejects(testConnection, { code: "failed" });
  await assert.rejects(testConnection, { code: "signIn" });
  await assert.rejects(testConnection, /发现页格式异常/);
  await assert.rejects(testConnection, err => err.code === "failed" && !err.message.includes("secret"));
});
test("外部地址在调用 fetch 前被拒绝，表单值保留加号", async t => {
  const { calls } = installHost(t, [Response.json({ status_code: 0 })]);
  await assert.rejects(request({ path: "//example.com", cookie: "private" }));
  await request({ path: "/test", form: { q: "a+b" } });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].options.body, "q=a%2Bb");
});
test("业务失败与缺失变更确认独立处理", () => {
  assert.throws(() => validateBusiness({ data: { error_code: "1000016" } }), { code: "signIn" });
  assert.throws(() => validateBusiness({ status_code: 10 }), { code: "failed", statusCode: 10 });
  assert.equal(mutationSucceeded({ status_info: {} }), true);
  assert.equal(mutationSucceeded({}), false);
  assert.equal(mutationSucceeded({ status_code: 1 }), false);
});

test("signedPCRequest 复用持久化设备身份，对瞬时 503 重试一次且绝不重试 401", async t => {
  const { calls, store } = installHost(t, [
    // 1. 签名服务首次 503 -> 自动重试成功
    new Response("busy", { status: 503 }),
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    // 2. 上游接口首次返回空 200 -> 自动重签并重试成功
    new Response("", { status: 200 }),
    Response.json({ ok: true, headers: { "x-helios": "h2", "x-medusa": "m2" } }),
    Response.json({ status_code: 0, track: { id: "1" } }),
    // 3. 第二次请求遇到 401 -> 立即抛出 signIn，绝不重试
    Response.json({ ok: true, headers: { "x-helios": "h3", "x-medusa": "m3" } }),
    new Response("", { status: 401 })
  ]);

  const res = await signedPCRequest({ path: "/luna/pc/track_v2", payload: { track_id: "1" }, cookie: "sessionid=vip", retry: true });
  assert.equal(res.body.track.id, "1");
  const identity = store.get("passportIdentity");
  assert.match(identity.deviceId, /^\d{16}$/);
  assert.match(identity.installId, /^\d{15}$/);

  const firstTarget = new URL(calls[2].url);
  const secondTarget = new URL(calls[4].url);
  assert.equal(firstTarget.searchParams.get("device_id"), identity.deviceId);
  assert.equal(firstTarget.searchParams.get("iid"), identity.installId);
  assert.equal(secondTarget.searchParams.get("device_id"), identity.deviceId);

  const before401 = calls.length;
  await assert.rejects(
    signedPCRequest({ path: "/luna/pc/track_v2", payload: { track_id: "1" }, cookie: "sessionid=vip", retry: true }),
    { code: "signIn" }
  );
  // 1 次签名 + 1 次上游 401，绝无重试
  assert.equal(calls.length - before401, 2);
});
