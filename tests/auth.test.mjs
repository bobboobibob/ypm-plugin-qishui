import test from "node:test";
import assert from "node:assert/strict";
import * as auth from "../src/auth.js";
import { installHost } from "./helpers/mock-host.mjs";

test("手填凭证只发往官方域名，退出后忽略原凭证", async t => {
  const settings = { cookie: "sessionid=demo123; unknown=x" };
  const { calls } = installHost(t, [Response.json({ my_info: { id: "7", nickname: "A" } })], settings);
  assert.equal((await auth.signIn()).name, "A");
  assert.equal(calls[0].options.headers.Cookie, "sessionid=demo123");
  assert.equal(new URL(calls[0].url).origin, "https://api.qishui.com");
  auth.signOut();
  assert.equal(await auth.account(), null);
  settings.cookie = "other123";
  assert.equal(auth.credentials(), "sessionid=other123");
});

test("扫码需确认且校验账号后才保存会话", async t => {
  const { store, calls } = installHost(t, [
    Response.json({ data: { token: "poll", qrcode_index_url: "https://bff-pc.qishui.com/a?token=a+b" } },
      { headers: { "Set-Cookie": "passport_csrf_token_default=first; Secure" } }),
    Response.json({ data: { status: "scanned" } },
      { headers: { "Set-Cookie": "passport_csrf_token=rotated; Secure" } }),
    Response.json({ data: { status: "success" } }, { headers: { "Set-Cookie": "sessionid=demo123; Secure" } }),
    Response.json({ my_info: { id: "7", nickname: "A" } })
  ]);
  assert.equal((await auth.signIn(async () => {})).id, "7");
  const csrf = "X-Tt-Passport-Csrf-Token";
  assert.deepEqual(calls.map(call => call.options.headers[csrf]), [undefined, "first", "rotated", undefined]);
  assert.match(host.signInPrompt.mock.calls[0].arguments[0].qr, /token=a%2Bb/);
  assert.match(store.get("session").cookie, /(?:^|; )sessionid=demo123(?:;|$)/);
  auth.signOut();
  assert.equal(store.has("session"), false);
});

test("服务端要求二次验证时停止轮询", async t => {
  const { calls, store } = installHost(t, [
    Response.json({ data: { token: "poll", qrcode_index_url: "https://bff-pc.qishui.com/a?token=test" } }),
    Response.json({ data: { error_code: 2046 } })
  ]);
  await assert.rejects(auth.signIn(async () => {}), { code: "signIn" });
  assert.equal(calls.length, 2);
  assert.equal(store.size, 0);
});

test("普通轮询错误显示业务码，避免把错误误报为身份验证", async t => {
  installHost(t, [
    Response.json({ data: { token:"poll", qrcode_index_url:"https://bff-pc.qishui.com/a?token=test" } }),
    Response.json({ data: { error_code:1049, description:"private-data" } })
  ]);
  await assert.rejects(auth.signIn(async () => {}), error =>
    error.message.includes("1049") && !/验证身份|官方 App|private-data/.test(error.message));
});

test("只有明确同意的官方验证页能打开，完成后继续同一次扫码", async t => {
  const challenge = Response.json({ data:{ error_code:2046, verify_url:"https://api.qishui.com/verify" } });
  installHost(t, [
    Response.json({ data:{token:"poll",qrcode_index_url:"https://bff-pc.qishui.com/a?token=test"} }),
    challenge, challenge.clone(),
    Response.json({ data:{status:"confirmed",session_cookie:"sessionid=demo123"} }),
    Response.json({ my_info:{id:"7",nickname:"A"} })
  ]);
  host.ui={ dialog:t.mock.fn(async()=>true) }; host.openURL=t.mock.fn();
  assert.equal((await auth.signIn(async()=>{})).id,"7");
  assert.equal(host.ui.dialog.mock.callCount(),1);
  assert.deepEqual(host.openURL.mock.calls[0].arguments,["https://api.qishui.com/verify"]);
});

test("验证链接指向其他主机时只显示可诊断提示", async t => {
  installHost(t,[
    Response.json({ data:{token:"poll",qrcode_index_url:"https://bff-pc.qishui.com/a?token=test"} }),
    Response.json({ data:{error_code:2046,verify_url:"https://other.invalid/?secret=x"} })
  ]);
  await assert.rejects(auth.signIn(async()=>{}),err=>err.code==="signIn" && /2046/.test(err.message) && !/secret|other.invalid/.test(err.message));
});

test("桌面服务返回 2156 时不写入会话、不声称手机要验证", async t => {
  const {store}=installHost(t,[
    Response.json({data:{token:"poll",qrcode_index_url:"https://bff-pc.qishui.com/a?token=test"}}),
    Response.json({data:{error_code:2156}})
  ]);
  await assert.rejects(auth.signIn(async()=>{}), err=>/桌面端.*2156/.test(err.message) && !/手机|身份验证/.test(err.message));
  assert.equal(store.has("session"),false);
});

test("macOS ARM64 使用原生 WebKit 登录组件完成扫码并持久化设备身份", async t => {
  const { store } = installHost(t, [Response.json({ my_info: { id: "99", nickname: "Boo", is_vip: true } })]);
  host.platform = "darwin";
  host.arch = "arm64";
  const written = [];
  const lines = [
    JSON.stringify({ type: "status", message: "init" }),
    JSON.stringify({ type: "ready", signatureLength: 44, msTokenLength: 120, sessionTokenMatches: true }),
    JSON.stringify({ type: "qr", qr: "https://bff-pc.qishui.com/light/invoke/scan_login?token=abc" }),
    JSON.stringify({ type: "scanned" }),
    JSON.stringify({ type: "verifying" }),
    JSON.stringify({ type: "complete", cookie: "sessionid=live_sess_42; sid_tt=live_sid" }),
  ];
  const kill = t.mock.fn();
  const closeStdin = t.mock.fn();
  host.spawn = t.mock.fn(() => ({
    write: text => written.push(JSON.parse(text)),
    readLine: async () => (lines.length ? lines.shift() : null),
    kill,
    closeStdin,
  }));
  const profile = await auth.signIn();
  assert.equal(profile.id, "99");
  assert.equal(profile.name, "Boo");
  assert.deepEqual(profile.badges, ["汽水 VIP"]);
  assert.equal(host.spawn.mock.calls[0].arguments[0], "bin/darwin-arm64/qishui-login");
  assert.match(written[0].deviceId, /^\d{16}$/);
  assert.match(written[0].installId, /^\d{15}$/);
  assert.match(written[0].portraitId, /\.login$/);
  assert.deepEqual(store.get("passportIdentity"), {
    deviceId: written[0].deviceId,
    installId: written[0].installId,
    portraitId: written[0].portraitId,
  });
  assert.equal(store.get("session").cookie, "sessionid=live_sess_42; sid_tt=live_sid");
  assert.equal(kill.mock.callCount(), 1);
  assert.equal(host.signInPrompt.mock.calls.some(c => c.arguments[0].qr?.includes("scan_login")), true);
  assert.equal(host.signInPrompt.mock.calls.some(c => c.arguments[0].text?.includes("安全验证")), true);
});

test("未开启允许运行本机程序时给出明确设置引导", async t => {
  installHost(t, []);
  host.platform = "darwin";
  host.arch = "arm64";
  host.spawn = () => { throw new Error("spawn: starting programs is not allowed: allow it for this plugin in Settings"); };
  await assert.rejects(auth.signIn(), err => err.code === "setup" && /允许运行本机程序/.test(err.message));
});

test("登录组件意外退出或报错时不保存会话", async t => {
  const { store } = installHost(t, []);
  host.platform = "darwin";
  host.arch = "arm64";
  host.spawn = () => ({
    write: () => {},
    readLine: async () => JSON.stringify({ type: "error", code: "1049" }),
    kill: () => {},
    closeStdin: () => {},
  });
  await assert.rejects(auth.signIn(), err => /1049/.test(err.message));
  assert.equal(store.has("session"), false);
});
