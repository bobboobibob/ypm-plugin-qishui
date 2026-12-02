import assert from "node:assert/strict";
import test from "node:test";
import { aes128CtrXorInPlace, expandKey128 } from "../src/crypto-aes.js";
import { chooseStream, clearAudioCache, lyrics, MAX_JS_DECRYPT_BYTES, parseLyrics, stream } from "../src/playback.js";
import { installHost } from "./helpers/mock-host.mjs";

const url = "https://audio.douyinvod.com/demo";
function song(fields = {}, model = {}) {
  return { track: { duration: 180000, ...fields }, track_player: { video_model: JSON.stringify({
    video_duration: 180, video_list: [{ main_url: url, video_meta: { bitrate: 192, vtype: "aac" } }], ...model
  }) } };
}

function encodePlayAuth(keyHex) {
  const plain = new TextEncoder().encode("2" + keyHex + "xx");
  const prefix = [0xfa, 0x55];
  const encoded = new Uint8Array(plain.length);
  for (let i = 0; i < plain.length; i++) {
    let x = i, pop = 0;
    while (x) { x &= x - 1; pop++; }
    let v = plain[i] + pop + 21;
    if (v >= 255) v -= 255;
    encoded[i] = (v ^ (i < 2 ? prefix[i] : encoded[i - 2])) & 0xff;
  }
  const b0 = (3 + 48) ^ encoded[0] ^ encoded[1];
  const raw = new Uint8Array(1 + encoded.length + 3);
  raw[0] = b0;
  raw.set(encoded, 1);
  return btoa(String.fromCharCode(...raw));
}

function makeTinyEncryptedMp4(keyHex) {
  const key = Uint8Array.from({ length: 16 }, (_, i) => parseInt(keyHex.slice(i * 2, i * 2 + 2), 16));
  const plain = new Uint8Array(32).fill(0x5a);
  const enc = plain.slice();
  const iv = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const iv16 = new Uint8Array(16);
  iv16.set(iv);
  aes128CtrXorInPlace(enc, 0, enc.length, expandKey128(key), iv16);
  const box = (type, payload) => {
    const out = new Uint8Array(8 + payload.length);
    new DataView(out.buffer).setUint32(0, out.length, false);
    for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
    out.set(payload, 8);
    return out;
  };
  const cat = (...a) => {
    const out = new Uint8Array(a.reduce((s, x) => s + x.length, 0));
    let o = 0;
    for (const x of a) { out.set(x, o); o += x.length; }
    return out;
  };
  const tenc = new Uint8Array(8); tenc[7] = 8;
  const sinf = box("sinf", cat(box("frma", new TextEncoder().encode("mp4a")), box("schi", box("tenc", tenc))));
  const stsd = box("stsd", cat(new Uint8Array(8), box("enca", cat(new Uint8Array(28), sinf))));
  const stszP = new Uint8Array(16);
  const v1 = new DataView(stszP.buffer); v1.setUint32(8, 1, false); v1.setUint32(12, 32, false);
  const sencP = cat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), iv);
  const moov = box("moov", box("trak", box("mdia", box("minf", box("stbl", cat(stsd, box("stsz", stszP), box("senc", sencP)))))));
  return cat(box("ftyp", new TextEncoder().encode("M4A ")), moov, box("mdat", enc));
}

test("只选择服务端提供的完整 HTTPS 直连音频", () => {
  assert.equal(chooseStream(song(), "high").bitRate, 192000);
  assert.throws(() => chooseStream(song({ playable_range: { duration: 30000 } }), "high"), /试听/);
  assert.throws(() => chooseStream(song({}, { video_duration: 30 }), "high"), /试听/);
  assert.throws(() => chooseStream(song({}, { video_list: [{ main_url: url, play_auth: "protected" }] }), "high"), /完整音频/);
});

test("已登录会员优先走签名接口跳过无效 Web/SEO 请求，自动降级超 24MB 流并复用歌词元数据", async t => {
  const keyHex = "0123456789abcdef0123456789abcdef";
  const playAuth = encodePlayAuth(keyHex);
  const encryptedBytes = makeTinyEncryptedMp4(keyHex);
  const { files, calls } = installHost(t, [
    // 1. signedPCRequest -> signer
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    // 2. signed POST /luna/pc/track_v2 -> lossless >24MB + highest encrypted <=24MB + lyric
    Response.json({
      track: { duration: 180000 },
      lyric: { content: "[1000,900]<0,350,0>春<350,500,0>天" },
      track_player: {
        video_model: JSON.stringify({
          video_duration: 180,
          video_list: [
            { main_url: "https://audio.douyinvod.com/huge.flac", quality: "lossless", codec_type: "flac", size: MAX_JS_DECRYPT_BYTES + 1024, play_auth: playAuth },
            { main_url: "https://audio.douyinvod.com/hi.m4a", quality: "highest", codec_type: "aac", bitrate: 320000, size: encryptedBytes.byteLength, play_auth: playAuth }
          ]
        })
      }
    }),
    // 3. CDN download
    new Response(encryptedBytes, { status: 200, headers: { "content-length": String(encryptedBytes.byteLength) } })
  ], { cookie: "sessionid=vip123" });

  const result = await stream({ id: "7079108541549643812", quality: "lossless" });
  assert.match(result.url, /^file:\/\/\/mock-data\/files\/audio\/[0-9a-f]{32}\.m4a$/);
  assert.equal(result.type, "m4a");
  assert.equal(result.bitRate, 320000);
  // 已登录不再串行请求 pc_web / seo_track
  assert.equal(calls.length, 3);
  const storedBytes = [...files.values()][0];
  assert.deepEqual(storedBytes.subarray(storedBytes.length - 32), new Uint8Array(32).fill(0x5a));

  // 歌词复用刚拉回的 signed track_v2 元数据，0 次额外网络请求
  const lrc = await lyrics({ id: "7079108541549643812" });
  assert.match(lrc.lrc, /春天/);
  assert.equal(calls.length, 3);
});

test("主请求失败时只回退公开 SEO 接口", async t => {
  const { calls } = installHost(t, [
    // 1. signer 连续 503（含 1 次自动重试）
    new Response("down", { status: 503 }),
    new Response("down", { status: 503 }),
    // 2. SEO 接口返回完整直连流
    Response.json(song())
  ], { cookie: "sessionid=vip123" });

  const result = await stream({ id: "7079108541549643899", quality: "high" });
  assert.equal(result.url, url);
  assert.equal(calls.length, 3);
  assert.equal(new URL(calls[2].url).pathname, "/luna/h5/seo_track");
});

test("已登录状态下歌词与播放并发调用共享同一次签名 track_v2 请求", async t => {
  const keyHex = "0123456789abcdef0123456789abcdef";
  const playAuth = encodePlayAuth(keyHex);
  const encryptedBytes = makeTinyEncryptedMp4(keyHex);
  const { calls } = installHost(t, [
    // 顺序 1：先 lyrics 再 stream（真实宿主切歌顺序）
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    Response.json({
      track: { duration: 180000 },
      lyric: { content: "[1000,900]<0,350,0>微<350,500,0>风" },
      track_player: {
        video_model: JSON.stringify({
          video_duration: 180,
          video_list: [{
            main_url: "https://audio.douyinvod.com/shared-1.m4a",
            quality: "highest", codec_type: "aac", bitrate: 320000,
            size: encryptedBytes.byteLength, play_auth: playAuth
          }]
        })
      }
    }),
    new Response(encryptedBytes, { status: 200, headers: { "content-length": String(encryptedBytes.byteLength) } })
  ], { cookie: "sessionid=vip123" });

  const [words, audio] = await Promise.all([
    lyrics({ id: "9001" }),
    stream({ id: "9001", quality: "high" })
  ]);
  assert.match(words.lrc, /微风/);
  assert.match(audio.url, /^file:\/\/\/mock-data\/files\/audio\/[0-9a-f]{32}\.m4a$/);
  // 仅 1 次 signer + 1 次 signed track_v2 + 1 次 CDN，0 次 seo_track
  assert.equal(calls.length, 3);
  assert.equal(calls.some(c => c.url.includes("seo_track")), false);
});

test("歌词独立请求失败时保留服务业务码", async t => {
  const { calls } = installHost(t, [Response.json({status_code:1000091})]);
  await assert.rejects(lyrics({id:"4041"}), {code:"failed",statusCode:1000091});
  assert.equal(calls.length, 1);
});

test("匿名歌词和播放在两种调用顺序下均只读取一次公开元数据", async t => {
  const body = { ...song(), lyric: { content: "[00:01.00]山" } };
  const { calls } = installHost(t, [Response.json(body), Response.json(body)]);
  for (const first of ["lyrics", "stream"]) {
    const args = { id: first === "lyrics" ? "8101" : "8102" };
    const [words, audio] = first === "lyrics"
      ? await Promise.all([lyrics(args), stream(args)])
      : (await Promise.all([stream(args), lyrics(args)])).reverse();
    assert.equal(words.lrc, body.lyric.content);
    assert.equal(audio.url, url);
  }
  assert.deepEqual(calls.map(call => new URL(call.url).searchParams.get("track_id")), ["8101", "8102"]);
});

test("清缓存后晚到的失败不会移除新一轮公开读取", async t => {
  let finishOld, finishNew;
  const oldResponse = new Promise(resolve => { finishOld = resolve; });
  const newResponse = new Promise(resolve => { finishNew = resolve; });
  const { calls } = installHost(t, [oldResponse, newResponse]);
  const args = { id: "8103" };
  const oldRead = lyrics(args);
  clearAudioCache();
  const newRead = lyrics(args);
  finishOld(new Response("", { status: 503 }));
  await assert.rejects(oldRead, { code: "failed" });
  const parallel = lyrics(args);
  finishNew(Response.json({ lyric: { content: "新" } }));
  assert.deepEqual((await Promise.all([newRead, parallel])).map(row => row.lrc), ["新", "新"]);
  assert.equal(calls.length, 2);
});

test("公开回退失败仍保留主请求的提示（含试听提示不被 1000091 覆盖）", async t => {
  installHost(t, [
    new Response("", { status: 400 }),
    Response.json({ status_code: 1000091 }),
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    Response.json(song({ playable_range: { duration: 30000 } })),
    Response.json({ status_code: 1000091 })
  ], { cookie: "account-a" });
  await assert.rejects(stream({ id: "4022" }), error => error.message.includes("签名"));
  await assert.rejects(stream({ id: "4023" }), error => error.message.includes("试听"));
});

test("其他账号不会复用上一个账号的歌词", async t => {
  const settings = { cookie: "account-a" };
  const { calls } = installHost(t, [
    // account-a: signer 拒绝 -> 回退 seo_track
    new Response("", { status: 400 }),
    Response.json({ ...song(), lyric: { content: "first" } }),
    // account-b: 重新走签名接口拿到新歌词
    Response.json({ ok: true, headers: { "x-helios": "h2", "x-medusa": "m2" } }),
    Response.json({ lyric: { content: "second" } })
  ], settings);
  await stream({ id: "4042" });
  assert.equal((await lyrics({ id: "4042" })).lrc, "first");
  settings.cookie = "account-b";
  assert.equal((await lyrics({ id: "4042" })).lrc, "second");
  assert.equal(calls.length, 4);
});

test("解密音频前置缓存命中跳过全部网络请求，超过 20 首按 LRU 淘汰并支持登出清空", async t => {
  const keyHex = "0123456789abcdef0123456789abcdef";
  const playAuth = encodePlayAuth(keyHex);
  const encryptedBytes = makeTinyEncryptedMp4(keyHex);
  const responses = [];
  for (let i = 0; i < 21; i++) {
    const id = String(1000 + i);
    responses.push(
      Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
      Response.json({
        track: { duration: 180000 },
        track_player: {
          video_model: JSON.stringify({
            video_duration: 180,
            video_list: [{
              main_url: "https://audio.douyinvod.com/track-" + id + ".m4a",
              quality: "highest", codec_type: "aac", bitrate: 320000,
              size: encryptedBytes.byteLength, play_auth: playAuth
            }]
          })
        }
      }),
      new Response(encryptedBytes, { status: 200, headers: { "content-length": String(encryptedBytes.byteLength) } })
    );
  }
  const { files, store, calls } = installHost(t, responses, { cookie: "sessionid=vip123" });
  const first = await stream({ id: "1000", quality: "high" });
  const callsAfterFirst = calls.length;
  // 复播同一首：前置缓存命中，0 次网络请求（签名和 track_v2 都跳过）
  const hit = await stream({ id: "1000", quality: "high" });
  assert.equal(hit.url, first.url);
  assert.equal(calls.length, callsAfterFirst);

  // 继续播放 20 首新曲，触发 LRU 淘汰
  for (let i = 1; i <= 20; i++) {
    await stream({ id: String(1000 + i), quality: "high" });
  }
  assert.equal(files.size, 20);
  assert.equal(store.get("audioCacheIndex").length, 20);
  // 最先播出的 1000（在索引第 0 位）已被淘汰
  assert.equal(files.has(first.url.replace("file:///mock-data/files/", "")), false);

  clearAudioCache();
  assert.equal(files.size, 0);
  assert.equal(store.has("audioCacheIndex"), false);
});

function createMockProxyProc({ port = 51234, auth = "a".repeat(64), onRegister }) {
  const queue = [JSON.stringify({ type: "ready", port, auth })];
  let waiter = null;
  let closed = false;
  const written = [];
  let killed = false;
  function push(line) {
    if (waiter) {
      const resolve = waiter;
      waiter = null;
      resolve(line);
    } else {
      queue.push(line);
    }
  }
  return {
    written,
    get killed() { return killed; },
    close() {
      if (closed) return;
      closed = true;
      push(null);
    },
    write(text) {
      const msg = JSON.parse(text.trim());
      written.push(msg);
      if (msg.type === "register") {
        const reply = onRegister(msg, { port, auth });
        if (reply instanceof Promise) reply.then(r => { if (!closed && r) push(JSON.stringify(r)); });
        else if (reply) push(JSON.stringify(reply));
      } else if (msg.type === "clear") {
        push(JSON.stringify({ type: "cleared", id: msg.id, ok: true }));
      }
    },
    async readLine() {
      if (queue.length) return queue.shift();
      if (closed) return null;
      return new Promise(resolve => { waiter = resolve; });
    },
    closeStdin() { this.close(); },
    kill() { killed = true; this.close(); }
  };
}

test("macOS ARM64 优先复用单个 --proxy 流式代理并发注册超 24MB 无损流并在清缓存时关闭", async t => {
  const keyHex = "0123456789abcdef0123456789abcdef";
  const playAuth = encodePlayAuth(keyHex);
  const losslessSize = MAX_JS_DECRYPT_BYTES + 8 * 1024 * 1024;
  const { calls } = installHost(t, [
    // Promise.all 同时发出两次 signer，随后发出两次 signed track_v2
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    Response.json({ ok: true, headers: { "x-helios": "h2", "x-medusa": "m2" } }),
    Response.json({
      track: { duration: 240000 },
      track_player: {
        video_model: JSON.stringify({
          video_duration: 240,
          video_list: [
            { main_url: "https://audio.douyinvod.com/huge-1.flac", quality: "lossless", codec_type: "flac", bitrate: 960000, size: losslessSize, play_auth: playAuth }
          ]
        })
      }
    }),
    Response.json({
      track: { duration: 240000 },
      track_player: {
        video_model: JSON.stringify({
          video_duration: 240,
          video_list: [
            { main_url: "https://audio.douyinvod.com/huge-2.flac", quality: "lossless", codec_type: "flac", bitrate: 960000, size: losslessSize, play_auth: playAuth }
          ]
        })
      }
    })
  ], { cookie: "sessionid=vip123" });

  const spawned = [];
  let proxyInstance = null;
  globalThis.host.platform = "darwin";
  globalThis.host.arch = "arm64";
  globalThis.host.spawn = (cmd, args) => {
    spawned.push({ cmd, args });
    proxyInstance = createMockProxyProc({
      onRegister(msg, { port, auth }) {
        const tag = msg.urls[0].includes("huge-1") ? "t1" : "t2";
        return { type: "registered", id: msg.id, ok: true, url: `http://127.0.0.1:${port}/s/${auth}/${tag}.m4a`, size: losslessSize, format: "fLaC" };
      }
    });
    return proxyInstance;
  };

  const [r1, r2] = await Promise.all([
    stream({ id: "7079108541549643901", quality: "lossless" }),
    stream({ id: "7079108541549643902", quality: "lossless" })
  ]);
  assert.equal(spawned.length, 1);
  assert.equal(spawned[0].cmd, "bin/darwin-arm64/qishui-login");
  assert.deepEqual(spawned[0].args, ["--proxy"]);
  assert.match(r1.url, /^http:\/\/127\.0\.0\.1:51234\/s\/[0-9a-f]{64}\/t1\.m4a$/);
  assert.match(r2.url, /^http:\/\/127\.0\.0\.1:51234\/s\/[0-9a-f]{64}\/t2\.m4a$/);
  assert.equal(r1.type, "flac");
  assert.equal(r1.size, losslessSize);
  assert.equal(calls.length, 4);

  clearAudioCache();
  assert.equal(proxyInstance.killed, true);
  assert.ok(proxyInstance.written.some(w => w.type === "clear"));
});

test("--proxy 空闲退出后下一次播歌自动重建代理", async t => {
  const keyHex = "0123456789abcdef0123456789abcdef";
  const playAuth = encodePlayAuth(keyHex);
  installHost(t, [
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    Response.json({
      track: { duration: 180000 },
      track_player: { video_model: JSON.stringify({ video_duration: 180, video_list: [{ main_url: "https://audio.douyinvod.com/a.m4a", quality: "highest", codec_type: "aac", bitrate: 320000, size: 5_000_000, play_auth: playAuth }] }) }
    }),
    Response.json({ ok: true, headers: { "x-helios": "h2", "x-medusa": "m2" } }),
    Response.json({
      track: { duration: 180000 },
      track_player: { video_model: JSON.stringify({ video_duration: 180, video_list: [{ main_url: "https://audio.douyinvod.com/b.m4a", quality: "highest", codec_type: "aac", bitrate: 320000, size: 5_000_000, play_auth: playAuth }] }) }
    })
  ], { cookie: "sessionid=vip123" });

  let spawnCount = 0;
  let currentProc = null;
  globalThis.host.platform = "darwin";
  globalThis.host.arch = "arm64";
  globalThis.host.spawn = () => {
    spawnCount++;
    const port = 52000 + spawnCount;
    currentProc = createMockProxyProc({
      port,
      onRegister(msg, { auth }) {
        return { type: "registered", id: msg.id, ok: true, url: `http://127.0.0.1:${port}/s/${auth}/ok.m4a`, size: 5_000_000, format: "mp4a" };
      }
    });
    return currentProc;
  };

  const first = await stream({ id: "7079108541549643910", quality: "high" });
  assert.ok(first.url.includes(":52001/"));
  // 模拟空闲退出
  currentProc.close();
  await new Promise(r => setTimeout(r, 10));

  const second = await stream({ id: "7079108541549643911", quality: "high" });
  assert.equal(spawnCount, 2);
  assert.ok(second.url.includes(":52002/"));
  clearAudioCache();
});

test("--proxy 返回 non_faststart 时平滑降级到 --decrypt 硬件解密播放超 24MB 无损流", async t => {
  const keyHex = "0123456789abcdef0123456789abcdef";
  const playAuth = encodePlayAuth(keyHex);
  const losslessSize = MAX_JS_DECRYPT_BYTES + 8 * 1024 * 1024;
  const { files, calls } = installHost(t, [
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    Response.json({
      track: { duration: 240000 },
      track_player: {
        video_model: JSON.stringify({
          video_duration: 240,
          video_list: [
            { main_url: "https://audio.douyinvod.com/nonfast.flac", quality: "lossless", codec_type: "flac", bitrate: 960000, size: losslessSize, play_auth: playAuth }
          ]
        })
      }
    })
  ], { cookie: "sessionid=vip123" });

  const spawned = [];
  globalThis.host.platform = "darwin";
  globalThis.host.arch = "arm64";
  globalThis.host.spawn = (cmd, args) => {
    spawned.push({ cmd, args });
    if (args[0] === "--proxy") {
      return createMockProxyProc({
        onRegister(msg) {
          return { type: "registered", id: msg.id, ok: false, code: "non_faststart", message: "音频封装不支持流式首部解析。" };
        }
      });
    }
    return {
      write(text) {
        const payload = JSON.parse(text.trim());
        const fileName = payload.outputPath.replace(/^\/mock-data\/files\//, "");
        files.set(fileName, new Uint8Array([0x66, 0x74, 0x79, 0x70]));
      },
      async readLine() {
        return JSON.stringify({ ok: true, size: losslessSize, format: "fLaC", parallel: true, downloadMs: 280, decryptMs: 0.7 });
      },
      kill() {}
    };
  };

  const result = await stream({ id: "7079108541549643920", quality: "lossless" });
  assert.deepEqual(spawned.map(s => s.args[0]), ["--proxy", "--decrypt"]);
  assert.match(result.url, /^file:\/\/\/mock-data\/files\/audio\/[0-9a-f]{32}\.m4a$/);
  assert.equal(result.type, "flac");
  assert.equal(result.size, losslessSize);
  assert.equal(calls.length, 2);
  clearAudioCache();
});

test("本机程序权限未开启时自动回退纯 JS 解密并降级超 24MB 流", async t => {
  const keyHex = "0123456789abcdef0123456789abcdef";
  const playAuth = encodePlayAuth(keyHex);
  const encryptedBytes = makeTinyEncryptedMp4(keyHex);
  const { calls } = installHost(t, [
    Response.json({ ok: true, headers: { "x-helios": "h1", "x-medusa": "m1" } }),
    Response.json({
      track: { duration: 180000 },
      track_player: {
        video_model: JSON.stringify({
          video_duration: 180,
          video_list: [
            { main_url: "https://audio.douyinvod.com/huge.flac", quality: "lossless", codec_type: "flac", size: MAX_JS_DECRYPT_BYTES + 2048, play_auth: playAuth },
            { main_url: "https://audio.douyinvod.com/hi.m4a", quality: "highest", codec_type: "aac", bitrate: 320000, size: encryptedBytes.byteLength, play_auth: playAuth }
          ]
        })
      }
    }),
    new Response(encryptedBytes, { status: 200, headers: { "content-length": String(encryptedBytes.byteLength) } })
  ], { cookie: "sessionid=vip123" });

  let spawnAttempts = 0;
  globalThis.host.platform = "darwin";
  globalThis.host.arch = "arm64";
  globalThis.host.spawn = () => {
    spawnAttempts++;
    throw new Error("spawn: starting programs is not allowed: allow it for this plugin in Settings");
  };

  const result = await stream({ id: "7079108541549643902", quality: "lossless" });
  assert.equal(result.type, "m4a");
  assert.equal(result.bitRate, 320000);
  assert.equal(calls.length, 3);
  assert.equal(spawnAttempts, 2); // 两个候选流各探测一次，未再多余调用 --decrypt
});

test("逐字时标使用行起点，译文对齐", () => {
  const l = parseLyrics("[1000,900]<0,350,0>春<350,500,0>天", "[00:01.04]Spring");
  assert.deepEqual(l.lines[0].words[1], { start: 1350, end: 1850, text: "天" });
  assert.equal(l.lines[0].translation, "Spring");
  assert.match(l.lrc, /春天/);
});
