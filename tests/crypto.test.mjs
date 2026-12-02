import assert from "node:assert/strict";
import test from "node:test";
import { aes128CtrXorInPlace, expandKey128 } from "../src/crypto-aes.js";
import { decodePlayAuthKey, decryptMp4InPlace } from "../src/mp4-decrypt.js";

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function encodePlayAuth(keyHex) {
  const skip = 2;
  const plain = new TextEncoder().encode(skip.toString(36) + keyHex + "xx");
  const prefix = [0xfa, 0x55];
  const encoded = new Uint8Array(plain.length);
  for (let i = 0; i < plain.length; i++) {
    let x = i, pop = 0;
    while (x) { x &= x - 1; pop++; }
    let v = plain[i] + pop + 21;
    if (v >= 255) v -= 255;
    const prev = i < 2 ? prefix[i] : encoded[i - 2];
    encoded[i] = (v ^ prev) & 0xff;
  }
  const padding = 3;
  const b1 = encoded[0];
  const b2 = encoded[1];
  const b0 = (padding + 48) ^ b1 ^ b2;
  const raw = new Uint8Array(1 + encoded.length + padding);
  raw[0] = b0;
  raw.set(encoded, 1);
  return btoa(String.fromCharCode(...raw));
}

function box(type, payload) {
  const out = new Uint8Array(8 + payload.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, out.length, false);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(payload, 8);
  return out;
}

function concat(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) { out.set(a, offset); offset += a.length; }
  return out;
}

function buildEncryptedMp4({ samples, key, subsamples = false }) {
  const rk = expandKey128(key);
  const ivs = samples.map((_, idx) => new Uint8Array([0x10, 0x20, 0x30, 0x40, 0, 0, 0, idx + 1]));
  const encryptedSamples = samples.map((plain, idx) => {
    const copy = plain.slice();
    const iv16 = new Uint8Array(16);
    iv16.set(ivs[idx], 0);
    if (!subsamples) {
      aes128CtrXorInPlace(copy, 0, copy.length, rk, iv16);
    } else {
      // Clear 4 bytes, encrypt rest.
      aes128CtrXorInPlace(copy, 4, copy.length - 4, rk, iv16);
    }
    return copy;
  });

  const frma = box("frma", new TextEncoder().encode("mp4a"));
  const tencPayload = new Uint8Array(8);
  tencPayload[7] = 8; // ivLength = 8
  const schi = box("schi", box("tenc", tencPayload));
  const sinf = box("sinf", concat(frma, schi));
  const enca = box("enca", concat(new Uint8Array(28), sinf));
  const stsd = box("stsd", concat(new Uint8Array(8), enca));

  const stszPayload = new Uint8Array(12 + samples.length * 4);
  const stszView = new DataView(stszPayload.buffer);
  stszView.setUint32(4, 0, false);
  stszView.setUint32(8, samples.length, false);
  samples.forEach((s, i) => stszView.setUint32(12 + i * 4, s.length, false));
  const stsz = box("stsz", stszPayload);

  const sencParts = [new Uint8Array(8)];
  const sencHeader = new DataView(sencParts[0].buffer);
  sencHeader.setUint32(0, subsamples ? 2 : 0, false);
  sencHeader.setUint32(4, samples.length, false);
  samples.forEach((s, i) => {
    sencParts.push(ivs[i]);
    if (subsamples) {
      const sub = new Uint8Array(8);
      const v = new DataView(sub.buffer);
      v.setUint16(0, 1, false); // 1 subsample
      v.setUint16(2, 4, false); // 4 clear bytes
      v.setUint32(4, s.length - 4, false); // rest encrypted
      sencParts.push(sub);
    }
  });
  const senc = box("senc", concat(...sencParts));
  const stbl = box("stbl", concat(stsd, stsz, senc));
  const moov = box("moov", box("trak", box("mdia", box("minf", stbl))));
  const ftyp = box("ftyp", new TextEncoder().encode("M4A "));
  const mdat = box("mdat", concat(...encryptedSamples));
  return { mp4: concat(ftyp, moov, mdat), mdatOffset: ftyp.length + moov.length + 8 };
}

test("AES-128-CTR 精确匹配 NIST SP 800-38A 标准向量", () => {
  const key = hexToBytes("2b7e151628aed2a6abf7158809cf4f3c");
  const iv = hexToBytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
  const plain = hexToBytes(
    "6bc1bee22e409f96e93d7e117393172a" +
    "ae2d8a571e03ac9c9eb76fac45af8e51" +
    "30c81c46a35ce411e5fbc1191a0a52ef" +
    "f69f2445df4f9b17ad2b417be66c3710"
  );
  const expected =
    "874d6191b620e3261bef6864990db6ce" +
    "9806f66b7970fdff8617187bb9fffdff" +
    "5ae4df3edbd5d35e5b4f09020db03eab" +
    "1e031dda2fbe03d1792170a0f3009cee";
  const buf = plain.slice();
  aes128CtrXorInPlace(buf, 0, buf.length, expandKey128(key), iv);
  assert.equal(bytesToHex(buf), expected);
});

test("decodePlayAuthKey 正确解码密钥并拒绝非法输入", () => {
  const hex = "00112233445566778899aabbccddeeff";
  const auth = encodePlayAuth(hex);
  assert.equal(bytesToHex(decodePlayAuthKey(auth)), hex);
  assert.throws(() => decodePlayAuthKey("not-valid!!!"), { code: "unavailable" });
});

test("decryptMp4InPlace 整样本与子样本模式端到端原地解密逐字节一致", () => {
  const key = hexToBytes("00112233445566778899aabbccddeeff");
  const s1 = new Uint8Array(64).map((_, i) => (i * 7 + 3) & 0xff);
  const s2 = new Uint8Array(95).map((_, i) => (i * 13 + 11) & 0xff);
  const expectedMdat = concat(s1, s2);

  for (const subsamples of [false, true]) {
    const { mp4, mdatOffset } = buildEncryptedMp4({ samples: [s1, s2], key, subsamples });
    const { format } = decryptMp4InPlace(mp4, key);
    assert.equal(format, "mp4a");
    assert.ok(new TextDecoder().decode(mp4.subarray(0, mdatOffset)).includes("mp4a"));
    assert.ok(!new TextDecoder().decode(mp4.subarray(0, mdatOffset)).includes("enca"));
    assert.deepEqual(mp4.subarray(mdatOffset), expectedMdat);
  }
});

test("AES-128-CTR 1 MB 原地解密耗时在性能基线内", () => {
  const key = hexToBytes("2b7e151628aed2a6abf7158809cf4f3c");
  const iv = new Uint8Array(16);
  const buf = new Uint8Array(1024 * 1024);
  const t0 = performance.now();
  aes128CtrXorInPlace(buf, 0, buf.length, expandKey128(key), iv);
  assert.ok(performance.now() - t0 < 200);
});
