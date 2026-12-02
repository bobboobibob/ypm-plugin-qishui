// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure-JS zero-dependency AES-128-CTR with precomputed 32-bit T-tables for fast
// in-place decryption inside QuickJS.

const SBOX = new Uint8Array(256);
const TE0 = new Uint32Array(256);
const TE1 = new Uint32Array(256);
const TE2 = new Uint32Array(256);
const TE3 = new Uint32Array(256);
const RCON = new Uint32Array([
  0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
  0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000
]);

(function initTables() {
  const exp = new Uint8Array(512);
  const log = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    exp[i] = x;
    log[x] = i;
    x = (x ^ ((x << 1) ^ (x & 0x80 ? 0x11b : 0))) & 0xff;
  }
  for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];

  SBOX[0] = 0x63;
  for (let i = 1; i < 256; i++) {
    let s = exp[255 - log[i]];
    s = s ^ ((s << 1) | (s >>> 7)) ^ ((s << 2) | (s >>> 6)) ^ ((s << 3) | (s >>> 5)) ^ ((s << 4) | (s >>> 4)) ^ 0x63;
    SBOX[i] = s & 0xff;
  }

  for (let i = 0; i < 256; i++) {
    const s = SBOX[i];
    const s2 = ((s << 1) ^ (s & 0x80 ? 0x11b : 0)) & 0xff;
    const s3 = s2 ^ s;
    const t0 = ((s2 << 24) | (s << 16) | (s << 8) | s3) >>> 0;
    TE0[i] = t0;
    TE1[i] = ((t0 >>> 8) | (t0 << 24)) >>> 0;
    TE2[i] = ((t0 >>> 16) | (t0 << 16)) >>> 0;
    TE3[i] = ((t0 >>> 24) | (t0 << 8)) >>> 0;
  }
})();

export function expandKey128(key) {
  if (!(key instanceof Uint8Array) || key.length !== 16) {
    throw new RangeError("AES-128 key must be 16 bytes");
  }
  const rk = new Uint32Array(44);
  for (let i = 0; i < 4; i++) {
    const o = i * 4;
    rk[i] = ((key[o] << 24) | (key[o + 1] << 16) | (key[o + 2] << 8) | key[o + 3]) >>> 0;
  }
  for (let i = 4; i < 44; i++) {
    let temp = rk[i - 1];
    if ((i & 3) === 0) {
      temp = (
        (SBOX[(temp >>> 16) & 0xff] << 24) |
        (SBOX[(temp >>> 8) & 0xff] << 16) |
        (SBOX[temp & 0xff] << 8) |
        SBOX[(temp >>> 24) & 0xff]
      ) ^ RCON[(i >>> 2) - 1];
    }
    rk[i] = (rk[i - 4] ^ temp) >>> 0;
  }
  return rk;
}

function encryptBlock(rk, inp, out) {
  let s0 = (((inp[0] << 24) | (inp[1] << 16) | (inp[2] << 8) | inp[3]) ^ rk[0]) >>> 0;
  let s1 = (((inp[4] << 24) | (inp[5] << 16) | (inp[6] << 8) | inp[7]) ^ rk[1]) >>> 0;
  let s2 = (((inp[8] << 24) | (inp[9] << 16) | (inp[10] << 8) | inp[11]) ^ rk[2]) >>> 0;
  let s3 = (((inp[12] << 24) | (inp[13] << 16) | (inp[14] << 8) | inp[15]) ^ rk[3]) >>> 0;

  let t0, t1, t2, t3;
  for (let r = 4; r < 40; r += 4) {
    t0 = (TE0[s0 >>> 24] ^ TE1[(s1 >>> 16) & 0xff] ^ TE2[(s2 >>> 8) & 0xff] ^ TE3[s3 & 0xff] ^ rk[r]) >>> 0;
    t1 = (TE0[s1 >>> 24] ^ TE1[(s2 >>> 16) & 0xff] ^ TE2[(s3 >>> 8) & 0xff] ^ TE3[s0 & 0xff] ^ rk[r + 1]) >>> 0;
    t2 = (TE0[s2 >>> 24] ^ TE1[(s3 >>> 16) & 0xff] ^ TE2[(s0 >>> 8) & 0xff] ^ TE3[s1 & 0xff] ^ rk[r + 2]) >>> 0;
    t3 = (TE0[s3 >>> 24] ^ TE1[(s0 >>> 16) & 0xff] ^ TE2[(s1 >>> 8) & 0xff] ^ TE3[s2 & 0xff] ^ rk[r + 3]) >>> 0;
    s0 = t0; s1 = t1; s2 = t2; s3 = t3;
  }

  t0 = (((SBOX[s0 >>> 24] << 24) | (SBOX[(s1 >>> 16) & 0xff] << 16) | (SBOX[(s2 >>> 8) & 0xff] << 8) | SBOX[s3 & 0xff]) ^ rk[40]) >>> 0;
  t1 = (((SBOX[s1 >>> 24] << 24) | (SBOX[(s2 >>> 16) & 0xff] << 16) | (SBOX[(s3 >>> 8) & 0xff] << 8) | SBOX[s0 & 0xff]) ^ rk[41]) >>> 0;
  t2 = (((SBOX[s2 >>> 24] << 24) | (SBOX[(s3 >>> 16) & 0xff] << 16) | (SBOX[(s0 >>> 8) & 0xff] << 8) | SBOX[s1 & 0xff]) ^ rk[42]) >>> 0;
  t3 = (((SBOX[s3 >>> 24] << 24) | (SBOX[(s0 >>> 16) & 0xff] << 16) | (SBOX[(s1 >>> 8) & 0xff] << 8) | SBOX[s2 & 0xff]) ^ rk[43]) >>> 0;

  out[0] = t0 >>> 24; out[1] = (t0 >>> 16) & 0xff; out[2] = (t0 >>> 8) & 0xff; out[3] = t0 & 0xff;
  out[4] = t1 >>> 24; out[5] = (t1 >>> 16) & 0xff; out[6] = (t1 >>> 8) & 0xff; out[7] = t1 & 0xff;
  out[8] = t2 >>> 24; out[9] = (t2 >>> 16) & 0xff; out[10] = (t2 >>> 8) & 0xff; out[11] = t2 & 0xff;
  out[12] = t3 >>> 24; out[13] = (t3 >>> 16) & 0xff; out[14] = (t3 >>> 8) & 0xff; out[15] = t3 & 0xff;
}

function incrementCounter(counter) {
  for (let i = 15; i >= 0; i--) {
    const next = (counter[i] + 1) & 0xff;
    counter[i] = next;
    if (next !== 0) break;
  }
}

/**
 * Creates a stateful AES-128-CTR stream cipher initialized with a 16-byte IV.
 * Supports multiple sequential in-place XOR calls (required for CENC subsamples).
 */
export function createAes128Ctr(roundKeys, iv16) {
  const counter = new Uint8Array(16);
  counter.set(iv16);
  const keystream = new Uint8Array(16);
  let ksPos = 16;

  return function xorInPlace(data, offset, length) {
    let pos = offset;
    const end = offset + length;
    while (pos < end) {
      if (ksPos === 16) {
        encryptBlock(roundKeys, counter, keystream);
        incrementCounter(counter);
        ksPos = 0;
      }
      data[pos++] ^= keystream[ksPos++];
    }
  };
}

export function aes128CtrXorInPlace(data, offset, length, roundKeys, iv16) {
  createAes128Ctr(roundKeys, iv16)(data, offset, length);
}
