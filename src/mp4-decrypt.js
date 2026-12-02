// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure-JS port of libresoda / Coda QishuiAudio.swift: play_auth key decoding
// and in-place MP4 CENC (AES-128-CTR) decryption.
import { createAes128Ctr, expandKey128 } from "./crypto-aes.js";
import { fail } from "./utils.js";

function encryptedError() {
  return fail("unavailable", "汽水音乐返回的音频密钥或加密文件无法读取。");
}

function popcount32(value) {
  let x = value >>> 0;
  let count = 0;
  while (x) {
    x &= x - 1;
    count++;
  }
  return count;
}

export function decodePlayAuthKey(playAuth) {
  if (typeof playAuth !== "string" || !playAuth.trim()) throw encryptedError();
  let binary;
  try {
    binary = atob(playAuth.trim());
  } catch {
    throw encryptedError();
  }
  const data = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) data[i] = binary.charCodeAt(i);
  if (data.length < 3) throw encryptedError();

  const padding = (data[0] ^ data[1] ^ data[2]) - 48;
  if (padding < 0 || padding > data.length - 2) throw encryptedError();

  const encoded = data.subarray(1, data.length - padding);
  if (encoded.length < 33) throw encryptedError();

  const prefix = [0xfa, 0x55];
  const decoded = new Uint8Array(encoded.length);
  for (let i = 0; i < encoded.length; i++) {
    const prev = i < 2 ? prefix[i] : encoded[i - 2];
    const value = (encoded[i] ^ prev) - popcount32(i) - 21;
    decoded[i] = value < 0 ? value + 255 : value;
  }

  const skip = parseInt(String.fromCharCode(decoded[0]), 36);
  if (!Number.isFinite(skip) || decoded.length - skip !== 33) throw encryptedError();

  let hex = "";
  for (let i = 1; i < 33; i++) {
    if (decoded[i] >= 128) throw encryptedError();
    hex += String.fromCharCode(decoded[i]);
  }
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw encryptedError();

  const key = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    key[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return key;
}

function readUint(bytes, offset, count = 4) {
  let result = 0;
  for (let i = 0; i < count; i++) {
    result = result * 256 + bytes[offset + i];
  }
  return result;
}

function readFourCC(bytes, offset) {
  return String.fromCharCode(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
}

function parseBoxes(bytes, start, end) {
  const boxes = [];
  let cursor = start;
  while (cursor < end) {
    const remaining = end - cursor;
    if (remaining < 8 || boxes.length >= 8192) throw encryptedError();
    let size = readUint(bytes, cursor, 4);
    const header = size === 1 ? 16 : 8;
    if (size === 1) {
      if (remaining < 16) throw encryptedError();
      size = readUint(bytes, cursor + 8, 8);
    } else if (size === 0) {
      size = remaining;
    }
    if (size < header || size > remaining) throw encryptedError();
    const boxEnd = cursor + size;
    boxes.push({
      type: readFourCC(bytes, cursor + 4),
      start: cursor,
      payloadStart: cursor + header,
      end: boxEnd
    });
    cursor = boxEnd;
  }
  return boxes;
}

function findSampleTable(bytes, movie) {
  let current = movie;
  for (const type of ["trak", "mdia", "minf", "stbl"]) {
    const next = parseBoxes(bytes, current.payloadStart, current.end).find(b => b.type === type);
    if (!next) throw encryptedError();
    current = next;
  }
  return current;
}

/**
 * Decrypts a CENC-encrypted MP4/M4A buffer in-place (zero extra buffer copies).
 * Rewrites `enca` to its original format (`mp4a`, `fLaC`, `alac`, etc.) and
 * decrypts all samples inside `mdat`.
 */
export function decryptMp4InPlace(bytes, key) {
  if (!(bytes instanceof Uint8Array) || !(key instanceof Uint8Array) || key.length !== 16) {
    throw encryptedError();
  }
  const top = parseBoxes(bytes, 0, bytes.length);
  const movie = top.find(b => b.type === "moov");
  const media = top.find(b => b.type === "mdat");
  if (!movie || !media) throw encryptedError();

  const table = findSampleTable(bytes, movie);
  const children = parseBoxes(bytes, table.payloadStart, table.end);
  const movieChildren = parseBoxes(bytes, movie.payloadStart, movie.end);

  const sizes = children.find(b => b.type === "stsz");
  const description = children.find(b => b.type === "stsd");
  const encryption = [...children, ...movieChildren].find(b => b.type === "senc");
  if (!sizes || sizes.end - sizes.payloadStart < 12 ||
      !description || description.end - description.payloadStart < 8 ||
      !encryption || encryption.end - encryption.payloadStart < 8) {
    throw encryptedError();
  }

  const sizeOffset = sizes.payloadStart;
  const fixedSize = readUint(bytes, sizeOffset + 4, 4);
  const sampleCount = readUint(bytes, sizeOffset + 8, 4);

  let info = encryption.payloadStart;
  const flags = readUint(bytes, info, 4) & 0x00ffffff;
  if ((flags & ~2) !== 0 || sampleCount <= 0 || sampleCount > 4_194_304 ||
      sampleCount !== readUint(bytes, info + 4, 4) ||
      (fixedSize === 0 && sampleCount > Math.floor((sizes.end - sizeOffset - 12) / 4))) {
    throw encryptedError();
  }
  info += 8;

  const entries = parseBoxes(bytes, description.payloadStart + 8, description.end);
  const entry = entries.find(b => b.type === "enca");
  if (!entry || entry.end - entry.payloadStart < 28) throw encryptedError();

  const entryChildren = parseBoxes(bytes, entry.payloadStart + 28, entry.end);
  const protection = [...entryChildren, ...children].find(b => b.type === "sinf");
  const protectionChildren = protection ? parseBoxes(bytes, protection.payloadStart, protection.end) : [];
  const formatBox = [...protectionChildren, ...entryChildren].find(b => b.type === "frma" && b.end - b.payloadStart >= 4);
  const original = formatBox
    ? bytes.slice(formatBox.payloadStart, formatBox.payloadStart + 4)
    : new Uint8Array([0x6d, 0x70, 0x34, 0x61]); // "mp4a"
  const originalFourCC = readFourCC(original, 0);

  const scheme = protectionChildren.find(b => b.type === "schi");
  const trackEncryption = scheme
    ? parseBoxes(bytes, scheme.payloadStart, scheme.end).find(b => b.type === "tenc")
    : null;
  const ivLength = trackEncryption && trackEncryption.end - trackEncryption.payloadStart >= 8
    ? bytes[trackEncryption.payloadStart + 7]
    : 8;
  if ((ivLength !== 8 && ivLength !== 16) || sampleCount > Math.floor((encryption.end - info) / ivLength)) {
    throw encryptedError();
  }

  // Rewrite `enca` sample entry type in-place to the original unencrypted FourCC.
  bytes.set(original, entry.start + 4);

  const roundKeys = expandKey128(key);
  const iv16 = new Uint8Array(16);
  let position = media.payloadStart;

  for (let sample = 0; sample < sampleCount; sample++) {
    const size = fixedSize > 0 ? fixedSize : readUint(bytes, sizeOffset + 12 + sample * 4, 4);
    if (size <= 0 || size > media.end - position || ivLength > encryption.end - info) {
      throw encryptedError();
    }
    iv16.fill(0);
    iv16.set(bytes.subarray(info, info + ivLength), 0);
    info += ivLength;

    const sampleEnd = position + size;
    const xorInPlace = createAes128Ctr(roundKeys, iv16);

    if ((flags & 2) === 0) {
      xorInPlace(bytes, position, size);
      position = sampleEnd;
      continue;
    }

    if (encryption.end - info < 2) throw encryptedError();
    const subsampleCount = readUint(bytes, info, 2);
    info += 2;
    if (subsampleCount > Math.floor((encryption.end - info) / 6)) throw encryptedError();

    for (let sub = 0; sub < subsampleCount; sub++) {
      const clearBytes = readUint(bytes, info, 2);
      const encryptedBytes = readUint(bytes, info + 2, 4);
      info += 6;
      if (clearBytes > sampleEnd - position || encryptedBytes > sampleEnd - position - clearBytes) {
        throw encryptedError();
      }
      position += clearBytes;
      if (encryptedBytes > 0) {
        xorInPlace(bytes, position, encryptedBytes);
        position += encryptedBytes;
      }
    }
    position = sampleEnd;
  }

  if (position !== media.end || info !== encryption.end) {
    throw encryptedError();
  }
  return { bytes, format: originalFourCC };
}
