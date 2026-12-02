import assert from "node:assert/strict";
import { createHash } from "node:crypto";

export function installHost(t, responses = [], settings = {}) {
  const store = new Map();
  const files = new Map();
  const calls = [];
  function fileUrl(name) {
    assert.ok(!name.includes(":") && name.split(/[/\\]/).every(x => x && x !== "." && x !== ".."));
    return "file:///mock-data/files/" + name;
  }
  const original = Object.getOwnPropertyDescriptor(globalThis, "host");
  globalThis.host = {
    setting: key => settings[key] ?? "",
    t: text => text,
    crypto: { md5: value => createHash("md5").update(value).digest("hex") },
    storage: { get: key => store.get(key) ?? null, set: (key, value) => store.set(key, value),
      remove: key => store.delete(key) },
    files: {
      write(name, data) {
        const url = fileUrl(name);
        const bytes = typeof data === "string" ? new TextEncoder().encode(data) : new Uint8Array(data);
        assert.ok(bytes.byteLength <= 32 << 20);
        files.set(name, bytes.slice());
        return url;
      },
      url: name => files.has(name) ? fileUrl(name) : null,
      remove: name => files.delete(name)
    },
    cache: { invalidate: t.mock.fn() },
    signInPrompt: t.mock.fn()
  };
  t.after(() => {
    if (original) Object.defineProperty(globalThis, "host", original);
    else delete globalThis.host;
  });
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push({ url, options });
    assert.ok(responses.length, "Unexpected fetch");
    const next = responses.shift();
    if (next instanceof Error) throw next;
    return next;
  });
  return { calls, store, files };
}
