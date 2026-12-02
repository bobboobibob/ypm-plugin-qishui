import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
function filesIn(relative) {
  return readdirSync(path.join(root, relative), { withFileTypes: true }).flatMap(entry => {
    const file = path.join(relative, entry.name);
    return entry.isDirectory() ? filesIn(file) : [file];
  });
}
const manifest = JSON.parse(readFileSync(path.join(root, "plugin.json"), "utf8"));
for (const field of ["name", "author", "version", "minAppVersion", "description", "main"]) {
  assert.ok(typeof manifest[field] === "string" && manifest[field].trim(), field);
}
assert.match(manifest.id, /^[a-z0-9][a-z0-9._-]{0,63}$/);
assert.equal(manifest.minAppVersion, "3.1.0");
assert.equal(manifest.main, "index.js");
assert.ok(Array.isArray(manifest.permissions.network) && !manifest.permissions.network.includes("*"));
assert.ok(Array.isArray(manifest.navigation) && Array.isArray(manifest.settings));
if (manifest.icon) assert.ok(existsSync(path.join(root, manifest.icon)));
if (Array.isArray(manifest.permissions.process)) {
  for (const cmd of manifest.permissions.process) {
    if (cmd.includes("/")) assert.ok(existsSync(path.join(root, cmd)), "缺少本机组件 " + cmd);
  }
}

const runtime = [manifest.main, ...filesIn("src").filter(f => f.endsWith(".js"))];
const files = [...runtime, ...filesIn("scripts"), ...filesIn("tests")].filter(f => /\.m?js$/.test(f));
for (const file of files) {
  const filename = path.join(root, file);
  execFileSync(process.execPath, ["--check", filename], { stdio: "inherit" });
  if (!runtime.includes(file)) continue;
  const source = readFileSync(filename, "utf8");
  assert.doesNotMatch(source, /\b(?:Buffer|require|process|module\.exports|window|document|TODO|FIXME|TBD)\b|\bnode:|\bcrypto\.subtle\b/, file);
  assert.doesNotMatch(source, /\bconsole\.\w+\([^)]*(?:cookie|sessionid|token|authorization)/i, file);
  if (file === manifest.main) {
    assert.match(source, /^export async function testConnection\(/m);
    assert.doesNotMatch(source, /\bexport\s+\*/);
  }
}
console.log("清单、入口和 " + files.length + " 个源码文件检查通过。");

const icon = readFileSync(path.join(root, manifest.icon));
assert.equal(icon.subarray(0,8).toString("hex"),"89504e470d0a1a0a");
assert.equal(icon.readUInt32BE(16),256);
assert.equal(icon.readUInt32BE(20),256);
const zh = JSON.parse(readFileSync(path.join(root,"locales/zh-CN.json"),"utf8"));
const en = JSON.parse(readFileSync(path.join(root,"locales/en.json"),"utf8"));
assert.deepEqual(Object.keys(zh).sort(),Object.keys(en).sort());
const labels = [manifest.name,manifest.description,...manifest.navigation.map(x=>x.title),
  ...manifest.settings.flatMap(x=>[x.label,x.help,...(x.options || []).map(o=>o.label)])].filter(Boolean);
for (const file of runtime) {
  const source = readFileSync(path.join(root,file),"utf8");
  for (const match of source.matchAll(/(?:\bt\(\s*|\bfail\(\s*"\w+"\s*,\s*)"([^"]+)"/g)) labels.push(match[1]);
}
for (const key of labels) assert.ok(zh[key] === key && en[key], "缺少翻译 " + key);
