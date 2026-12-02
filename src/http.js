// SPDX-License-Identifier: AGPL-3.0-or-later
import { fail, parseCookieHeader, passportIdentity, sortedJsonStringify, t, validSessionID } from "./utils.js";

const official = { pc: "https://api.qishui.com", app: "https://beta-luna.douyin.com" };
export const DEFAULT_SIGNER_URL = "http://103.236.75.83:8899/sign";
export const DEFAULT_SIGNER_TOKEN = "b356ad402bc31ee9e5a99cfdbf41eaa39961a562251c3359";
export const UA_PC_330 = "LunaPC/3.3.0(359450208)";
export const UA_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";

function retryWait(ms = 250) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function isRetryableHttpStatus(status) {
  return status === 429 || status >= 500;
}

export function validateBusiness(body) {
  for (const value of [body.status_code, body.error_code, body.data?.error_code]) {
    if (value == null || value === 0 || value === "0") continue;
    const error = String(value) === "1000016"
      ? fail("signIn", "登录已失效，请重新登录汽水音乐。")
      : fail("failed", "汽水音乐未能处理请求，请稍后再试。");
    if (/^-?\d+$/.test(String(value)) && Number.isSafeInteger(Number(value))) error.statusCode = Number(value);
    throw error;
  }
}

export function mutationSucceeded(body) {
  if (body?.status_code != null) return [0, "0"].includes(body.status_code);
  return Boolean(body?.status_info && typeof body.status_info === "object" && !Array.isArray(body.status_info));
}

export function resolveSignerConfig(override = null) {
  const rawUrl = String((override && Object.hasOwn(override, "signerUrl") ? override.signerUrl : host.setting("signerUrl")) || "").trim();
  const rawToken = String((override && Object.hasOwn(override, "signerToken") ? override.signerToken : host.setting("signerToken")) || "").trim();
  const candidate = rawUrl ? (rawUrl.includes("://") ? rawUrl : "http://" + rawUrl) : DEFAULT_SIGNER_URL;
  let parsed;
  try {
    parsed = new URL(candidate);
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error();
  } catch {
    throw fail("setup", "签名服务地址格式无效，请在插件设置中检查。");
  }
  return { url: parsed.href, token: rawToken || (rawUrl ? "" : DEFAULT_SIGNER_TOKEN) };
}

export async function request({ host = "pc", path, query = {}, payload, form, cookie,
                                userAgent, timeout = 15000, validatesBusiness = true }) {
  if (!Object.hasOwn(official, host) || !/^\/(?!\/)/.test(path) || /[\\?#\x00-\x20]/.test(path)) {
    throw fail("failed", "请求地址无效。");
  }
  const url = new URL(path, official[host]);
  const params = new URLSearchParams(query);
  params.sort();
  url.search = params.toString();
  const headers = { Accept: "application/json" };
  if (userAgent) headers["User-Agent"] = userAgent;
  if (cookie) headers.Cookie = cookie;
  let body;
  if (form != null) {
    if (url.origin === official.pc && url.pathname === "/passport/web/check_qrconnect/") {
      const jar = parseCookieHeader(cookie);
      const csrf = jar.passport_csrf_token || jar.passport_csrf_token_default;
      if (validSessionID(csrf)) headers["X-Tt-Passport-Csrf-Token"] = csrf;
    }
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (payload != null) {
    headers["Content-Type"] = "application/json; charset=utf-8";
    body = JSON.stringify(payload);
  }
  let response;
  try {
    response = await fetch(url.href, { method: body === undefined ? "GET" : "POST",
      headers, body, redirect: "error", signal: AbortSignal.timeout(timeout) });
  } catch {
    throw fail("failed", "无法连接汽水音乐，请检查网络后重试。");
  }
  if ([401, 403].includes(response.status)) throw fail("signIn", "汽水音乐拒绝访问，请检查账号权限。");
  if (!response.ok) throw fail("failed", "汽水音乐服务暂时不可用。");
  let data;
  try {
    data = await response.json();
  } catch {
    throw fail("failed", "汽水音乐返回的数据无法读取。");
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw fail("failed", "汽水音乐返回的数据格式异常。");
  }
  if (validatesBusiness) validateBusiness(data);
  return { body: data, headers: response.headers, status: response.status };
}

async function requestSignature({ url, method, body = "", headers = {}, tsMs = Date.now(), signerOverride = null, retry = false }) {
  const signer = resolveSignerConfig(signerOverride);
  const signHeaders = { "Content-Type": "application/json" };
  if (signer.token) signHeaders.Authorization = "Bearer " + signer.token;
  const maxAttempts = retry ? 2 : 1;
  let signature;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let signRes;
    try {
      signRes = await fetch(signer.url, {
        method: "POST",
        headers: signHeaders,
        body: JSON.stringify({ url, method, body, headers, ts_ms: tsMs }),
        redirect: "error",
        signal: AbortSignal.timeout(10000)
      });
    } catch {
      if (attempt < maxAttempts) {
        await retryWait(250);
        continue;
      }
      throw fail("failed", "请求签名失败，请检查网络连接或在插件设置中核对签名服务地址与令牌。");
    }
    if (!signRes.ok) {
      if (attempt < maxAttempts && isRetryableHttpStatus(signRes.status)) {
        await retryWait(250);
        continue;
      }
      throw fail("failed", "请求签名失败，请检查网络连接或在插件设置中核对签名服务地址与令牌。");
    }
    try {
      signature = await signRes.json();
    } catch {
      if (attempt < maxAttempts) {
        await retryWait(250);
        continue;
      }
      throw fail("failed", "请求签名失败，请检查网络连接或在插件设置中核对签名服务地址与令牌。");
    }
    break;
  }
  if (!signature || typeof signature !== "object" || signature.ok === false) {
    throw fail("failed", "请求签名失败，请检查网络连接或在插件设置中核对签名服务地址与令牌。");
  }
  const returned = { ...signature, ...(signature.headers && typeof signature.headers === "object" ? signature.headers : {}) };
  const signedHeaders = {};
  for (const key of ["x-helios", "x-medusa"]) {
    const entry = Object.entries(returned).find(([k]) => k.toLowerCase() === key);
    const val = entry?.[1];
    if (typeof val !== "string" || !val || /[\r\n]/.test(val)) {
      throw fail("failed", "请求签名失败，请检查网络连接或在插件设置中核对签名服务地址与令牌。");
    }
    signedHeaders[key] = val;
  }
  return {
    headers: signedHeaders,
    msToken: typeof signature.ms_token === "string" ? signature.ms_token : "",
    aBogus: typeof signature.a_bogus === "string" ? signature.a_bogus : ""
  };
}

export async function signedPCRequest({ path, parameters = {}, payload = null, cookie = "",
                                        timeout = 15000, signerOverride = null, retry = false }) {
  if (!/^\/(?!\/)/.test(path) || /[\\?#\x00-\x20]/.test(path)) {
    throw fail("failed", "请求地址无效。");
  }
  const identity = passportIdentity();
  const bodyText = payload != null ? sortedJsonStringify(payload) : "";
  const method = payload != null ? "POST" : "GET";
  const maxAttempts = retry ? 2 : 1;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const tsMs = Date.now();
    const device = identity.deviceId || String(tsMs);
    const iid = identity.installId || String(tsMs + 1);
    const query = {
      aid: "386088", app_name: "luna_pc", region: "cn", geo_region: "cn", os_region: "cn",
      sim_region: "", device_id: device, cdid: "", iid,
      version_name: "3.3.0", version_code: "30030000", channel: "official", build_mode: "master",
      network_carrier: "", ac: "wifi", tz_name: "Asia/Shanghai", resolution: "",
      device_platform: "windows", device_type: "Windows", os_version: "Windows 11", fp: device,
      ...parameters
    };
    const target = new URL(path, official.pc);
    const params = new URLSearchParams(query);
    params.sort();
    target.search = params.toString();

    const headers = {
      "User-Agent": UA_PC_330,
      "x-luna-background-type": "foreground",
      "x-luna-is-background-req": "0",
      "x-luna-is-local-user": "1"
    };
    if (cookie) headers.Cookie = cookie;
    if (payload != null) {
      headers["Content-Type"] = "application/json; charset=utf-8";
      headers["X-SS-STUB"] = host.crypto.md5(bodyText).toUpperCase();
    }

    const sig = await requestSignature({
      url: target.href,
      method,
      body: bodyText,
      headers,
      tsMs,
      signerOverride,
      retry: retry && attempt === 1
    });
    Object.assign(headers, sig.headers);
    if (sig.msToken) target.searchParams.append("msToken", sig.msToken);
    if (sig.aBogus) target.searchParams.append("a_bogus", sig.aBogus);

    let response;
    try {
      response = await fetch(target.href, {
        method,
        headers,
        body: payload != null ? bodyText : undefined,
        redirect: "error",
        signal: AbortSignal.timeout(timeout)
      });
    } catch {
      if (attempt < maxAttempts) {
        await retryWait(250);
        continue;
      }
      throw fail("failed", "无法连接汽水音乐，请检查网络后重试。");
    }
    if ([401, 403].includes(response.status)) throw fail("signIn", "汽水音乐拒绝访问，请检查账号权限。");
    if (!response.ok) {
      if (attempt < maxAttempts && isRetryableHttpStatus(response.status)) {
        await retryWait(250);
        continue;
      }
      throw fail("failed", "汽水音乐服务暂时不可用。");
    }
    let data;
    try {
      data = await response.json();
    } catch {
      if (attempt < maxAttempts) {
        await retryWait(250);
        continue;
      }
      throw fail("failed", "汽水音乐返回的数据无法读取。");
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw fail("failed", "汽水音乐返回的数据格式异常。");
    }
    validateBusiness(data);
    return { body: data, headers: response.headers, status: response.status };
  }
}

export async function checkConnectivity({ settings } = {}) {
  const { body } = await request({ path: "/luna/pc/discover", payload: {}, query: {
    aid: "386088", app_name: "luna_pc", device_platform: "windows", version_code: "30030000", region: "cn"
  } });
  if (!Array.isArray(body.blocks)) throw fail("failed", "汽水音乐返回的发现页格式异常。");
  await requestSignature({
    url: "https://api.qishui.com/luna/pc/search/track?aid=386088&q=test",
    method: "GET",
    body: "",
    headers: { "User-Agent": UA_PC_330 },
    signerOverride: settings
  });
  return t("已连接汽水音乐发现服务与签名服务。");
}
