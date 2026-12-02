// SPDX-License-Identifier: AGPL-3.0-or-later
import { request, checkConnectivity } from "./http.js";
import { bool, fail, filterAccountCookies, formatCookieHeader, parseCookieHeader, passportIdentity, profileAvatar,
  str, t, validSessionID } from "./utils.js";

const passport = { aid: "386088", passport_jssdk_version: "2.4.13", passport_jssdk_type: "normal",
  is_from_ttaccountsdk: "1" };
const options = { need_logo: "false", need_short_url: "false", is_new_login: "1", next: "https://api.qishui.com" };
const HELPER_PATH = "bin/darwin-arm64/qishui-login";
let generation = 0;
let activeHelper = null;

function stopHelper() {
  const proc = activeHelper;
  activeHelper = null;
  if (!proc) return;
  try { proc.closeStdin?.(); } catch {}
  try { proc.kill?.(); } catch {}
}

function manualCookie(raw) {
  if (!raw) return "";
  const cookies = raw.includes("=") ? parseCookieHeader(raw) : { sessionid: raw.trim() };
  const values = filterAccountCookies(cookies);
  if (!values.sessionid && !values.sessionid_ss) throw fail("setup", "请检查登录凭证的格式。");
  return formatCookieHeader(values);
}

function fingerprint(cookie) {
  const jar = parseCookieHeader(cookie);
  return host.crypto.md5(jar.sessionid || jar.sessionid_ss);
}

export function credentials() {
  const manual = manualCookie(host.setting("cookie"));
  if (manual && fingerprint(manual) !== host.storage.get("ignoreCookie")) return manual;
  return host.storage.get("session")?.cookie || "";
}

export function requireCookie() {
  const cookie = credentials();
  if (!cookie) throw fail("signIn", "请先登录汽水音乐。");
  return cookie;
}

async function userProfile(cookie) {
  const { body } = await request({ path: "/luna/pc/me", query: { aid: "386088" }, cookie });
  const user = body.my_info ?? body.user ?? body;
  if (!str(user.id) || str(user.id) === "0") throw fail("signIn", "登录已失效，请重新登录汽水音乐。");
  return { id: str(user.id), name: str(user.nickname || user.name) || t("汽水音乐用户"),
    imageUrl: profileAvatar(user), badges: bool(user.is_vip) ? [t("汽水 VIP")] : [] };
}

export async function account() {
  const cookie = credentials();
  if (!cookie) return null;
  try {
    return await userProfile(cookie);
  } catch (error) {
    const saved = host.storage.get("session");
    if (error.code === "signIn") {
      if (saved?.cookie === cookie) host.storage.remove("session");
      return null;
    }
    if (saved?.cookie === cookie && saved.profile) return saved.profile;
    throw error;
  }
}

export function profile() {
  return userProfile(requireCookie());
}

function scanUrl(raw) {
  try {
    const url = new URL(raw);
    if (url.origin !== "https://bff-pc.qishui.com" || url.username || url.password) throw new Error();
    const match = /[?&]token=([^&]+)/.exec(url.search);
    if (!match) throw new Error();
    return url.origin + "/light/invoke/scan_login?token=" + encodeURIComponent(decodeURIComponent(match[1])) +
      "&os=Windows&computer_name=YesPlayMusic";
  } catch {
    throw fail("failed", "汽水音乐返回的二维码无效，请重新登录。");
  }
}

function mergeCookies(jar, response) {
  for (const line of response.headers.getSetCookie()) {
    Object.assign(jar, parseCookieHeader(line.split(";")[0]));
  }
  Object.assign(jar, parseCookieHeader(response.body.data?.session_cookie));
}

function checkAttempt(attempt) {
  if (generation !== attempt) throw fail("failed", "登录已取消。");
}

function verificationPage(raw) {
  if (typeof raw !== "string" || !raw.startsWith("https://") || /[\\\s]/.test(raw)) return "";
  try {
    const url = new URL(raw);
    const hosts = ["api.qishui.com", "bff-pc.qishui.com", "passport.douyin.com", "verify.snssdk.com"];
    return hosts.includes(url.hostname) && !url.port && !url.username && !url.password ? url.href : "";
  } catch { return ""; }
}

function usesNativeHelper() {
  return host.platform === "darwin" && host.arch === "arm64" && typeof host.spawn === "function";
}

async function nativeQrCookie(attempt) {
  stopHelper();
  host.signInPrompt({ text: t("正在启动汽水登录安全组件…") });
  let proc;
  try {
    proc = host.spawn(HELPER_PATH, []);
  } catch (error) {
    const msg = String(error?.message || error || "");
    if (/not allowed|allow it|permission/i.test(msg)) {
      throw fail("setup", "请在插件设置中开启“允许运行本机程序”，再重新扫码登录。");
    }
    throw fail("setup", "无法启动汽水登录组件，请重新加载插件后重试。");
  }
  activeHelper = proc;
  try {
    const identity = passportIdentity();
    proc.write(JSON.stringify({ ...identity, timeoutMs: 480000 }) + "\n");
    let lastQr = "";
    for (;;) {
      const line = await proc.readLine();
      checkAttempt(attempt);
      if (line === null) throw fail("failed", "汽水登录组件意外退出，请重新登录。");
      let event;
      try { event = JSON.parse(line); } catch { continue; }
      if (!event || typeof event !== "object") continue;
      if (event.type === "status") {
        host.signInPrompt({ text: t("正在初始化汽水登录安全环境…") });
      } else if (event.type === "qr" && typeof event.qr === "string") {
        lastQr = event.qr;
        host.signInPrompt({ qr: lastQr, text: t("请使用汽水音乐 App 扫码登录") });
      } else if (event.type === "scanned") {
        host.signInPrompt({ qr: lastQr, text: t("已扫码，请在手机上确认登录") });
      } else if (event.type === "verifying") {
        host.signInPrompt({ text: t("请在弹出的官方验证窗口中完成安全验证") });
      } else if (event.type === "complete" && typeof event.cookie === "string") {
        return manualCookie(event.cookie);
      } else if (event.type === "error") {
        const code = String(event.code || "failed");
        if (code === "expired") throw fail("failed", "二维码已过期，请重新登录。");
        if (code === "cancelled") throw fail("failed", "登录已取消。");
        if (code === "setup") throw fail("setup", "无法启动汽水登录组件，请重新加载插件后重试。");
        if (code === "signature" || code === "init") throw fail("failed", "汽水登录安全组件初始化失败，请检查网络后重试。");
        if (code === "verify") throw fail("failed", "汽水安全验证组件暂时不可用，请稍后重试。");
        if (code === "2156") throw fail("failed", "桌面端未能建立登录会话（2156）。可关闭弹窗，继续浏览歌单和排行榜。");
        if (/^\d+$/.test(code)) {
          const err = fail("failed", "扫码登录未获确认，服务返回错误码");
          err.message += " " + code;
          throw err;
        }
        throw fail("failed", "无法连接汽水音乐，请检查网络后重试。");
      }
    }
  } finally {
    if (activeHelper === proc) stopHelper();
    else { try { proc.kill?.(); } catch {} }
  }
}

async function qrCookie(attempt, wait) {
  if (usesNativeHelper()) return nativeQrCookie(attempt);
  const deadline = Date.now() + 9 * 60000;
  for (let refresh = 0; refresh <= 2 && Date.now() < deadline; refresh++) {
    checkAttempt(attempt);
    const jar = Object.create(null);
    const response = await request({ path: "/passport/web/get_qrcode/", query: { ...passport, ...options } });
    checkAttempt(attempt);
    const data = response.body.data;
    if (!validSessionID(data?.token)) throw fail("failed", "未能获取登录二维码。");
    const qr = scanUrl(data.qrcode_index_url);
    const isFrontier = String(Boolean(data.is_frontier));
    mergeCookies(jar, response);
    host.signInPrompt({ qr, text: t("请使用汽水音乐 App 扫码登录") });
    const expiry = Number(data.expire_time);
    const expiresAt = expiry > 1e9 ? expiry * 1000 : Date.now() + (expiry > 0 ? expiry : 180) * 1000;
    let scanned = false, verificationOpened = false;
    while (Date.now() < Math.min(deadline, expiresAt)) {
      await wait(2000);
      checkAttempt(attempt);
      const poll = await request({ path: "/passport/web/check_qrconnect/", query: passport,
        cookie: formatCookieHeader(jar), form: { ...options, token: data.token, is_frontier: isFrontier },
        validatesBusiness: false });
      checkAttempt(attempt);
      const status = poll.body.data || poll.body;
      const code = Number(status.error_code ?? poll.body.error_code ?? poll.body.status_code ?? 0);
      const state = String(status.status ?? status.qr_status ?? poll.body.status ?? "").toLowerCase();
      if ([2, 10001].includes(code) || ["expired", "timeout", "-1"].includes(state)) break;
      mergeCookies(jar, poll);
      if (code === 2046) {
        if (verificationOpened) continue;
        const url = verificationPage(status.verify_url ?? poll.body.verify_url);
        if (!url) throw fail("signIn", "本次登录需要额外验证，插件未取得可打开的官方验证页（2046）。");
        const accepted = await host.ui.dialog({ title:t("登录验证"), message:t("在浏览器打开汽水返回的官方验证页？"),
          confirmText:t("打开验证页"), cancelText:t("取消") });
        checkAttempt(attempt);
        if (!accepted) throw fail("failed", "登录已取消。");
        host.openURL(url);
        verificationOpened = true;
        host.signInPrompt({ text:t("请在刚打开的官方网页完成验证，再回到播放器。") });
        continue;
      }
      if (!Number.isSafeInteger(code)) throw fail("failed", "汽水音乐返回的数据格式异常。");
      if (code === 2156) throw fail("failed", "桌面端未能建立登录会话（2156）。可关闭弹窗，继续浏览歌单和排行榜。");
      if (code !== 0) {
        const error = fail("failed", "扫码登录未获确认，服务返回错误码");
        error.message += " " + code;
        throw error;
      }
      if (["cancelled", "canceled"].includes(state)) throw fail("failed", "登录已取消。");
      if (["1", "scanned", "scaned"].includes(state) && !scanned) {
        host.signInPrompt({ qr, text: t("已扫码，请在手机上确认登录") });
        scanned = true;
      }
      if (["3", "confirmed", "confirm", "success"].includes(state) && (jar.sessionid || jar.sessionid_ss)) {
        return manualCookie(formatCookieHeader(jar));
      }
    }
  }
  throw fail("failed", "二维码已过期，请重新登录。");
}

export async function signIn(wait = ms => new Promise(resolve => setTimeout(resolve, ms))) {
  const attempt = ++generation;
  stopHelper();
  const manual = manualCookie(host.setting("cookie"));
  const cookie = manual || await qrCookie(attempt, wait);
  const profile = await userProfile(cookie);
  checkAttempt(attempt);
  if (manual !== manualCookie(host.setting("cookie"))) throw fail("failed", "凭证已更改，请重新登录。");
  host.storage.remove("ignoreCookie");
  if (!manual) host.storage.set("session", { cookie, profile });
  else host.storage.remove("session");
  return profile;
}

export function signOut() {
  generation++;
  stopHelper();
  host.storage.remove("session");
  let cookie;
  try { cookie = manualCookie(host.setting("cookie")); } catch { return; }
  if (cookie) host.storage.set("ignoreCookie", fingerprint(cookie));
}

export async function testConnection({ settings } = {}) {
  const message = await checkConnectivity({ settings });
  const cookie = settings && Object.hasOwn(settings, "cookie") ? manualCookie(settings.cookie) : credentials();
  if (!cookie) return message;
  const profile = await userProfile(cookie);
  return t("连接正常，已登录") + " · " + profile.name;
}
