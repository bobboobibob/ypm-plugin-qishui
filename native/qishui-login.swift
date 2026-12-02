// SPDX-License-Identifier: AGPL-3.0-or-later
// Native macOS WebKit login helper for ypm-plugin-qishui.
// Runs ByteDance's official browser security SDK (bdms.js) in an isolated,
// non-persistent WKWebView on https://api.qishui.com so Passport QR handoff
// passes browser integrity checks and handles official 2046 verification.
import AppKit
import CryptoKit
import Foundation
import Security
import WebKit

private struct StartConfig: Decodable {
    let deviceId: String
    let installId: String
    let portraitId: String
    let timeoutMs: Int?
    let assetsDir: String?
}

private enum HelperError: Error {
    case initialization(String)
    case missingSignature
    case network(String)
    case invalidResponse
    case verificationCancelled
    case verificationUnavailable
    case loginRejected(code: Int, message: String)
    case expired
    case cancelled
}

private func emit(_ object: [String: Any]) {
    guard JSONSerialization.isValidJSONObject(object),
          let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
          var line = String(data: data, encoding: .utf8) else { return }
    line.append("\n")
    FileHandle.standardOutput.write(Data(line.utf8))
    fflush(stdout)
}

private func md5HexUpper(_ text: String) -> String {
    let digest = Insecure.MD5.hash(data: Data(text.utf8))
    return digest.map { String(format: "%02X", $0) }.joined()
}

private func randomHex(_ byteCount: Int) -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    return bytes.map { String(format: "%02x", $0) }.joined()
}

private func validCookieValue(_ value: String) -> Bool {
    !value.isEmpty && value.utf8.count <= 4096 && !value.contains {
        $0.isWhitespace || $0 == ";" || ($0.asciiValue.map { $0 < 32 || $0 == 127 } ?? false)
    }
}

private func cookieDictionary(_ header: String) -> [String: String] {
    header.split(separator: ";").reduce(into: [:]) { out, part in
        let pieces = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
        if pieces.count == 2, !pieces[0].isEmpty { out[pieces[0]] = pieces[1] }
    }
}

private func filteredAccountCookies(_ values: [String: String]) -> [String: String] {
    let allowed: Set<String> = [
        "sessionid", "sessionid_ss", "sid_guard", "sid_tt", "uid_tt", "uid_tt_ss",
        "ssid_ucp_v1", "session_tlb_tag", "passport_csrf_token", "passport_csrf_token_default"
    ]
    return values.filter { allowed.contains($0.key) && validCookieValue($0.value) }
}

private func formatCookieHeader(_ values: [String: String]) -> String {
    values.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: "; ")
}

private func stringValue(_ value: Any?) -> String {
    value as? String ?? (value as? NSNumber)?.stringValue ?? ""
}

private func numberValue(_ value: Any?) -> Double {
    (value as? NSNumber)?.doubleValue ?? Double(value as? String ?? "") ?? 0
}

private func formEncode(_ fields: [String: String]) -> String {
    var components = URLComponents()
    components.queryItems = fields.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
    return (components.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B")
}

private func buildScanLoginURL(indexURL: String) throws -> String {
    guard let source = URLComponents(string: indexURL),
          source.scheme == "https",
          source.host == "bff-pc.qishui.com",
          source.user == nil, source.password == nil,
          let token = source.queryItems?.first(where: { $0.name == "token" })?.value,
          !token.isEmpty else {
        throw HelperError.invalidResponse
    }
    var destination = URLComponents()
    destination.scheme = "https"
    destination.host = "bff-pc.qishui.com"
    destination.path = "/light/invoke/scan_login"
    destination.queryItems = [
        URLQueryItem(name: "token", value: token),
        URLQueryItem(name: "os", value: "Windows"),
        URLQueryItem(name: "computer_name", value: "YesPlayMusic")
    ]
    destination.percentEncodedQuery = destination.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
    guard let url = destination.url else { throw HelperError.invalidResponse }
    return url.absoluteString
}

private func verificationParameters(_ input: Any?, protectingIdentity: Bool = true) throws -> [String: String] {
    guard let input else { return [:] }
    let object: [String: Any]
    if let dict = input as? [String: Any] {
        object = dict
    } else if let text = input as? String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return [:] }
        if let data = trimmed.data(using: .utf8),
           let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            object = dict
        } else {
            guard trimmed.contains("="), !trimmed.hasPrefix("{"),
                  let items = URLComponents(string: "https://api.qishui.com/?" + trimmed)?.queryItems,
                  !items.isEmpty else { throw HelperError.invalidResponse }
            object = items.reduce(into: [:]) { $0[$1.name] = $1.value ?? "" }
        }
    } else {
        throw HelperError.invalidResponse
    }
    let protected: Set<String> = [
        "token", "aid", "cookie", "sessionid", "sessionid_ss", "next",
        "device_id", "did", "install_id", "iid", "mstoken", "account_sdk_source_info"
    ]
    var out: [String: String] = [:]
    for (key, value) in object {
        if protectingIdentity && protected.contains(key.lowercased()) { continue }
        if JSONSerialization.isValidJSONObject(value) {
            let encoded = try JSONSerialization.data(withJSONObject: value)
            out[key] = String(decoding: encoded, as: UTF8.self)
        } else {
            out[key] = stringValue(value)
        }
    }
    return out
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

@MainActor
private final class VerificationBridge: NSObject, WKScriptMessageHandlerWithReply {
    weak var web: WKWebView?
    var isActive = false

    private static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpCookieStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 30
        return URLSession(configuration: configuration)
    }()

    static func isBridgeableURL(_ url: URL) -> Bool {
        guard url.scheme == "https", url.user == nil, url.password == nil,
              url.port == nil || url.port == 443,
              let host = url.host?.lowercased() else { return false }
        return ["auth.zijieapi.com", "bff-pc.qishui.com"].contains(host)
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage,
                               replyHandler: @escaping @MainActor @Sendable (Any?, String?) -> Void) {
        let origin = message.frameInfo.securityOrigin
        guard isActive, let web, message.webView === web, message.frameInfo.isMainFrame,
              origin.protocol == "https", origin.host == "api.qishui.com",
              origin.port == 0 || origin.port == 443,
              let request = Self.buildRequest(from: message.body) else {
            replyHandler(nil, "rejected")
            return
        }
        let store = web.configuration.websiteDataStore.httpCookieStore
        Task { @MainActor in
            do { replyHandler(try await Self.perform(request, store: store), nil) }
            catch { replyHandler(nil, "network") }
        }
    }

    private static func buildRequest(from body: Any) -> URLRequest? {
        guard let object = body as? [String: Any],
              let address = object["url"] as? String,
              let url = URL(string: address),
              isBridgeableURL(url) else { return nil }
        let method = (object["method"] as? String ?? "GET").uppercased()
        guard ["GET", "POST"].contains(method) else { return nil }
        var request = URLRequest(url: url)
        request.httpMethod = method
        let blocked: Set<String> = ["cookie", "cookie2", "host", "origin", "referer", "content-length", "connection", "user-agent"]
        for (name, value) in object["headers"] as? [String: Any] ?? [:] where !blocked.contains(name.lowercased()) && !name.lowercased().hasPrefix("sec-") {
            request.setValue(String(describing: value), forHTTPHeaderField: name)
        }
        if method == "POST", let text = object["body"] as? String {
            request.httpBody = Data(text.utf8)
        }
        if let agent = object["userAgent"] as? String, !agent.isEmpty {
            request.setValue(agent, forHTTPHeaderField: "User-Agent")
        }
        request.setValue("https://api.qishui.com", forHTTPHeaderField: "Origin")
        request.setValue("https://api.qishui.com/", forHTTPHeaderField: "Referer")
        return request
    }

    private static func matchingCookies(_ cookies: [HTTPCookie], for url: URL) -> [HTTPCookie] {
        guard let host = url.host?.lowercased() else { return [] }
        let path = url.path.isEmpty ? "/" : url.path
        return cookies.filter { cookie in
            let domain = cookie.domain.lowercased()
            let bare = domain.hasPrefix(".") ? String(domain.dropFirst()) : domain
            let domainMatches = host == bare || (domain.hasPrefix(".") && host.hasSuffix("." + bare))
            let expired = cookie.expiresDate.map { $0 < Date() } ?? false
            return domainMatches && path.hasPrefix(cookie.path) && !expired
        }
    }

    private static func perform(_ request: URLRequest, store: WKHTTPCookieStore) async throws -> [String: Any] {
        guard let url = request.url else { throw URLError(.badURL) }
        var req = request
        let jar = await withCheckedContinuation { cont in store.getAllCookies { cont.resume(returning: $0) } }
        let header = matchingCookies(jar, for: url).map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
        if !header.isEmpty { req.setValue(header, forHTTPHeaderField: "Cookie") }
        let (data, response) = try await session.data(for: req, delegate: NoRedirectDelegate())
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        let fields = http.allHeaderFields.reduce(into: [String: String]()) {
            $0[String(describing: $1.key)] = String(describing: $1.value)
        }
        for cookie in HTTPCookie.cookies(withResponseHeaderFields: fields, for: http.url ?? url) {
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                store.setCookie(cookie) { cont.resume() }
            }
        }
        let headers = fields.filter { $0.key.lowercased() != "set-cookie" }
            .map { "\($0.key): \($0.value)" }
            .joined(separator: "\r\n")
        return [
            "status": http.statusCode,
            "body": String(decoding: data, as: UTF8.self),
            "headers": headers,
            "url": (http.url ?? url).absoluteString
        ]
    }
}

@MainActor
private final class PassportSession: NSObject, WKNavigationDelegate, NSWindowDelegate {
    struct PassportResponse {
        let body: [String: Any]
        let cookieHeader: String
        let signatureLength: Int
        let msTokenLength: Int
        let browserInfoLength: Int
        let sessionTokenMatches: Bool
    }

    private let web: WKWebView
    private let bridge: VerificationBridge
    private let assetsDir: URL
    private var verifyWindow: NSWindow?
    private var navigation: CheckedContinuation<Void, Error>?
    private var navigationTimeout: Task<Void, Never>?
    private var prepared = false
    private var closed = false

    private static let bridgeName = "ypmVerificationBridge"
    private static let reactAssets: [(name: String, sha256: String)] = [
        ("react.production.min.js", "Ipu/TQ50iCCVZBUsZyNJfxrDk0E2yhaEIz0vqI+kFG8="),
        ("react-dom.production.min.js", "nbMykgB6tsOFJ7OdVmPpdqMFVk4ZsqWocT6issAPUF0=")
    ]

    init(assetsDir: URL) {
        self.assetsDir = assetsDir
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let bridge = VerificationBridge()
        config.userContentController.addScriptMessageHandler(bridge, contentWorld: .page, name: Self.bridgeName)
        self.bridge = bridge
        self.web = WKWebView(frame: NSRect(x: 0, y: 0, width: 480, height: 640), configuration: config)
        super.init()
        bridge.web = web
        web.navigationDelegate = self
    }

    static func isOfficialVerificationURL(_ url: URL) -> Bool {
        guard url.scheme == "https", url.user == nil, url.password == nil,
              let host = url.host?.lowercased() else { return false }
        let allowed = ["qishui.com", "zijieapi.com", "yhgfb-cn-static.com", "bytetos.com", "bytegoofy.com", "bytegecko.com"]
        return allowed.contains { host == $0 || host.hasSuffix("." + $0) }
    }

    static func verificationURL(_ value: Any?) -> URL? {
        var address = ""
        if let text = value as? String {
            address = text.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if let object = value as? [String: Any] {
            var host = (object["host"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if host.lowercased().hasPrefix("https://") { host = String(host.dropFirst(8)) }
            guard !host.isEmpty, !host.contains("/"), !host.contains("@"), !host.contains("?"), !host.contains("#") else { return nil }
            var path = (object["path"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !path.hasPrefix("/") { path = "/" + path }
            address = "https://" + host + path
        } else {
            return nil
        }
        guard !address.isEmpty,
              let url = URL(string: address, relativeTo: URL(string: "https://api.qishui.com/"))?.absoluteURL,
              isOfficialVerificationURL(url) else { return nil }
        return url
    }

    private static func securitySeed() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 88)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw HelperError.initialization("无法生成安全随机数。")
        }
        return Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
    }

    func close() {
        closed = true
        navigationTimeout?.cancel()
        navigationTimeout = nil
        bridge.isActive = false
        hideVerificationWindow()
        web.evaluateJavaScript("window.ypmCancelVerification?.(); window.ypmActivePassportRequest?.abort()", completionHandler: nil)
        web.stopLoading()
        web.configuration.userContentController.removeScriptMessageHandler(forName: Self.bridgeName, contentWorld: .page)
        finishNavigation(.failure(HelperError.cancelled))
    }

    func prepare() async throws {
        guard !closed else { throw HelperError.cancelled }
        if prepared { return }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            navigation = cont
            navigationTimeout = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(20))
                guard let self, self.navigation != nil else { return }
                self.web.stopLoading()
                self.finishNavigation(.failure(HelperError.initialization("连接汽水登录安全域超时。")))
            }
            web.load(URLRequest(url: URL(string: "https://api.qishui.com/")!))
        }
        guard !closed else { throw HelperError.cancelled }
        do {
            let ready = try await web.callAsyncJavaScript(
                Self.bootstrapScript,
                arguments: ["securitySeed": try Self.securitySeed()],
                in: nil,
                contentWorld: .page
            )
            guard ready as? Bool == true else {
                throw HelperError.initialization("汽水登录安全组件初始化失败。")
            }
        } catch let e as HelperError {
            throw e
        } catch {
            throw HelperError.initialization("汽水登录安全组件加载失败，请检查网络连接。")
        }
        prepared = true
    }

    func send(path: String, query: [String: String], form: [String: String]?, portraitId: String) async throws -> PassportResponse {
        try await prepare()
        guard !closed else { throw HelperError.cancelled }
        var components = URLComponents(string: "https://api.qishui.com" + path)!
        components.queryItems = query.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
        guard let url = components.url else { throw HelperError.invalidResponse }

        let bodyText = form.map(formEncode)
        let method = bodyText == nil ? "GET" : "POST"
        var headers: [String: String] = [
            "Accept": "application/json, text/javascript",
            "X-Tt-Passport-Verify-Portrait": portraitId,
            "X-Tt-Passport-Trace-Id": query["biz_trace_id"] ?? randomHex(4)
        ]
        let trace = randomHex(16)
        headers["X-Tt-Trace-Id"] = "00-\(trace)-\(trace.prefix(16))-01"

        let cookies = await allCookies()
        if let csrf = cookies.first(where: { $0.name == "passport_csrf_token" }) ??
                      cookies.first(where: { $0.name == "passport_csrf_token_default" }) {
            headers["X-Tt-Passport-Csrf-Token"] = csrf.value
        }
        if let bodyText {
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            headers["X-Ss-Stub"] = md5HexUpper(bodyText)
        }

        let arguments: [String: Any] = [
            "address": url.absoluteString,
            "method": method,
            "headers": headers,
            "body": bodyText as Any? ?? NSNull()
        ]
        let rawValue: Any?
        do {
            rawValue = try await web.callAsyncJavaScript(Self.sendScript, arguments: arguments, in: nil, contentWorld: .page)
        } catch {
            throw HelperError.network("请求汽水登录接口失败，请检查网络连接。")
        }
        guard !closed else { throw HelperError.cancelled }
        guard let response = rawValue as? [String: Any] else { throw HelperError.invalidResponse }

        let sigLen = (response["signatureLength"] as? NSNumber)?.intValue ?? 0
        let msLen = (response["msTokenLength"] as? NSNumber)?.intValue ?? 0
        let infoLen = (response["browserInfoLength"] as? NSNumber)?.intValue ?? 0
        let tokenMatches = response["sessionTokenMatches"] as? Bool == true
        guard sigLen == 44, msLen == 120, infoLen > 0, tokenMatches else {
            throw HelperError.missingSignature
        }
        let status = (response["status"] as? NSNumber)?.intValue ?? 0
        guard (200..<300).contains(status) else {
            throw HelperError.network("汽水登录接口返回 HTTP \(status)。")
        }
        guard let text = response["text"] as? String,
              let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw HelperError.invalidResponse
        }
        let cookieHeader = await qishuiCookieHeader()
        return PassportResponse(
            body: object,
            cookieHeader: cookieHeader,
            signatureLength: sigLen,
            msTokenLength: msLen,
            browserInfoLength: infoLen,
            sessionTokenMatches: tokenMatches
        )
    }

    func harvestRedirect(_ redirectUrl: String) async {
        guard let url = URL(string: redirectUrl),
              url.scheme == "https",
              url.host == "api.qishui.com" else { return }
        _ = try? await web.callAsyncJavaScript(
            "await fetch(target, { credentials: 'include' }).catch(() => {}); return true;",
            arguments: ["target": url.absoluteString],
            in: nil,
            contentWorld: .page
        )
    }

    func qishuiCookieHeader() async -> String {
        let stored = await allCookies()
        var dict: [String: String] = [:]
        for cookie in stored {
            let domain = cookie.domain.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            if domain == "qishui.com" || domain.hasSuffix(".qishui.com") {
                dict[cookie.name] = cookie.value
            }
        }
        return formatCookieHeader(dict)
    }

    func verify(decision: [String: Any], general: [String: String]) async throws {
        guard let url = Self.verificationURL(decision["url"]) else {
            throw HelperError.verificationUnavailable
        }
        var payload = decision
        payload["url"] = url.absoluteString
        try await prepare()
        guard !closed else { throw HelperError.cancelled }
        try await installReact()
        guard !closed else { throw HelperError.cancelled }

        showVerificationWindow()
        bridge.isActive = true
        defer {
            bridge.isActive = false
            hideVerificationWindow()
        }
        do {
            let result = try await web.callAsyncJavaScript(
                Self.verificationScript,
                arguments: ["decision": payload, "general": general],
                in: nil,
                contentWorld: .page
            )
            guard !closed else { throw HelperError.cancelled }
            guard let object = result as? [String: Any], object["status"] as? Bool == true else {
                throw HelperError.verificationCancelled
            }
        } catch let e as HelperError {
            throw e
        } catch {
            throw HelperError.verificationUnavailable
        }
    }

    private func installReact() async throws {
        let ready = "typeof window.React === 'object' && typeof window.ReactDOM === 'object'"
        if (try? await web.evaluateJavaScript(ready) as? Bool) == true { return }
        for asset in Self.reactAssets {
            let fileUrl = assetsDir.appendingPathComponent(asset.name)
            guard let data = try? Data(contentsOf: fileUrl),
                  Data(SHA256.hash(data: data)).base64EncodedString() == asset.sha256,
                  let source = String(data: data, encoding: .utf8) else {
                throw HelperError.verificationUnavailable
            }
            _ = try await web.evaluateJavaScript(source + "\n;true")
        }
        guard (try? await web.evaluateJavaScript(ready) as? Bool) == true else {
            throw HelperError.verificationUnavailable
        }
    }

    private func showVerificationWindow() {
        if verifyWindow == nil {
            let win = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 480, height: 640),
                styleMask: [.titled, .closable, .resizable],
                backing: .buffered,
                defer: false
            )
            win.title = "汽水音乐安全验证"
            win.isReleasedWhenClosed = false
            win.contentView = web
            win.delegate = self
            win.center()
            verifyWindow = win
        }
        NSApp.setActivationPolicy(.regular)
        verifyWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func hideVerificationWindow() {
        verifyWindow?.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
    }

    func windowWillClose(_ notification: Notification) {
        web.evaluateJavaScript("window.ypmVerificationCancelled=true; window.ypmCancelVerification?.()", completionHandler: nil)
    }

    private func allCookies() async -> [HTTPCookie] {
        await withCheckedContinuation { cont in
            web.configuration.websiteDataStore.httpCookieStore.getAllCookies { cont.resume(returning: $0) }
        }
    }

    private func finishNavigation(_ result: Result<Void, Error>) {
        navigationTimeout?.cancel()
        navigationTimeout = nil
        let cont = navigation
        navigation = nil
        cont?.resume(with: result)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        finishNavigation(.success(()))
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        finishNavigation(.failure(HelperError.initialization("汽水登录安全页加载失败。")))
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        finishNavigation(.failure(HelperError.initialization("无法连接汽水登录安全域。")))
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        prepared = false
        finishNavigation(.failure(HelperError.initialization("登录网页进程异常退出。")))
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if navigationAction.targetFrame?.isMainFrame == false,
           let url = navigationAction.request.url,
           url.absoluteString == "about:blank" || Self.isOfficialVerificationURL(url) {
            decisionHandler(.allow)
            return
        }
        guard let url = navigationAction.request.url,
              url.scheme == "https",
              url.host == "api.qishui.com" else {
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    private static let bootstrapScript = #"""
    if (location.origin !== 'https://api.qishui.com') throw new Error('origin');
    if (!/^[A-Za-z0-9_-]{118}==$/.test(securitySeed)) throw new Error('security context');
    localStorage.setItem('xmst', securitySeed);
    localStorage.setItem('xmsty', securitySeed);
    window.ypmPassportToken = securitySeed;
    let estimate = {};
    try { estimate = await navigator.storage.estimate(); } catch (_) {}
    let storageSize = 0;
    for (let i = 0; i < localStorage.length; i++) storageSize += (localStorage.getItem(localStorage.key(i)) || '').length;
    let permissions = [];
    try {
        const permission = await navigator.permissions.query({name:'notifications'});
        permissions = [{name:'notifications',state:permission.state}];
    } catch (_) {}
    let graphics = {};
    try {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl');
        const extension = gl?.getExtension('WEBGL_debug_renderer_info');
        if (extension) graphics = {vendor:gl.getParameter(extension.UNMASKED_VENDOR_WEBGL),renderer:gl.getParameter(extension.UNMASKED_RENDERER_WEBGL)};
    } catch (_) {}
    const timing = performance.getEntriesByType('navigation')[0] || {};
    const context = {
        hardwareConcurrency:navigator.hardwareConcurrency, webdriver:Boolean(navigator.webdriver),
        chromedriver:typeof window.chromedriver !== 'undefined', shelldriver:typeof window.shelldriver !== 'undefined',
        plugins:navigator.plugins?.length || 0, permissions,
        innerHeight:window.innerHeight, innerWidth:window.innerWidth, outerHeight:window.outerHeight, outerWidth:window.outerWidth,
        stoargeStatus:{
            indexedDB:{idb:typeof indexedDB,open:typeof indexedDB?.open,indexedDB:typeof indexedDB,IDBKeyRange:typeof IDBKeyRange,
                openDatabase:typeof window.openDatabase,isSafari:/Safari/.test(navigator.userAgent) && !/Chrome/.test(navigator.userAgent),hasFetch:typeof fetch === 'function'},
            localStorage:{isSupportLStorage:true,size:storageSize,write:true},
            storageQuotaStatus:{usage:estimate.usage,quota:estimate.quota,isPrivate:Boolean(estimate.quota && estimate.quota < 120000000)}
        },
        webgl:graphics, notificationPermission:window.Notification?.permission || 'none',
        performance:{timeOrigin:performance.timeOrigin,usedJSHeapSize:performance.memory?.usedJSHeapSize || 'unsupport',
            navigationTiming:{decodedBodySize:timing.decodedBodySize,entryType:timing.entryType,initiatorType:timing.initiatorType,
                name:timing.name,renderBlockingStatus:timing.renderBlockingStatus,serverTiming:(timing.serverTiming||[]).map(t=>t.name).join(','),guleStart:'none',guleDuration:'none'}},
        request_host:'resources', request_pathname:'/main.asar/main.html',
        browser:{t:String(Date.now()).split('').reverse().join(''),bit_protocol:'false',bit_helper:false}
    };
    const bytes = new TextEncoder().encode(JSON.stringify(context));
    window.ypmPassportSourceInfo = Array.from(bytes,b=>(b^5).toString(16)).join('');
    window.ypmPassportSignatureLength = 0;

    const bridgeHosts = new Set(['auth.zijieapi.com','bff-pc.qishui.com']);
    const bridgeTarget = address => {
        try {
            const parsed = new URL(String(address), location.href);
            return parsed.protocol === 'https:' && !parsed.username && !parsed.password && bridgeHosts.has(parsed.hostname) ? parsed.href : null;
        } catch (_) { return null; }
    };
    const bridgeSend = request => {
        const handler = window.webkit?.messageHandlers?.ypmVerificationBridge;
        if (!handler) return Promise.reject(new Error('bridge unavailable'));
        return handler.postMessage({...request, userAgent:navigator.userAgent});
    };
    const nativeOpen = XMLHttpRequest.prototype.open;
    const nativeSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    const nativeSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function(method, address) {
        const parsed = new URL(address, location.href);
        if (parsed.origin === location.origin && (parsed.pathname.startsWith('/passport/web/') || parsed.pathname.startsWith('/passport/safe/pack_verify_ways_data'))) {
            window.ypmPassportSignatureLength = (parsed.searchParams.get('a_bogus') || '').length;
            window.ypmPassportTokenLength = (parsed.searchParams.get('msToken') || '').length;
            window.ypmPassportTokenMatches = parsed.searchParams.get('msToken') === window.ypmPassportToken;
        }
        this.ypmBridgeTarget = bridgeTarget(address);
        this.ypmBridgeMethod = String(method || 'GET').toUpperCase();
        this.ypmBridgeHeaders = {};
        return nativeOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.setRequestHeader = function(name, value) {
        if (this.ypmBridgeTarget) this.ypmBridgeHeaders[String(name)] = String(value);
        return nativeSetHeader.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function(body) {
        if (!this.ypmBridgeTarget) return nativeSend.apply(this, arguments);
        const xhr = this;
        const define = (name, value) => { try { Object.defineProperty(xhr, name, {configurable:true, value}); } catch (_) {} };
        const emit = name => { try { xhr.dispatchEvent(new Event(name)); } catch (_) {} };
        bridgeSend({method:xhr.ypmBridgeMethod, url:xhr.ypmBridgeTarget, headers:xhr.ypmBridgeHeaders, body:body == null ? null : String(body)}).then(response => {
            const text = String(response.body || '');
            let parsed = text;
            if (xhr.responseType === 'json') { try { parsed = JSON.parse(text); } catch (_) { parsed = null; } }
            const headers = String(response.headers || '');
            define('status', Number(response.status) || 0);
            define('statusText', '');
            define('responseText', text);
            define('response', parsed);
            define('responseURL', String(response.url || xhr.ypmBridgeTarget));
            define('readyState', 4);
            xhr.getAllResponseHeaders = () => headers;
            xhr.getResponseHeader = name => {
                const wanted = String(name || '').toLowerCase();
                const line = headers.split(/\r?\n/).find(item => item.toLowerCase().startsWith(wanted + ':'));
                return line ? line.slice(line.indexOf(':') + 1).trim() : null;
            };
            emit('readystatechange'); emit('load'); emit('loadend');
        }).catch(() => {
            define('status', 0);
            define('readyState', 4);
            emit('readystatechange'); emit('error'); emit('loadend');
        });
    };
    const nativeFetch = window.fetch;
    window.fetch = function(input, init) {
        const address = typeof input === 'string' || input instanceof URL ? String(input) : input?.url;
        const target = bridgeTarget(address);
        if (!target) return nativeFetch.apply(this, arguments);
        const request = new Request(input, init);
        const method = request.method.toUpperCase();
        return (method === 'GET' || method === 'HEAD' ? Promise.resolve(null) : request.text()).then(body =>
            bridgeSend({method, url:target, headers:Object.fromEntries(request.headers.entries()), body})
        ).then(response => {
            const status = Number(response.status) || 0;
            if (status < 200 || status > 599) throw new TypeError('Failed to fetch');
            const headers = new Headers();
            for (const line of String(response.headers || '').split(/\r?\n/)) {
                const index = line.indexOf(':');
                if (index > 0) { try { headers.append(line.slice(0, index).trim(), line.slice(index + 1).trim()); } catch (_) {} }
            }
            const empty = [101, 204, 205, 304].includes(status) || method === 'HEAD';
            return new Response(empty ? null : String(response.body || ''), {status, headers});
        }, () => { throw new TypeError('Failed to fetch'); });
    };
    await new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.charset = 'utf-8';
        const timeout = setTimeout(() => reject(new Error('sdk timeout')), 15000);
        script.src = 'https://lf-headquarters-speed.yhgfb-cn-static.com/obj/rc-client-security/web/stable/1.0.0.41/bdms.js';
        script.onload = () => { clearTimeout(timeout); resolve(); };
        script.onerror = () => { clearTimeout(timeout); reject(new Error('sdk unavailable')); };
        document.head.appendChild(script);
    });
    if (typeof window.bdms?.init !== 'function') throw new Error('sdk unavailable');
    await window.bdms.init({aid: 386088, paths: ['/passport']});
    // Best-effort ttwid initialization (matches official desktop app startup).
    try {
        const opt = {aid:386088, service:'api.qishui.com', host:'https://api.qishui.com', unionHost:'', union:false, needFid:false};
        const r1 = await nativeFetch('/ttwid/check/', {method:'POST', credentials:'include', headers:{'Content-Type':'application/json'}, body:JSON.stringify({...opt, fid:'', migrate_priority:0})});
        if (r1.ok) {
            const j1 = await r1.json().catch(() => null);
            if (j1 && Number(j1.status_code) > 1001) {
                await nativeFetch('/ttwid/register/', {method:'POST', credentials:'include', headers:{'Content-Type':'application/json'}, body:JSON.stringify({...opt, migrate_info:j1.migrate_info, fid:''})});
            }
        }
    } catch (_) {}
    return true;
    """#

    private static let sendScript = #"""
    const destination = new URL(address);
    if (destination.origin !== location.origin || !(destination.pathname.startsWith('/passport/web/') || destination.pathname.startsWith('/passport/safe/pack_verify_ways_data'))) throw new Error('destination');
    if (!window.ypmPassportToken || !window.ypmPassportSourceInfo) throw new Error('security context');
    destination.searchParams.set('msToken', window.ypmPassportToken);
    destination.searchParams.set('account_sdk_source_info', window.ypmPassportSourceInfo);
    window.ypmPassportSignatureLength = 0;
    window.ypmPassportTokenLength = 0;
    window.ypmPassportTokenMatches = false;
    return await new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        window.ypmActivePassportRequest = xhr;
        xhr.open(method, destination.href, true);
        xhr.withCredentials = true;
        xhr.timeout = 20000;
        for (const [name, value] of Object.entries(headers)) xhr.setRequestHeader(name, String(value));
        xhr.onload = () => resolve({
            status: xhr.status,
            text: xhr.responseText,
            signatureLength: window.ypmPassportSignatureLength,
            msTokenLength: window.ypmPassportTokenLength,
            browserInfoLength: window.ypmPassportSourceInfo.length,
            sessionTokenMatches: window.ypmPassportTokenMatches
        });
        xhr.onerror = () => reject(new Error('network'));
        xhr.onabort = () => reject(new Error('cancelled'));
        xhr.ontimeout = () => reject(new Error('timeout'));
        xhr.send(body === null ? null : body);
    });
    """#

    private static let verificationScript = #"""
    window.ypmVerificationCancelled = false;
    const setMeta = (selector, create) => { document.head.querySelectorAll(selector).forEach(n => n.remove()); document.head.prepend(create()); };
    setMeta('meta[name="viewport"]', () => Object.assign(document.createElement('meta'), {name:'viewport', content:'width=device-width,initial-scale=1,viewport-fit=cover'}));
    setMeta('meta[charset]', () => { const m = document.createElement('meta'); m.setAttribute('charset', 'utf-8'); return m; });
    if (!document.getElementById('ypm-verify-style')) {
        const style = document.createElement('style');
        style.id = 'ypm-verify-style';
        style.textContent = 'html,body{margin:0;padding:0;width:100%;height:100%;}';
        document.head.appendChild(style);
    }
    const resource = new URL(decision.url);
    const allowed = ['qishui.com','zijieapi.com','yhgfb-cn-static.com','bytetos.com','bytegoofy.com','bytegecko.com'];
    if (resource.protocol !== 'https:' || !allowed.some(h => resource.hostname === h || resource.hostname.endsWith('.' + h))) throw new Error('verification origin');
    const load = address => new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.charset = 'utf-8';
        script.crossOrigin = 'anonymous';
        script.src = address;
        const timeout = setTimeout(() => reject(new Error('component timeout')), 15000);
        script.onload = () => { clearTimeout(timeout); resolve(); };
        script.onerror = () => { clearTimeout(timeout); reject(new Error('component unavailable')); };
        document.head.appendChild(script);
    });
    if (!window.React || !window.ReactDOM) throw new Error('react unavailable');
    window.ucSecondVerifyReact = window.React;
    window.ucSecondVerifyReactDom = window.ReactDOM;
    let event = {};
    if (typeof decision.event_params === 'string') { try { event = JSON.parse(decision.event_params); } catch (_) {} }
    else if (decision.event_params && typeof decision.event_params === 'object') event = decision.event_params;
    resource.searchParams.set('aid', '386088');
    resource.searchParams.set('verify_reason', String(event.verify_reason || ''));
    resource.searchParams.set('verify_scene', String(event.verify_scene || ''));
    window.$$account_verify_portrait_id = String(decision.verify_portrait_id || '');
    if (typeof window.ucWebSecondVerify !== 'function') await load(resource.href);
    if (typeof window.ucWebSecondVerify !== 'function') throw new Error('verification unavailable');
    if (window.ypmVerificationCancelled) return {status: false};
    document.body.replaceChildren();
    return await new Promise(resolve => {
        let finished = false;
        const timer = setTimeout(() => finish({status: false}), 300000);
        const finish = result => {
            if (finished) return;
            finished = true; clearTimeout(timer); window.ypmCancelVerification = null;
            resolve({status: result?.status === true});
        };
        window.ypmCancelVerification = () => finish({status: false});
        window.ucWebSecondVerify({
            ...decision, aid: 386088, isNewVerifyUI: true, event_params: event, generalParams: general,
            verifyFinishCallback: finish,
            newSecondVerifyWebOptions: {host: 'https://api.qishui.com', verifyAppName: '汽水音乐移动端'},
            newSecondVerificationCall: {reportAppLog: () => {}},
            fun: decision.verify_from === 'verify_center' ? 'verify_center' : 'verify',
            uc_account_verify_version: '1.0.29',
            monitorTime: {startTime: Date.now(), fetchEndTime: Date.now(), scriptLoadStartTime: 0, scriptLoadEndTime: Date.now(), renderStartTime: Date.now()}
        });
    });
    """#
}

@MainActor
private final class LoginRunner {
    private let config: StartConfig
    private let session: PassportSession
    private var cancelled = false

    init(config: StartConfig, assetsDir: URL) {
        self.config = config
        self.session = PassportSession(assetsDir: assetsDir)
    }

    func cancel() {
        cancelled = true
        session.close()
    }

    private func commonQuery() -> [String: String] {
        [
            "aid": "386088",
            "passport_jssdk_version": "2.4.13",
            "passport_jssdk_type": "normal",
            "is_from_ttaccountsdk": "1",
            "language": "zh",
            "account_sdk_source": "web",
            "p_js_v": "2.4.13",
            "p_js_t": "pro",
            "p_zt": "3.3.5",
            "p_ver": "1.0.29",
            "p_bd": "1.0.0.41",
            "is_from_iesaccountsaas": "1",
            "request_host": "app%3A%2F%2Fresources",
            "is_new_login": "1",
            "device_platform": "PC",
            "version_code": "3.5.2",
            "device_id": config.deviceId,
            "did": config.deviceId,
            "install_id": config.installId,
            "iid": config.installId,
            "biz_trace_id": randomHex(4)
        ]
    }

    func run() async {
        do {
            emit(["type": "status", "message": "正在初始化汽水登录安全环境…"])
            let cookie = try await performLogin()
            session.close()
            emit(["type": "complete", "cookie": cookie])
            exit(0)
        } catch HelperError.cancelled {
            session.close()
            exit(0)
        } catch let err as HelperError {
            session.close()
            let (code, message) = describe(err)
            emit(["type": "error", "code": code, "message": message])
            exit(1)
        } catch {
            session.close()
            emit(["type": "error", "code": "failed", "message": "汽水扫码登录失败，请稍后重试。"])
            exit(1)
        }
    }

    private func describe(_ error: HelperError) -> (String, String) {
        switch error {
        case .initialization(let msg): return ("init", msg)
        case .missingSignature: return ("signature", "汽水登录安全校验未就绪，请稍后重试。")
        case .network(let msg): return ("network", msg)
        case .invalidResponse: return ("invalid", "汽水音乐返回的数据格式异常。")
        case .verificationCancelled: return ("cancelled", "安全验证已取消，请重新登录。")
        case .verificationUnavailable: return ("verify", "汽水安全验证组件暂时不可用，请稍后重试。")
        case .loginRejected(let code, let message): return (String(code), message)
        case .expired: return ("expired", "二维码已过期，请重新登录。")
        case .cancelled: return ("cancelled", "登录已取消。")
        }
    }

    private func performLogin() async throws -> String {
        let timeoutSec = Double(min(max(config.timeoutMs ?? 480_000, 15_000), 540_000)) / 1000.0
        let deadline = Date().addingTimeInterval(timeoutSec)
        var reportedReady = false

        for _ in 0..<3 {
            guard !cancelled, Date() < deadline else { throw HelperError.expired }
            var createQuery = commonQuery()
            createQuery["next"] = "https://api.qishui.com"
            createQuery["need_logo"] = "false"
            createQuery["need_short_url"] = "false"
            let created = try await session.send(
                path: "/passport/web/get_qrcode/",
                query: createQuery,
                form: nil,
                portraitId: config.portraitId
            )
            if !reportedReady {
                reportedReady = true
                emit([
                    "type": "ready",
                    "signatureLength": created.signatureLength,
                    "msTokenLength": created.msTokenLength,
                    "browserInfoLength": created.browserInfoLength,
                    "sessionTokenMatches": created.sessionTokenMatches
                ])
            }
            let data = created.body["data"] as? [String: Any] ?? created.body
            let createCode = Int(numberValue(data["error_code"] ?? created.body["error_code"]))
            guard createCode == 0 else {
                throw HelperError.loginRejected(code: createCode, message: "获取汽水登录二维码失败（\(createCode)），请稍后重试。")
            }
            let token = stringValue(data["token"])
            guard !token.isEmpty else { throw HelperError.invalidResponse }
            let qr = try buildScanLoginURL(indexURL: stringValue(data["qrcode_index_url"]))
            let rawExpiry = numberValue(data["expire_time"])
            var expiresAt = rawExpiry > 1_000_000_000
                ? Date(timeIntervalSince1970: rawExpiry)
                : Date().addingTimeInterval(rawExpiry > 0 ? min(rawExpiry, 600) : 180)
            emit(["type": "qr", "qr": qr])

            var scanned = false
            var transientFailures = 0
            var nextPollAt = Date.distantPast
            var reportedWaiting = false

            while !cancelled && Date() < min(deadline, expiresAt) {
                try? await Task.sleep(for: .seconds(2))
                guard !cancelled else { throw HelperError.cancelled }
                if Date() < nextPollAt { continue }

                let pollForm: [String: String] = [
                    "token": token,
                    "need_logo": "false",
                    "need_short_url": "false",
                    "is_frontier": "true",
                    "is_new_login": "1",
                    "next": "https://api.qishui.com"
                ]
                var poll = try await session.send(
                    path: "/passport/web/check_qrconnect/",
                    query: commonQuery(),
                    form: pollForm,
                    portraitId: config.portraitId
                )
                guard !cancelled else { throw HelperError.cancelled }

                var pollData = poll.body["data"] as? [String: Any] ?? poll.body
                var code = Int(numberValue(pollData["error_code"] ?? poll.body["error_code"] ?? poll.body["status_code"]))

                if code == 2046 {
                    expiresAt = max(expiresAt, Date().addingTimeInterval(300))
                    var decision = poll.body.merging(pollData) { _, inner in inner }
                    decision["data"] = nil
                    decision["verify_portrait_id"] = decision["verify_portrait_id"] ?? config.portraitId
                    let general: [String: String] = [
                        "device_id": config.deviceId,
                        "install_id": config.installId,
                        "did": config.deviceId,
                        "iid": config.installId,
                        "device_platform": "PC",
                        "version_code": "3.5.2"
                    ]
                    if stringValue(decision["verify_from"]) == "verify_center" {
                        var packPayload = decision
                        packPayload["aid"] = "386088"
                        packPayload["is_login"] = nil
                        for (k, v) in general { packPayload[k] = v }
                        let packForm = try verificationParameters(packPayload, protectingIdentity: false)
                        let expanded = try await session.send(
                            path: "/passport/safe/pack_verify_ways_data/",
                            query: commonQuery(),
                            form: packForm,
                            portraitId: config.portraitId
                        )
                        let expData = expanded.body["data"] as? [String: Any] ?? expanded.body
                        decision.merge(expData) { _, new in new }
                    }
                    let bizParams = try verificationParameters(decision["biz_params"], protectingIdentity: true)
                    emit(["type": "verifying"])
                    try await session.verify(decision: decision, general: general)
                    guard !cancelled else { throw HelperError.cancelled }

                    var retryForm = pollForm
                    retryForm.merge(bizParams) { old, _ in old }
                    var retryQuery = commonQuery()
                    retryQuery["isResend"] = "true"
                    poll = try await session.send(
                        path: "/passport/web/check_qrconnect/",
                        query: retryQuery,
                        form: retryForm,
                        portraitId: config.portraitId
                    )
                    pollData = poll.body["data"] as? [String: Any] ?? poll.body
                    code = Int(numberValue(pollData["error_code"] ?? poll.body["error_code"] ?? poll.body["status_code"]))
                }

                let status = stringValue(pollData["status"] ?? pollData["qr_status"] ?? poll.body["status"]).lowercased()
                if ["expired", "timeout", "-1"].contains(status) || [2, 10001].contains(code) {
                    break
                }
                if ["cancelled", "canceled"].contains(status) {
                    throw HelperError.cancelled
                }
                if ["1", "2", "scanned", "scaned", "3", "confirmed", "confirm", "success"].contains(status) {
                    scanned = true
                }
                if code != 0 {
                    if code == 7 || (code == 1049 && scanned) {
                        transientFailures += 1
                        if transientFailures <= 3 {
                            nextPollAt = Date().addingTimeInterval(5)
                            continue
                        }
                    }
                    throw HelperError.loginRejected(
                        code: code,
                        message: "汽水音乐扫码登录未通过（\(code)），请刷新二维码后重试。"
                    )
                }
                transientFailures = 0

                if status == "new" || status == "unscanned" {
                    if !reportedWaiting {
                        reportedWaiting = true
                        emit(["type": "waiting", "code": 0])
                    }
                    continue
                }
                if ["1", "2", "scanned", "scaned"].contains(status) {
                    emit(["type": "scanned"])
                    continue
                }
                if ["3", "confirmed", "confirm", "success"].contains(status) {
                    var merged = cookieDictionary(poll.cookieHeader)
                    merged.merge(cookieDictionary(stringValue(pollData["session_cookie"]))) { _, new in new }
                    if merged["sessionid"] == nil && merged["sessionid_ss"] == nil {
                        let redirect = stringValue(pollData["redirect_url"])
                        if !redirect.isEmpty {
                            await session.harvestRedirect(redirect)
                            let updated = await session.qishuiCookieHeader()
                            merged.merge(cookieDictionary(updated)) { _, new in new }
                        }
                    }
                    let accountCookies = filteredAccountCookies(merged)
                    if accountCookies["sessionid"] != nil || accountCookies["sessionid_ss"] != nil {
                        return formatCookieHeader(accountCookies)
                    }
                    // Confirmation may arrive slightly before cookie issuance; keep polling.
                    continue
                }
            }
        }
        throw HelperError.expired
    }
}

@main
struct QishuiLoginApp {
    @MainActor
    static func main() {
        let firstArg = CommandLine.arguments.dropFirst().first
        if firstArg == "--decrypt" {
            exit(QishuiAudioDecryptCLI.run())
        }
        if firstArg == "--proxy" {
            exit(QishuiAudioProxyCLI.run())
        }

        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)

        guard let line = readLine(strippingNewline: true),
              let data = line.data(using: .utf8),
              let config = try? JSONDecoder().decode(StartConfig.self, from: data),
              config.deviceId.count == 16, config.deviceId.allSatisfy(\.isNumber),
              config.installId.count == 15, config.installId.allSatisfy(\.isNumber),
              config.portraitId.hasSuffix(".login") else {
            emit(["type": "error", "code": "setup", "message": "登录组件收到无效设备参数，请重新登录。"])
            exit(1)
        }

        let execURL = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
        let assetsDir: URL
        if let custom = config.assetsDir, !custom.isEmpty {
            assetsDir = URL(fileURLWithPath: custom)
        } else {
            assetsDir = execURL
                .deletingLastPathComponent() // darwin-arm64
                .deletingLastPathComponent() // bin
                .deletingLastPathComponent() // plugin root
                .appendingPathComponent("native/assets", isDirectory: true)
        }

        let runner = LoginRunner(config: config, assetsDir: assetsDir)

        // Watch stdin EOF so closing stdin or terminating parent stops helper cleanly.
        DispatchQueue.global(qos: .utility).async {
            while readLine() != nil {}
            DispatchQueue.main.async {
                runner.cancel()
                exit(0)
            }
        }

        Task { @MainActor in
            await runner.run()
        }
        app.run()
    }
}
