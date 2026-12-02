// SPDX-License-Identifier: AGPL-3.0-or-later
// Native macOS ARM64 localhost streaming CENC MP4 decrypt proxy for ypm-plugin-qishui.
// Invoked via `bin/darwin-arm64/qishui-login --proxy`.
// - Binds strictly to 127.0.0.1:<ephemeral> (never 0.0.0.0)
// - Control plane runs exclusively over private stdin/stdout NDJSON
// - Shares one actor-isolated segment cache across concurrent mpv & AudioDiskCache readers
// - Exits cleanly on stdin EOF or 10-minute idle timeout (zero zombie processes)
import Foundation
import Network
import Security

private struct ProxyControlCommand: Decodable {
    let type: String
    let id: String?
    let urls: [String]?
    let playAuth: String?
    let expectedSize: Int?
    let userAgent: String?
}

private final class AtomicStdoutWriter: @unchecked Sendable {
    private let lock = NSLock()

    func emit(_ object: [String: Any]) {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              var line = String(data: data, encoding: .utf8) else { return }
        line.append("\n")
        let bytes = Data(line.utf8)
        lock.lock()
        FileHandle.standardOutput.write(bytes)
        fflush(stdout)
        lock.unlock()
    }
}

private func randomTokenHex(_ byteCount: Int) -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    return bytes.map { String(format: "%02x", $0) }.joined()
}

private func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
    let a = Array(lhs.utf8)
    let b = Array(rhs.utf8)
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count {
        diff |= a[i] ^ b[i]
    }
    return diff == 0
}

private func parseContentRangeTotal(_ header: String?) -> Int? {
    guard let header, let slash = header.lastIndex(of: "/") else { return nil }
    let tail = header[header.index(after: slash)...].trimmingCharacters(in: .whitespaces)
    return Int(tail)
}

private func fetchRangeFromURL(
    url: URL,
    range: Range<Int>,
    expectedTotalSize: Int?,
    session: URLSession,
    userAgent: String
) async throws -> (data: Data, totalSize: Int, statusCode: Int) {
    for attempt in 1...2 {
        try Task.checkCancellation()
        do {
            var req = URLRequest(url: url)
            req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
            req.setValue("bytes=\(range.lowerBound)-\(range.upperBound - 1)", forHTTPHeaderField: "Range")
            let (data, response) = try await session.data(for: req)
            guard let http = response as? HTTPURLResponse else {
                throw AudioDecryptError.downloadFailed("无效响应")
            }
            if http.statusCode == 206 {
                let total = parseContentRangeTotal(http.value(forHTTPHeaderField: "Content-Range"))
                    ?? expectedTotalSize
                    ?? (range.lowerBound + data.count)
                if let exp = expectedTotalSize, total != exp {
                    throw AudioDecryptError.downloadFailed("分片总长不一致")
                }
                guard !data.isEmpty, data.count <= range.count else {
                    throw AudioDecryptError.downloadFailed("分片长度异常")
                }
                return (data, total, 206)
            }
            if http.statusCode == 200 && range.lowerBound == 0 {
                guard !data.isEmpty, data.count <= maxAudioBytes else {
                    throw AudioDecryptError.downloadFailed("音频长度异常")
                }
                return (data, data.count, 200)
            }
            if (http.statusCode == 429 || http.statusCode >= 500) && attempt < 2 {
                try await Task.sleep(nanoseconds: 150_000_000)
                continue
            }
            throw AudioDecryptError.downloadFailed("HTTP \(http.statusCode)")
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            try Task.checkCancellation()
            if attempt < 2 {
                try await Task.sleep(nanoseconds: 150_000_000)
                continue
            }
            throw error
        }
    }
    throw AudioDecryptError.downloadFailed("分段拉取失败")
}

private func fetchExactSegmentData(
    urls: [URL],
    range: Range<Int>,
    totalSize: Int,
    session: URLSession,
    userAgent: String
) async throws -> Data {
    var lastError: Error = AudioDecryptError.downloadFailed("分段下载失败")
    for url in urls {
        try Task.checkCancellation()
        do {
            let (data, _, status) = try await fetchRangeFromURL(
                url: url,
                range: range,
                expectedTotalSize: totalSize,
                session: session,
                userAgent: userAgent
            )
            if status == 206 && data.count == range.count {
                return data
            }
            if status == 200 && range.upperBound <= data.count {
                return Data(data[range])
            }
            lastError = AudioDecryptError.downloadFailed("分段长度不匹配")
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            lastError = error
        }
    }
    throw lastError
}

/// Actor-isolated single-track streaming session shared by mpv and YesPlayMusic AudioDiskCache.
private actor StreamSession {
    let plan: MP4CencPlan
    let totalSize: Int
    let format: String

    private let key: Data
    private let urls: [URL]
    private let userAgent: String
    private let urlSession: URLSession
    private let prefetchWindow = 6

    private var decryptedSegments: [Int: Data]
    private var inflightSegments: [Int: Task<Data, Error>] = [:]
    private var isCancelled = false

    init(
        plan: MP4CencPlan,
        key: Data,
        urls: [URL],
        userAgent: String,
        urlSession: URLSession,
        initialSegments: [Int: Data]
    ) {
        self.plan = plan
        self.totalSize = plan.totalSize
        self.format = plan.originalFourCC
        self.key = key
        self.urls = urls
        self.userAgent = userAgent
        self.urlSession = urlSession
        self.decryptedSegments = initialSegments
    }

    func startInitialPrefetch() {
        schedulePrefetch(after: 0)
    }

    func segmentData(_ index: Int) async throws -> Data {
        guard !isCancelled else { throw CancellationError() }
        guard index >= 0 && index < plan.segments.count else {
            throw AudioDecryptError.invalidContainer
        }
        schedulePrefetch(after: index)
        if let ready = decryptedSegments[index] {
            return ready
        }
        if let existing = inflightSegments[index] {
            return try await existing.value
        }
        let task = launchSegmentTask(index)
        return try await task.value
    }

    func cancelAll() {
        isCancelled = true
        for task in inflightSegments.values {
            task.cancel()
        }
        inflightSegments.removeAll()
        decryptedSegments.removeAll()
    }

    private func schedulePrefetch(after currentIndex: Int) {
        guard !isCancelled else { return }
        let start = currentIndex + 1
        let end = min(plan.segments.count - 1, currentIndex + prefetchWindow)
        guard start <= end else { return }
        for idx in start...end {
            if decryptedSegments[idx] == nil && inflightSegments[idx] == nil {
                _ = launchSegmentTask(idx)
            }
        }
    }

    private func launchSegmentTask(_ index: Int) -> Task<Data, Error> {
        let segment = plan.segments[index]
        let planCopy = plan
        let keyCopy = key
        let urlsCopy = urls
        let ua = userAgent
        let netSession = urlSession
        let total = totalSize

        let task = Task<Data, Error> {
            var raw = try await fetchExactSegmentData(
                urls: urlsCopy,
                range: segment.byteRange,
                totalSize: total,
                session: netSession,
                userAgent: ua
            )
            try Task.checkCancellation()
            try decryptSegmentInPlace(&raw, segment: segment, plan: planCopy, key: keyCopy)
            return raw
        }
        inflightSegments[index] = task

        Task { [weak self] in
            let outcome: Result<Data, Error>
            do {
                outcome = .success(try await task.value)
            } catch {
                outcome = .failure(error)
            }
            await self?.finishSegmentTask(index: index, outcome: outcome)
        }
        return task
    }

    private func finishSegmentTask(index: Int, outcome: Result<Data, Error>) {
        inflightSegments.removeValue(forKey: index)
        guard !isCancelled else { return }
        if case .success(let data) = outcome {
            decryptedSegments[index] = data
        }
    }
}

private actor StreamRegistry {
    private let maxSessions = 3
    private var sessions: [String: StreamSession] = [:]
    private var lruOrder: [String] = []
    private var activeClients = 0
    private var lastActivityAt = CFAbsoluteTimeGetCurrent()

    func register(token: String, session: StreamSession) async {
        lastActivityAt = CFAbsoluteTimeGetCurrent()
        if let previous = sessions[token] {
            await previous.cancelAll()
        }
        sessions[token] = session
        lruOrder.removeAll { $0 == token }
        lruOrder.append(token)

        while lruOrder.count > maxSessions {
            let evictedToken = lruOrder.removeFirst()
            if let evicted = sessions.removeValue(forKey: evictedToken) {
                await evicted.cancelAll()
            }
        }
    }

    func session(for token: String) -> StreamSession? {
        lastActivityAt = CFAbsoluteTimeGetCurrent()
        guard let found = sessions[token] else { return nil }
        lruOrder.removeAll { $0 == token }
        lruOrder.append(token)
        return found
    }

    func clientEntered() {
        activeClients += 1
        lastActivityAt = CFAbsoluteTimeGetCurrent()
    }

    func clientLeft() {
        activeClients = max(0, activeClients - 1)
        lastActivityAt = CFAbsoluteTimeGetCurrent()
    }

    func clearAll() async {
        lastActivityAt = CFAbsoluteTimeGetCurrent()
        let current = Array(sessions.values)
        sessions.removeAll()
        lruOrder.removeAll()
        for s in current {
            await s.cancelAll()
        }
    }

    func isIdleExpired(idleSeconds: Double) -> Bool {
        activeClients == 0 && (CFAbsoluteTimeGetCurrent() - lastActivityAt) >= idleSeconds
    }
}

private func buildStreamingSession(
    urls: [URL],
    key: Data,
    expectedSize: Int,
    userAgent: String,
    urlSession: URLSession
) async throws -> (session: StreamSession, headerMs: Double) {
    let t0 = CFAbsoluteTimeGetCurrent()
    let maxHeaderBytes = 4 * 1024 * 1024
    let initialProbeBytes = 256 * 1024
    var lastError: Error = AudioDecryptError.downloadFailed("音频首部拉取失败")

    for url in urls {
        do {
            let probeEnd = expectedSize > 0 ? min(expectedSize, initialProbeBytes) : initialProbeBytes
            let first = try await fetchRangeFromURL(
                url: url,
                range: 0..<probeEnd,
                expectedTotalSize: expectedSize > 0 ? expectedSize : nil,
                session: urlSession,
                userAgent: userAgent
            )
            var buffer = first.data
            let totalSize = first.totalSize
            guard totalSize > 16, totalSize <= maxAudioBytes else {
                throw AudioDecryptError.invalidContainer
            }

            var planResult: (moov: MP4Box, mdatStart: Int, mdatEnd: Int)?
            for _ in 0..<5 {
                let scan = try scanFastStartHeader(buffer, totalSize: totalSize)
                switch scan {
                case .nonFastStart:
                    throw AudioDecryptError.nonFastStart
                case .ready(let moov, let mdatStart, let mdatEnd):
                    planResult = (moov, mdatStart, mdatEnd)
                case .needMore(let suggestedEnd):
                    let targetEnd = min(totalSize, max(suggestedEnd ?? (buffer.count + 256 * 1024), buffer.count + 65536))
                    guard targetEnd > buffer.count, targetEnd <= maxHeaderBytes else {
                        throw AudioDecryptError.nonFastStart
                    }
                    let more = try await fetchRangeFromURL(
                        url: url,
                        range: buffer.count..<targetEnd,
                        expectedTotalSize: totalSize,
                        session: urlSession,
                        userAgent: userAgent
                    )
                    guard more.statusCode == 206, more.data.count == (targetEnd - buffer.count) else {
                        throw AudioDecryptError.nonFastStart
                    }
                    buffer.append(more.data)
                }
                if planResult != nil { break }
            }

            guard let found = planResult else {
                throw AudioDecryptError.nonFastStart
            }

            let plan = try buildCencPlan(
                bytes: buffer,
                moov: found.moov,
                mdatPayloadStart: found.mdatStart,
                mdatEnd: found.mdatEnd,
                totalSize: totalSize
            )

            var initialSegments: [Int: Data] = [:]
            // Segment 0 (ftyp + moov + mdat header) is already in buffer.
            var seg0 = Data(buffer[plan.segments[0].byteRange])
            patchHeaderInPlace(&seg0, plan: plan)
            initialSegments[0] = seg0

            // If our 256 KB probe already captured complete subsequent segments (typically Segment 1!),
            // decrypt them immediately so mpv gets 0 ms TTFB on the first seconds of audio!
            for seg in plan.segments.dropFirst() {
                if seg.byteRange.upperBound <= buffer.count {
                    var segBytes = Data(buffer[seg.byteRange])
                    try decryptSegmentInPlace(&segBytes, segment: seg, plan: plan, key: key)
                    initialSegments[seg.index] = segBytes
                } else {
                    break
                }
            }

            let prioritizedURLs = [url] + urls.filter { $0 != url }
            let streamSession = StreamSession(
                plan: plan,
                key: key,
                urls: prioritizedURLs,
                userAgent: userAgent,
                urlSession: urlSession,
                initialSegments: initialSegments
            )
            await streamSession.startInitialPrefetch()
            let headerMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
            return (streamSession, headerMs)
        } catch AudioDecryptError.nonFastStart {
            throw AudioDecryptError.nonFastStart
        } catch {
            lastError = error
        }
    }
    throw lastError
}

// MARK: - Local HTTP/1.1 Server

private struct ParsedHTTPRequest {
    let method: String
    let path: String
    let headers: [String: String]
}

private enum ByteRangeParseResult {
    case full
    case partial(start: Int, end: Int)
    case unsatisfiable
}

private func parseHTTPRequestHead(_ data: Data) -> ParsedHTTPRequest? {
    guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
        return nil
    }
    let lines = text.components(separatedBy: "\r\n")
    guard let requestLine = lines.first else { return nil }
    let parts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
    guard parts.count >= 2 else { return nil }
    let method = String(parts[0]).uppercased()
    let rawTarget = String(parts[1])
    let pathOnly = rawTarget.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawTarget

    var headers: [String: String] = [:]
    for line in lines.dropFirst() {
        if line.isEmpty { break }
        guard let colon = line.firstIndex(of: ":") else { continue }
        let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
        let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        headers[name] = value
    }
    return ParsedHTTPRequest(method: method, path: pathOnly, headers: headers)
}

private func parseByteRange(_ header: String?, totalSize: Int) -> ByteRangeParseResult {
    guard let header, !header.isEmpty else { return .full }
    guard totalSize > 0 else { return .unsatisfiable }
    let trimmed = header.trimmingCharacters(in: .whitespaces)
    guard trimmed.lowercased().hasPrefix("bytes=") else { return .unsatisfiable }
    let spec = trimmed.dropFirst(6).trimmingCharacters(in: .whitespaces)
    // Reject multi-range requests cleanly.
    guard !spec.contains(","), let dash = spec.firstIndex(of: "-") else { return .unsatisfiable }

    let startStr = String(spec[..<dash]).trimmingCharacters(in: .whitespaces)
    let endStr = String(spec[spec.index(after: dash)...]).trimmingCharacters(in: .whitespaces)

    if startStr.isEmpty {
        // Suffix range: bytes=-N
        guard let suffix = Int(endStr), suffix > 0 else { return .unsatisfiable }
        let start = max(0, totalSize - suffix)
        return .partial(start: start, end: totalSize - 1)
    }

    guard let start = Int(startStr), start >= 0, start < totalSize else {
        return .unsatisfiable
    }
    if endStr.isEmpty {
        return .partial(start: start, end: totalSize - 1)
    }
    guard let rawEnd = Int(endStr), rawEnd >= start else {
        return .unsatisfiable
    }
    return .partial(start: start, end: min(rawEnd, totalSize - 1))
}

private func receiveRequestHead(on connection: NWConnection) async throws -> Data {
    let maxHeadBytes = 16 * 1024
    let delimiter = Data("\r\n\r\n".utf8)
    var buffer = Data()

    while buffer.count < maxHeadBytes {
        let chunk: Data = try await withCheckedThrowingContinuation { cont in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, error in
                if let error {
                    cont.resume(throwing: error)
                    return
                }
                if let data, !data.isEmpty {
                    cont.resume(returning: data)
                } else if isComplete {
                    cont.resume(returning: Data())
                } else {
                    cont.resume(returning: Data())
                }
            }
        }
        if chunk.isEmpty { break }
        buffer.append(chunk)
        if let range = buffer.range(of: delimiter) {
            return Data(buffer[..<range.upperBound])
        }
    }
    return buffer
}

private func sendBytes(on connection: NWConnection, data: Data, isFinal: Bool = false) async throws {
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
        connection.send(
            content: data,
            contentContext: isFinal ? .finalMessage : .defaultMessage,
            isComplete: true,
            completion: .contentProcessed { error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: ())
                }
            }
        )
    }
}

private func sendSimpleResponse(
    on connection: NWConnection,
    status: String,
    extraHeaders: [String] = []
) async {
    var lines = ["HTTP/1.1 \(status)", "Content-Length: 0", "Connection: close"]
    lines.append(contentsOf: extraHeaders)
    let raw = lines.joined(separator: "\r\n") + "\r\n\r\n"
    _ = try? await sendBytes(on: connection, data: Data(raw.utf8), isFinal: true)
}

private func isLoopbackPeer(_ endpoint: NWEndpoint) -> Bool {
    guard case .hostPort(let host, _) = endpoint else { return false }
    switch host {
    case .ipv4(let addr):
        return addr == .loopback
    case .ipv6(let addr):
        return addr == .loopback
    case .name(let name, _):
        return name == "127.0.0.1" || name == "::1" || name == "localhost"
    @unknown default:
        return false
    }
}

private func handleHTTPClient(
    connection: NWConnection,
    sessionAuth: String,
    registry: StreamRegistry
) async {
    await registry.clientEntered()
    defer {
        connection.cancel()
        Task { await registry.clientLeft() }
    }

    guard isLoopbackPeer(connection.endpoint) else {
        await sendSimpleResponse(on: connection, status: "403 Forbidden")
        return
    }

    let headData: Data
    do {
        headData = try await receiveRequestHead(on: connection)
    } catch {
        return
    }
    guard let req = parseHTTPRequestHead(headData) else {
        await sendSimpleResponse(on: connection, status: "400 Bad Request")
        return
    }

    // Block cross-origin browser requests / DNS rebinding attempts.
    if req.headers["origin"] != nil {
        await sendSimpleResponse(on: connection, status: "403 Forbidden")
        return
    }
    guard req.method == "GET" || req.method == "HEAD" else {
        await sendSimpleResponse(on: connection, status: "405 Method Not Allowed", extraHeaders: ["Allow: GET, HEAD"])
        return
    }

    // Expected path: /s/<sessionAuth>/<trackToken>.m4a
    let parts = req.path.split(separator: "/", omittingEmptySubsequences: true)
    guard parts.count == 3, parts[0] == "s" else {
        await sendSimpleResponse(on: connection, status: "404 Not Found")
        return
    }
    let providedAuth = String(parts[1])
    guard constantTimeEqual(providedAuth, sessionAuth) else {
        await sendSimpleResponse(on: connection, status: "403 Forbidden")
        return
    }
    let filePart = String(parts[2])
    guard filePart.hasSuffix(".m4a"), filePart.count > 4 else {
        await sendSimpleResponse(on: connection, status: "404 Not Found")
        return
    }
    let trackToken = String(filePart.dropLast(4))
    guard let streamSession = await registry.session(for: trackToken) else {
        await sendSimpleResponse(on: connection, status: "404 Not Found")
        return
    }

    let totalSize = streamSession.totalSize
    let rangeResult = parseByteRange(req.headers["range"], totalSize: totalSize)
    let reqStart: Int
    let reqEnd: Int
    let isPartial: Bool

    switch rangeResult {
    case .full:
        reqStart = 0
        reqEnd = totalSize - 1
        isPartial = false
    case .partial(let start, let end):
        reqStart = start
        reqEnd = end
        isPartial = true
    case .unsatisfiable:
        await sendSimpleResponse(
            on: connection,
            status: "416 Range Not Satisfiable",
            extraHeaders: ["Content-Range: bytes */\((totalSize))"]
        )
        return
    }

    let contentLength = reqEnd - reqStart + 1
    var headerLines = [
        isPartial ? "HTTP/1.1 206 Partial Content" : "HTTP/1.1 200 OK",
        "Content-Type: audio/mp4",
        "Accept-Ranges: bytes",
        "Content-Length: \(contentLength)",
        "Cache-Control: no-store",
        "Connection: close"
    ]
    if isPartial {
        headerLines.append("Content-Range: bytes \(reqStart)-\(reqEnd)/\(totalSize)")
    }
    let headerBytes = Data((headerLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)

    do {
        if req.method == "HEAD" {
            try await sendBytes(on: connection, data: headerBytes, isFinal: true)
            return
        }
        try await sendBytes(on: connection, data: headerBytes, isFinal: false)

        let segments = streamSession.plan.segments
        let reqRange = reqStart..<(reqEnd + 1)
        for seg in segments {
            if seg.byteRange.upperBound <= reqRange.lowerBound { continue }
            if seg.byteRange.lowerBound >= reqRange.upperBound { break }
            try Task.checkCancellation()

            let segData = try await streamSession.segmentData(seg.index)
            let overlapStart = max(reqRange.lowerBound, seg.byteRange.lowerBound)
            let overlapEnd = min(reqRange.upperBound, seg.byteRange.upperBound)
            let localStart = overlapStart - seg.byteRange.lowerBound
            let localEnd = overlapEnd - seg.byteRange.lowerBound
            let slice = Data(segData[localStart..<localEnd])
            let isLast = overlapEnd >= reqRange.upperBound
            try await sendBytes(on: connection, data: slice, isFinal: isLast)
        }
    } catch {
        // Client disconnect or cancellation: close quietly without disrupting other readers.
    }
}

enum QishuiAudioProxyCLI {
    static func run() -> Int32 {
        let writer = AtomicStdoutWriter()
        let sessionAuth = randomTokenHex(32)
        let registry = StreamRegistry()
        let urlSession = makeDownloadSession(timeoutSeconds: 35.0, maxConnectionsPerHost: 12)
        let networkQueue = DispatchQueue(label: "alcolife.qishui.proxy.net", qos: .userInitiated)

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)

        let listener: NWListener
        do {
            listener = try NWListener(using: params)
        } catch {
            writer.emit(["type": "error", "code": "setup", "message": "无法创建本地音频流代理监听。"])
            return 1
        }

        let readySem = DispatchSemaphore(value: 0)
        var boundPort: UInt16 = 0
        var startFailed = false

        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                boundPort = listener.port?.rawValue ?? 0
                readySem.signal()
            case .failed:
                startFailed = true
                readySem.signal()
            default:
                break
            }
        }

        listener.newConnectionHandler = { connection in
            connection.start(queue: networkQueue)
            Task.detached(priority: .userInitiated) {
                await handleHTTPClient(connection: connection, sessionAuth: sessionAuth, registry: registry)
            }
        }

        listener.start(queue: networkQueue)
        if readySem.wait(timeout: .now() + .seconds(5)) == .timedOut || startFailed || boundPort == 0 {
            listener.cancel()
            writer.emit(["type": "error", "code": "setup", "message": "本地音频流代理启动超时。"])
            return 1
        }

        writer.emit([
            "type": "ready",
            "port": Int(boundPort),
            "auth": sessionAuth
        ])

        let stopSem = DispatchSemaphore(value: 0)

        // Idle watchdog: exit gracefully after 10 minutes of zero active clients and zero commands.
        let watchdogTask = Task.detached(priority: .utility) {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 60_000_000_000)
                if await registry.isIdleExpired(idleSeconds: 600.0) {
                    stopSem.signal()
                    break
                }
            }
        }

        // Control plane: read NDJSON commands from stdin until EOF.
        DispatchQueue.global(qos: .userInitiated).async {
            while let line = readLine(strippingNewline: true) {
                guard let lineData = line.data(using: .utf8),
                      let cmd = try? JSONDecoder().decode(ProxyControlCommand.self, from: lineData) else {
                    continue
                }
                let reqId = cmd.id ?? ""
                switch cmd.type {
                case "clear":
                    Task.detached(priority: .userInitiated) {
                        await registry.clearAll()
                        writer.emit(["type": "cleared", "id": reqId, "ok": true])
                    }
                case "register":
                    let urls = (cmd.urls ?? []).compactMap { URL(string: $0) }.filter(isAllowedMediaURL)
                    let playAuth = cmd.playAuth ?? ""
                    let expectedSize = cmd.expectedSize ?? 0
                    let userAgent = (cmd.userAgent?.isEmpty == false ? cmd.userAgent! : defaultUserAgent)
                    let port = boundPort

                    Task.detached(priority: .userInitiated) {
                        guard !urls.isEmpty else {
                            writer.emit(["type": "registered", "id": reqId, "ok": false, "code": "unavailable", "message": "没有可用的官方音频下载地址。"])
                            return
                        }
                        do {
                            let key = try decodePlayAuthKey(playAuth)
                            let built = try await buildStreamingSession(
                                urls: urls,
                                key: key,
                                expectedSize: expectedSize,
                                userAgent: userAgent,
                                urlSession: urlSession
                            )
                            let trackToken = randomTokenHex(16)
                            await registry.register(token: trackToken, session: built.session)
                            writer.emit([
                                "type": "registered",
                                "id": reqId,
                                "ok": true,
                                "url": "http://127.0.0.1:\(port)/s/\(sessionAuth)/\(trackToken).m4a",
                                "size": built.session.totalSize,
                                "format": built.session.format,
                                "headerMs": (built.headerMs * 10).rounded() / 10
                            ])
                        } catch let err as AudioDecryptError {
                            writer.emit([
                                "type": "registered",
                                "id": reqId,
                                "ok": false,
                                "code": err.code,
                                "message": err.message
                            ])
                        } catch {
                            writer.emit([
                                "type": "registered",
                                "id": reqId,
                                "ok": false,
                                "code": "unavailable",
                                "message": "音频流代理初始化失败。"
                            ])
                        }
                    }
                default:
                    writer.emit(["type": "error", "id": reqId, "ok": false, "code": "setup", "message": "未知代理指令。"])
                }
            }
            // stdin EOF -> parent closed / plugin reloaded -> shutdown immediately.
            stopSem.signal()
        }

        stopSem.wait()
        watchdogTask.cancel()
        listener.cancel()
        let cleanupSem = DispatchSemaphore(value: 0)
        Task.detached {
            await registry.clearAll()
            urlSession.invalidateAndCancel()
            cleanupSem.signal()
        }
        _ = cleanupSem.wait(timeout: .now() + .milliseconds(300))
        return 0
    }
}
