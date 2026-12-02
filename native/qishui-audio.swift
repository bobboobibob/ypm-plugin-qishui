// SPDX-License-Identifier: AGPL-3.0-or-later
// Native macOS ARM64 high-speed audio downloader & reusable random-access
// hardware AES-128-CTR CENC MP4 decryptor for ypm-plugin-qishui.
// Invoked via `bin/darwin-arm64/qishui-login --decrypt` (and shared by `--proxy`).
import CommonCrypto
import Foundation

private struct DecryptRequest: Decodable {
    let urls: [String]
    let playAuth: String
    let outputPath: String
    let expectedSize: Int?
    let userAgent: String?
    let timeoutMs: Int?
}

internal enum AudioDecryptError: Error {
    case invalidInput(String)
    case invalidKey
    case invalidContainer
    case nonFastStart
    case cryptoFailure
    case downloadFailed(String)
    case writeFailed(String)

    var code: String {
        switch self {
        case .invalidInput: return "setup"
        case .nonFastStart: return "non_faststart"
        case .invalidKey, .invalidContainer, .cryptoFailure, .downloadFailed, .writeFailed:
            return "unavailable"
        }
    }

    var message: String {
        switch self {
        case .invalidInput(let msg): return msg
        case .nonFastStart: return "音频封装不支持流式首部解析。"
        case .invalidKey, .invalidContainer, .cryptoFailure:
            return "汽水音乐返回的音频密钥或加密文件无法读取。"
        case .downloadFailed(let msg): return msg
        case .writeFailed(let msg): return msg
        }
    }
}

private let allowedMediaDomains: [String] = [
    "douyin.com", "qishui.com", "douyinvod.com", "bytedance.com", "bytedance.net",
    "bytecdn.cn", "bytecdntp.com", "snssdk.com", "byted.org", "bytevcloud.com",
    "bytedanceapi.com", "zijieapi.com", "volccdn.com", "douyincdn.com", "toutiaovod.com",
    "byteimg.com", "pstatp.com", "ixigua.com", "douyinpic.com"
]

internal let maxAudioBytes = 256 * 1024 * 1024
private let parallelMinBytes = 512 * 1024
private let firstSegmentTargetBytes = 128 * 1024
private let regularSegmentTargetBytes = 512 * 1024
internal let defaultUserAgent =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

private func emitAudioJSON(_ object: [String: Any]) {
    guard JSONSerialization.isValidJSONObject(object),
          let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
          var line = String(data: data, encoding: .utf8) else { return }
    line.append("\n")
    FileHandle.standardOutput.write(Data(line.utf8))
    fflush(stdout)
}

internal func isAllowedMediaURL(_ url: URL) -> Bool {
    guard url.scheme?.lowercased() == "https",
          url.user == nil, url.password == nil, url.port == nil,
          let host = url.host?.lowercased(), !host.isEmpty else {
        return false
    }
    return allowedMediaDomains.contains { domain in
        host == domain || host.hasSuffix("." + domain)
    }
}

private func validateOutputURL(_ rawPath: String) throws -> URL {
    guard rawPath.hasPrefix("/"), !rawPath.contains("\0") else {
        throw AudioDecryptError.invalidInput("无效的本地音频缓存路径。")
    }
    let rawComponents = rawPath.split(separator: "/")
    guard !rawComponents.contains(".."), !rawComponents.contains(".") else {
        throw AudioDecryptError.invalidInput("无效的本地音频缓存路径。")
    }
    let url = URL(fileURLWithPath: rawPath).standardizedFileURL
    let filename = url.lastPathComponent
    guard filename.count == 36, filename.hasSuffix(".m4a") else {
        throw AudioDecryptError.invalidInput("无效的本地音频缓存文件名。")
    }
    let hexPart = filename.dropLast(4)
    let validHex = hexPart.allSatisfy { ch in
        (ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f")
    }
    guard validHex else {
        throw AudioDecryptError.invalidInput("无效的本地音频缓存文件名。")
    }
    let parent = url.deletingLastPathComponent()
    let grandParent = parent.deletingLastPathComponent()
    guard parent.lastPathComponent == "audio", grandParent.lastPathComponent == "files" else {
        throw AudioDecryptError.invalidInput("缓存路径不在插件音频目录内。")
    }
    return url
}

internal func decodePlayAuthKey(_ playAuth: String) throws -> Data {
    let trimmed = playAuth.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, let data = Data(base64Encoded: trimmed), data.count >= 3 else {
        throw AudioDecryptError.invalidKey
    }
    let padding = Int(data[0] ^ data[1] ^ data[2]) - 48
    guard padding >= 0, padding <= data.count - 2 else {
        throw AudioDecryptError.invalidKey
    }
    let encoded = Array(data[1..<(data.count - padding)])
    guard encoded.count >= 33 else {
        throw AudioDecryptError.invalidKey
    }
    let prefix: [UInt8] = [0xfa, 0x55]
    var decoded = [UInt8](repeating: 0, count: encoded.count)
    for i in 0..<encoded.count {
        let prev = i < 2 ? prefix[i] : encoded[i - 2]
        let value = Int(encoded[i] ^ prev) - i.nonzeroBitCount - 21
        decoded[i] = UInt8(value < 0 ? value + 255 : value)
    }
    guard let skip = Int(String(UnicodeScalar(decoded[0])), radix: 36),
          decoded.count - skip == 33 else {
        throw AudioDecryptError.invalidKey
    }
    var hex = ""
    hex.reserveCapacity(32)
    for i in 1..<33 {
        guard decoded[i] < 128 else { throw AudioDecryptError.invalidKey }
        hex.append(Character(UnicodeScalar(decoded[i])))
    }
    guard hex.count == 32 else { throw AudioDecryptError.invalidKey }
    var key = Data(capacity: 16)
    let chars = Array(hex)
    for i in stride(from: 0, to: 32, by: 2) {
        guard let byte = UInt8(String(chars[i...(i + 1)]), radix: 16) else {
            throw AudioDecryptError.invalidKey
        }
        key.append(byte)
    }
    return key
}

internal struct MP4Box: Sendable {
    let type: String
    let start: Int
    let payloadStart: Int
    let end: Int
}

internal struct CencSubsample: Sendable {
    let clear: Int
    let encrypted: Int
}

internal struct CencSample: Sendable {
    let fileOffset: Int
    let size: Int
    let iv16: [UInt8]
    let subsamples: [CencSubsample]
}

internal enum MediaSegmentKind: Sendable {
    case header
    case samples(Range<Int>)
    case trailer
}

internal struct MediaSegment: Sendable {
    let index: Int
    let kind: MediaSegmentKind
    let byteRange: Range<Int>
}

internal struct MP4CencPlan: Sendable {
    let originalFourCC: String
    let encaTypeOffset: Int
    let originalFourCCBytes: [UInt8]
    let mdatPayloadStart: Int
    let mdatEnd: Int
    let totalSize: Int
    let flags: UInt32
    let ivLength: Int
    let samples: [CencSample]
    let segments: [MediaSegment]
}

internal enum FastStartHeaderScan: Sendable {
    case needMore(suggestedEnd: Int?)
    case nonFastStart
    case ready(moov: MP4Box, mdatPayloadStart: Int, mdatEnd: Int)
}

private func readUIntBE(_ ptr: UnsafePointer<UInt8>, _ offset: Int, _ count: Int = 4) -> UInt64 {
    var result: UInt64 = 0
    for i in 0..<count {
        result = (result << 8) | UInt64(ptr[offset + i])
    }
    return result
}

private func readFourCC(_ ptr: UnsafePointer<UInt8>, _ offset: Int) -> String {
    let bytes = [ptr[offset], ptr[offset + 1], ptr[offset + 2], ptr[offset + 3]]
    return String(decoding: bytes, as: UTF8.self)
}

private func parseBoxes(_ ptr: UnsafePointer<UInt8>, start: Int, end: Int) throws -> [MP4Box] {
    var boxes: [MP4Box] = []
    var cursor = start
    while cursor < end {
        let remaining = end - cursor
        guard remaining >= 8, boxes.count < 8192 else {
            throw AudioDecryptError.invalidContainer
        }
        var size = readUIntBE(ptr, cursor, 4)
        let header = size == 1 ? 16 : 8
        if size == 1 {
            guard remaining >= 16 else { throw AudioDecryptError.invalidContainer }
            size = readUIntBE(ptr, cursor + 8, 8)
        } else if size == 0 {
            size = UInt64(remaining)
        }
        guard size >= UInt64(header), size <= UInt64(remaining) else {
            throw AudioDecryptError.invalidContainer
        }
        let boxEnd = cursor + Int(size)
        boxes.append(MP4Box(
            type: readFourCC(ptr, cursor + 4),
            start: cursor,
            payloadStart: cursor + header,
            end: boxEnd
        ))
        cursor = boxEnd
    }
    return boxes
}

private func findSampleTable(_ ptr: UnsafePointer<UInt8>, movie: MP4Box) throws -> MP4Box {
    var current = movie
    for name in ["trak", "mdia", "minf", "stbl"] {
        guard let next = try parseBoxes(ptr, start: current.payloadStart, end: current.end)
            .first(where: { $0.type == name }) else {
            throw AudioDecryptError.invalidContainer
        }
        current = next
    }
    return current
}

/// Scans leading bytes of an MP4 file to determine whether `ftyp + moov` and
/// the `mdat` header are already available for fast-start streaming decryption.
internal func scanFastStartHeader(_ bytes: Data, totalSize: Int) throws -> FastStartHeaderScan {
    guard totalSize > 16, totalSize <= maxAudioBytes else {
        throw AudioDecryptError.invalidContainer
    }
    let available = bytes.count
    return try bytes.withUnsafeBytes { rawBuffer -> FastStartHeaderScan in
        guard let base = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
            return .needMore(suggestedEnd: nil)
        }
        var cursor = 0
        var moovBox: MP4Box?
        var boxCount = 0

        while cursor < totalSize {
            guard boxCount < 256 else { throw AudioDecryptError.invalidContainer }
            boxCount += 1
            guard cursor + 8 <= available else {
                return .needMore(suggestedEnd: min(totalSize, cursor + 65536))
            }
            let size32 = readUIntBE(base, cursor, 4)
            let type = readFourCC(base, cursor + 4)
            let header: Int
            let size64: UInt64
            if size32 == 1 {
                guard cursor + 16 <= available else {
                    return .needMore(suggestedEnd: min(totalSize, cursor + 16))
                }
                header = 16
                size64 = readUIntBE(base, cursor + 8, 8)
            } else if size32 == 0 {
                header = 8
                size64 = UInt64(totalSize - cursor)
            } else {
                header = 8
                size64 = size32
            }
            guard size64 >= UInt64(header), size64 <= UInt64(totalSize - cursor) else {
                throw AudioDecryptError.invalidContainer
            }
            let boxEnd = cursor + Int(size64)

            if type == "moov" {
                if boxEnd > available {
                    // Request through the end of moov plus room for trailing free/mdat header.
                    return .needMore(suggestedEnd: min(totalSize, boxEnd + 256))
                }
                moovBox = MP4Box(type: type, start: cursor, payloadStart: cursor + header, end: boxEnd)
            } else if type == "mdat" {
                guard let movie = moovBox else {
                    return .nonFastStart
                }
                let mdatPayloadStart = cursor + header
                if mdatPayloadStart > available {
                    return .needMore(suggestedEnd: min(totalSize, mdatPayloadStart))
                }
                return .ready(moov: movie, mdatPayloadStart: mdatPayloadStart, mdatEnd: boxEnd)
            }
            cursor = boxEnd
        }
        throw AudioDecryptError.invalidContainer
    }
}

/// Parses CENC metadata from `moov` and builds a sample-aligned random-access
/// segment partition covering `0..<totalSize`.
internal func buildCencPlan(
    bytes: Data,
    moov: MP4Box,
    mdatPayloadStart: Int,
    mdatEnd: Int,
    totalSize: Int
) throws -> MP4CencPlan {
    guard moov.end <= bytes.count, mdatPayloadStart <= mdatEnd, mdatEnd <= totalSize else {
        throw AudioDecryptError.invalidContainer
    }
    return try bytes.withUnsafeBytes { rawBuffer -> MP4CencPlan in
        guard let base = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
            throw AudioDecryptError.invalidContainer
        }

        let table = try findSampleTable(base, movie: moov)
        let children = try parseBoxes(base, start: table.payloadStart, end: table.end)
        let movieChildren = try parseBoxes(base, start: moov.payloadStart, end: moov.end)

        guard let sizes = children.first(where: { $0.type == "stsz" }),
              sizes.end - sizes.payloadStart >= 12,
              let description = children.first(where: { $0.type == "stsd" }),
              description.end - description.payloadStart >= 8,
              let encryption = (children + movieChildren).first(where: { $0.type == "senc" }),
              encryption.end - encryption.payloadStart >= 8 else {
            throw AudioDecryptError.invalidContainer
        }

        let sizeOffset = sizes.payloadStart
        let fixedSize = Int(readUIntBE(base, sizeOffset + 4, 4))
        let sampleCount = Int(readUIntBE(base, sizeOffset + 8, 4))

        var info = encryption.payloadStart
        let flags = UInt32(readUIntBE(base, info, 4) & 0x00ff_ffff)
        guard (flags & ~2) == 0, sampleCount > 0, sampleCount <= 4_194_304,
              sampleCount == Int(readUIntBE(base, info + 4, 4)),
              fixedSize != 0 || sampleCount <= (sizes.end - sizeOffset - 12) / 4 else {
            throw AudioDecryptError.invalidContainer
        }
        info += 8

        let entries = try parseBoxes(base, start: description.payloadStart + 8, end: description.end)
        guard let entry = entries.first(where: { $0.type == "enca" }),
              entry.end - entry.payloadStart >= 28 else {
            throw AudioDecryptError.invalidContainer
        }

        let entryChildren = try parseBoxes(base, start: entry.payloadStart + 28, end: entry.end)
        let protection = (entryChildren + children).first(where: { $0.type == "sinf" })
        let protectionChildren = try protection.map {
            try parseBoxes(base, start: $0.payloadStart, end: $0.end)
        } ?? []
        let formatBox = (protectionChildren + entryChildren)
            .first(where: { $0.type == "frma" && $0.end - $0.payloadStart >= 4 })

        let originalBytes: [UInt8]
        if let formatBox {
            originalBytes = [
                base[formatBox.payloadStart],
                base[formatBox.payloadStart + 1],
                base[formatBox.payloadStart + 2],
                base[formatBox.payloadStart + 3]
            ]
        } else {
            originalBytes = [0x6d, 0x70, 0x34, 0x61] // "mp4a"
        }
        let originalFourCC = String(decoding: originalBytes, as: UTF8.self)

        let scheme = protectionChildren.first(where: { $0.type == "schi" })
        let trackEncryption = try scheme.flatMap {
            try parseBoxes(base, start: $0.payloadStart, end: $0.end).first(where: { $0.type == "tenc" })
        }
        let ivLength: Int
        if let tenc = trackEncryption, tenc.end - tenc.payloadStart >= 8 {
            ivLength = Int(base[tenc.payloadStart + 7])
        } else {
            ivLength = 8
        }
        guard (ivLength == 8 || ivLength == 16),
              sampleCount <= (encryption.end - info) / ivLength else {
            throw AudioDecryptError.invalidContainer
        }

        var samples: [CencSample] = []
        samples.reserveCapacity(sampleCount)
        var position = mdatPayloadStart
        let hasSubsamples = (flags & 2) != 0

        for sampleIdx in 0..<sampleCount {
            let size = fixedSize > 0 ? fixedSize : Int(readUIntBE(base, sizeOffset + 12 + sampleIdx * 4, 4))
            guard size > 0, size <= mdatEnd - position, ivLength <= encryption.end - info else {
                throw AudioDecryptError.invalidContainer
            }

            var iv16 = [UInt8](repeating: 0, count: 16)
            for i in 0..<ivLength { iv16[i] = base[info + i] }
            info += ivLength

            var subsamples: [CencSubsample] = []
            if hasSubsamples {
                guard encryption.end - info >= 2 else { throw AudioDecryptError.invalidContainer }
                let subsampleCount = Int(readUIntBE(base, info, 2))
                info += 2
                guard subsampleCount <= (encryption.end - info) / 6 else {
                    throw AudioDecryptError.invalidContainer
                }
                subsamples.reserveCapacity(subsampleCount)
                var remaining = size
                for _ in 0..<subsampleCount {
                    let clearBytes = Int(readUIntBE(base, info, 2))
                    let encryptedBytes = Int(readUIntBE(base, info + 2, 4))
                    info += 6
                    guard clearBytes <= remaining, encryptedBytes <= remaining - clearBytes else {
                        throw AudioDecryptError.invalidContainer
                    }
                    remaining -= (clearBytes + encryptedBytes)
                    subsamples.append(CencSubsample(clear: clearBytes, encrypted: encryptedBytes))
                }
            }

            samples.append(CencSample(fileOffset: position, size: size, iv16: iv16, subsamples: subsamples))
            position += size
        }

        guard position == mdatEnd, info == encryption.end else {
            throw AudioDecryptError.invalidContainer
        }

        // Partition [0..<totalSize] into sample-aligned segments for random-access streaming.
        var segments: [MediaSegment] = []
        segments.append(MediaSegment(index: 0, kind: .header, byteRange: 0..<mdatPayloadStart))

        var segStartSample = 0
        var isFirstMediaSegment = true
        while segStartSample < sampleCount {
            let targetBytes = isFirstMediaSegment ? firstSegmentTargetBytes : regularSegmentTargetBytes
            let startOffset = samples[segStartSample].fileOffset
            var endSample = segStartSample + 1
            var accBytes = samples[segStartSample].size
            while endSample < sampleCount && accBytes < targetBytes {
                accBytes += samples[endSample].size
                endSample += 1
            }
            let endOffset = samples[endSample - 1].fileOffset + samples[endSample - 1].size
            segments.append(MediaSegment(
                index: segments.count,
                kind: .samples(segStartSample..<endSample),
                byteRange: startOffset..<endOffset
            ))
            segStartSample = endSample
            isFirstMediaSegment = false
        }

        if mdatEnd < totalSize {
            segments.append(MediaSegment(index: segments.count, kind: .trailer, byteRange: mdatEnd..<totalSize))
        }

        return MP4CencPlan(
            originalFourCC: originalFourCC,
            encaTypeOffset: entry.start + 4,
            originalFourCCBytes: originalBytes,
            mdatPayloadStart: mdatPayloadStart,
            mdatEnd: mdatEnd,
            totalSize: totalSize,
            flags: flags,
            ivLength: ivLength,
            samples: samples,
            segments: segments
        )
    }
}

internal func patchHeaderInPlace(_ bytes: inout Data, plan: MP4CencPlan) {
    guard plan.encaTypeOffset + 4 <= bytes.count else { return }
    bytes.withUnsafeMutableBytes { rawBuffer in
        guard let mutPtr = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
        for i in 0..<4 {
            mutPtr[plan.encaTypeOffset + i] = plan.originalFourCCBytes[i]
        }
    }
}

private func decryptSamplesInBuffer(
    _ bytes: inout Data,
    bufferBaseFileOffset: Int,
    sampleRange: Range<Int>,
    plan: MP4CencPlan,
    key: Data
) throws {
    guard key.count == 16 else { throw AudioDecryptError.invalidKey }
    let hasSubsamples = (plan.flags & 2) != 0
    try bytes.withUnsafeMutableBytes { rawBuffer in
        guard let baseRaw = rawBuffer.baseAddress else {
            throw AudioDecryptError.invalidContainer
        }
        let mutPtr = baseRaw.assumingMemoryBound(to: UInt8.self)
        let bufferLen = rawBuffer.count

        var cryptor: CCCryptorRef?
        var zeroIV = [UInt8](repeating: 0, count: 16)
        let createStatus = key.withUnsafeBytes { keyBuf -> CCCryptorStatus in
            CCCryptorCreateWithMode(
                CCOperation(kCCDecrypt),
                CCMode(kCCModeCTR),
                CCAlgorithm(kCCAlgorithmAES),
                CCPadding(ccNoPadding),
                &zeroIV,
                keyBuf.baseAddress,
                keyBuf.count,
                nil,
                0,
                0,
                CCModeOptions(kCCModeOptionCTR_BE),
                &cryptor
            )
        }
        guard createStatus == kCCSuccess, let activeCryptor = cryptor else {
            throw AudioDecryptError.cryptoFailure
        }
        defer { CCCryptorRelease(activeCryptor) }

        var iv16 = [UInt8](repeating: 0, count: 16)
        for sampleIdx in sampleRange {
            let sample = plan.samples[sampleIdx]
            let localStart = sample.fileOffset - bufferBaseFileOffset
            guard localStart >= 0, localStart + sample.size <= bufferLen else {
                throw AudioDecryptError.invalidContainer
            }

            for i in 0..<16 { iv16[i] = sample.iv16[i] }
            guard CCCryptorReset(activeCryptor, &iv16) == kCCSuccess else {
                throw AudioDecryptError.cryptoFailure
            }

            if !hasSubsamples {
                var moved = 0
                let status = CCCryptorUpdate(
                    activeCryptor,
                    mutPtr + localStart,
                    sample.size,
                    mutPtr + localStart,
                    sample.size,
                    &moved
                )
                guard status == kCCSuccess, moved == sample.size else {
                    throw AudioDecryptError.cryptoFailure
                }
                continue
            }

            var cursor = localStart
            for sub in sample.subsamples {
                cursor += sub.clear
                if sub.encrypted > 0 {
                    var moved = 0
                    let status = CCCryptorUpdate(
                        activeCryptor,
                        mutPtr + cursor,
                        sub.encrypted,
                        mutPtr + cursor,
                        sub.encrypted,
                        &moved
                    )
                    guard status == kCCSuccess, moved == sub.encrypted else {
                        throw AudioDecryptError.cryptoFailure
                    }
                    cursor += sub.encrypted
                }
            }
        }
    }
}

/// Decrypts a single sample-aligned segment in-place. Header/trailer segments
/// are already clear bytes (header patched during initialization).
internal func decryptSegmentInPlace(
    _ segmentData: inout Data,
    segment: MediaSegment,
    plan: MP4CencPlan,
    key: Data
) throws {
    guard segmentData.count == segment.byteRange.count else {
        throw AudioDecryptError.invalidContainer
    }
    switch segment.kind {
    case .header:
        patchHeaderInPlace(&segmentData, plan: plan)
    case .trailer:
        break
    case .samples(let sampleRange):
        try decryptSamplesInBuffer(
            &segmentData,
            bufferBaseFileOffset: segment.byteRange.lowerBound,
            sampleRange: sampleRange,
            plan: plan,
            key: key
        )
    }
}

/// Hardware-accelerated in-place AES-128-CTR CENC decryption for a complete MP4
/// buffer (supports both fast-start and moov-at-end containers).
internal func decryptMP4InPlace(_ bytes: inout Data, key: Data) throws -> String {
    guard key.count == 16, !bytes.isEmpty else {
        throw AudioDecryptError.invalidContainer
    }
    let totalCount = bytes.count
    let (movie, media) = try bytes.withUnsafeBytes { rawBuffer -> (MP4Box, MP4Box) in
        guard let ptr = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
            throw AudioDecryptError.invalidContainer
        }
        let top = try parseBoxes(ptr, start: 0, end: totalCount)
        guard let moov = top.first(where: { $0.type == "moov" }),
              let mdat = top.first(where: { $0.type == "mdat" }) else {
            throw AudioDecryptError.invalidContainer
        }
        return (moov, mdat)
    }

    let plan = try buildCencPlan(
        bytes: bytes,
        moov: movie,
        mdatPayloadStart: media.payloadStart,
        mdatEnd: media.end,
        totalSize: totalCount
    )
    patchHeaderInPlace(&bytes, plan: plan)
    try decryptSamplesInBuffer(
        &bytes,
        bufferBaseFileOffset: 0,
        sampleRange: 0..<plan.samples.count,
        plan: plan,
        key: key
    )
    return plan.originalFourCC
}

internal final class AllowedMediaRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        if let target = request.url, isAllowedMediaURL(target) {
            completionHandler(request)
        } else {
            completionHandler(nil)
        }
    }
}

internal func makeDownloadSession(timeoutSeconds: TimeInterval, maxConnectionsPerHost: Int = 10) -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = timeoutSeconds
    config.timeoutIntervalForResource = timeoutSeconds
    config.httpMaximumConnectionsPerHost = maxConnectionsPerHost
    config.urlCache = nil
    config.httpCookieAcceptPolicy = .never
    config.httpShouldSetCookies = false

    let env = ProcessInfo.processInfo.environment
    if let proxyRaw = env["HTTPS_PROXY"] ?? env["https_proxy"] ?? env["HTTP_PROXY"] ?? env["http_proxy"],
       let proxyURL = URL(string: proxyRaw.contains("://") ? proxyRaw : "http://" + proxyRaw),
       let host = proxyURL.host, !host.isEmpty, let port = proxyURL.port {
        config.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as AnyHashable: true,
            kCFNetworkProxiesHTTPProxy as AnyHashable: host,
            kCFNetworkProxiesHTTPPort as AnyHashable: port,
            kCFNetworkProxiesHTTPSEnable as AnyHashable: true,
            kCFNetworkProxiesHTTPSProxy as AnyHashable: host,
            kCFNetworkProxiesHTTPSPort as AnyHashable: port
        ]
    }
    return URLSession(configuration: config, delegate: AllowedMediaRedirectDelegate(), delegateQueue: nil)
}

private enum RangePartError: Error {
    case unsupportedRange
    case transient
}

private func fetchRangePartWithRetry(
    url: URL,
    range: Range<Int>,
    expectedSize: Int,
    session: URLSession,
    userAgent: String
) async throws -> Data {
    for attempt in 1...2 {
        do {
            var req = URLRequest(url: url)
            req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
            req.setValue("bytes=\(range.lowerBound)-\(range.upperBound - 1)", forHTTPHeaderField: "Range")
            let (data, response) = try await session.data(for: req)
            guard let http = response as? HTTPURLResponse else {
                throw RangePartError.transient
            }
            if http.statusCode == 206 {
                if let contentRange = http.value(forHTTPHeaderField: "Content-Range"),
                   let slash = contentRange.lastIndex(of: "/"),
                   let total = Int(contentRange[contentRange.index(after: slash)...]),
                   total != expectedSize {
                    throw RangePartError.unsupportedRange
                }
                guard data.count == range.count else {
                    throw RangePartError.transient
                }
                return data
            }
            if http.statusCode == 429 || http.statusCode >= 500 {
                throw RangePartError.transient
            }
            throw RangePartError.unsupportedRange
        } catch RangePartError.unsupportedRange {
            throw RangePartError.unsupportedRange
        } catch {
            try Task.checkCancellation()
            if attempt < 2 {
                try await Task.sleep(nanoseconds: 150_000_000)
                continue
            }
            throw error
        }
    }
    throw RangePartError.transient
}

private func parallelDownload(
    url: URL,
    expectedSize: Int,
    session: URLSession,
    userAgent: String
) async -> Data? {
    let partCount = expectedSize >= 1024 * 1024 ? 8 : 4
    let step = (expectedSize + partCount - 1) / partCount
    let ranges: [Range<Int>] = (0..<partCount).compactMap { index in
        let lower = index * step
        let upper = min(expectedSize, (index + 1) * step)
        return lower < upper ? lower..<upper : nil
    }
    guard ranges.count >= 2 else { return nil }

    do {
        let chunks = try await withThrowingTaskGroup(of: (Int, Data).self) { group in
            for (index, range) in ranges.enumerated() {
                group.addTask {
                    let data = try await fetchRangePartWithRetry(
                        url: url,
                        range: range,
                        expectedSize: expectedSize,
                        session: session,
                        userAgent: userAgent
                    )
                    return (index, data)
                }
            }
            var out: [(Int, Data)] = []
            out.reserveCapacity(ranges.count)
            for try await item in group {
                out.append(item)
            }
            return out
        }

        var merged = Data(count: expectedSize)
        for (index, chunk) in chunks {
            merged.replaceSubrange(ranges[index], with: chunk)
        }
        return merged
    } catch {
        return nil
    }
}

private func singleDownload(
    url: URL,
    session: URLSession,
    userAgent: String
) async throws -> Data {
    var req = URLRequest(url: url)
    req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
    let (data, response) = try await session.data(for: req)
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
        throw AudioDecryptError.downloadFailed("音频资源下载失败。")
    }
    guard !data.isEmpty, data.count <= maxAudioBytes else {
        throw AudioDecryptError.downloadFailed("音频体积异常或超出限制。")
    }
    if response.expectedContentLength > 0, Int64(data.count) != response.expectedContentLength {
        throw AudioDecryptError.downloadFailed("音频下载不完整。")
    }
    return data
}

private func downloadFirstAvailable(
    urls: [URL],
    expectedSize: Int,
    session: URLSession,
    userAgent: String
) async throws -> (data: Data, parallel: Bool) {
    var lastError: Error = AudioDecryptError.downloadFailed("汽水音乐当前未提供可用的完整音频。")
    for url in urls {
        if expectedSize >= parallelMinBytes && expectedSize <= maxAudioBytes {
            if let merged = await parallelDownload(url: url, expectedSize: expectedSize, session: session, userAgent: userAgent) {
                return (merged, true)
            }
        }
        do {
            let data = try await singleDownload(url: url, session: session, userAgent: userAgent)
            return (data, false)
        } catch {
            lastError = error
        }
    }
    throw lastError
}

private func writeAtomic(_ data: Data, to destination: URL) throws {
    let fm = FileManager.default
    let folder = destination.deletingLastPathComponent()
    do {
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
    } catch {
        throw AudioDecryptError.writeFailed("无法创建本地音频缓存目录。")
    }
    let tmp = folder.appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).tmp")
    guard fm.createFile(atPath: tmp.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
        throw AudioDecryptError.writeFailed("无法写入本地音频缓存文件。")
    }
    do {
        try data.write(to: tmp, options: [])
        if rename(tmp.path, destination.path) != 0 {
            try? fm.removeItem(at: tmp)
            throw AudioDecryptError.writeFailed("无法保存本地音频缓存文件。")
        }
    } catch let err as AudioDecryptError {
        try? fm.removeItem(at: tmp)
        throw err
    } catch {
        try? fm.removeItem(at: tmp)
        throw AudioDecryptError.writeFailed("无法保存本地音频缓存文件。")
    }
}

enum QishuiAudioDecryptCLI {
    static func run() -> Int32 {
        guard let line = readLine(strippingNewline: true),
              let inputData = line.data(using: .utf8),
              let req = try? JSONDecoder().decode(DecryptRequest.self, from: inputData) else {
            emitAudioJSON(["ok": false, "code": "setup", "message": "音频解密组件收到无效参数。"])
            return 1
        }

        let validURLs = req.urls.compactMap { URL(string: $0) }.filter(isAllowedMediaURL)
        guard !validURLs.isEmpty else {
            emitAudioJSON(["ok": false, "code": "unavailable", "message": "没有可用的官方音频下载地址。"])
            return 1
        }

        let destination: URL
        let key: Data
        do {
            destination = try validateOutputURL(req.outputPath)
            key = try decodePlayAuthKey(req.playAuth)
        } catch let err as AudioDecryptError {
            emitAudioJSON(["ok": false, "code": err.code, "message": err.message])
            return 1
        } catch {
            emitAudioJSON(["ok": false, "code": "unavailable", "message": "音频解密初始化失败。"])
            return 1
        }

        let timeoutSec = max(5.0, min(90.0, Double(req.timeoutMs ?? 35000) / 1000.0))
        let userAgent = (req.userAgent?.isEmpty == false ? req.userAgent! : defaultUserAgent)
        let expectedSize = req.expectedSize ?? 0
        let session = makeDownloadSession(timeoutSeconds: timeoutSec, maxConnectionsPerHost: 10)

        let semaphore = DispatchSemaphore(value: 0)
        var exitCode: Int32 = 1

        Task {
            defer {
                session.finishTasksAndInvalidate()
                semaphore.signal()
            }
            do {
                let tDownload = CFAbsoluteTimeGetCurrent()
                var (bytes, usedParallel) = try await downloadFirstAvailable(
                    urls: validURLs,
                    expectedSize: expectedSize,
                    session: session,
                    userAgent: userAgent
                )
                let downloadMs = (CFAbsoluteTimeGetCurrent() - tDownload) * 1000.0

                let tDecrypt = CFAbsoluteTimeGetCurrent()
                let format = try decryptMP4InPlace(&bytes, key: key)
                let decryptMs = (CFAbsoluteTimeGetCurrent() - tDecrypt) * 1000.0

                try writeAtomic(bytes, to: destination)

                emitAudioJSON([
                    "ok": true,
                    "size": bytes.count,
                    "format": format,
                    "parallel": usedParallel,
                    "downloadMs": (downloadMs * 10).rounded() / 10,
                    "decryptMs": (decryptMs * 100).rounded() / 100
                ])
                exitCode = 0
            } catch let err as AudioDecryptError {
                emitAudioJSON(["ok": false, "code": err.code, "message": err.message])
                exitCode = 1
            } catch {
                emitAudioJSON(["ok": false, "code": "unavailable", "message": "音频下载或解密失败。"])
                exitCode = 1
            }
        }

        semaphore.wait()
        return exitCode
    }
}
