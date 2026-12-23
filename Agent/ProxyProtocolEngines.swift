import CryptoKit
import Foundation
import os
import Security

// MARK: - Decoupled Proxy Egress Protocol Engine Interface

enum ProxyRequestAction: Sendable {
    case forwardStreaming(header: Data, stripAWSChunked: Bool)
    case needFullRequestBody(maxBytes: Int)
    case reject(status: String, reason: String)
}

protocol ProxyEgressEngine: AnyObject, Sendable {
    var protocolKind: ProxyProtocolKind { get }
    var upstreamClientIdentity: SecIdentity? { get }

    func handleRequest(rawHeader: Data, expectedHost: String) -> ProxyRequestAction
    func rewriteBufferedRequest(rawHeader: Data, body: Data, expectedHost: String) -> (header: Data, body: Data)?

    func needsBufferedResponseBody(forHost host: String, requestTarget: String) -> Bool
    func rewriteBufferedResponse(rawHeader: Data, body: Data, host: String, requestTarget: String) -> (header: Data, body: Data)?

    func scrubResponseBytes(_ data: Data) -> Data
    func takeUpdatedRealPayloadIfRotated() -> VLTSnapshotPayload?
    func wipe()
}

extension ProxyEgressEngine {
    var upstreamClientIdentity: SecIdentity? { nil }
    func rewriteBufferedRequest(rawHeader: Data, body: Data, expectedHost: String) -> (header: Data, body: Data)? { nil }
    func needsBufferedResponseBody(forHost host: String, requestTarget: String) -> Bool { false }
    func rewriteBufferedResponse(rawHeader: Data, body: Data, host: String, requestTarget: String) -> (header: Data, body: Data)? { nil }
    func takeUpdatedRealPayloadIfRotated() -> VLTSnapshotPayload? { nil }
}

// MARK: - Shared HTTP/1.1 & Signing Helpers

enum ProxyHTTPCodec {
    struct HeaderPair {
        var name: String
        var value: String
        var lowerName: String { name.lowercased() }
    }

    struct ParsedRequest {
        var method: String
        var target: String
        var version: String
        var headers: [HeaderPair]
        var path: String
        var query: String

        var host: String? { headerValue("host") }

        func headerValue(_ lowerName: String) -> String? {
            headers.first(where: { $0.lowerName == lowerName })?.value
        }

        func allHeaderValues(_ lowerName: String) -> [String] {
            headers.filter { $0.lowerName == lowerName }.map(\.value)
        }

        mutating func setHeader(_ name: String, value: String) {
            let lower = name.lowercased()
            if let idx = headers.firstIndex(where: { $0.lowerName == lower }) {
                headers[idx].value = value
                var keptFirst = false
                headers = headers.filter { pair in
                    if pair.lowerName == lower {
                        if keptFirst { return false }
                        keptFirst = true
                    }
                    return true
                }
            } else {
                headers.append(HeaderPair(name: name, value: value))
            }
        }

        mutating func removeHeader(_ lowerName: String) {
            headers.removeAll(where: { $0.lowerName == lowerName })
        }

        mutating func rebuildTarget() {
            if query.isEmpty {
                target = path
            } else {
                target = "\(path)?\(query)"
            }
        }

        func serialize() -> Data {
            var lines: [String] = ["\(method) \(target) \(version)"]
            for h in headers {
                lines.append("\(h.name): \(h.value)")
            }
            return Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        }
    }

    static func parseAndPinRequest(_ rawHeader: Data, expectedHost: String) -> ParsedRequest? {
        guard let rawStr = String(data: rawHeader, encoding: .utf8) else { return nil }
        let lines = rawStr.components(separatedBy: "\r\n")
        guard let reqLine = lines.first, !reqLine.isEmpty else { return nil }
        let parts = reqLine.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[2].hasPrefix("HTTP/1.") else { return nil }

        let target = String(parts[1])
        let (path, query): (String, String) = {
            if let q = target.firstIndex(of: "?") {
                return (String(target[..<q]), String(target[target.index(after: q)...]))
            }
            return (target, "")
        }()

        let targetHostLower = expectedHost.lowercased()
        var headers: [HeaderPair] = []
        var seenHost = false
        for line in lines.dropFirst() {
            if line.isEmpty { continue }
            guard let colonIdx = line.firstIndex(of: ":") else { return nil }
            let name = String(line[..<colonIdx])
            guard !name.isEmpty, !name.contains(" ") else { return nil }
            let val = line[line.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
            let lower = name.lowercased()
            if lower == "host" {
                let hostLower = val.lowercased()
                guard !seenHost,
                      hostLower == targetHostLower || hostLower == "\(targetHostLower):443" else {
                    return nil
                }
                seenHost = true
            }
            headers.append(HeaderPair(name: name, value: val))
        }
        guard seenHost else { return nil }
        return ParsedRequest(
            method: String(parts[0]),
            target: target,
            version: String(parts[2]),
            headers: headers,
            path: path,
            query: query
        )
    }

    static func rewriteResponseHeader(
        _ rawHeader: Data,
        newContentLength: Int,
        dropTransferEncoding: Bool = true
    ) -> Data {
        guard let rawStr = String(data: rawHeader, encoding: .utf8) else { return rawHeader }
        let lines = rawStr.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else { return rawHeader }
        var out: [String] = [statusLine]
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let lower = line[..<colon].lowercased()
            if lower == "content-length" { continue }
            if dropTransferEncoding && lower == "transfer-encoding" { continue }
            if lower == "content-encoding" { continue }
            out.append(line)
        }
        out.append("Content-Length: \(newContentLength)")
        return Data((out.joined(separator: "\r\n") + "\r\n\r\n").utf8)
    }

    static func extractPath(fromRequestTarget target: String) -> String {
        if let q = target.firstIndex(of: "?") {
            return String(target[..<q])
        }
        return target
    }

    // RFC 3986 unreserved: A-Z a-z 0-9 - _ . ~
    static func rfc3986Encode(_ s: String, encodeSlash: Bool = true) -> String {
        var out = ""
        out.reserveCapacity(s.utf8.count)
        for b in s.utf8 {
            let isUnreserved = (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
                || (b >= 0x30 && b <= 0x39)
                || b == 0x2D || b == 0x5F || b == 0x2E || b == 0x7E
            if isUnreserved || (!encodeSlash && b == 0x2F) {
                out.append(Character(UnicodeScalar(b)))
            } else {
                out.append(String(format: "%%%02X", b))
            }
        }
        return out
    }

    static func percentDecode(_ s: String, plusAsSpace: Bool = false) -> String {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(s.utf8.count)
        let raw = Array(s.utf8)
        var i = 0
        while i < raw.count {
            let b = raw[i]
            if plusAsSpace && b == 0x2B {
                bytes.append(0x20)
                i += 1
            } else if b == 0x25, i + 2 < raw.count,
                      let hi = hexVal(raw[i + 1]), let lo = hexVal(raw[i + 2]) {
                bytes.append((hi << 4) | lo)
                i += 3
            } else {
                bytes.append(b)
                i += 1
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func hexVal(_ b: UInt8) -> UInt8? {
        if b >= 0x30 && b <= 0x39 { return b - 0x30 }
        if b >= 0x41 && b <= 0x46 { return b - 0x41 + 10 }
        if b >= 0x61 && b <= 0x66 { return b - 0x61 + 10 }
        return nil
    }

    static func parseQueryPairs(_ rawQuery: String, plusAsSpace: Bool = false) -> [(key: String, value: String)] {
        guard !rawQuery.isEmpty else { return [] }
        return rawQuery.split(separator: "&", omittingEmptySubsequences: true).map { part in
            if let eq = part.firstIndex(of: "=") {
                let k = percentDecode(String(part[..<eq]), plusAsSpace: plusAsSpace)
                let v = percentDecode(String(part[part.index(after: eq)...]), plusAsSpace: plusAsSpace)
                return (k, v)
            }
            return (percentDecode(String(part), plusAsSpace: plusAsSpace), "")
        }
    }

    static func canonicalURI(_ rawPath: String) -> String {
        guard !rawPath.isEmpty else { return "/" }
        let path = rawPath.hasPrefix("/") ? rawPath : "/" + rawPath
        return path.split(separator: "/", omittingEmptySubsequences: false)
            .map { rfc3986Encode(percentDecode(String($0)), encodeSlash: true) }
            .joined(separator: "/")
    }

    static func canonicalQueryString(_ pairs: [(key: String, value: String)]) -> String {
        pairs.map { (rfc3986Encode($0.key), rfc3986Encode($0.value)) }
            .sorted { a, b in
                if a.0 != b.0 { return a.0 < b.0 }
                return a.1 < b.1
            }
            .map { "\($0.0)=\($0.1)" }
            .joined(separator: "&")
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func hmacSHA256(key: Data, message: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key))
        return Data(mac)
    }

    static func hmacSHA256Hex(key: Data, message: Data) -> String {
        hmacSHA256(key: key, message: message).map { String(format: "%02x", $0) }.joined()
    }

    static func hmacSHA1Base64(key: Data, message: Data) -> String {
        let mac = HMAC<Insecure.SHA1>.authenticationCode(for: message, using: SymmetricKey(data: key))
        return Data(mac).base64EncodedString()
    }

    static func collapseHeaderWhitespace(_ s: String) -> String {
        var out = ""
        var prevSpace = false
        for ch in s.trimmingCharacters(in: .whitespaces) {
            if ch == " " || ch == "\t" {
                if !prevSpace {
                    out.append(" ")
                    prevSpace = true
                }
            } else {
                out.append(ch)
                prevSpace = false
            }
        }
        return out
    }

    static func scrubBytes(_ data: Data, secretsDesc: [Data]) -> Data {
        guard !secretsDesc.isEmpty, !data.isEmpty else { return data }
        var out = data
        var modified = false
        for secret in secretsDesc where secret.count <= out.count {
            var searchRange = out.startIndex..<out.endIndex
            while let hit = out.range(of: secret, options: [], in: searchRange) {
                for idx in hit {
                    out[idx] = 0x2A // '*'
                }
                modified = true
                searchRange = hit.upperBound..<out.endIndex
            }
        }
        return modified ? out : data
    }

    static func sortedSecretBytes(_ strings: [String]) -> [Data] {
        strings
            .filter { $0.utf8.count >= 8 }
            .sorted { $0.utf8.count > $1.utf8.count }
            .map { Data($0.utf8) }
    }
}

// MARK: - Engine 1: HTTP Header / Basic / Query Placeholder Substitution

final class HeaderSubstitutionEgressEngine: ProxyEgressEngine, @unchecked Sendable {
    let protocolKind: ProxyProtocolKind = .headerSubstitution
    let substitution: ProxySecretSubstitutionEngine

    init(mappings: [(placeholder: String, realValue: String)]) {
        self.substitution = ProxySecretSubstitutionEngine(mappings: mappings)
    }

    init(engine: ProxySecretSubstitutionEngine) {
        self.substitution = engine
    }

    func handleRequest(rawHeader: Data, expectedHost: String) -> ProxyRequestAction {
        guard let rewritten = substitution.rewriteHTTPRequestHeadersAndQuery(rawHeader, expectedHost: expectedHost) else {
            return .reject(status: "403 Forbidden", reason: "代理请求 Host 域前置校验失败")
        }
        return .forwardStreaming(header: rewritten, stripAWSChunked: false)
    }

    func scrubResponseBytes(_ data: Data) -> Data {
        substitution.scrubHTTPResponseBytes(data)
    }

    func wipe() {
        substitution.wipe()
    }
}

// MARK: - Engine 2: AWS SigV4 Proxy-Side Re-Signing (Header + Query + Streaming `aws-chunked`)

struct AWSSigV4CredentialPair: @unchecked Sendable {
    let fakeAccessKeyID: String
    var realAccessKeyID: String
    var realSecretAccessKey: String
    let fakeSessionToken: String?
    var realSessionToken: String?

    mutating func wipe() {
        realAccessKeyID = ""
        realSecretAccessKey = ""
        realSessionToken = nil
    }
}

final class AWSSigV4EgressEngine: ProxyEgressEngine, @unchecked Sendable {
    let protocolKind: ProxyProtocolKind = .awsSigV4
    private let lock = OSAllocatedUnfairLock()
    private var pairs: [String: AWSSigV4CredentialPair]
    private var secretBytesDesc: [Data]
    private var wiped = false

    static let emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    static let maxBufferedBodyBytes = 16 * 1024 * 1024

    init(pairs: [AWSSigV4CredentialPair]) {
        var map: [String: AWSSigV4CredentialPair] = [:]
        var secrets: [String] = []
        for p in pairs {
            map[p.fakeAccessKeyID] = p
            secrets.append(p.realSecretAccessKey)
            secrets.append(p.realAccessKeyID)
            if let st = p.realSessionToken, !st.isEmpty { secrets.append(st) }
        }
        self.pairs = map
        self.secretBytesDesc = ProxyHTTPCodec.sortedSecretBytes(secrets)
    }

    func handleRequest(rawHeader: Data, expectedHost: String) -> ProxyRequestAction {
        guard var req = ProxyHTTPCodec.parseAndPinRequest(rawHeader, expectedHost: expectedHost) else {
            return .reject(status: "403 Forbidden", reason: "AWS SigV4 请求 Host 校验失败")
        }
        guard let (pair, isHeaderSig) = matchCredential(in: req) else {
            return .forwardStreaming(header: rawHeader, stripAWSChunked: false)
        }
        if isHeaderSig {
            let xAmzSHA = req.headerValue("x-amz-content-sha256") ?? ""
            if xAmzSHA.hasPrefix("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") {
                if let rewritten = resignHeaderSigV4(
                    req: &req,
                    pair: pair,
                    payloadHashOverride: "UNSIGNED-PAYLOAD",
                    stripAWSChunked: true
                ) {
                    return .forwardStreaming(header: rewritten, stripAWSChunked: true)
                }
                return .reject(status: "400 Bad Request", reason: "AWS SigV4 流式上传头重签失败")
            }
            if !xAmzSHA.isEmpty {
                if let rewritten = resignHeaderSigV4(req: &req, pair: pair, payloadHashOverride: xAmzSHA, stripAWSChunked: false) {
                    return .forwardStreaming(header: rewritten, stripAWSChunked: false)
                }
                return .reject(status: "400 Bad Request", reason: "AWS SigV4 请求头重签失败")
            }
            return .needFullRequestBody(maxBytes: Self.maxBufferedBodyBytes)
        } else {
            // Query-string SigV4 (e.g. presigned URL fetched inside session)
            if let rewritten = resignQuerySigV4(req: &req, pair: pair) {
                return .forwardStreaming(header: rewritten, stripAWSChunked: false)
            }
            return .reject(status: "400 Bad Request", reason: "AWS SigV4 Query 重签失败")
        }
    }

    func rewriteBufferedRequest(rawHeader: Data, body: Data, expectedHost: String) -> (header: Data, body: Data)? {
        guard var req = ProxyHTTPCodec.parseAndPinRequest(rawHeader, expectedHost: expectedHost),
              let (pair, isHeaderSig) = matchCredential(in: req), isHeaderSig else {
            return nil
        }
        let bodyHash = ProxyHTTPCodec.sha256Hex(body)
        req.setHeader("Content-Length", value: String(body.count))
        req.removeHeader("transfer-encoding")
        guard let rewritten = resignHeaderSigV4(req: &req, pair: pair, payloadHashOverride: bodyHash, stripAWSChunked: false) else {
            return nil
        }
        return (rewritten, body)
    }

    func scrubResponseBytes(_ data: Data) -> Data {
        lock.withLockUnchecked {
            guard !wiped else { return data }
            return ProxyHTTPCodec.scrubBytes(data, secretsDesc: secretBytesDesc)
        }
    }

    func wipe() {
        lock.withLockUnchecked {
            wiped = true
            for k in pairs.keys {
                pairs[k]?.wipe()
            }
            pairs.removeAll()
            for idx in secretBytesDesc.indices { zeroData(&secretBytesDesc[idx]) }
            secretBytesDesc.removeAll()
        }
    }

    private func matchCredential(in req: ProxyHTTPCodec.ParsedRequest) -> (AWSSigV4CredentialPair, Bool)? {
        lock.withLockUnchecked {
            guard !wiped else { return nil }
            if let auth = req.headerValue("authorization"), auth.hasPrefix("AWS4-HMAC-SHA256 "),
               let credRange = auth.range(of: "Credential=") {
                let tail = auth[credRange.upperBound...]
                let credVal = tail.prefix { $0 != "," && $0 != " " }
                if let ak = credVal.split(separator: "/").first.map(String.init), let p = pairs[ak] {
                    return (p, true)
                }
            }
            if !req.query.isEmpty {
                let qpairs = ProxyHTTPCodec.parseQueryPairs(req.query)
                if let alg = qpairs.first(where: { $0.key == "X-Amz-Algorithm" })?.value,
                   alg == "AWS4-HMAC-SHA256",
                   let cred = qpairs.first(where: { $0.key == "X-Amz-Credential" })?.value,
                   let ak = cred.split(separator: "/").first.map(String.init),
                   let p = pairs[ak] {
                    return (p, false)
                }
            }
            return nil
        }
    }

    private func resignHeaderSigV4(
        req: inout ProxyHTTPCodec.ParsedRequest,
        pair: AWSSigV4CredentialPair,
        payloadHashOverride: String,
        stripAWSChunked: Bool
    ) -> Data? {
        guard let auth = req.headerValue("authorization"),
              let parsed = parseAuthHeader(auth) else {
            return nil
        }

        var signedNames = parsed.signedHeaders
        if stripAWSChunked {
            guard let decodedLenStr = req.headerValue("x-amz-decoded-content-length"),
                  let decodedLen = Int(decodedLenStr), decodedLen >= 0 else {
                return nil
            }
            req.setHeader("x-amz-content-sha256", value: "UNSIGNED-PAYLOAD")
            req.setHeader("Content-Length", value: String(decodedLen))
            req.removeHeader("transfer-encoding")
            req.removeHeader("x-amz-decoded-content-length")
            if let enc = req.headerValue("content-encoding") {
                let filtered = enc.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { $0.lowercased() != "aws-chunked" && !$0.isEmpty }
                if filtered.isEmpty {
                    req.removeHeader("content-encoding")
                } else {
                    req.setHeader("Content-Encoding", value: filtered.joined(separator: ", "))
                }
            }
            signedNames.removeAll(where: { $0 == "x-amz-decoded-content-length" || $0 == "transfer-encoding" })
            if req.headerValue("content-encoding") == nil {
                signedNames.removeAll(where: { $0 == "content-encoding" })
            }
        }

        if let realST = pair.realSessionToken, !realST.isEmpty {
            req.setHeader("X-Amz-Security-Token", value: realST)
            if !signedNames.contains("x-amz-security-token") {
                signedNames.append("x-amz-security-token")
            }
        } else if let fakeST = pair.fakeSessionToken, !fakeST.isEmpty {
            req.removeHeader("x-amz-security-token")
            signedNames.removeAll(where: { $0 == "x-amz-security-token" })
        }

        let sortedSigned = Array(Set(signedNames)).sorted()
        guard let amzDate = req.headerValue("x-amz-date") ?? req.headerValue("date") else {
            return nil
        }
        let scope = "\(parsed.date)/\(parsed.region)/\(parsed.service)/aws4_request"
        let canonicalHeaders = sortedSigned.map { name -> String in
            let vals = req.allHeaderValues(name).map { ProxyHTTPCodec.collapseHeaderWhitespace($0) }
            return "\(name):\(vals.joined(separator: ","))"
        }.joined(separator: "\n") + "\n"
        let signedHeadersStr = sortedSigned.joined(separator: ";")

        let canonicalReq = [
            req.method,
            ProxyHTTPCodec.canonicalURI(req.path),
            ProxyHTTPCodec.canonicalQueryString(ProxyHTTPCodec.parseQueryPairs(req.query)),
            canonicalHeaders,
            signedHeadersStr,
            payloadHashOverride,
        ].joined(separator: "\n")

        let stringToSign = [
            "AWS4-HMAC-SHA256",
            amzDate,
            scope,
            ProxyHTTPCodec.sha256Hex(Data(canonicalReq.utf8)),
        ].joined(separator: "\n")

        let kDate = ProxyHTTPCodec.hmacSHA256(key: Data(("AWS4" + pair.realSecretAccessKey).utf8), message: Data(parsed.date.utf8))
        let kRegion = ProxyHTTPCodec.hmacSHA256(key: kDate, message: Data(parsed.region.utf8))
        let kService = ProxyHTTPCodec.hmacSHA256(key: kRegion, message: Data(parsed.service.utf8))
        let kSigning = ProxyHTTPCodec.hmacSHA256(key: kService, message: Data("aws4_request".utf8))
        let sigHex = ProxyHTTPCodec.hmacSHA256Hex(key: kSigning, message: Data(stringToSign.utf8))

        let newAuth = "AWS4-HMAC-SHA256 Credential=\(pair.realAccessKeyID)/\(scope), SignedHeaders=\(signedHeadersStr), Signature=\(sigHex)"
        req.setHeader("Authorization", value: newAuth)
        return req.serialize()
    }

    private func resignQuerySigV4(req: inout ProxyHTTPCodec.ParsedRequest, pair: AWSSigV4CredentialPair) -> Data? {
        var qpairs = ProxyHTTPCodec.parseQueryPairs(req.query)
        guard let credIdx = qpairs.firstIndex(where: { $0.key == "X-Amz-Credential" }),
              let amzDate = qpairs.first(where: { $0.key == "X-Amz-Date" })?.value,
              let signedHeadersStr = qpairs.first(where: { $0.key == "X-Amz-SignedHeaders" })?.value else {
            return nil
        }
        let credComps = qpairs[credIdx].value.split(separator: "/").map(String.init)
        guard credComps.count == 5 else { return nil }
        let date = credComps[1], region = credComps[2], service = credComps[3]
        let scope = "\(date)/\(region)/\(service)/aws4_request"
        qpairs[credIdx].value = "\(pair.realAccessKeyID)/\(scope)"
        if let realST = pair.realSessionToken, !realST.isEmpty {
            if let stIdx = qpairs.firstIndex(where: { $0.key == "X-Amz-Security-Token" }) {
                qpairs[stIdx].value = realST
            } else {
                qpairs.append(("X-Amz-Security-Token", realST))
            }
        }
        qpairs.removeAll(where: { $0.key == "X-Amz-Signature" })

        let sortedSigned = signedHeadersStr.split(separator: ";").map { String($0).lowercased() }.sorted()
        let canonicalHeaders = sortedSigned.map { name -> String in
            let vals = req.allHeaderValues(name).map { ProxyHTTPCodec.collapseHeaderWhitespace($0) }
            return "\(name):\(vals.joined(separator: ","))"
        }.joined(separator: "\n") + "\n"
        let canonicalQuery = ProxyHTTPCodec.canonicalQueryString(qpairs)
        let canonicalReq = [
            req.method,
            ProxyHTTPCodec.canonicalURI(req.path),
            canonicalQuery,
            canonicalHeaders,
            sortedSigned.joined(separator: ";"),
            "UNSIGNED-PAYLOAD",
        ].joined(separator: "\n")
        let stringToSign = [
            "AWS4-HMAC-SHA256",
            amzDate,
            scope,
            ProxyHTTPCodec.sha256Hex(Data(canonicalReq.utf8)),
        ].joined(separator: "\n")
        let kDate = ProxyHTTPCodec.hmacSHA256(key: Data(("AWS4" + pair.realSecretAccessKey).utf8), message: Data(date.utf8))
        let kRegion = ProxyHTTPCodec.hmacSHA256(key: kDate, message: Data(region.utf8))
        let kService = ProxyHTTPCodec.hmacSHA256(key: kRegion, message: Data(service.utf8))
        let kSigning = ProxyHTTPCodec.hmacSHA256(key: kService, message: Data("aws4_request".utf8))
        let sigHex = ProxyHTTPCodec.hmacSHA256Hex(key: kSigning, message: Data(stringToSign.utf8))
        req.query = "\(canonicalQuery)&X-Amz-Signature=\(sigHex)"
        req.rebuildTarget()
        return req.serialize()
    }

    private func parseAuthHeader(_ header: String) -> (date: String, region: String, service: String, signedHeaders: [String])? {
        guard header.hasPrefix("AWS4-HMAC-SHA256 ") else { return nil }
        let body = header.dropFirst("AWS4-HMAC-SHA256 ".count)
        var cred = ""
        var signedHeaders = ""
        for item in body.split(separator: ",") {
            let trimmed = item.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("Credential=") {
                cred = String(trimmed.dropFirst("Credential=".count))
            } else if trimmed.hasPrefix("SignedHeaders=") {
                signedHeaders = String(trimmed.dropFirst("SignedHeaders=".count))
            }
        }
        let comps = cred.split(separator: "/").map(String.init)
        guard comps.count == 5, comps[4] == "aws4_request", !signedHeaders.isEmpty else { return nil }
        return (comps[1], comps[2], comps[3], signedHeaders.split(separator: ";").map { String($0).lowercased() })
    }
}

// MARK: - Engine 3: Aliyun Signature Proxy-Side Re-Signing (ACS3-HMAC-SHA256 / RPC V1 / ROA V2 / OSS V1)

struct AliyunCredentialPair: @unchecked Sendable {
    let fakeAccessKeyID: String
    var realAccessKeyID: String
    var realAccessKeySecret: String
    let fakeSecurityToken: String?
    var realSecurityToken: String?

    mutating func wipe() {
        realAccessKeyID = ""
        realAccessKeySecret = ""
        realSecurityToken = nil
    }
}

final class AliyunSignatureEgressEngine: ProxyEgressEngine, @unchecked Sendable {
    let protocolKind: ProxyProtocolKind = .aliyunSignature
    private let lock = OSAllocatedUnfairLock()
    private var pairs: [String: AliyunCredentialPair]
    private var secretBytesDesc: [Data]
    private var wiped = false

    static let maxBufferedBodyBytes = 16 * 1024 * 1024

    init(pairs: [AliyunCredentialPair]) {
        var map: [String: AliyunCredentialPair] = [:]
        var secrets: [String] = []
        for p in pairs {
            map[p.fakeAccessKeyID] = p
            secrets.append(p.realAccessKeySecret)
            secrets.append(p.realAccessKeyID)
            if let st = p.realSecurityToken, !st.isEmpty { secrets.append(st) }
        }
        self.pairs = map
        self.secretBytesDesc = ProxyHTTPCodec.sortedSecretBytes(secrets)
    }

    func handleRequest(rawHeader: Data, expectedHost: String) -> ProxyRequestAction {
        guard var req = ProxyHTTPCodec.parseAndPinRequest(rawHeader, expectedHost: expectedHost) else {
            return .reject(status: "403 Forbidden", reason: "阿里云签名请求 Host 校验失败")
        }
        let snapshotPairs = lock.withLockUnchecked { wiped ? [:] : pairs }
        guard !snapshotPairs.isEmpty else {
            return .forwardStreaming(header: rawHeader, stripAWSChunked: false)
        }

        // 1. ACS3-HMAC-SHA256 (OpenAPI V3)
        if let auth = req.headerValue("authorization"), auth.hasPrefix("ACS3-HMAC-SHA256 "),
           let ak = extractACS3AK(auth), let pair = snapshotPairs[ak] {
            if let bodyHash = req.headerValue("x-acs-content-sha256"), !bodyHash.isEmpty {
                if let out = resignACS3(req: &req, pair: pair, payloadHash: bodyHash) {
                    return .forwardStreaming(header: out, stripAWSChunked: false)
                }
                return .reject(status: "400 Bad Request", reason: "阿里云 ACS3 重签失败")
            }
            return .needFullRequestBody(maxBytes: Self.maxBufferedBodyBytes)
        }

        // 2. ROA V2 (`Authorization: acs <AK>:<sig>`)
        if let auth = req.headerValue("authorization"), auth.hasPrefix("acs ") {
            let rest = auth.dropFirst(4)
            if let colon = rest.firstIndex(of: ":"), let pair = snapshotPairs[String(rest[..<colon])] {
                let out = resignROAV2(req: &req, pair: pair)
                return .forwardStreaming(header: out, stripAWSChunked: false)
            }
        }

        // 3. OSS V1 (`Authorization: OSS <AK>:<sig>`)
        if let auth = req.headerValue("authorization"), auth.hasPrefix("OSS ") {
            let rest = auth.dropFirst(4)
            if let colon = rest.firstIndex(of: ":"), let pair = snapshotPairs[String(rest[..<colon])] {
                let out = resignOSSV1(req: &req, pair: pair)
                return .forwardStreaming(header: out, stripAWSChunked: false)
            }
        }

        // 4. RPC V1 Query-string (`AccessKeyId=<fakeAK>`)
        let qpairs = ProxyHTTPCodec.parseQueryPairs(req.query)
        if let ak = qpairs.first(where: { $0.key == "AccessKeyId" })?.value, let pair = snapshotPairs[ak] {
            let out = resignRPCQuery(req: &req, pair: pair)
            return .forwardStreaming(header: out, stripAWSChunked: false)
        }

        // 5. RPC V1 POST form-urlencoded (`AccessKeyId=<fakeAK>` inside body)
        if req.method == "POST",
           let ct = req.headerValue("content-type")?.lowercased(),
           ct.contains("application/x-www-form-urlencoded") {
            return .needFullRequestBody(maxBytes: 2 * 1024 * 1024)
        }

        return .forwardStreaming(header: rawHeader, stripAWSChunked: false)
    }

    func rewriteBufferedRequest(rawHeader: Data, body: Data, expectedHost: String) -> (header: Data, body: Data)? {
        guard var req = ProxyHTTPCodec.parseAndPinRequest(rawHeader, expectedHost: expectedHost) else {
            return nil
        }
        let snapshotPairs = lock.withLockUnchecked { wiped ? [:] : pairs }

        // Buffered ACS3 V3
        if let auth = req.headerValue("authorization"), auth.hasPrefix("ACS3-HMAC-SHA256 "),
           let ak = extractACS3AK(auth), let pair = snapshotPairs[ak] {
            let hash = ProxyHTTPCodec.sha256Hex(body)
            req.setHeader("x-acs-content-sha256", value: hash)
            req.setHeader("Content-Length", value: String(body.count))
            req.removeHeader("transfer-encoding")
            guard let hdr = resignACS3(req: &req, pair: pair, payloadHash: hash) else { return nil }
            return (hdr, body)
        }

        // Buffered RPC V1 POST form
        if let formStr = String(data: body, encoding: .utf8) {
            var fpairs = ProxyHTTPCodec.parseQueryPairs(formStr, plusAsSpace: true)
            if let akIdx = fpairs.firstIndex(where: { $0.key == "AccessKeyId" }),
               let pair = snapshotPairs[fpairs[akIdx].value] {
                let signed = signRPCPairs(method: req.method, pairs: &fpairs, pair: pair)
                let newBody = Data(signed.utf8)
                req.setHeader("Content-Length", value: String(newBody.count))
                req.removeHeader("transfer-encoding")
                return (req.serialize(), newBody)
            }
        }
        return (rawHeader, body)
    }

    func scrubResponseBytes(_ data: Data) -> Data {
        lock.withLockUnchecked {
            guard !wiped else { return data }
            return ProxyHTTPCodec.scrubBytes(data, secretsDesc: secretBytesDesc)
        }
    }

    func wipe() {
        lock.withLockUnchecked {
            wiped = true
            for k in pairs.keys {
                pairs[k]?.wipe()
            }
            pairs.removeAll()
            for idx in secretBytesDesc.indices { zeroData(&secretBytesDesc[idx]) }
            secretBytesDesc.removeAll()
        }
    }

    private func extractACS3AK(_ header: String) -> String? {
        guard let r = header.range(of: "Credential=") else { return nil }
        let tail = header[r.upperBound...]
        return String(tail.prefix { $0 != "," && $0 != " " })
    }

    private func resignACS3(req: inout ProxyHTTPCodec.ParsedRequest, pair: AliyunCredentialPair, payloadHash: String) -> Data? {
        guard let auth = req.headerValue("authorization"),
              let signedRange = auth.range(of: "SignedHeaders=") else { return nil }
        let rest = auth[signedRange.upperBound...]
        let rawSigned = String(rest.prefix { $0 != "," && $0 != " " })
        var signedNames = rawSigned.split(separator: ";").map { String($0).lowercased() }

        if let realST = pair.realSecurityToken, !realST.isEmpty {
            req.setHeader("x-acs-security-token", value: realST)
            if !signedNames.contains("x-acs-security-token") {
                signedNames.append("x-acs-security-token")
            }
        } else if pair.fakeSecurityToken != nil {
            req.removeHeader("x-acs-security-token")
            signedNames.removeAll(where: { $0 == "x-acs-security-token" })
        }

        let sortedSigned = Array(Set(signedNames)).sorted()
        let canonicalHeaders = sortedSigned.map { name -> String in
            let vals = req.allHeaderValues(name).map { ProxyHTTPCodec.collapseHeaderWhitespace($0) }
            return "\(name):\(vals.joined(separator: ","))"
        }.joined(separator: "\n") + "\n"
        let signedHeadersStr = sortedSigned.joined(separator: ";")

        let canonicalReq = [
            req.method,
            ProxyHTTPCodec.canonicalURI(req.path),
            ProxyHTTPCodec.canonicalQueryString(ProxyHTTPCodec.parseQueryPairs(req.query)),
            canonicalHeaders,
            signedHeadersStr,
            payloadHash,
        ].joined(separator: "\n")
        let stringToSign = "ACS3-HMAC-SHA256\n" + ProxyHTTPCodec.sha256Hex(Data(canonicalReq.utf8))
        let sigHex = ProxyHTTPCodec.hmacSHA256Hex(key: Data(pair.realAccessKeySecret.utf8), message: Data(stringToSign.utf8))
        req.setHeader("Authorization", value: "ACS3-HMAC-SHA256 Credential=\(pair.realAccessKeyID),SignedHeaders=\(signedHeadersStr),Signature=\(sigHex)")
        return req.serialize()
    }

    private func signRPCPairs(method: String, pairs: inout [(key: String, value: String)], pair: AliyunCredentialPair) -> String {
        if let akIdx = pairs.firstIndex(where: { $0.key == "AccessKeyId" }) {
            pairs[akIdx].value = pair.realAccessKeyID
        }
        if let realST = pair.realSecurityToken, !realST.isEmpty {
            if let stIdx = pairs.firstIndex(where: { $0.key == "SecurityToken" }) {
                pairs[stIdx].value = realST
            } else {
                pairs.append(("SecurityToken", realST))
            }
        } else {
            pairs.removeAll(where: { $0.key == "SecurityToken" })
        }
        pairs.removeAll(where: { $0.key == "Signature" })
        let canonicalQuery = ProxyHTTPCodec.canonicalQueryString(pairs)
        let stringToSign = "\(method)&%2F&\(ProxyHTTPCodec.rfc3986Encode(canonicalQuery))"
        let sig = ProxyHTTPCodec.hmacSHA1Base64(key: Data((pair.realAccessKeySecret + "&").utf8), message: Data(stringToSign.utf8))
        return "\(canonicalQuery)&Signature=\(ProxyHTTPCodec.rfc3986Encode(sig))"
    }

    private func resignRPCQuery(req: inout ProxyHTTPCodec.ParsedRequest, pair: AliyunCredentialPair) -> Data {
        var qpairs = ProxyHTTPCodec.parseQueryPairs(req.query)
        req.query = signRPCPairs(method: req.method, pairs: &qpairs, pair: pair)
        req.rebuildTarget()
        return req.serialize()
    }

    private func resignPrefixedVendorHMACSHA1(
        req: inout ProxyHTTPCodec.ParsedRequest,
        pair: AliyunCredentialPair,
        scheme: String,
        headerPrefix: String,
        tokenHeader: String,
        includeAccept: Bool
    ) -> Data {
        if let realST = pair.realSecurityToken, !realST.isEmpty {
            req.setHeader(tokenHeader, value: realST)
        } else if pair.fakeSecurityToken != nil {
            req.removeHeader(tokenHeader.lowercased())
        }
        let md5 = req.headerValue("content-md5") ?? ""
        let ct = req.headerValue("content-type") ?? ""
        let date = req.headerValue("date") ?? ""
        let accept = req.headerValue("accept") ?? ""

        var vendorHeaders: [String: [String]] = [:]
        for h in req.headers where h.lowerName.hasPrefix(headerPrefix) {
            vendorHeaders[h.lowerName, default: []].append(h.value.trimmingCharacters(in: .whitespaces))
        }
        let canonHeaders = vendorHeaders.keys.sorted().map { k in
            "\(k):\(vendorHeaders[k]!.joined(separator: ","))\n"
        }.joined()
        let canonResource = canonicalizeResource(path: req.path, query: req.query)

        let stringToSign: String
        if includeAccept {
            stringToSign = "\(req.method)\n\(accept)\n\(md5)\n\(ct)\n\(date)\n\(canonHeaders)\(canonResource)"
        } else {
            stringToSign = "\(req.method)\n\(md5)\n\(ct)\n\(date)\n\(canonHeaders)\(canonResource)"
        }
        let sig = ProxyHTTPCodec.hmacSHA1Base64(key: Data(pair.realAccessKeySecret.utf8), message: Data(stringToSign.utf8))
        req.setHeader("Authorization", value: "\(scheme) \(pair.realAccessKeyID):\(sig)")
        return req.serialize()
    }

    private func resignROAV2(req: inout ProxyHTTPCodec.ParsedRequest, pair: AliyunCredentialPair) -> Data {
        resignPrefixedVendorHMACSHA1(req: &req, pair: pair, scheme: "acs", headerPrefix: "x-acs-", tokenHeader: "x-acs-security-token", includeAccept: true)
    }

    private func resignOSSV1(req: inout ProxyHTTPCodec.ParsedRequest, pair: AliyunCredentialPair) -> Data {
        resignPrefixedVendorHMACSHA1(req: &req, pair: pair, scheme: "OSS", headerPrefix: "x-oss-", tokenHeader: "x-oss-security-token", includeAccept: false)
    }

    private func canonicalizeResource(path: String, query: String) -> String {
        guard !query.isEmpty else { return path }
        let pairs = ProxyHTTPCodec.parseQueryPairs(query)
        let sorted = pairs.sorted { $0.key < $1.key }.map { k, v in
            v.isEmpty ? k : "\(k)=\(v)"
        }.joined(separator: "&")
        return sorted.isEmpty ? path : "\(path)?\(sorted)"
    }
}

// MARK: - Engine 4: OAuth2 Refresh Token Brokering & Dummy-JWT Mapping

enum DummyJWTSynthesizer {
    static func makeDummyJWT(preservingClaimsFrom realToken: String) -> String {
        let parts = realToken.split(separator: ".").map(String.init)
        guard parts.count == 3,
              let payloadData = base64URLDecode(parts[1]),
              let obj = (try? JSONSerialization.jsonObject(with: payloadData)) as? [String: Any] else {
            return "gvat_" + randomHex(bytes: 16)
        }
        var dummyClaims: [String: Any] = [:]
        for key in ["exp", "iat", "nbf", "tid", "oid", "aud", "iss", "scp", "sub", "ver", "azp", "preferred_username", "upn", "name", "email"] {
            if let v = obj[key] {
                dummyClaims[key] = v
            }
        }
        dummyClaims["gv_ph"] = randomHex(bytes: 8)
        let headerObj: [String: Any] = ["alg": "RS256", "typ": "JWT", "kid": "gv-placeholder"]
        guard let hData = try? JSONSerialization.data(withJSONObject: headerObj),
              let pData = try? JSONSerialization.data(withJSONObject: dummyClaims) else {
            return "gvat_" + randomHex(bytes: 16)
        }
        return "\(base64URLEncode(hData)).\(base64URLEncode(pData)).gvjwt_\(randomHex(bytes: 16))"
    }

    static func makeDummyAccessToken(preservingFormatFrom realToken: String) -> String {
        if realToken.split(separator: ".").count == 3 {
            return makeDummyJWT(preservingClaimsFrom: realToken)
        }
        for prefix in ["ghu_", "gho_", "ghp_", "ghs_", "github_pat_"] where realToken.hasPrefix(prefix) {
            return prefix + randomHex(bytes: 16)
        }
        return "gvat_" + randomHex(bytes: 16)
    }

    static func makeDummyRefreshToken(preservingFormatFrom realToken: String = "") -> String {
        if realToken.hasPrefix("ghr_") {
            return "ghr_" + randomHex(bytes: 16)
        }
        return "gvrt_" + randomHex(bytes: 16)
    }

    static func randomHex(bytes: Int) -> String {
        var b = [UInt8](repeating: 0, count: bytes)
        _ = SecRandomCopyBytes(kSecRandomDefault, b.count, &b)
        return b.map { String(format: "%02x", $0) }.joined()
    }

    private static func base64URLDecode(_ s: String) -> Data? {
        var b64 = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 { b64 += String(repeating: "=", count: 4 - rem) }
        return Data(base64Encoded: b64)
    }

    private static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

final class OAuth2RefreshEgressEngine: ProxyEgressEngine, @unchecked Sendable {
    let protocolKind: ProxyProtocolKind = .oauth2Refresh
    private let lock = OSAllocatedUnfairLock()
    private let refreshHosts: [String]
    private var dummyToReal: [String: String]
    private var realRefreshToDummy: [String: String]
    private var realAccessToDummy: [String: String]
    private var secretBytesDesc: [Data]
    private var originalRealPayload: VLTSnapshotPayload
    private var rotationDirty = false
    private var wiped = false

    static let maxRefreshBodyBytes = 256 * 1024

    init(
        mappings: [(placeholder: String, realValue: String, isRefreshToken: Bool)],
        refreshHosts: [String],
        originalRealPayload: VLTSnapshotPayload
    ) {
        var d2r: [String: String] = [:]
        var r2d: [String: String] = [:]
        var a2d: [String: String] = [:]
        var secrets: [String] = []
        for m in mappings {
            d2r[m.placeholder] = m.realValue
            secrets.append(m.realValue)
            if m.isRefreshToken {
                r2d[m.realValue] = m.placeholder
            } else {
                a2d[m.realValue] = m.placeholder
            }
        }
        self.refreshHosts = refreshHosts
        self.dummyToReal = d2r
        self.realRefreshToDummy = r2d
        self.realAccessToDummy = a2d
        self.secretBytesDesc = ProxyHTTPCodec.sortedSecretBytes(secrets)
        self.originalRealPayload = originalRealPayload
    }

    func handleRequest(rawHeader: Data, expectedHost: String) -> ProxyRequestAction {
        guard var req = ProxyHTTPCodec.parseAndPinRequest(rawHeader, expectedHost: expectedHost) else {
            return .reject(status: "403 Forbidden", reason: "OAuth2 代理请求 Host 校验失败")
        }
        if req.method == "POST" && isRefreshEndpoint(host: expectedHost, requestTarget: req.target) {
            return .needFullRequestBody(maxBytes: Self.maxRefreshBodyBytes)
        }
        substituteInRequestHeaders(&req)
        return .forwardStreaming(header: req.serialize(), stripAWSChunked: false)
    }

    func rewriteBufferedRequest(rawHeader: Data, body: Data, expectedHost: String) -> (header: Data, body: Data)? {
        guard var req = ProxyHTTPCodec.parseAndPinRequest(rawHeader, expectedHost: expectedHost) else {
            return nil
        }
        substituteInRequestHeaders(&req)
        req.setHeader("Accept-Encoding", value: "identity")
        var newBody = body
        if let bodyStr = String(data: body, encoding: .utf8) {
            let replaced = replaceDummyTokens(in: bodyStr, includeURLEncoded: true)
            if replaced != bodyStr {
                newBody = Data(replaced.utf8)
            }
        }
        req.setHeader("Content-Length", value: String(newBody.count))
        req.removeHeader("transfer-encoding")
        return (req.serialize(), newBody)
    }

    func needsBufferedResponseBody(forHost host: String, requestTarget: String) -> Bool {
        isRefreshEndpoint(host: host, requestTarget: requestTarget)
    }

    func rewriteBufferedResponse(rawHeader: Data, body: Data, host: String, requestTarget: String) -> (header: Data, body: Data)? {
        guard isRefreshEndpoint(host: host, requestTarget: requestTarget) else { return nil }

        // Path A: JSON OAuth2 token response
        if var json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] {
            let expiresIn = (json["expires_in"] as? Int) ?? Int((json["expires_in"] as? String) ?? "")
            let refreshExpiresIn = (json["refresh_token_expires_in"] as? Int) ?? Int((json["refresh_token_expires_in"] as? String) ?? "")
            let realAT = (json["access_token"] as? String).flatMap { $0.utf8.count >= 8 ? $0 : nil }
            let realID = (json["id_token"] as? String).flatMap { $0.utf8.count >= 8 ? $0 : nil }
            let realRT = (json["refresh_token"] as? String).flatMap { $0.utf8.count >= 8 ? $0 : nil }

            let masked = applyTokenRotation(
                realAT: realAT,
                realID: realID,
                realRT: realRT,
                expiresIn: expiresIn,
                refreshExpiresIn: refreshExpiresIn
            )
            if let dummyAT = masked.dummyAT { json["access_token"] = dummyAT }
            if let dummyID = masked.dummyID { json["id_token"] = dummyID }
            if let dummyRT = masked.dummyRT { json["refresh_token"] = dummyRT }

            guard let newBody = try? JSONSerialization.data(withJSONObject: json) else {
                let scrubbed = scrubResponseBytes(body)
                let newHdr = ProxyHTTPCodec.rewriteResponseHeader(rawHeader, newContentLength: scrubbed.count, dropTransferEncoding: true)
                return (scrubResponseBytes(newHdr), scrubbed)
            }
            let newHdr = ProxyHTTPCodec.rewriteResponseHeader(rawHeader, newContentLength: newBody.count, dropTransferEncoding: true)
            return (scrubResponseBytes(newHdr), newBody)
        }

        // Path B: application/x-www-form-urlencoded OAuth2 token response (e.g., GitHub /login/oauth/access_token)
        if let formStr = String(data: body, encoding: .utf8),
           !formStr.contains("\n"),
           (formStr.contains("access_token=") || formStr.contains("refresh_token=")) {
            var pairs: [(key: String, rawVal: String, decodedVal: String)] = []
            for part in formStr.split(separator: "&", omittingEmptySubsequences: false) {
                let s = String(part)
                if let eq = s.firstIndex(of: "=") {
                    let k = String(s[..<eq])
                    let rv = String(s[s.index(after: eq)...])
                    let dv = rv.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? rv
                    pairs.append((k, rv, dv))
                } else {
                    pairs.append((s, "", ""))
                }
            }
            let realAT = pairs.first(where: { $0.key == "access_token" && $0.decodedVal.utf8.count >= 8 })?.decodedVal
            let realID = pairs.first(where: { $0.key == "id_token" && $0.decodedVal.utf8.count >= 8 })?.decodedVal
            let realRT = pairs.first(where: { $0.key == "refresh_token" && $0.decodedVal.utf8.count >= 8 })?.decodedVal
            let expiresIn = pairs.first(where: { $0.key == "expires_in" }).flatMap { Int($0.decodedVal) }
            let refreshExpiresIn = pairs.first(where: { $0.key == "refresh_token_expires_in" }).flatMap { Int($0.decodedVal) }

            let masked = applyTokenRotation(
                realAT: realAT,
                realID: realID,
                realRT: realRT,
                expiresIn: expiresIn,
                refreshExpiresIn: refreshExpiresIn
            )
            let rebuilt = pairs.map { p -> String in
                if p.key == "access_token", let d = masked.dummyAT {
                    return "access_token=\(ProxyHTTPCodec.rfc3986Encode(d))"
                }
                if p.key == "id_token", let d = masked.dummyID {
                    return "id_token=\(ProxyHTTPCodec.rfc3986Encode(d))"
                }
                if p.key == "refresh_token", let d = masked.dummyRT {
                    return "refresh_token=\(ProxyHTTPCodec.rfc3986Encode(d))"
                }
                return p.rawVal.isEmpty && !formStr.contains("\(p.key)=") ? p.key : "\(p.key)=\(p.rawVal)"
            }.joined(separator: "&")
            let newBody = Data(rebuilt.utf8)
            let newHdr = ProxyHTTPCodec.rewriteResponseHeader(rawHeader, newContentLength: newBody.count, dropTransferEncoding: true)
            return (scrubResponseBytes(newHdr), newBody)
        }

        let scrubbed = scrubResponseBytes(body)
        let newHdr = ProxyHTTPCodec.rewriteResponseHeader(rawHeader, newContentLength: scrubbed.count, dropTransferEncoding: true)
        return (scrubResponseBytes(newHdr), scrubbed)
    }

    private func applyTokenRotation(
        realAT: String?,
        realID: String?,
        realRT: String?,
        expiresIn: Int?,
        refreshExpiresIn: Int?
    ) -> (dummyAT: String?, dummyID: String?, dummyRT: String?) {
        var outAT: String? = nil
        var outID: String? = nil
        var outRT: String? = nil
        lock.withLockUnchecked {
            guard !wiped else { return }
            if let realAT {
                let dummyAT: String
                if let existing = realAccessToDummy[realAT] {
                    dummyAT = existing
                } else {
                    dummyAT = DummyJWTSynthesizer.makeDummyAccessToken(preservingFormatFrom: realAT)
                    let oldRealATs = Array(realAccessToDummy.keys)
                    realAccessToDummy[realAT] = dummyAT
                    dummyToReal[dummyAT] = realAT
                    appendSecretLocked(realAT)
                    if !oldRealATs.isEmpty {
                        if updateStoredRealPayloadLocked(oldValues: oldRealATs, newValue: realAT) {
                            rotationDirty = true
                        }
                    }
                }
                outAT = dummyAT
            }
            if let realID {
                let dummyID = DummyJWTSynthesizer.makeDummyJWT(preservingClaimsFrom: realID)
                dummyToReal[dummyID] = realID
                appendSecretLocked(realID)
                outID = dummyID
            }
            if let realRT {
                let dummyRT: String
                if let existing = realRefreshToDummy[realRT] {
                    dummyRT = existing
                } else {
                    dummyRT = DummyJWTSynthesizer.makeDummyRefreshToken(preservingFormatFrom: realRT)
                    let oldRealRTs = Array(realRefreshToDummy.keys)
                    realRefreshToDummy[realRT] = dummyRT
                    dummyToReal[dummyRT] = realRT
                    appendSecretLocked(realRT)
                    if !oldRealRTs.isEmpty {
                        _ = updateStoredRealPayloadLocked(oldValues: oldRealRTs, newValue: realRT)
                    }
                    rotationDirty = true
                }
                outRT = dummyRT
            }
            if rotationDirty {
                let now = Date()
                if let exp = expiresIn, exp > 0 {
                    let iso = Self.formatRFC3339UTC(now.addingTimeInterval(TimeInterval(exp)))
                    updateStoredTimestampsLocked(keys: ["expires_at", "oauth_token_expires_at"], newISO: iso)
                }
                if let rExp = refreshExpiresIn, rExp > 0 {
                    let iso = Self.formatRFC3339UTC(now.addingTimeInterval(TimeInterval(rExp)))
                    updateStoredTimestampsLocked(keys: ["refresh_token_expires_at"], newISO: iso)
                }
            }
        }
        return (outAT, outID, outRT)
    }

    private static func formatRFC3339UTC(_ date: Date) -> String {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        return fmt.string(from: date)
    }

    func scrubResponseBytes(_ data: Data) -> Data {
        lock.withLockUnchecked {
            guard !wiped else { return data }
            return ProxyHTTPCodec.scrubBytes(data, secretsDesc: secretBytesDesc)
        }
    }

    func takeUpdatedRealPayloadIfRotated() -> VLTSnapshotPayload? {
        lock.withLockUnchecked {
            guard !wiped, rotationDirty else { return nil }
            rotationDirty = false
            return originalRealPayload
        }
    }

    func wipe() {
        lock.withLockUnchecked {
            wiped = true
            dummyToReal.removeAll()
            realRefreshToDummy.removeAll()
            realAccessToDummy.removeAll()
            for idx in secretBytesDesc.indices { zeroData(&secretBytesDesc[idx]) }
            secretBytesDesc.removeAll()
            originalRealPayload.clearContents()
        }
    }

    private func isRefreshEndpoint(host: String, requestTarget: String) -> Bool {
        let hostMatched = HostPatternMatcher.matchesAllowedHosts(host.lowercased(), allowedPatterns: refreshHosts) != nil
        guard hostMatched else { return false }
        let lowerPath = ProxyHTTPCodec.extractPath(fromRequestTarget: requestTarget).lowercased()
        return lowerPath.contains("/token") || lowerPath.contains("/oauth")
    }

    private func substituteInRequestHeaders(_ req: inout ProxyHTTPCodec.ParsedRequest) {
        for i in req.headers.indices {
            req.headers[i].value = replaceDummyTokens(in: req.headers[i].value, includeURLEncoded: false)
        }
        if !req.query.isEmpty {
            let newQ = replaceDummyTokens(in: req.query, includeURLEncoded: true)
            if newQ != req.query {
                req.query = newQ
                req.rebuildTarget()
            }
        }
    }

    private func replaceDummyTokens(in input: String, includeURLEncoded: Bool) -> String {
        lock.withLockUnchecked {
            guard !wiped else { return input }
            var out = input
            for (ph, real) in dummyToReal where !ph.isEmpty {
                if out.contains(ph) {
                    out = out.replacingOccurrences(of: ph, with: includeURLEncoded ? ProxyHTTPCodec.rfc3986Encode(real) : real)
                }
                if includeURLEncoded {
                    let encPH = ProxyHTTPCodec.rfc3986Encode(ph)
                    if encPH != ph && out.contains(encPH) {
                        out = out.replacingOccurrences(of: encPH, with: ProxyHTTPCodec.rfc3986Encode(real))
                    }
                }
            }
            return out
        }
    }

    private func appendSecretLocked(_ real: String) {
        let b = Data(real.utf8)
        guard b.count >= 8, !secretBytesDesc.contains(b) else { return }
        secretBytesDesc.append(b)
        secretBytesDesc.sort { $0.count > $1.count }
    }

    @discardableResult
    private func updateStoredRealPayloadLocked(oldValues: [String], newValue: String) -> Bool {
        guard !oldValues.isEmpty else { return false }
        var anyChanged = false
        for i in originalRealPayload.files.indices {
            if var str = String(data: originalRealPayload.files[i].data, encoding: .utf8) {
                var changed = false
                for old in oldValues where !old.isEmpty && old != newValue && str.contains(old) {
                    str = str.replacingOccurrences(of: old, with: newValue)
                    changed = true
                }
                if changed {
                    zeroData(&originalRealPayload.files[i].data)
                    originalRealPayload.files[i].data = Data(str.utf8)
                    anyChanged = true
                }
            }
        }
        return anyChanged
    }

    private func updateStoredTimestampsLocked(keys: [String], newISO: String) {
        let isoPattern = #"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})"#
        for i in originalRealPayload.files.indices {
            guard var str = String(data: originalRealPayload.files[i].data, encoding: .utf8) else { continue }
            var changed = false
            for key in keys {
                // Match JSON `"key":"<iso>"` and YAML `key: <iso>` (optionally quoted)
                for pat in [
                    "(\"\(key)\"\\s*:\\s*\")(\(isoPattern))(\")",
                    "((?:^|\\n)[ \\t]*\(key)\\s*:\\s*[\"']?)(\(isoPattern))([\"']?)",
                ] {
                    if let re = try? NSRegularExpression(pattern: pat) {
                        let range = NSRange(str.startIndex..<str.endIndex, in: str)
                        let replaced = re.stringByReplacingMatches(in: str, range: range, withTemplate: "$1\(newISO)$3")
                        if replaced != str {
                            str = replaced
                            changed = true
                        }
                    }
                }
            }
            if changed {
                zeroData(&originalRealPayload.files[i].data)
                originalRealPayload.files[i].data = Data(str.utf8)
            }
        }
    }
}

// MARK: - Engine 5: Upstream mTLS Client Certificate Injection (Zero Keychain Writes)

enum InMemoryMTLSLoader {
    static func loadIdentity(keyPEM: Data, certPEM: Data) -> SecIdentity? {
        guard let keyInfo = parsePEMPrivateKey(keyPEM),
              let certDER = parseFirstPEMBlock(certPEM, labelContains: "CERTIFICATE"),
              let cert = SecCertificateCreateWithData(nil, certDER as CFData) else {
            return nil
        }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: keyInfo.keyType,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: keyInfo.keySizeBits,
        ]
        var err: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(keyInfo.rawKeyDER as CFData, attrs as CFDictionary, &err) else {
            return nil
        }
        return SecIdentityCreate(nil, cert, secKey)
    }

    private static func parseFirstPEMBlock(_ pem: Data, labelContains needle: String) -> Data? {
        guard let str = String(data: pem, encoding: .utf8) else { return nil }
        let lines = str.components(separatedBy: .newlines)
        var capturing = false
        var b64 = ""
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !capturing {
                if line.hasPrefix("-----BEGIN ") && line.contains(needle) && line.hasSuffix("-----") {
                    capturing = true
                }
            } else {
                if line.hasPrefix("-----END ") {
                    break
                }
                b64 += line
            }
        }
        guard !b64.isEmpty else { return nil }
        return Data(base64Encoded: b64)
    }

    private static func parsePEMPrivateKey(_ pem: Data) -> (keyType: CFString, keySizeBits: Int, rawKeyDER: Data)? {
        guard let str = String(data: pem, encoding: .utf8) else { return nil }
        if str.contains("BEGIN RSA PRIVATE KEY"),
           let pkcs1 = parseFirstPEMBlock(pem, labelContains: "RSA PRIVATE KEY") {
            let bits = rsaKeySizeBits(fromPKCS1: pkcs1) ?? 2048
            return (kSecAttrKeyTypeRSA, bits, pkcs1)
        }
        if str.contains("BEGIN EC PRIVATE KEY"),
           let sec1 = parseFirstPEMBlock(pem, labelContains: "EC PRIVATE KEY"),
           let ec = ecRawX963PrivateKey(fromSEC1: sec1) {
            return (kSecAttrKeyTypeECSECPrimeRandom, ec.bits, ec.x963)
        }
        if str.contains("BEGIN PRIVATE KEY"),
           let pkcs8 = parseFirstPEMBlock(pem, labelContains: "PRIVATE KEY") {
            return unwrapPKCS8PrivateKey(pkcs8)
        }
        return nil
    }

    private static func readDERLength(_ bytes: [UInt8], at i: inout Int) -> Int? {
        guard i < bytes.count else { return nil }
        let first = Int(bytes[i]); i += 1
        if first < 0x80 { return first }
        let n = first & 0x7F
        guard n > 0, n <= 4, i + n <= bytes.count else { return nil }
        var len = 0
        for _ in 0..<n { len = (len << 8) | Int(bytes[i]); i += 1 }
        return len
    }

    private static func readDERTLV(_ bytes: [UInt8], at i: inout Int) -> (tag: UInt8, content: [UInt8])? {
        guard i < bytes.count else { return nil }
        let tag = bytes[i]; i += 1
        guard let len = readDERLength(bytes, at: &i), i + len <= bytes.count else { return nil }
        let slice = Array(bytes[i..<(i + len)])
        i += len
        return (tag, slice)
    }

    private static func rsaKeySizeBits(fromPKCS1 der: Data) -> Int? {
        let bytes = Array(der)
        var i = 0
        guard let seq = readDERTLV(bytes, at: &i), seq.tag == 0x30 else { return nil }
        var j = 0
        guard let _ = readDERTLV(seq.content, at: &j), // version
              let mod = readDERTLV(seq.content, at: &j), mod.tag == 0x02 else { return nil }
        var m = mod.content
        while m.first == 0x00 && m.count > 1 { m.removeFirst() }
        return m.count * 8
    }

    private static func ecRawX963PrivateKey(fromSEC1 der: Data) -> (bits: Int, x963: Data)? {
        let bytes = Array(der)
        var i = 0
        guard let seq = readDERTLV(bytes, at: &i), seq.tag == 0x30 else { return nil }
        var j = 0
        guard let _ = readDERTLV(seq.content, at: &j), // version
              let privOct = readDERTLV(seq.content, at: &j), privOct.tag == 0x04 else { return nil }
        var pubBits: [UInt8]? = nil
        while j < seq.content.count {
            guard let tlv = readDERTLV(seq.content, at: &j) else { break }
            if tlv.tag == 0xA1 {
                var k = 0
                if let bs = readDERTLV(tlv.content, at: &k), bs.tag == 0x03, bs.content.count > 1 {
                    pubBits = Array(bs.content.dropFirst())
                }
            }
        }
        guard let pub = pubBits, pub.first == 0x04 else { return nil }
        let bits: Int
        switch privOct.content.count {
        case 32: bits = 256
        case 48: bits = 384
        case 66: bits = 521
        default: return nil
        }
        var raw = Data(pub)
        raw.append(contentsOf: privOct.content)
        return (bits, raw)
    }

    private static func unwrapPKCS8PrivateKey(_ der: Data) -> (keyType: CFString, keySizeBits: Int, rawKeyDER: Data)? {
        let bytes = Array(der)
        var i = 0
        guard let seq = readDERTLV(bytes, at: &i), seq.tag == 0x30 else { return nil }
        var j = 0
        guard let _ = readDERTLV(seq.content, at: &j), // version
              let alg = readDERTLV(seq.content, at: &j), alg.tag == 0x30,
              let privOct = readDERTLV(seq.content, at: &j), privOct.tag == 0x04 else { return nil }
        var k = 0
        guard let oid = readDERTLV(alg.content, at: &k), oid.tag == 0x06 else { return nil }
        if oid.content == [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] {
            let pkcs1 = Data(privOct.content)
            return (kSecAttrKeyTypeRSA, rsaKeySizeBits(fromPKCS1: pkcs1) ?? 2048, pkcs1)
        }
        if oid.content == [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] {
            let sec1 = Data(privOct.content)
            if let ec = ecRawX963PrivateKey(fromSEC1: sec1) {
                return (kSecAttrKeyTypeECSECPrimeRandom, ec.bits, ec.x963)
            }
        }
        return nil
    }
}

final class UpstreamMTLSEgressEngine: ProxyEgressEngine, @unchecked Sendable {
    let protocolKind: ProxyProtocolKind = .upstreamMTLS
    private let lock = OSAllocatedUnfairLock()
    private var identity: SecIdentity?
    private var secretBytesDesc: [Data]
    private var wiped = false

    var upstreamClientIdentity: SecIdentity? {
        lock.withLockUnchecked { wiped ? nil : identity }
    }

    init(identity: SecIdentity, scrubSecrets: [String]) {
        self.identity = identity
        self.secretBytesDesc = ProxyHTTPCodec.sortedSecretBytes(scrubSecrets)
    }

    func handleRequest(rawHeader: Data, expectedHost: String) -> ProxyRequestAction {
        guard let req = ProxyHTTPCodec.parseAndPinRequest(rawHeader, expectedHost: expectedHost) else {
            return .reject(status: "403 Forbidden", reason: "mTLS 代理请求 Host 校验失败")
        }
        return .forwardStreaming(header: req.serialize(), stripAWSChunked: false)
    }

    func scrubResponseBytes(_ data: Data) -> Data {
        lock.withLockUnchecked {
            guard !wiped else { return data }
            return ProxyHTTPCodec.scrubBytes(data, secretsDesc: secretBytesDesc)
        }
    }

    func wipe() {
        lock.withLockUnchecked {
            wiped = true
            identity = nil
            for idx in secretBytesDesc.indices { zeroData(&secretBytesDesc[idx]) }
            secretBytesDesc.removeAll()
        }
    }
}
