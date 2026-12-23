import CryptoKit
import Darwin
import Foundation
import os
import Security

// MARK: - Decoupled 5-Protocol Credential Elimination Framework

enum ProxyProtocolKind: String, Codable, CaseIterable, Equatable, Sendable, Identifiable {
    case auto = "auto"
    case headerSubstitution = "header"
    case awsSigV4 = "aws-sigv4"
    case aliyunSignature = "aliyun-sig"
    case oauth2Refresh = "oauth2-refresh"
    case upstreamMTLS = "upstream-mtls"
    case disabled = "disabled"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .auto:               return "自动识别"
        case .headerSubstitution: return "HTTP Header 替换"
        case .awsSigV4:           return "AWS SigV4 重签"
        case .aliyunSignature:    return "阿里云签名重签"
        case .oauth2Refresh:      return "OAuth2 刷新托管"
        case .upstreamMTLS:       return "上游 mTLS 客户端证书"
        case .disabled:           return "关闭代理注入"
        }
    }

    var shortAuditLabel: String {
        switch self {
        case .auto:               return "自动识别"
        case .headerSubstitution: return "HTTP Header 替换"
        case .awsSigV4:           return "AWS SigV4 重签"
        case .aliyunSignature:    return "阿里云签名重签"
        case .oauth2Refresh:      return "OAuth2 刷新托管"
        case .upstreamMTLS:       return "上游 mTLS 证书"
        case .disabled:           return "内存盘兜底"
        }
    }

    var isProxyInjected: Bool {
        self != .disabled && self != .auto
    }
}

struct ProxyFieldMapping: Codable, Equatable, Sendable, Identifiable {
    enum SourceKind: String, Codable, Equatable, Sendable {
        case envVar
        case file
    }

    enum Role: String, Codable, CaseIterable, Equatable, Sendable, Identifiable {
        case ignore = "ignore"
        case token = "token"
        case accessKeyID = "access-key-id"
        case secretAccessKey = "secret-access-key"
        case sessionToken = "session-token"
        case refreshToken = "refresh-token"
        case accessToken = "access-token"
        case clientSecret = "client-secret"
        case clientKeyPEM = "client-key-pem"
        case clientCertPEM = "client-cert-pem"

        var id: String { rawValue }

        var displayName: String {
            switch self {
            case .ignore:          return "透传不替换"
            case .token:           return "API 令牌"
            case .accessKeyID:     return "Access Key ID"
            case .secretAccessKey: return "Secret Key"
            case .sessionToken:    return "临时 Session Token"
            case .refreshToken:    return "Refresh Token"
            case .accessToken:     return "Access Token"
            case .clientSecret:    return "Client Secret"
            case .clientKeyPEM:    return "客户端私钥 PEM"
            case .clientCertPEM:   return "客户端证书 PEM"
            }
        }
    }

    let sourceKind: SourceKind
    let sourcePath: String
    let keyPath: String
    var role: Role

    var id: String { "\(sourceKind.rawValue)|\(sourcePath)|\(keyPath)" }
}

struct ProxyProtocolRecipe: Codable, Equatable, Sendable {
    var protocolKind: ProxyProtocolKind
    var fieldMappings: [ProxyFieldMapping]
    var oauthRefreshHosts: [String]

    init(
        protocolKind: ProxyProtocolKind,
        fieldMappings: [ProxyFieldMapping] = [],
        oauthRefreshHosts: [String] = []
    ) {
        self.protocolKind = protocolKind
        self.fieldMappings = fieldMappings
        self.oauthRefreshHosts = oauthRefreshHosts
    }
}

struct MaskedCredentialNode: Equatable, Sendable, Identifiable {
    let sourceKind: ProxyFieldMapping.SourceKind
    let sourcePath: String
    let keyPath: String
    let maskedPreview: String
    let byteLength: Int
    let suggestedRole: ProxyFieldMapping.Role?

    var id: String { "\(sourceKind.rawValue)|\(sourcePath)|\(keyPath)" }
}

struct ProxyDryRunPreview: Equatable, Sendable {
    let protocolKind: ProxyProtocolKind
    let summaryText: String
    let managedTargets: [String]
    let oauthRefreshHosts: [String]
    let isZeroPlaintextProxy: Bool
}

struct VLTAuthoritativeProxyPolicy: Codable, Equatable, Sendable {
    let protocolKind: ProxyProtocolKind
    let requireProxyInjection: Bool
    let isExplicitOverride: Bool

    init(protocolKind: ProxyProtocolKind, requireProxyInjection: Bool, isExplicitOverride: Bool = false) {
        self.protocolKind = protocolKind
        self.requireProxyInjection = requireProxyInjection
        self.isExplicitOverride = isExplicitOverride
    }
}

enum ProxyPlanResolution {
    case proxyInjected(ProxyInjectionPlan.BuiltPlan)
    case explicitRAMDiskFallback
    case rejected(reason: String)
}

enum VLTSecurityTier: String, Equatable, Sendable {
    case proxyPlaceholderInjection
    case seatbeltRAMDisk

    var shortBadge: String {
        switch self {
        case .proxyPlaceholderInjection: return "Tier 1 · 代理注入"
        case .seatbeltRAMDisk:           return "Tier 2 · 内存盘兜底"
        }
    }

    var honestBoundaryDescription: String {
        switch self {
        case .proxyPlaceholderInjection:
            return "子进程与临时目录仅持有随机占位符，真实凭据锁在后台代理内存，无需常驻内存盘"
        case .seatbeltRAMDisk:
            return "未命中代理协议，回落至按需挂载的 16 MB 隐藏内存盘与轻量网络围栏"
        }
    }

    static func classify(policy: VLTPolicy, credentialKind: VLTCredentialKind?) -> VLTSecurityTier {
        guard policy.effectiveProxyInjectionMode != .disabled else {
            return .seatbeltRAMDisk
        }
        if let hint = policy.proxyProtocolHint {
            return (hint == .disabled) ? .seatbeltRAMDisk : .proxyPlaceholderInjection
        }
        let lowerCLI = policy.cli.lowercased()
        if ["gh", "aws", "aliyun", "az", "cli4", "glab", "wrangler", "stripe", "rclone", "s5cmd", "terraform", "tofu", "kubectl"].contains(lowerCLI) {
            return .proxyPlaceholderInjection
        }
        if credentialKind == .envOverride {
            return .proxyPlaceholderInjection
        }
        return .seatbeltRAMDisk
    }
}

// MARK: - Minimal ASN.1 DER Encoder & Pure In-Memory Ephemeral Root CA / Leaf Cert Authority

private enum MiniDER {
    static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var v = n
        var out: [UInt8] = []
        while v > 0 {
            out.insert(UInt8(v & 0xFF), at: 0)
            v >>= 8
        }
        return [UInt8(0x80 | out.count)] + out
    }

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        [tag] + length(content.count) + content
    }

    static func seq(_ items: [[UInt8]]) -> [UInt8] {
        tlv(0x30, items.flatMap { $0 })
    }

    static func set(_ items: [[UInt8]]) -> [UInt8] {
        tlv(0x31, items.flatMap { $0 })
    }

    static func integer(_ bytes: [UInt8]) -> [UInt8] {
        var b = bytes
        while b.count > 1 && b[0] == 0 && (b[1] & 0x80) == 0 {
            b.removeFirst()
        }
        if ((b.first ?? 0) & 0x80) != 0 {
            b.insert(0, at: 0)
        }
        return tlv(0x02, b)
    }

    static func bitString(_ bytes: [UInt8]) -> [UInt8] {
        tlv(0x03, [0x00] + bytes)
    }

    static func octetString(_ bytes: [UInt8]) -> [UInt8] {
        tlv(0x04, bytes)
    }

    static func oid(_ bytes: [UInt8]) -> [UInt8] {
        tlv(0x06, bytes)
    }

    static func boolean(_ value: Bool) -> [UInt8] {
        tlv(0x01, [value ? 0xFF : 0x00])
    }

    static func utf8String(_ string: String) -> [UInt8] {
        tlv(0x0C, Array(string.utf8))
    }

    static func utcTime(_ date: Date) -> [UInt8] {
        let cal = Calendar(identifier: .gregorian)
        var utcCal = cal
        utcCal.timeZone = TimeZone(secondsFromGMT: 0)!
        let c = utcCal.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        let yr = (c.year ?? 2026) % 100
        let str = String(
            format: "%02d%02d%02d%02d%02d%02dZ",
            yr, c.month ?? 1, c.day ?? 1, c.hour ?? 0, c.minute ?? 0, c.second ?? 0
        )
        return tlv(0x17, Array(str.utf8))
    }

    static func x509Extension(oidBytes: [UInt8], critical: Bool, valueDER: [UInt8]) -> [UInt8] {
        var items: [[UInt8]] = [oid(oidBytes)]
        if critical { items.append(boolean(true)) }
        items.append(octetString(valueDER))
        return seq(items)
    }

    static func commonNameDN(_ cn: String) -> [UInt8] {
        seq([set([seq([oid([0x55, 0x04, 0x03]), utf8String(cn)])])])
    }

    static func ecPublicKeySPKI(_ publicKey: P256.Signing.PublicKey) -> [UInt8] {
        let alg = seq([
            oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),       // id-ecPublicKey
            oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]), // prime256v1
        ])
        return seq([alg, bitString(Array(publicKey.x963Representation))])
    }

    static let ecdsaWithSHA256Alg = seq([oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])])

    static func randomSerial() -> [UInt8] {
        var b = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, b.count, &b)
        b[0] = (b[0] & 0x7F) | 0x01
        return b
    }

    static func pem(label: String, der: Data) -> Data {
        let b64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return Data("-----BEGIN \(label)-----\n\(b64)\n-----END \(label)-----\n".utf8)
    }
}

final class EphemeralMITMCertAuthority: @unchecked Sendable {
    let caPrivateKey: P256.Signing.PrivateKey
    let caSubjectDN: [UInt8]
    let caSKI: [UInt8]
    let caCertificateDER: Data
    let caCertificatePEM: Data
    let caCertificate: SecCertificate

    private let lock = OSAllocatedUnfairLock()
    private var leafCache: [String: SecIdentity] = [:]

    init(commonName: String = "Glass Vault Ephemeral CA \(UUID().uuidString.prefix(8))") throws {
        let key = P256.Signing.PrivateKey()
        let subject = MiniDER.commonNameDN(commonName)
        let skiBytes = Array(Insecure.SHA1.hash(data: key.publicKey.x963Representation))
        let now = Date()
        let validity = MiniDER.seq([
            MiniDER.utcTime(now.addingTimeInterval(-300)),
            MiniDER.utcTime(now.addingTimeInterval(86_400)),
        ])
        let basicConstraints = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x13],
            critical: true,
            valueDER: MiniDER.seq([MiniDER.boolean(true)])
        )
        // keyUsage: keyCertSign (bit 5) + cRLSign (bit 6) -> 0x06 with 1 unused bit
        let keyUsage = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x0F],
            critical: true,
            valueDER: MiniDER.tlv(0x03, [0x01, 0x06])
        )
        let subjectKeyIdentifier = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x0E],
            critical: false,
            valueDER: MiniDER.octetString(skiBytes)
        )
        let authorityKeyIdentifier = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x23],
            critical: false,
            valueDER: MiniDER.seq([MiniDER.tlv(0x80, skiBytes)])
        )
        let exts = MiniDER.tlv(0xA3, MiniDER.seq([basicConstraints, keyUsage, subjectKeyIdentifier, authorityKeyIdentifier]))
        let tbs = MiniDER.seq([
            MiniDER.tlv(0xA0, MiniDER.integer([2])),
            MiniDER.integer(MiniDER.randomSerial()),
            MiniDER.ecdsaWithSHA256Alg,
            subject,
            validity,
            subject,
            MiniDER.ecPublicKeySPKI(key.publicKey),
            exts,
        ])
        let sig = try key.signature(for: Data(tbs)).derRepresentation
        let certDER = Data(MiniDER.seq([tbs, MiniDER.ecdsaWithSHA256Alg, MiniDER.bitString(Array(sig))]))
        guard let secCert = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw BrokerError.listenerBindFailed("failed to construct ephemeral CA SecCertificate")
        }
        self.caPrivateKey = key
        self.caSubjectDN = subject
        self.caSKI = skiBytes
        self.caCertificateDER = certDER
        self.caCertificatePEM = MiniDER.pem(label: "CERTIFICATE", der: certDER)
        self.caCertificate = secCert
    }

    func leafIdentity(for host: String) throws -> SecIdentity {
        let lower = host.lowercased()
        if let cached = lock.withLockUnchecked({ leafCache[lower] }) {
            return cached
        }
        let leafKey = P256.Signing.PrivateKey()
        let subject = MiniDER.commonNameDN(lower)
        let leafSKI = Array(Insecure.SHA1.hash(data: leafKey.publicKey.x963Representation))
        let now = Date()
        let validity = MiniDER.seq([
            MiniDER.utcTime(now.addingTimeInterval(-300)),
            MiniDER.utcTime(now.addingTimeInterval(43_200)),
        ])
        let basicConstraints = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x13],
            critical: true,
            valueDER: MiniDER.seq([])
        )
        // keyUsage: digitalSignature (bit 0) -> 0x80 with 7 unused bits
        let keyUsage = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x0F],
            critical: true,
            valueDER: MiniDER.tlv(0x03, [0x07, 0x80])
        )
        // EKU: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
        let eku = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x25],
            critical: false,
            valueDER: MiniDER.seq([MiniDER.oid([0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])])
        )
        let subjectKeyIdentifier = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x0E],
            critical: false,
            valueDER: MiniDER.octetString(leafSKI)
        )
        let authorityKeyIdentifier = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x23],
            critical: false,
            valueDER: MiniDER.seq([MiniDER.tlv(0x80, caSKI)])
        )
        // SAN: dNSName [2] IMPLICIT IA5String
        let san = MiniDER.x509Extension(
            oidBytes: [0x55, 0x1D, 0x11],
            critical: false,
            valueDER: MiniDER.seq([MiniDER.tlv(0x82, Array(lower.utf8))])
        )
        let exts = MiniDER.tlv(0xA3, MiniDER.seq([basicConstraints, keyUsage, eku, subjectKeyIdentifier, authorityKeyIdentifier, san]))
        let tbs = MiniDER.seq([
            MiniDER.tlv(0xA0, MiniDER.integer([2])),
            MiniDER.integer(MiniDER.randomSerial()),
            MiniDER.ecdsaWithSHA256Alg,
            caSubjectDN,
            validity,
            subject,
            MiniDER.ecPublicKeySPKI(leafKey.publicKey),
            exts,
        ])
        let sig = try caPrivateKey.signature(for: Data(tbs)).derRepresentation
        let certDER = Data(MiniDER.seq([tbs, MiniDER.ecdsaWithSHA256Alg, MiniDER.bitString(Array(sig))]))
        guard let secCert = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw BrokerError.listenerBindFailed("failed to construct ephemeral leaf SecCertificate")
        }
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 256,
        ]
        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(leafKey.x963Representation as CFData, attrs as CFDictionary, &cfErr) else {
            throw BrokerError.listenerBindFailed("failed to construct ephemeral leaf SecKey")
        }
        guard let identity = SecIdentityCreate(nil, secCert, secKey) else {
            throw BrokerError.listenerBindFailed("SecIdentityCreate returned nil")
        }
        lock.withLockUnchecked {
            leafCache[lower] = identity
        }
        return identity
    }

    /// Generates a throwaway self-signed client key + certificate PEM pair for mTLS placeholder configs
    /// so CLI parsers (e.g. `kubectl`) validate syntax without ever touching real client private keys.
    static func makeDummyClientKeyAndCertPEM() throws -> (keyPEM: Data, certPEM: Data) {
        let key = P256.Signing.PrivateKey()
        let subject = MiniDER.commonNameDN("glassvault-mtls-placeholder")
        let now = Date()
        let validity = MiniDER.seq([
            MiniDER.utcTime(now.addingTimeInterval(-300)),
            MiniDER.utcTime(now.addingTimeInterval(86_400)),
        ])
        let tbs = MiniDER.seq([
            MiniDER.tlv(0xA0, MiniDER.integer([2])),
            MiniDER.integer(MiniDER.randomSerial()),
            MiniDER.ecdsaWithSHA256Alg,
            subject,
            validity,
            subject,
            MiniDER.ecPublicKeySPKI(key.publicKey),
        ])
        let sig = try key.signature(for: Data(tbs)).derRepresentation
        let certDER = Data(MiniDER.seq([tbs, MiniDER.ecdsaWithSHA256Alg, MiniDER.bitString(Array(sig))]))

        // Encode SEC1 EC PRIVATE KEY (RFC 5915) so `InMemoryMTLSLoader` and Go/OpenSSL parse it cleanly
        let rawPriv = Array(key.rawRepresentation)
        let rawPub = Array(key.publicKey.x963Representation)
        let curveOID = MiniDER.oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]) // prime256v1
        let sec1 = Data(MiniDER.seq([
            MiniDER.integer([1]),
            MiniDER.octetString(rawPriv),
            MiniDER.tlv(0xA0, curveOID),
            MiniDER.tlv(0xA1, MiniDER.bitString(rawPub)),
        ]))
        return (
            keyPEM: MiniDER.pem(label: "EC PRIVATE KEY", der: sec1),
            certPEM: MiniDER.pem(label: "CERTIFICATE", der: certDER)
        )
    }
}

// MARK: - Placeholder <-> Real Secret Substitution Engine (Header Injection & Response Scrubbing)

final class ProxySecretSubstitutionEngine: @unchecked Sendable {
    struct Entry {
        var placeholder: Data
        var realValue: Data
    }

    private let lock = OSAllocatedUnfairLock()
    private var entries: [Entry]
    private var realValuesSortedByLenDesc: [Data]
    private var wiped = false

    init(mappings: [(placeholder: String, realValue: String)]) {
        self.entries = mappings.map {
            Entry(placeholder: Data($0.placeholder.utf8), realValue: Data($0.realValue.utf8))
        }
        self.realValuesSortedByLenDesc = mappings
            .map { Data($0.realValue.utf8) }
            .filter { !$0.isEmpty }
            .sorted { $0.count > $1.count }
    }

    func wipe() {
        lock.withLockUnchecked {
            guard !wiped else { return }
            wiped = true
            for i in entries.indices {
                zeroData(&entries[i].placeholder)
                zeroData(&entries[i].realValue)
            }
            entries.removeAll(keepingCapacity: false)
            for i in realValuesSortedByLenDesc.indices {
                zeroData(&realValuesSortedByLenDesc[i])
            }
            realValuesSortedByLenDesc.removeAll(keepingCapacity: false)
        }
    }

    deinit {
        wipe()
    }

    private func replacePlaceholders(in rawValue: String) -> String {
        lock.withLockUnchecked {
            guard !wiped else { return rawValue }
            var out = rawValue
            for e in entries {
                let ph = String(decoding: e.placeholder, as: UTF8.self)
                let rv = String(decoding: e.realValue, as: UTF8.self)
                if !ph.isEmpty && out.contains(ph) {
                    out = out.replacingOccurrences(of: ph, with: rv)
                }
            }
            return out
        }
    }

    /// Validates that the HTTP/1.1 request's `Host:` header matches `expectedHost` (blocking domain fronting),
    /// and substitutes placeholders with real secrets strictly inside HTTP header values and (optionally) query strings.
    /// Returns `nil` if the request header violates host pinning or framing.
    func rewriteHTTPRequestHeaders(_ rawHeaderData: Data, expectedHost: String) -> Data? {
        rewriteHTTPRequestHeadersInternal(rawHeaderData, expectedHost: expectedHost, includeQuery: false)
    }

    func rewriteHTTPRequestHeadersAndQuery(_ rawHeaderData: Data, expectedHost: String) -> Data? {
        rewriteHTTPRequestHeadersInternal(rawHeaderData, expectedHost: expectedHost, includeQuery: true)
    }

    private func rewriteHTTPRequestHeadersInternal(_ rawHeaderData: Data, expectedHost: String, includeQuery: Bool) -> Data? {
        guard let rawStr = String(data: rawHeaderData, encoding: .utf8) else { return nil }
        let lines = rawStr.components(separatedBy: "\r\n")
        guard let requestLine = lines.first, !requestLine.isEmpty else { return nil }
        let reqParts = requestLine.split(separator: " ", omittingEmptySubsequences: false)
        guard reqParts.count == 3, reqParts[2].hasPrefix("HTTP/1.") else { return nil }

        let targetHostLower = expectedHost.lowercased()
        let finalRequestLine: String
        if includeQuery, let qIdx = reqParts[1].firstIndex(of: "?") {
            let pathPart = reqParts[1][..<qIdx]
            let queryPart = String(reqParts[1][reqParts[1].index(after: qIdx)...])
            let replacedQ = replacePlaceholders(in: queryPart)
            finalRequestLine = "\(reqParts[0]) \(pathPart)?\(replacedQ) \(reqParts[2])"
        } else {
            finalRequestLine = requestLine
        }
        var outLines: [String] = [finalRequestLine]
        var seenHost = false

        for line in lines.dropFirst() {
            if line.isEmpty { continue }
            guard let colonIdx = line.firstIndex(of: ":") else { return nil }
            let name = String(line[..<colonIdx])
            let rawVal = line[line.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
            let lowerName = name.lowercased()

            if lowerName == "host" {
                let hostLower = rawVal.lowercased()
                guard !seenHost,
                      hostLower == targetHostLower || hostLower == "\(targetHostLower):443" else {
                    return nil
                }
                seenHost = true
                outLines.append("\(name): \(rawVal)")
                continue
            }

            if lowerName == "authorization" && rawVal.lowercased().hasPrefix("basic ") {
                let b64Part = String(rawVal.dropFirst(6)).trimmingCharacters(in: .whitespaces)
                if let decodedData = Data(base64Encoded: b64Part),
                   let decodedStr = String(data: decodedData, encoding: .utf8) {
                    let replaced = replacePlaceholders(in: decodedStr)
                    if replaced != decodedStr {
                        let reEncoded = Data(replaced.utf8).base64EncodedString()
                        outLines.append("\(name): Basic \(reEncoded)")
                        continue
                    }
                }
            }

            let newVal = replacePlaceholders(in: rawVal)
            outLines.append("\(name): \(newVal)")
        }
        guard seenHost else { return nil }
        return Data((outLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
    }

    /// Replaces any accidental echo of real secret bytes with same-length `*` bytes so HTTP `Content-Length` stays exact.
    func scrubHTTPResponseBytes(_ data: Data) -> Data {
        lock.withLockUnchecked {
            guard !wiped, !realValuesSortedByLenDesc.isEmpty, !data.isEmpty else { return data }
            var out = data
            var modified = false
            for secret in realValuesSortedByLenDesc where secret.count <= out.count {
                var searchRange = out.startIndex..<out.endIndex
                while let hit = out.range(of: secret, options: [], in: searchRange) {
                    for idx in hit {
                        out[idx] = 0x2A // '*'
                    }
                    modified = true
                    if hit.upperBound >= out.endIndex { break }
                    searchRange = hit.upperBound..<out.endIndex
                }
            }
            return modified ? out : data
        }
    }
}

final class ProxyInjectionSession: @unchecked Sendable {
    let protocolKind: ProxyProtocolKind
    let authority: EphemeralMITMCertAuthority
    let egressEngine: any ProxyEgressEngine
    let modifiedSnapshotFiles: Bool

    var upstreamClientIdentity: SecIdentity? { egressEngine.upstreamClientIdentity }

    init(
        protocolKind: ProxyProtocolKind = .headerSubstitution,
        authority: EphemeralMITMCertAuthority,
        egressEngine: any ProxyEgressEngine,
        modifiedSnapshotFiles: Bool
    ) {
        self.protocolKind = protocolKind
        self.authority = authority
        self.egressEngine = egressEngine
        self.modifiedSnapshotFiles = modifiedSnapshotFiles
    }

    func takeUpdatedRealPayloadIfRotated() -> VLTSnapshotPayload? {
        egressEngine.takeUpdatedRealPayloadIfRotated()
    }

    func wipe() {
        egressEngine.wipe()
    }

    deinit {
        wipe()
    }
}

// MARK: - Universal Structured Credential Extractor (JSON / INI / YAML / TOML / .netrc / PEM)

enum ProxyCredentialExtractor {
    private static let knownPrefixes: [String] = [
        "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "sk-ant-", "sk-proj-", "sk-", "xoxb-", "xoxp-", "hf_", "cfat_", "pk_live_", "rk_live_",
    ]

    private static let secretKeyTokens: [String] = [
        "token", "api_key", "apikey", "bearer", "auth_key", "auth_token", "oauth_token",
        "access_token", "refresh_token", "id_token", "client_secret", "secret", "password",
        "passwd", "credential", "private_key", "x_auth_key", "_authToken",
    ]

    private static let nonSecretMetadataSubstrings: [String] = [
        "expir", "timeout", "ttl", "timestamp", "created_at", "updated_at", "refreshed_at", "rotated_at", "last_used",
    ]

    private static let nonSecretMetadataSuffixes: [String] = [
        "_at", "_in", "_date", "_time", "_type", "_source", "_mode", "_method", "_format",
        "_url", "_uri", "_endpoint", "_path", "_file", "_dir", "_name", "_scope", "_scopes",
        "_status", "_state", "_version", "_enabled", "_disabled", "_hint", "_count", "_length",
        "_provider", "_issuer", "_audience", "_alg", "_algorithm",
        "-at", "-in", "-date", "-time", "-type", "-url", "-uri", "-path", "-file", "-dir",
    ]

    private static let nonSecretExactKeys: Set<String> = [
        "expiring_credentials", "token_type", "token_source", "token_endpoint", "credentials_uri", "oidc_token_file",
    ]

    private static func isNonSecretMetadataKey(_ key: String) -> Bool {
        let lower = key.lowercased()
        if nonSecretExactKeys.contains(lower) { return true }
        if nonSecretMetadataSubstrings.contains(where: { lower.contains($0) }) { return true }
        if nonSecretMetadataSuffixes.contains(where: { lower.hasSuffix($0) }) { return true }
        return false
    }

    private static func looksLikeNonSecretMetadataValue(_ val: String) -> Bool {
        let trimmed = val.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return true }
        let lower = trimmed.lowercased()
        if ["true", "false", "enabled", "disabled", "yes", "no", "none", "null", "default"].contains(lower) {
            return true
        }
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") || trimmed.hasPrefix("/") || trimmed.hasPrefix("~/") {
            return true
        }
        if trimmed.allSatisfy({ $0.isASCII && $0.isNumber }) {
            return true
        }
        let bytes = Array(trimmed.utf8)
        if bytes.count >= 10,
           bytes[4] == 0x2D, bytes[7] == 0x2D,
           bytes[0...3].allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
           bytes[5...6].allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
           bytes[8...9].allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) {
            return true
        }
        return false
    }

    private static let oauthHostHints: [String] = [
        "login.microsoftonline.com", "login.windows.net", "oauth2.googleapis.com", "accounts.google.com",
        "auth0.com", "okta.com", "github.com",
    ]

    static func makePlaceholder(preservingPrefixFrom realValue: String, fallbackPrefix: String = "gvph_") -> String {
        let hex = DummyJWTSynthesizer.randomHex(bytes: 16)
        for pref in knownPrefixes where realValue.hasPrefix(pref) {
            return pref + hex
        }
        return fallbackPrefix + hex
    }

    static func makeFakeAWSAccessKey(isSession: Bool) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        var rnd = [UInt8](repeating: 0, count: 12)
        _ = SecRandomCopyBytes(kSecRandomDefault, rnd.count, &rnd)
        let tail = String(rnd.map { alphabet[Int($0) % alphabet.count] })
        return (isSession ? "ASIAGVPH" : "AKIAGVPH") + tail
    }

    static func makeFakeAliyunAccessKey() -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        var rnd = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, rnd.count, &rnd)
        let tail = String(rnd.map { alphabet[Int($0) % alphabet.count] })
        return "LTAIGVPH" + tail
    }

    static func inferOAuthRefreshHosts(from allowedHosts: [String]) -> [String] {
        let hits = allowedHosts.filter { host in
            let lower = host.lowercased()
            return oauthHostHints.contains(where: { lower == $0 || lower.hasSuffix("." + $0) || lower.contains("login.") || lower.contains("oauth") || lower.contains("auth.") })
        }
        return hits.isEmpty ? allowedHosts : hits
    }

    private static func isSecretEnvName(_ name: String) -> Bool {
        let upper = name.uppercased()
        return ["TOKEN", "API_KEY", "APIKEY", "BEARER", "AUTH", "PAT", "SECRET", "PASSWORD", "PASSWD"].contains(where: { upper.contains($0) })
    }

    private static func isGenericLocalSigningEnvName(_ name: String) -> Bool {
        let upper = name.uppercased()
        return upper.contains("PRIVATE_KEY") || upper.contains("SIGNING_KEY")
    }

    private static func isAWSOrAliyunAKSKEnv(_ name: String) -> Bool {
        let u = name.uppercased()
        return u == "AWS_ACCESS_KEY_ID" || u == "AWS_SECRET_ACCESS_KEY" || u == "AWS_SESSION_TOKEN"
            || u == "ALIBABA_CLOUD_ACCESS_KEY_ID" || u == "ALIBABA_CLOUD_ACCESS_KEY_SECRET" || u == "ALIBABA_CLOUD_SECURITY_TOKEN"
            || u == "ALICLOUD_ACCESS_KEY" || u == "ALICLOUD_SECRET_KEY"
    }

    private static func isSecretFieldKey(_ key: String) -> Bool {
        let lower = key.lowercased()
        if isNonSecretMetadataKey(lower) { return false }
        if lower == "secret" || lower == "token" || lower == "password" || lower == "passwd" { return true }
        if lower == "pat" || lower.hasSuffix("_pat") || lower.hasSuffix("-pat") || lower.hasPrefix("pat_") || lower.hasPrefix("pat-") { return true }
        if lower.hasSuffix("_key") && (lower.contains("api") || lower.contains("auth") || lower.contains("access") || lower.contains("secret") || lower.contains("private")) { return true }
        return secretKeyTokens.contains(where: { lower.contains($0.lowercased()) })
    }

    private static func suggestRole(forKey key: String, value: String) -> ProxyFieldMapping.Role? {
        let lower = key.lowercased()
        if lower.contains("client-key-data") || lower.contains("client_key") || value.contains("BEGIN ") && value.contains("PRIVATE KEY") { return .clientKeyPEM }
        if lower.contains("client-certificate-data") || lower.contains("client_cert") || value.contains("BEGIN CERTIFICATE") { return .clientCertPEM }
        if isNonSecretMetadataKey(key) || looksLikeNonSecretMetadataValue(value) { return nil }
        if lower == "refresh_token" || lower == "refreshtoken" || lower == "secret" && key.contains("RefreshToken") { return .refreshToken }
        if lower == "access_token" || lower == "accesstoken" || lower == "secret" && key.contains("AccessToken") { return .accessToken }
        if lower == "client_secret" || lower == "clientsecret" { return .clientSecret }
        if lower.contains("aws_access_key_id") || lower == "access_key_id" || lower == "alicloud_access_key" || lower == "accesskeyid" { return .accessKeyID }
        if lower.contains("aws_secret_access_key") || lower.contains("access_key_secret") || lower == "alicloud_secret_key" || lower == "secretaccesskey" { return .secretAccessKey }
        if lower.contains("session_token") || lower.contains("sts_token") || lower.contains("security_token") { return .sessionToken }
        if isSecretFieldKey(key) { return .token }
        return nil
    }

    private static func maskValue(_ val: String) -> String {
        let len = val.utf8.count
        for pref in knownPrefixes where val.hasPrefix(pref) {
            return "\(pref)•••• · \(len) B"
        }
        if val.hasPrefix("AKIA") || val.hasPrefix("ASIA") || val.hasPrefix("LTAI") {
            return "\(String(val.prefix(4)))•••• · \(len) B"
        }
        if val.contains("BEGIN ") && val.contains("PRIVATE KEY") {
            return "PEM 私钥 · \(len) B"
        }
        if val.contains("BEGIN CERTIFICATE") {
            return "PEM 证书 · \(len) B"
        }
        if val.hasPrefix("eyJ") && val.split(separator: ".").count == 3 {
            return "JWT •••• · \(len) B"
        }
        return "•••• · \(len) B"
    }

    // MARK: Masked Key Tree Inspection (Zero Plaintext Returned to UI)

    static func inspectMaskedKeyTree(payload: VLTSnapshotPayload) -> [MaskedCredentialNode] {
        var nodes: [MaskedCredentialNode] = []
        for ev in payload.envVars {
            let role = suggestRole(forKey: ev.name, value: ev.value)
            nodes.append(MaskedCredentialNode(
                sourceKind: .envVar,
                sourcePath: "ENV",
                keyPath: ev.name,
                maskedPreview: role != nil ? maskValue(ev.value) : "普通值 · \(ev.value.utf8.count) B",
                byteLength: ev.value.utf8.count,
                suggestedRole: role
            ))
        }
        for file in payload.files {
            guard let text = String(data: file.data, encoding: .utf8) else { continue }
            let ext = (file.relativePath as NSString).pathExtension.lowercased()
            let base = (file.relativePath as NSString).lastPathComponent.lowercased()
            if ext == "json", let obj = try? JSONSerialization.jsonObject(with: file.data) {
                collectJSONNodes(obj, filePath: file.relativePath, keyPath: "", into: &nodes)
            } else if ext == "pem" || ext == "key" || ext == "crt" || text.contains("BEGIN ") && (text.contains("PRIVATE KEY") || text.contains("CERTIFICATE")) {
                let role: ProxyFieldMapping.Role? = text.contains("PRIVATE KEY") ? .clientKeyPEM : (text.contains("CERTIFICATE") ? .clientCertPEM : nil)
                nodes.append(MaskedCredentialNode(
                    sourceKind: .file,
                    sourcePath: file.relativePath,
                    keyPath: "$raw",
                    maskedPreview: maskValue(text),
                    byteLength: file.data.count,
                    suggestedRole: role
                ))
            } else if base == ".netrc" || base == "netrc" {
                for (lineIdx, raw) in text.components(separatedBy: "\n").enumerated() {
                    let tokens = raw.split(whereSeparator: \.isWhitespace).map(String.init)
                    if let pIdx = tokens.firstIndex(of: "password"), pIdx + 1 < tokens.count {
                        let val = tokens[pIdx + 1]
                        nodes.append(MaskedCredentialNode(
                            sourceKind: .file,
                            sourcePath: file.relativePath,
                            keyPath: "line:\(lineIdx).password",
                            maskedPreview: maskValue(val),
                            byteLength: val.utf8.count,
                            suggestedRole: .token
                        ))
                    }
                }
            } else if ext == "yml" || ext == "yaml" || base == "config" && text.contains("client-key-data:") {
                collectYAMLNodes(text, filePath: file.relativePath, into: &nodes)
            } else if ext == "toml" {
                collectINITOMLNodes(text, filePath: file.relativePath, isTOML: true, into: &nodes)
            } else if ext == "ini" || ext == "cfg" || ext == "conf" || base == "credentials" || base == ".npmrc" || base == ".pypirc" {
                collectINITOMLNodes(text, filePath: file.relativePath, isTOML: false, into: &nodes)
            } else if text.contains("=") {
                collectINITOMLNodes(text, filePath: file.relativePath, isTOML: false, into: &nodes)
            }
        }
        return nodes
    }

    private static func collectJSONNodes(_ obj: Any, filePath: String, keyPath: String, into out: inout [MaskedCredentialNode]) {
        guard out.count < 128 else { return }
        if let dict = obj as? [String: Any] {
            for k in dict.keys.sorted() {
                let nextPath = keyPath.isEmpty ? k : "\(keyPath).\(k)"
                if let s = dict[k] as? String {
                    let role = suggestRole(forKey: nextPath, value: s)
                    if role != nil || nextPath.lowercased().contains("endpoint") || nextPath.lowercased().contains("region") || nextPath.lowercased().contains("name") {
                        out.append(MaskedCredentialNode(
                            sourceKind: .file,
                            sourcePath: filePath,
                            keyPath: nextPath,
                            maskedPreview: role != nil ? maskValue(s) : "普通值 · \(s.utf8.count) B",
                            byteLength: s.utf8.count,
                            suggestedRole: role
                        ))
                    }
                } else if let child = dict[k] {
                    collectJSONNodes(child, filePath: filePath, keyPath: nextPath, into: &out)
                }
            }
        } else if let arr = obj as? [Any] {
            for (idx, item) in arr.enumerated() where idx < 16 {
                collectJSONNodes(item, filePath: filePath, keyPath: "\(keyPath)[\(idx)]", into: &out)
            }
        }
    }

    private static func collectYAMLNodes(_ text: String, filePath: String, into out: inout [MaskedCredentialNode]) {
        var stack: [(indent: Int, key: String)] = []
        for raw in text.components(separatedBy: "\n") where out.count < 128 {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let indent = raw.prefix(while: { $0 == " " }).count
            let effective = trimmed.hasPrefix("- ") ? String(trimmed.dropFirst(2)) : trimmed
            guard let colon = effective.firstIndex(of: ":") else { continue }
            let key = String(effective[..<colon]).trimmingCharacters(in: .whitespaces)
            let valRaw = String(effective[effective.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            while let last = stack.last, last.indent >= indent { stack.removeLast() }
            if valRaw.isEmpty {
                stack.append((indent, key))
                continue
            }
            let unquoted = valRaw.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            let fullKey = (stack.map(\.key) + [key]).joined(separator: ".")
            if unquoted.hasPrefix("{"), unquoted.hasSuffix("}"),
               let embeddedObj = try? JSONSerialization.jsonObject(with: Data(unquoted.utf8)) {
                collectJSONNodes(embeddedObj, filePath: filePath, keyPath: fullKey, into: &out)
                continue
            }
            if let role = suggestRole(forKey: key, value: unquoted) {
                out.append(MaskedCredentialNode(
                    sourceKind: .file,
                    sourcePath: filePath,
                    keyPath: fullKey,
                    maskedPreview: maskValue(unquoted),
                    byteLength: unquoted.utf8.count,
                    suggestedRole: role
                ))
            }
        }
    }

    private static func collectINITOMLNodes(_ text: String, filePath: String, isTOML: Bool, into out: inout [MaskedCredentialNode]) {
        var section = ""
        for raw in text.components(separatedBy: "\n") where out.count < 128 {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") { continue }
            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                section = String(trimmed.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                continue
            }
            guard let eq = trimmed.firstIndex(of: "=") else { continue }
            let key = String(trimmed[..<eq]).trimmingCharacters(in: .whitespaces)
            var val = String(trimmed[trimmed.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            if isTOML { val = val.trimmingCharacters(in: CharacterSet(charactersIn: "\"'")) }
            let fullKey = section.isEmpty ? key : "[\(section)].\(key)"
            if let role = suggestRole(forKey: key, value: val) {
                out.append(MaskedCredentialNode(
                    sourceKind: .file,
                    sourcePath: filePath,
                    keyPath: fullKey,
                    maskedPreview: maskValue(val),
                    byteLength: val.utf8.count,
                    suggestedRole: role
                ))
            }
        }
    }

    // MARK: Dry-Run Preview & Full Extraction

    static func dryRunPreview(
        policy: VLTPolicy,
        payload: VLTSnapshotPayload,
        customRecipe: ProxyProtocolRecipe? = nil
    ) -> ProxyDryRunPreview {
        var effectivePayload = payload
        effectivePayload.proxyPolicy = nil
        if let customRecipe {
            effectivePayload.proxyRecipe = customRecipe
        }
        guard case let .proxyInjected(built) = resolvePlan(
            policy: policy.withDetectedProxyProtocol(nil),
            payload: effectivePayload
        ) else {
            return ProxyDryRunPreview(
                protocolKind: .disabled,
                summaryText: "未识别到可用代理协议 · 将回落至按需 16 MB 隐藏内存盘",
                managedTargets: [],
                oauthRefreshHosts: [],
                isZeroPlaintextProxy: false
            )
        }
        built.session.wipe()
        let hosts = (built.protocolKind == .oauth2Refresh) ? built.oauthRefreshHosts : []
        let targetsText = built.managedTargets.isEmpty ? "" : " · 托管 \(built.managedTargets.joined(separator: ", "))"
        return ProxyDryRunPreview(
            protocolKind: built.protocolKind,
            summaryText: "\(built.protocolKind.displayName)\(targetsText)",
            managedTargets: built.managedTargets,
            oauthRefreshHosts: hosts,
            isZeroPlaintextProxy: true
        )
    }

    static func stampAuthoritativePolicy(
        policy: VLTPolicy,
        payload: VLTSnapshotPayload
    ) throws -> (policy: VLTPolicy, payload: VLTSnapshotPayload) {
        var updatedPayload = payload
        updatedPayload.proxyPolicy = nil

        if policy.effectiveProxyInjectionMode == .disabled || policy.proxyProtocolHint == .disabled {
            updatedPayload.proxyPolicy = VLTAuthoritativeProxyPolicy(
                protocolKind: .disabled,
                requireProxyInjection: false,
                isExplicitOverride: true
            )
            updatedPayload.proxyRecipe = nil
            let updatedPolicy = policy
                .withProxyInjectionMode(.disabled)
                .withProxyProtocolHint(.disabled)
                .withDetectedProxyProtocol(.disabled)
            return (updatedPolicy, updatedPayload)
        }

        if let explicit = policy.proxyProtocolHint, explicit.isProxyInjected {
            let preview = dryRunPreview(
                policy: policy
                    .withProxyInjectionMode(.auto)
                    .withProxyProtocolHint(explicit)
                    .withDetectedProxyProtocol(nil),
                payload: updatedPayload,
                customRecipe: updatedPayload.proxyRecipe
            )
            guard preview.isZeroPlaintextProxy && preview.protocolKind == explicit else {
                throw BrokerError.malformedCredential("当前凭据内容无法匹配手动指定的「\(explicit.displayName)」，请调整字段映射或切换为自动识别与关闭代理注入")
            }
            updatedPayload.proxyPolicy = VLTAuthoritativeProxyPolicy(
                protocolKind: explicit,
                requireProxyInjection: true,
                isExplicitOverride: true
            )
            let updatedPolicy = policy
                .withProxyInjectionMode(.auto)
                .withProxyProtocolHint(explicit)
                .withDetectedProxyProtocol(explicit)
            return (updatedPolicy, updatedPayload)
        }

        let preview = dryRunPreview(
            policy: policy
                .withProxyInjectionMode(.auto)
                .withProxyProtocolHint(nil)
                .withDetectedProxyProtocol(nil),
            payload: updatedPayload,
            customRecipe: updatedPayload.proxyRecipe
        )
        if preview.isZeroPlaintextProxy && preview.protocolKind.isProxyInjected {
            updatedPayload.proxyPolicy = VLTAuthoritativeProxyPolicy(
                protocolKind: preview.protocolKind,
                requireProxyInjection: true,
                isExplicitOverride: false
            )
            let updatedPolicy = policy
                .withProxyInjectionMode(.auto)
                .withProxyProtocolHint(nil)
                .withDetectedProxyProtocol(preview.protocolKind)
            return (updatedPolicy, updatedPayload)
        }

        updatedPayload.proxyPolicy = VLTAuthoritativeProxyPolicy(
            protocolKind: .disabled,
            requireProxyInjection: false,
            isExplicitOverride: false
        )
        let updatedPolicy = policy
            .withProxyInjectionMode(.auto)
            .withProxyProtocolHint(nil)
            .withDetectedProxyProtocol(.disabled)
        return (updatedPolicy, updatedPayload)
    }

    private static func buildForSpecificKind(
        _ kind: ProxyProtocolKind,
        policy: VLTPolicy,
        payload: VLTSnapshotPayload
    ) -> ProxyInjectionPlan.BuiltPlan? {
        if let recipe = payload.proxyRecipe, !recipe.fieldMappings.isEmpty {
            guard recipe.protocolKind == kind || recipe.protocolKind == .auto else { return nil }
            let effRecipe = ProxyProtocolRecipe(
                protocolKind: kind,
                fieldMappings: recipe.fieldMappings,
                oauthRefreshHosts: recipe.oauthRefreshHosts
            )
            return buildFromRecipe(effRecipe, policy: policy, payload: payload)
        }
        switch kind {
        case .upstreamMTLS:
            return tryBuildUpstreamMTLS(payload: payload)
        case .oauth2Refresh:
            return tryBuildOAuth2Refresh(policy: policy, payload: payload, explicitRefreshHosts: payload.proxyRecipe?.oauthRefreshHosts ?? [])
        case .awsSigV4:
            return tryBuildAWSSigV4(payload: payload)
        case .aliyunSignature:
            return tryBuildAliyunSignature(payload: payload)
        case .headerSubstitution:
            return tryBuildHeaderSubstitution(payload: payload)
        case .auto, .disabled:
            return nil
        }
    }

    static func resolvePlan(policy: VLTPolicy, payload: VLTSnapshotPayload) -> ProxyPlanResolution {
        if let auth = payload.proxyPolicy {
            let outerDisabled = (policy.effectiveProxyInjectionMode == .disabled) || (policy.proxyProtocolHint == .disabled)
            if auth.requireProxyInjection {
                guard auth.protocolKind.isProxyInjected else {
                    return .rejected(reason: "内层权威代理策略格式无效，已拒绝执行")
                }
                if outerDisabled {
                    return .rejected(reason: "策略头与内层权威代理策略不一致，拒绝降级至内存盘沙盒")
                }
                if let hint = policy.proxyProtocolHint, hint != .auto, hint != auth.protocolKind {
                    return .rejected(reason: "策略头指定的协议引擎与内层权威策略不一致，已拒绝执行")
                }
                if let detected = policy.detectedProxyProtocol, detected != .auto, detected != auth.protocolKind {
                    return .rejected(reason: "策略头协议镜像与内层权威策略不一致，已拒绝执行")
                }
                if let plan = buildForSpecificKind(auth.protocolKind, policy: policy, payload: payload) {
                    return .proxyInjected(plan)
                }
                return .rejected(reason: "内层策略锁定 \(auth.protocolKind.displayName)，但凭据匹配或代理引擎构造失败，已拒绝回退内存盘沙盒")
            } else {
                guard auth.protocolKind == .disabled else {
                    return .rejected(reason: "内层权威代理策略自相矛盾，已拒绝执行")
                }
                if let hint = policy.proxyProtocolHint, hint.isProxyInjected {
                    return .rejected(reason: "策略头声明代理注入，但内层权威策略未启用代理，已拒绝执行")
                }
                if let detected = policy.detectedProxyProtocol, detected.isProxyInjected {
                    return .rejected(reason: "策略头协议镜像与内层内存盘兜底策略不一致，已拒绝执行")
                }
                return .explicitRAMDiskFallback
            }
        }

        // Creation-time / dry-run auto-detection path (before inner `proxyPolicy` is stamped)
        if policy.effectiveProxyInjectionMode == .disabled || policy.proxyProtocolHint == .disabled {
            return .explicitRAMDiskFallback
        }
        if let hint = policy.proxyProtocolHint, hint.isProxyInjected {
            if let plan = buildForSpecificKind(hint, policy: policy, payload: payload) {
                return .proxyInjected(plan)
            }
            return .rejected(reason: "策略指定 \(hint.displayName)，但凭据匹配失败，已拒绝回退内存盘沙盒")
        }
        if let detected = policy.detectedProxyProtocol, detected.isProxyInjected {
            if let plan = buildForSpecificKind(detected, policy: policy, payload: payload) {
                return .proxyInjected(plan)
            }
            return .rejected(reason: "已识别协议 \(detected.displayName) 匹配失败，已拒绝静默回退内存盘沙盒")
        }

        let order: [ProxyProtocolKind] = [.upstreamMTLS, .oauth2Refresh, .awsSigV4, .aliyunSignature, .headerSubstitution]
        for kind in order {
            if let plan = buildForSpecificKind(kind, policy: policy, payload: payload) {
                return .proxyInjected(plan)
            }
        }
        return .explicitRAMDiskFallback
    }

    static func buildPlan(policy: VLTPolicy, payload: VLTSnapshotPayload) -> ProxyInjectionPlan.BuiltPlan? {
        if case let .proxyInjected(plan) = resolvePlan(policy: policy, payload: payload) {
            return plan
        }
        return nil
    }

    // --- Engine 5: Upstream mTLS ---
    private static func tryBuildUpstreamMTLS(payload: VLTSnapshotPayload) -> ProxyInjectionPlan.BuiltPlan? {
        // Case 5a: Kubeconfig-style YAML with `client-key-data:` + `client-certificate-data:`
        for (idx, file) in payload.files.enumerated() {
            guard let text = String(data: file.data, encoding: .utf8),
                  text.contains("client-key-data:"),
                  text.contains("client-certificate-data:") else { continue }
            var keyPEM: Data? = nil
            var certPEM: Data? = nil
            guard let (dummyKeyPEM, dummyCertPEM) = try? EphemeralMITMCertAuthority.makeDummyClientKeyAndCertPEM() else {
                return nil
            }
            let dummyKeyB64 = dummyKeyPEM.base64EncodedString()
            let dummyCertB64 = dummyCertPEM.base64EncodedString()
            var outLines: [String] = []
            for raw in text.components(separatedBy: "\n") {
                if let r = raw.range(of: "client-key-data:") {
                    let b64 = raw[r.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    if let d = Data(base64Encoded: b64) {
                        keyPEM = d
                        outLines.append("\(raw[..<r.upperBound]) \(dummyKeyB64)")
                        continue
                    }
                }
                if let r = raw.range(of: "client-certificate-data:") {
                    let b64 = raw[r.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    if let d = Data(base64Encoded: b64) {
                        certPEM = d
                        outLines.append("\(raw[..<r.upperBound]) \(dummyCertB64)")
                        continue
                    }
                }
                outLines.append(raw)
            }
            if let k = keyPEM, let c = certPEM,
               let secID = InMemoryMTLSLoader.loadIdentity(keyPEM: k, certPEM: c),
               let ca = try? EphemeralMITMCertAuthority() {
                var newFiles = payload.files
                newFiles[idx] = VLTSnapshotFile(relativePath: file.relativePath, data: Data(outLines.joined(separator: "\n").utf8), mode: file.mode)
                let sanitized = VLTSnapshotPayload(version: payload.version, envVars: payload.envVars, files: newFiles, proxyRecipe: nil)
                let eng = UpstreamMTLSEgressEngine(identity: secID, scrubSecrets: [String(decoding: k, as: UTF8.self)])
                return ProxyInjectionPlan.BuiltPlan(
                    protocolKind: .upstreamMTLS,
                    sanitizedPayload: sanitized,
                    session: ProxyInjectionSession(protocolKind: .upstreamMTLS, authority: ca, egressEngine: eng, modifiedSnapshotFiles: true),
                    managedTargets: ["\(file.relativePath) [client-key-data, client-certificate-data]"],
                    oauthRefreshHosts: []
                )
            }
        }

        // Case 5b: Paired PEM private key & certificate files
        var keyFileIdx: Int? = nil
        var certFileIdx: Int? = nil
        for (idx, file) in payload.files.enumerated() {
            guard let text = String(data: file.data, encoding: .utf8) else { continue }
            if keyFileIdx == nil && text.contains("BEGIN ") && text.contains("PRIVATE KEY") { keyFileIdx = idx }
            else if certFileIdx == nil && text.contains("BEGIN CERTIFICATE") { certFileIdx = idx }
        }
        if let ki = keyFileIdx, let ci = certFileIdx,
           let secID = InMemoryMTLSLoader.loadIdentity(keyPEM: payload.files[ki].data, certPEM: payload.files[ci].data),
           let (dummyKey, dummyCert) = try? EphemeralMITMCertAuthority.makeDummyClientKeyAndCertPEM(),
           let ca = try? EphemeralMITMCertAuthority() {
            let realKeyStr = String(decoding: payload.files[ki].data, as: UTF8.self)
            var newFiles = payload.files
            newFiles[ki] = VLTSnapshotFile(relativePath: payload.files[ki].relativePath, data: dummyKey, mode: payload.files[ki].mode)
            newFiles[ci] = VLTSnapshotFile(relativePath: payload.files[ci].relativePath, data: dummyCert, mode: payload.files[ci].mode)
            let sanitized = VLTSnapshotPayload(version: payload.version, envVars: payload.envVars, files: newFiles, proxyRecipe: nil)
            let eng = UpstreamMTLSEgressEngine(identity: secID, scrubSecrets: [realKeyStr])
            return ProxyInjectionPlan.BuiltPlan(
                protocolKind: .upstreamMTLS,
                sanitizedPayload: sanitized,
                session: ProxyInjectionSession(protocolKind: .upstreamMTLS, authority: ca, egressEngine: eng, modifiedSnapshotFiles: true),
                managedTargets: [payload.files[ki].relativePath, payload.files[ci].relativePath],
                oauthRefreshHosts: []
            )
        }
        return nil
    }

    // --- Engine 4: OAuth2 Refresh Token Brokering ---
    private static func tryBuildOAuth2Refresh(
        policy: VLTPolicy,
        payload: VLTSnapshotPayload,
        explicitRefreshHosts: [String]
    ) -> ProxyInjectionPlan.BuiltPlan? {
        var mappings: [(placeholder: String, realValue: String, isRefreshToken: Bool)] = []
        var realToDummy: [String: String] = [:]
        var managed: [String] = []
        var newFiles = payload.files
        var modifiedFiles = false

        for (idx, file) in payload.files.enumerated() {
            let ext = (file.relativePath as NSString).pathExtension.lowercased()
            if ext == "json",
               let obj = (try? JSONSerialization.jsonObject(with: file.data)) as? [String: Any] {
                var fileFields: [String] = []
                let rewritten = rewriteOAuthJSON(obj, mappings: &mappings, realToDummy: &realToDummy, touchedFields: &fileFields)
                if !fileFields.isEmpty, let data = try? JSONSerialization.data(withJSONObject: rewritten, options: [.sortedKeys]) {
                    newFiles[idx] = VLTSnapshotFile(relativePath: file.relativePath, data: data, mode: file.mode)
                    managed.append("\(file.relativePath) [\(Array(Set(fileFields)).sorted().joined(separator: ", "))]")
                    modifiedFiles = true
                }
            } else if (ext == "yml" || ext == "yaml"),
                      let text = String(data: file.data, encoding: .utf8) {
                var fileFields: [String] = []
                if let rewrittenText = rewriteOAuthYAML(text, mappings: &mappings, realToDummy: &realToDummy, touchedFields: &fileFields),
                   !fileFields.isEmpty {
                    newFiles[idx] = VLTSnapshotFile(relativePath: file.relativePath, data: Data(rewrittenText.utf8), mode: file.mode)
                    managed.append("\(file.relativePath) [\(Array(Set(fileFields)).sorted().joined(separator: ", "))]")
                    modifiedFiles = true
                }
            }
        }

        guard !mappings.isEmpty, let ca = try? EphemeralMITMCertAuthority() else { return nil }
        let refreshHosts = explicitRefreshHosts.isEmpty ? inferOAuthRefreshHosts(from: policy.allowedHosts) : explicitRefreshHosts
        let sanitized = VLTSnapshotPayload(version: payload.version, envVars: payload.envVars, files: newFiles, proxyRecipe: nil)
        let eng = OAuth2RefreshEgressEngine(mappings: mappings, refreshHosts: refreshHosts, originalRealPayload: payload)
        return ProxyInjectionPlan.BuiltPlan(
            protocolKind: .oauth2Refresh,
            sanitizedPayload: sanitized,
            session: ProxyInjectionSession(protocolKind: .oauth2Refresh, authority: ca, egressEngine: eng, modifiedSnapshotFiles: modifiedFiles),
            managedTargets: managed,
            oauthRefreshHosts: refreshHosts
        )
    }

    private static func allocateOAuthPlaceholder(
        for realValue: String,
        kind: String,
        isRefreshToken: Bool,
        mappings: inout [(placeholder: String, realValue: String, isRefreshToken: Bool)],
        realToDummy: inout [String: String]
    ) -> String {
        if let existing = realToDummy[realValue] {
            return existing
        }
        let dummy: String
        switch kind {
        case "refresh":
            dummy = DummyJWTSynthesizer.makeDummyRefreshToken(preservingFormatFrom: realValue)
        case "access":
            dummy = DummyJWTSynthesizer.makeDummyAccessToken(preservingFormatFrom: realValue)
        case "id":
            dummy = DummyJWTSynthesizer.makeDummyJWT(preservingClaimsFrom: realValue)
        default:
            dummy = makePlaceholder(preservingPrefixFrom: realValue, fallbackPrefix: "gvcs_")
        }
        realToDummy[realValue] = dummy
        mappings.append((dummy, realValue, isRefreshToken))
        return dummy
    }

    private static func rewriteOAuthJSON(
        _ node: Any,
        mappings: inout [(placeholder: String, realValue: String, isRefreshToken: Bool)],
        realToDummy: inout [String: String],
        touchedFields: inout [String],
        ancestorPath: String = ""
    ) -> Any {
        if var dict = node as? [String: Any] {
            let lp = ancestorPath.lowercased()
            let hasSiblingRefreshToken = dict.keys.contains { $0.lowercased() == "refresh_token" || $0.lowercased() == "refreshtoken" }
            for k in dict.keys.sorted() {
                if let s = dict[k] as? String, s.utf8.count >= 12 {
                    let lk = k.lowercased()
                    if lk == "refresh_token" || lk == "refreshtoken" || (lk == "secret" && lp.contains("refreshtoken")) {
                        let dummy = allocateOAuthPlaceholder(for: s, kind: "refresh", isRefreshToken: true, mappings: &mappings, realToDummy: &realToDummy)
                        dict[k] = dummy
                        touchedFields.append("RefreshToken")
                    } else if lk == "access_token" || lk == "accesstoken" || lk == "oauth_token" || (lk == "token" && hasSiblingRefreshToken) || (lk == "secret" && lp.contains("accesstoken")) {
                        let dummy = allocateOAuthPlaceholder(for: s, kind: "access", isRefreshToken: false, mappings: &mappings, realToDummy: &realToDummy)
                        dict[k] = dummy
                        touchedFields.append("AccessToken")
                    } else if lk == "id_token" || lk == "idtoken" || (lk == "secret" && lp.contains("idtoken")) {
                        let dummy = allocateOAuthPlaceholder(for: s, kind: "id", isRefreshToken: false, mappings: &mappings, realToDummy: &realToDummy)
                        dict[k] = dummy
                        touchedFields.append("IdToken")
                    } else if lk == "client_secret" || lk == "clientsecret" {
                        let dummy = allocateOAuthPlaceholder(for: s, kind: "secret", isRefreshToken: false, mappings: &mappings, realToDummy: &realToDummy)
                        dict[k] = dummy
                        touchedFields.append("client_secret")
                    }
                } else if let child = dict[k] {
                    let nextPath = ancestorPath.isEmpty ? k : "\(ancestorPath).\(k)"
                    dict[k] = rewriteOAuthJSON(child, mappings: &mappings, realToDummy: &realToDummy, touchedFields: &touchedFields, ancestorPath: nextPath)
                }
            }
            return dict
        }
        if let arr = node as? [Any] {
            return arr.map { rewriteOAuthJSON($0, mappings: &mappings, realToDummy: &realToDummy, touchedFields: &touchedFields, ancestorPath: ancestorPath) }
        }
        return node
    }

    private static func jsonContainsRefreshToken(_ node: Any) -> Bool {
        if let dict = node as? [String: Any] {
            for (k, v) in dict {
                let lk = k.lowercased()
                if (lk == "refresh_token" || lk == "refreshtoken"),
                   let s = v as? String, s.utf8.count >= 12 {
                    return true
                }
                if jsonContainsRefreshToken(v) { return true }
            }
        } else if let arr = node as? [Any] {
            for item in arr where jsonContainsRefreshToken(item) { return true }
        }
        return false
    }

    /// Rewrites YAML OAuth2 config files (such as GitHub CLI `hosts.yml` with `oauth_token` + `refresh_token`
    /// or embedded JSON `refreshable_oauth_token` records). Returns `nil` for static YAML tokens with no refresh token
    /// so classic `ghp_`/`gho_` configs continue using `HeaderReplacementEgressEngine`.
    private static func rewriteOAuthYAML(
        _ text: String,
        mappings: inout [(placeholder: String, realValue: String, isRefreshToken: Bool)],
        realToDummy: inout [String: String],
        touchedFields: inout [String]
    ) -> String? {
        let lines = text.components(separatedBy: "\n")

        // First pass: verify this YAML actually contains an OAuth2 refresh token (direct key or embedded JSON).
        var hasRefreshToken = false
        for raw in lines {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#"), let colon = raw.firstIndex(of: ":") else { continue }
            let key = raw[..<colon].trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "- ", with: "").lowercased()
            let valRaw = raw[raw.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            let unquoted = valRaw.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            if (key == "refresh_token" || key == "refreshtoken"), unquoted.utf8.count >= 12 {
                hasRefreshToken = true
                break
            }
            if unquoted.hasPrefix("{"), unquoted.hasSuffix("}"),
               let obj = try? JSONSerialization.jsonObject(with: Data(unquoted.utf8)),
               jsonContainsRefreshToken(obj) {
                hasRefreshToken = true
                break
            }
        }
        guard hasRefreshToken else { return nil }

        // Second pass: rewrite OAuth2 tokens and embedded JSON records while preserving YAML layout & quoting.
        var outLines: [String] = []
        for raw in lines {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || !raw.contains(":") {
                outLines.append(raw)
                continue
            }
            guard let colon = raw.firstIndex(of: ":") else {
                outLines.append(raw)
                continue
            }
            let key = raw[..<colon].trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "- ", with: "").lowercased()
            let valRaw = raw[raw.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            let quoteChar: String = (valRaw.hasPrefix("'") && valRaw.hasSuffix("'")) ? "'"
                : ((valRaw.hasPrefix("\"") && valRaw.hasSuffix("\"")) ? "\"" : "")
            let unquoted = quoteChar.isEmpty ? valRaw : String(valRaw.dropFirst().dropLast())

            // Case 1: Embedded JSON object on a YAML line (e.g. `refreshable_oauth_token: '{"token":"...","refresh_token":"..."}'`)
            if unquoted.hasPrefix("{"), unquoted.hasSuffix("}"),
               let obj = try? JSONSerialization.jsonObject(with: Data(unquoted.utf8)) {
                var embeddedFields: [String] = []
                let rewrittenObj = rewriteOAuthJSON(obj, mappings: &mappings, realToDummy: &realToDummy, touchedFields: &embeddedFields)
                if !embeddedFields.isEmpty,
                   let encoded = try? JSONSerialization.data(withJSONObject: rewrittenObj, options: [.sortedKeys]),
                   let encodedStr = String(data: encoded, encoding: .utf8) {
                    touchedFields.append(contentsOf: embeddedFields)
                    let wrapped = quoteChar == "'"
                        ? "'\(encodedStr.replacingOccurrences(of: "'", with: "''"))'"
                        : (quoteChar == "\"" ? "\"\(encodedStr.replacingOccurrences(of: "\"", with: "\\\""))\"" : "'\(encodedStr.replacingOccurrences(of: "'", with: "''"))'")
                    outLines.append("\(raw[...colon]) \(wrapped)")
                    continue
                }
            }

            // Case 2: Direct YAML OAuth2 token keys
            if unquoted.utf8.count >= 12 && !looksLikeNonSecretMetadataValue(unquoted) {
                if key == "refresh_token" || key == "refreshtoken" {
                    let dummy = allocateOAuthPlaceholder(for: unquoted, kind: "refresh", isRefreshToken: true, mappings: &mappings, realToDummy: &realToDummy)
                    touchedFields.append("RefreshToken")
                    outLines.append("\(raw[...colon]) \(quoteChar)\(dummy)\(quoteChar)")
                    continue
                } else if key == "oauth_token" || key == "access_token" || key == "accesstoken" || key == "token" {
                    let dummy = allocateOAuthPlaceholder(for: unquoted, kind: "access", isRefreshToken: false, mappings: &mappings, realToDummy: &realToDummy)
                    touchedFields.append("AccessToken")
                    outLines.append("\(raw[...colon]) \(quoteChar)\(dummy)\(quoteChar)")
                    continue
                } else if key == "id_token" || key == "idtoken" {
                    let dummy = allocateOAuthPlaceholder(for: unquoted, kind: "id", isRefreshToken: false, mappings: &mappings, realToDummy: &realToDummy)
                    touchedFields.append("IdToken")
                    outLines.append("\(raw[...colon]) \(quoteChar)\(dummy)\(quoteChar)")
                    continue
                } else if key == "client_secret" || key == "clientsecret" {
                    let dummy = allocateOAuthPlaceholder(for: unquoted, kind: "secret", isRefreshToken: false, mappings: &mappings, realToDummy: &realToDummy)
                    touchedFields.append("client_secret")
                    outLines.append("\(raw[...colon]) \(quoteChar)\(dummy)\(quoteChar)")
                    continue
                }
            }
            outLines.append(raw)
        }
        return outLines.joined(separator: "\n")
    }

    // --- Engine 2: AWS SigV4 ---
    private static func tryBuildAWSSigV4(payload: VLTSnapshotPayload) -> ProxyInjectionPlan.BuiltPlan? {
        var pairs: [AWSSigV4CredentialPair] = []
        var managed: [String] = []
        var newEnv = payload.envVars
        var newFiles = payload.files
        var modifiedFiles = false

        // Case 2a: Environment variables
        if let akIdx = newEnv.firstIndex(where: { $0.name.uppercased() == "AWS_ACCESS_KEY_ID" }),
           let skIdx = newEnv.firstIndex(where: { $0.name.uppercased() == "AWS_SECRET_ACCESS_KEY" }),
           newEnv[akIdx].value.utf8.count >= 8, newEnv[skIdx].value.utf8.count >= 8 {
            let stIdx = newEnv.firstIndex(where: { $0.name.uppercased() == "AWS_SESSION_TOKEN" })
            let realST = stIdx.map { newEnv[$0].value }
            let fakeAK = makeFakeAWSAccessKey(isSession: realST != nil && !(realST!.isEmpty))
            let fakeSK = "gvph_" + DummyJWTSynthesizer.randomHex(bytes: 20)
            let fakeST = (realST != nil && !realST!.isEmpty) ? ("gvst_" + DummyJWTSynthesizer.randomHex(bytes: 24)) : nil
            pairs.append(AWSSigV4CredentialPair(
                fakeAccessKeyID: fakeAK,
                realAccessKeyID: newEnv[akIdx].value,
                realSecretAccessKey: newEnv[skIdx].value,
                fakeSessionToken: fakeST,
                realSessionToken: realST
            ))
            newEnv[akIdx] = VLTSnapshotEnvVar(name: newEnv[akIdx].name, value: fakeAK)
            newEnv[skIdx] = VLTSnapshotEnvVar(name: newEnv[skIdx].name, value: fakeSK)
            var names = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]
            if let stIdx, let fakeST {
                newEnv[stIdx] = VLTSnapshotEnvVar(name: newEnv[stIdx].name, value: fakeST)
                names.append("AWS_SESSION_TOKEN")
            }
            managed.append("ENV [\(names.joined(separator: ", "))]")
        }

        // Case 2b: INI files (`.aws/credentials`, `rclone.conf` S3, etc.)
        for (idx, file) in newFiles.enumerated() {
            guard let text = String(data: file.data, encoding: .utf8),
                  (text.lowercased().contains("aws_access_key_id") && text.lowercased().contains("aws_secret_access_key"))
                  || (text.lowercased().contains("access_key_id") && text.lowercased().contains("secret_access_key")) else { continue }
            var outLines: [String] = []
            var pendingAK: String? = nil
            var pendingSK: String? = nil
            var pendingST: String? = nil
            var fakeAK: String? = nil
            var fileFields: Set<String> = []
            let lines = text.components(separatedBy: "\n")
            var sectionLines: [String] = []
            func flushSection() {
                if let ak = pendingAK, let sk = pendingSK, ak.utf8.count >= 8, sk.utf8.count >= 8 {
                    let fAK = fakeAK ?? makeFakeAWSAccessKey(isSession: pendingST != nil)
                    let fSK = "gvph_" + DummyJWTSynthesizer.randomHex(bytes: 20)
                    let fST = (pendingST != nil && !pendingST!.isEmpty) ? ("gvst_" + DummyJWTSynthesizer.randomHex(bytes: 24)) : nil
                    pairs.append(AWSSigV4CredentialPair(
                        fakeAccessKeyID: fAK,
                        realAccessKeyID: ak,
                        realSecretAccessKey: sk,
                        fakeSessionToken: fST,
                        realSessionToken: pendingST
                    ))
                    for sLine in sectionLines {
                        if let eq = sLine.firstIndex(of: "=") {
                            let k = sLine[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
                            if k == "aws_access_key_id" || k == "access_key_id" {
                                outLines.append("\(sLine[..<eq])= \(fAK)"); fileFields.insert(k); continue
                            }
                            if k == "aws_secret_access_key" || k == "secret_access_key" {
                                outLines.append("\(sLine[..<eq])= \(fSK)"); fileFields.insert(k); continue
                            }
                            if (k == "aws_session_token" || k == "session_token"), let fST {
                                outLines.append("\(sLine[..<eq])= \(fST)"); fileFields.insert(k); continue
                            }
                        }
                        outLines.append(sLine)
                    }
                } else {
                    outLines.append(contentsOf: sectionLines)
                }
                sectionLines.removeAll()
                pendingAK = nil; pendingSK = nil; pendingST = nil; fakeAK = nil
            }
            for raw in lines {
                let t = raw.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("[") && t.hasSuffix("]") {
                    flushSection()
                    outLines.append(raw)
                    continue
                }
                if let eq = raw.firstIndex(of: "=") {
                    let k = raw[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
                    let v = raw[raw.index(after: eq)...].trimmingCharacters(in: .whitespaces)
                    if k == "aws_access_key_id" || k == "access_key_id" { pendingAK = v }
                    else if k == "aws_secret_access_key" || k == "secret_access_key" { pendingSK = v }
                    else if k == "aws_session_token" || k == "session_token" { pendingST = v }
                }
                sectionLines.append(raw)
            }
            flushSection()
            if !fileFields.isEmpty {
                newFiles[idx] = VLTSnapshotFile(relativePath: file.relativePath, data: Data(outLines.joined(separator: "\n").utf8), mode: file.mode)
                managed.append("\(file.relativePath) [\(fileFields.sorted().joined(separator: ", "))]")
                modifiedFiles = true
            }
        }

        guard !pairs.isEmpty, let ca = try? EphemeralMITMCertAuthority() else { return nil }
        let sanitized = VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil)
        let eng = AWSSigV4EgressEngine(pairs: pairs)
        return ProxyInjectionPlan.BuiltPlan(
            protocolKind: .awsSigV4,
            sanitizedPayload: sanitized,
            session: ProxyInjectionSession(protocolKind: .awsSigV4, authority: ca, egressEngine: eng, modifiedSnapshotFiles: modifiedFiles),
            managedTargets: managed,
            oauthRefreshHosts: []
        )
    }

    // --- Engine 3: Aliyun Signature ---
    private static func tryBuildAliyunSignature(payload: VLTSnapshotPayload) -> ProxyInjectionPlan.BuiltPlan? {
        var pairs: [AliyunCredentialPair] = []
        var managed: [String] = []
        var newEnv = payload.envVars
        var newFiles = payload.files
        var modifiedFiles = false

        // Case 3a: Env vars
        let akIdx = newEnv.firstIndex(where: { let u = $0.name.uppercased(); return u == "ALIBABA_CLOUD_ACCESS_KEY_ID" || u == "ALICLOUD_ACCESS_KEY" })
        let skIdx = newEnv.firstIndex(where: { let u = $0.name.uppercased(); return u == "ALIBABA_CLOUD_ACCESS_KEY_SECRET" || u == "ALICLOUD_SECRET_KEY" })
        if let akIdx, let skIdx, newEnv[akIdx].value.utf8.count >= 8, newEnv[skIdx].value.utf8.count >= 8 {
            let stIdx = newEnv.firstIndex(where: { $0.name.uppercased() == "ALIBABA_CLOUD_SECURITY_TOKEN" })
            let realST = stIdx.map { newEnv[$0].value }
            let fakeAK = makeFakeAliyunAccessKey()
            let fakeSK = "gvph_" + DummyJWTSynthesizer.randomHex(bytes: 20)
            let fakeST = (realST != nil && !realST!.isEmpty) ? ("gvsts_" + DummyJWTSynthesizer.randomHex(bytes: 20)) : nil
            pairs.append(AliyunCredentialPair(
                fakeAccessKeyID: fakeAK,
                realAccessKeyID: newEnv[akIdx].value,
                realAccessKeySecret: newEnv[skIdx].value,
                fakeSecurityToken: fakeST,
                realSecurityToken: realST
            ))
            var names = [newEnv[akIdx].name, newEnv[skIdx].name]
            newEnv[akIdx] = VLTSnapshotEnvVar(name: newEnv[akIdx].name, value: fakeAK)
            newEnv[skIdx] = VLTSnapshotEnvVar(name: newEnv[skIdx].name, value: fakeSK)
            if let stIdx, let fakeST {
                names.append(newEnv[stIdx].name)
                newEnv[stIdx] = VLTSnapshotEnvVar(name: newEnv[stIdx].name, value: fakeST)
            }
            managed.append("ENV [\(names.joined(separator: ", "))]")
        }

        // Case 3b: `.aliyun/config.json` (or JSON containing `profiles[].access_key_id` + `access_key_secret`)
        for (idx, file) in newFiles.enumerated() {
            guard (file.relativePath as NSString).pathExtension.lowercased() == "json",
                  var obj = (try? JSONSerialization.jsonObject(with: file.data)) as? [String: Any],
                  var profiles = obj["profiles"] as? [[String: Any]] else { continue }
            var fileFields: Set<String> = []
            for pIdx in profiles.indices {
                var prof = profiles[pIdx]
                guard let realAK = prof["access_key_id"] as? String, realAK.utf8.count >= 8,
                      let realSK = prof["access_key_secret"] as? String, realSK.utf8.count >= 8 else { continue }
                let realST = prof["sts_token"] as? String
                let fakeAK = makeFakeAliyunAccessKey()
                let fakeSK = "gvph_" + DummyJWTSynthesizer.randomHex(bytes: 20)
                let fakeST = (realST != nil && !realST!.isEmpty) ? ("gvsts_" + DummyJWTSynthesizer.randomHex(bytes: 20)) : nil
                pairs.append(AliyunCredentialPair(
                    fakeAccessKeyID: fakeAK,
                    realAccessKeyID: realAK,
                    realAccessKeySecret: realSK,
                    fakeSecurityToken: fakeST,
                    realSecurityToken: realST
                ))
                prof["access_key_id"] = fakeAK; fileFields.insert("access_key_id")
                prof["access_key_secret"] = fakeSK; fileFields.insert("access_key_secret")
                if let fakeST { prof["sts_token"] = fakeST; fileFields.insert("sts_token") }
                profiles[pIdx] = prof
            }
            if !fileFields.isEmpty {
                obj["profiles"] = profiles
                if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) {
                    newFiles[idx] = VLTSnapshotFile(relativePath: file.relativePath, data: data, mode: file.mode)
                    managed.append("\(file.relativePath) [\(fileFields.sorted().joined(separator: ", "))]")
                    modifiedFiles = true
                }
            }
        }

        guard !pairs.isEmpty, let ca = try? EphemeralMITMCertAuthority() else { return nil }
        let sanitized = VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil)
        let eng = AliyunSignatureEgressEngine(pairs: pairs)
        return ProxyInjectionPlan.BuiltPlan(
            protocolKind: .aliyunSignature,
            sanitizedPayload: sanitized,
            session: ProxyInjectionSession(protocolKind: .aliyunSignature, authority: ca, egressEngine: eng, modifiedSnapshotFiles: modifiedFiles),
            managedTargets: managed,
            oauthRefreshHosts: []
        )
    }

    // --- Engine 1: Universal Header / Basic / Query Substitution ---
    private static func tryBuildHeaderSubstitution(payload: VLTSnapshotPayload) -> ProxyInjectionPlan.BuiltPlan? {
        var mappings: [(placeholder: String, realValue: String)] = []
        var managed: [String] = []
        var newEnv: [VLTSnapshotEnvVar] = []
        var newFiles = payload.files
        var modifiedFiles = false

        // Reject generic unknown local-signing AK/SK pairs in envOverride (keep Tier 2 if not AWS/Aliyun)
        for ev in payload.envVars {
            let u = ev.name.uppercased()
            if isGenericLocalSigningEnvName(u) || (isAWSOrAliyunAKSKEnv(u)) || u.contains("ACCESS_KEY_ID") || u.contains("ACCESS_KEY_SECRET") || u.contains("SECRET_ACCESS_KEY") || u.contains("SECRET_KEY") {
                return nil
            }
        }

        var envFields: [String] = []
        for ev in payload.envVars {
            if isSecretEnvName(ev.name), ev.value.utf8.count >= 8 {
                let ph = makePlaceholder(preservingPrefixFrom: ev.value)
                mappings.append((ph, ev.value))
                newEnv.append(VLTSnapshotEnvVar(name: ev.name, value: ph))
                envFields.append(ev.name)
            } else {
                newEnv.append(ev)
            }
        }
        if !envFields.isEmpty { managed.append("ENV [\(envFields.joined(separator: ", "))]") }

        for (idx, file) in newFiles.enumerated() {
            guard let text = String(data: file.data, encoding: .utf8) else { continue }
            let ext = (file.relativePath as NSString).pathExtension.lowercased()
            let base = (file.relativePath as NSString).lastPathComponent.lowercased()
            var fileFields: [String] = []
            var rewrittenText: String? = nil

            if ext == "json", let obj = try? JSONSerialization.jsonObject(with: file.data) {
                let rw = rewriteSecretJSON(obj, mappings: &mappings, touched: &fileFields)
                if !fileFields.isEmpty, let d = try? JSONSerialization.data(withJSONObject: rw, options: [.prettyPrinted, .sortedKeys]) {
                    rewrittenText = String(decoding: d, as: UTF8.self)
                }
            } else if base == ".netrc" || base == "netrc" {
                rewrittenText = rewriteNetrc(text, mappings: &mappings, touched: &fileFields)
            } else if ext == "yml" || ext == "yaml" {
                rewrittenText = rewriteYAMLSecrets(text, mappings: &mappings, touched: &fileFields)
            } else if ext == "toml" {
                rewrittenText = rewriteINITOMLSecrets(text, isTOML: true, mappings: &mappings, touched: &fileFields)
            } else if ext == "ini" || ext == "cfg" || ext == "conf" || base == ".npmrc" || base == ".pypirc" {
                rewrittenText = rewriteINITOMLSecrets(text, isTOML: false, mappings: &mappings, touched: &fileFields)
            }

            if let rewrittenText, !fileFields.isEmpty {
                newFiles[idx] = VLTSnapshotFile(relativePath: file.relativePath, data: Data(rewrittenText.utf8), mode: file.mode)
                managed.append("\(file.relativePath) [\(Array(Set(fileFields)).sorted().joined(separator: ", "))]")
                modifiedFiles = true
            }
        }

        guard !mappings.isEmpty, let ca = try? EphemeralMITMCertAuthority() else { return nil }
        let sanitized = VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil)
        let subEngine = ProxySecretSubstitutionEngine(mappings: mappings)
        return ProxyInjectionPlan.BuiltPlan(
            protocolKind: .headerSubstitution,
            sanitizedPayload: sanitized,
            session: ProxyInjectionSession(
                protocolKind: .headerSubstitution,
                authority: ca,
                egressEngine: HeaderSubstitutionEgressEngine(engine: subEngine),
                modifiedSnapshotFiles: modifiedFiles
            ),
            managedTargets: managed,
            oauthRefreshHosts: []
        )
    }

    private static func rewriteSecretJSON(_ node: Any, mappings: inout [(placeholder: String, realValue: String)], touched: inout [String]) -> Any {
        if var dict = node as? [String: Any] {
            for k in dict.keys.sorted() {
                if let s = dict[k] as? String, s.utf8.count >= 8, isSecretFieldKey(k), !looksLikeNonSecretMetadataValue(s), !s.hasPrefix("gvph_") {
                    let ph = makePlaceholder(preservingPrefixFrom: s)
                    mappings.append((ph, s))
                    dict[k] = ph
                    touched.append(k)
                } else if let child = dict[k] {
                    dict[k] = rewriteSecretJSON(child, mappings: &mappings, touched: &touched)
                }
            }
            return dict
        }
        if let arr = node as? [Any] {
            return arr.map { rewriteSecretJSON($0, mappings: &mappings, touched: &touched) }
        }
        return node
    }

    private static func rewriteNetrc(_ text: String, mappings: inout [(placeholder: String, realValue: String)], touched: inout [String]) -> String {
        var out: [String] = []
        for raw in text.components(separatedBy: "\n") {
            let parts = raw.split(whereSeparator: \.isWhitespace).map(String.init)
            if let pIdx = parts.firstIndex(of: "password"), pIdx + 1 < parts.count {
                let real = parts[pIdx + 1]
                if real.utf8.count >= 8 && !real.hasPrefix("gvph_") {
                    let ph = makePlaceholder(preservingPrefixFrom: real)
                    mappings.append((ph, real))
                    touched.append("password")
                    out.append(raw.replacingOccurrences(of: real, with: ph))
                    continue
                }
            }
            out.append(raw)
        }
        return out.joined(separator: "\n")
    }

    private static func rewriteYAMLSecrets(_ text: String, mappings: inout [(placeholder: String, realValue: String)], touched: inout [String]) -> String {
        var out: [String] = []
        for raw in text.components(separatedBy: "\n") {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty && !trimmed.hasPrefix("#"), let colon = raw.firstIndex(of: ":") {
                let key = raw[..<colon].trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "- ", with: "")
                let valPart = raw[raw.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                let unquoted = valPart.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                if isSecretFieldKey(key), unquoted.utf8.count >= 8, !looksLikeNonSecretMetadataValue(unquoted), !unquoted.hasPrefix("gvph_") {
                    let ph = makePlaceholder(preservingPrefixFrom: unquoted)
                    mappings.append((ph, unquoted))
                    touched.append(key)
                    out.append("\(raw[...colon]) \(ph)")
                    continue
                }
            }
            out.append(raw)
        }
        return out.joined(separator: "\n")
    }

    private static func rewriteINITOMLSecrets(_ text: String, isTOML: Bool, mappings: inout [(placeholder: String, realValue: String)], touched: inout [String]) -> String {
        var out: [String] = []
        for raw in text.components(separatedBy: "\n") {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty && !trimmed.hasPrefix("#") && !trimmed.hasPrefix(";") && !trimmed.hasPrefix("["),
               let eq = raw.firstIndex(of: "=") {
                let key = raw[..<eq].trimmingCharacters(in: .whitespaces)
                let rawVal = raw[raw.index(after: eq)...].trimmingCharacters(in: .whitespaces)
                let unquoted = isTOML ? rawVal.trimmingCharacters(in: CharacterSet(charactersIn: "\"'")) : rawVal
                if isSecretFieldKey(key), unquoted.utf8.count >= 8, !looksLikeNonSecretMetadataValue(unquoted), !unquoted.hasPrefix("gvph_") {
                    let ph = makePlaceholder(preservingPrefixFrom: unquoted)
                    mappings.append((ph, unquoted))
                    touched.append(key)
                    let quote = (isTOML && rawVal.hasPrefix("\"")) ? "\"" : ((isTOML && rawVal.hasPrefix("'")) ? "'" : "")
                    out.append("\(raw[...eq]) \(quote)\(ph)\(quote)")
                    continue
                }
            }
            out.append(raw)
        }
        return out.joined(separator: "\n")
    }

    // --- Custom Recipe-Driven Extraction ---
    private static func buildFromRecipe(
        _ recipe: ProxyProtocolRecipe,
        policy: VLTPolicy,
        payload: VLTSnapshotPayload
    ) -> ProxyInjectionPlan.BuiltPlan? {
        let active = recipe.fieldMappings.filter { $0.role != .ignore }
        guard !active.isEmpty else { return nil }
        // Build placeholder lookup using exact user-selected leaf keys
        var headerMappings: [(placeholder: String, realValue: String)] = []
        var oauthMappings: [(placeholder: String, realValue: String, isRefreshToken: Bool)] = []
        var managed: [String] = []
        var newEnv = payload.envVars
        var newFiles = payload.files
        var modifiedFiles = false
        var awsAK: String?, awsSK: String?, awsST: String?
        var aliAK: String?, aliSK: String?, aliST: String?
        var keyPEM: Data?, certPEM: Data?
        var keyFileIdx: Int?, certFileIdx: Int?

        func leafKey(_ kp: String) -> String {
            kp.split(separator: ".").last.map(String.init) ?? kp
        }

        for m in active {
            if m.sourceKind == .envVar, let idx = newEnv.firstIndex(where: { $0.name == m.keyPath }) {
                let real = newEnv[idx].value
                guard !real.isEmpty else { continue }
                switch (recipe.protocolKind, m.role) {
                case (.awsSigV4, .accessKeyID): awsAK = real; managed.append("ENV[\(m.keyPath)]")
                case (.awsSigV4, .secretAccessKey): awsSK = real; managed.append("ENV[\(m.keyPath)]")
                case (.awsSigV4, .sessionToken): awsST = real; managed.append("ENV[\(m.keyPath)]")
                case (.aliyunSignature, .accessKeyID): aliAK = real; managed.append("ENV[\(m.keyPath)]")
                case (.aliyunSignature, .secretAccessKey): aliSK = real; managed.append("ENV[\(m.keyPath)]")
                case (.aliyunSignature, .sessionToken): aliST = real; managed.append("ENV[\(m.keyPath)]")
                case (.oauth2Refresh, .refreshToken):
                    let ph = DummyJWTSynthesizer.makeDummyRefreshToken()
                    oauthMappings.append((ph, real, true)); newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: ph); managed.append("ENV[\(m.keyPath)]")
                case (.oauth2Refresh, .accessToken):
                    let ph = DummyJWTSynthesizer.makeDummyJWT(preservingClaimsFrom: real)
                    oauthMappings.append((ph, real, false)); newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: ph); managed.append("ENV[\(m.keyPath)]")
                default:
                    let ph = makePlaceholder(preservingPrefixFrom: real)
                    headerMappings.append((ph, real)); newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: ph); managed.append("ENV[\(m.keyPath)]")
                }
            } else if m.sourceKind == .file, let fIdx = newFiles.firstIndex(where: { $0.relativePath == m.sourcePath }) {
                if recipe.protocolKind == .upstreamMTLS && m.keyPath == "$raw" {
                    if m.role == .clientKeyPEM { keyPEM = newFiles[fIdx].data; keyFileIdx = fIdx; managed.append(m.sourcePath) }
                    if m.role == .clientCertPEM { certPEM = newFiles[fIdx].data; certFileIdx = fIdx; managed.append(m.sourcePath) }
                    continue
                }
                guard var text = String(data: newFiles[fIdx].data, encoding: .utf8) else { continue }
                let targetLeaf = leafKey(m.keyPath)
                var changed = false
                for raw in text.components(separatedBy: "\n") {
                    let sep: Character? = raw.contains(":") ? ":" : (raw.contains("=") ? "=" : nil)
                    guard let sep, let pos = raw.firstIndex(of: sep) else { continue }
                    let k = raw[..<pos].trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "\"", with: "").replacingOccurrences(of: "'", with: "")
                    guard k == targetLeaf else { continue }
                    let rawVal = raw[raw.index(after: pos)...].trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: ",\"'"))
                    guard !rawVal.isEmpty else { continue }
                    let ph: String
                    switch (recipe.protocolKind, m.role) {
                    case (.oauth2Refresh, .refreshToken):
                        ph = DummyJWTSynthesizer.makeDummyRefreshToken()
                        oauthMappings.append((ph, rawVal, true))
                    case (.oauth2Refresh, .accessToken):
                        ph = DummyJWTSynthesizer.makeDummyJWT(preservingClaimsFrom: rawVal)
                        oauthMappings.append((ph, rawVal, false))
                    case (.headerSubstitution, _):
                        ph = makePlaceholder(preservingPrefixFrom: rawVal)
                        headerMappings.append((ph, rawVal))
                    default:
                        continue
                    }
                    text = text.replacingOccurrences(of: rawVal, with: ph)
                    managed.append("\(m.sourcePath)[\(targetLeaf)]")
                    changed = true
                    break
                }
                if changed {
                    newFiles[fIdx] = VLTSnapshotFile(relativePath: m.sourcePath, data: Data(text.utf8), mode: newFiles[fIdx].mode)
                    modifiedFiles = true
                }
            }
        }

        guard let ca = try? EphemeralMITMCertAuthority() else { return nil }
        switch recipe.protocolKind {
        case .headerSubstitution where !headerMappings.isEmpty:
            let sub = ProxySecretSubstitutionEngine(mappings: headerMappings)
            return ProxyInjectionPlan.BuiltPlan(
                protocolKind: .headerSubstitution,
                sanitizedPayload: VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil),
                session: ProxyInjectionSession(protocolKind: .headerSubstitution, authority: ca, egressEngine: HeaderSubstitutionEgressEngine(engine: sub), modifiedSnapshotFiles: modifiedFiles),
                managedTargets: managed,
                oauthRefreshHosts: []
            )
        case .awsSigV4:
            if let ak = awsAK, let sk = awsSK {
                let fAK = makeFakeAWSAccessKey(isSession: awsST != nil)
                let fSK = "gvph_" + DummyJWTSynthesizer.randomHex(bytes: 20)
                let fST = awsST.map { _ in "gvst_" + DummyJWTSynthesizer.randomHex(bytes: 24) }
                for m in active where m.sourceKind == .envVar {
                    if let idx = newEnv.firstIndex(where: { $0.name == m.keyPath }) {
                        if m.role == .accessKeyID { newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: fAK) }
                        if m.role == .secretAccessKey { newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: fSK) }
                        if m.role == .sessionToken, let fST { newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: fST) }
                    }
                }
                let eng = AWSSigV4EgressEngine(pairs: [AWSSigV4CredentialPair(fakeAccessKeyID: fAK, realAccessKeyID: ak, realSecretAccessKey: sk, fakeSessionToken: fST, realSessionToken: awsST)])
                return ProxyInjectionPlan.BuiltPlan(
                    protocolKind: .awsSigV4,
                    sanitizedPayload: VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil),
                    session: ProxyInjectionSession(protocolKind: .awsSigV4, authority: ca, egressEngine: eng, modifiedSnapshotFiles: modifiedFiles),
                    managedTargets: managed,
                    oauthRefreshHosts: []
                )
            }
            return tryBuildAWSSigV4(payload: payload)
        case .aliyunSignature:
            if let ak = aliAK, let sk = aliSK {
                let fAK = makeFakeAliyunAccessKey()
                let fSK = "gvph_" + DummyJWTSynthesizer.randomHex(bytes: 20)
                let fST = aliST.map { _ in "gvsts_" + DummyJWTSynthesizer.randomHex(bytes: 20) }
                for m in active where m.sourceKind == .envVar {
                    if let idx = newEnv.firstIndex(where: { $0.name == m.keyPath }) {
                        if m.role == .accessKeyID { newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: fAK) }
                        if m.role == .secretAccessKey { newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: fSK) }
                        if m.role == .sessionToken, let fST { newEnv[idx] = VLTSnapshotEnvVar(name: m.keyPath, value: fST) }
                    }
                }
                let eng = AliyunSignatureEgressEngine(pairs: [AliyunCredentialPair(fakeAccessKeyID: fAK, realAccessKeyID: ak, realAccessKeySecret: sk, fakeSecurityToken: fST, realSecurityToken: aliST)])
                return ProxyInjectionPlan.BuiltPlan(
                    protocolKind: .aliyunSignature,
                    sanitizedPayload: VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil),
                    session: ProxyInjectionSession(protocolKind: .aliyunSignature, authority: ca, egressEngine: eng, modifiedSnapshotFiles: modifiedFiles),
                    managedTargets: managed,
                    oauthRefreshHosts: []
                )
            }
            return tryBuildAliyunSignature(payload: payload)
        case .oauth2Refresh where !oauthMappings.isEmpty:
            let rHosts = recipe.oauthRefreshHosts.isEmpty ? inferOAuthRefreshHosts(from: policy.allowedHosts) : recipe.oauthRefreshHosts
            let eng = OAuth2RefreshEgressEngine(mappings: oauthMappings, refreshHosts: rHosts, originalRealPayload: payload)
            return ProxyInjectionPlan.BuiltPlan(
                protocolKind: .oauth2Refresh,
                sanitizedPayload: VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil),
                session: ProxyInjectionSession(protocolKind: .oauth2Refresh, authority: ca, egressEngine: eng, modifiedSnapshotFiles: modifiedFiles),
                managedTargets: managed,
                oauthRefreshHosts: rHosts
            )
        case .upstreamMTLS:
            if let k = keyPEM, let c = certPEM, let ki = keyFileIdx, let ci = certFileIdx,
               let secID = InMemoryMTLSLoader.loadIdentity(keyPEM: k, certPEM: c),
               let (dk, dc) = try? EphemeralMITMCertAuthority.makeDummyClientKeyAndCertPEM() {
                newFiles[ki] = VLTSnapshotFile(relativePath: newFiles[ki].relativePath, data: dk, mode: newFiles[ki].mode)
                newFiles[ci] = VLTSnapshotFile(relativePath: newFiles[ci].relativePath, data: dc, mode: newFiles[ci].mode)
                let eng = UpstreamMTLSEgressEngine(identity: secID, scrubSecrets: [String(decoding: k, as: UTF8.self)])
                return ProxyInjectionPlan.BuiltPlan(
                    protocolKind: .upstreamMTLS,
                    sanitizedPayload: VLTSnapshotPayload(version: payload.version, envVars: newEnv, files: newFiles, proxyRecipe: nil),
                    session: ProxyInjectionSession(protocolKind: .upstreamMTLS, authority: ca, egressEngine: eng, modifiedSnapshotFiles: true),
                    managedTargets: managed,
                    oauthRefreshHosts: []
                )
            }
            return tryBuildUpstreamMTLS(payload: payload)
        default:
            return nil
        }
    }
}

// MARK: - Unified Tier 1 Injection Planner

enum ProxyInjectionPlan {
    struct BuiltPlan {
        let protocolKind: ProxyProtocolKind
        let sanitizedPayload: VLTSnapshotPayload
        let session: ProxyInjectionSession
        let managedTargets: [String]
        let oauthRefreshHosts: [String]
    }

    static func makePlaceholder(preservingPrefixFrom realValue: String) -> String {
        ProxyCredentialExtractor.makePlaceholder(preservingPrefixFrom: realValue)
    }

    static func resolve(policy: VLTPolicy, payload: VLTSnapshotPayload) -> ProxyPlanResolution {
        ProxyCredentialExtractor.resolvePlan(policy: policy, payload: payload)
    }

    static func build(policy: VLTPolicy, payload: VLTSnapshotPayload) -> BuiltPlan? {
        ProxyCredentialExtractor.buildPlan(policy: policy, payload: payload)
    }
}
