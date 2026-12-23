import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Decoded SSH Sign Payload (H-04, L-04)

struct SSHConnectionRequestInfo: Sendable {
    let sessionID: Data
    let username: String
    let serviceName: String
    let methodName: String
    let hasSignature: Bool
    let publicKeyAlgorithm: String
    let userPublicKeyBlob: Data
    let hostKeyBlob: Data?
}

struct SSHSigRequestInfo: Sendable {
    let namespace: String
    let hashAlgorithm: String
    let hashLength: Int
}

enum DecodedSignPayload: Sendable {
    case sshConnection(SSHConnectionRequestInfo)
    case sshSig(SSHSigRequestInfo)
    case raw
}

struct SSHResolvedTarget: Sendable {
    let primaryTitle: String
    let secondaryDetail: String
    let caller: String
    let isGitSig: Bool
    let isVerifiedTarget: Bool
    let purposeScope: String
    let hostKeyBlob: Data?
}

// MARK: - SSH Target Resolver & Strict HostKey Verifier (H-04, L-02, L-04)

enum SSHTargetResolver {
    private static let userAuthMagic: UInt8 = 50 // SSH2_MSG_USERAUTH_REQUEST
    private static let sshSigMagic = Data("SSHSIG".utf8)

    static func decodeSignPayload(_ data: Data) -> DecodedSignPayload {
        if data.count > 6 && data.prefix(6) == sshSigMagic {
            do {
                let r = OpenSSHReader(data: Data(data.dropFirst(6)))
                let ns = try r.readString()
                let reserved = try r.readData()
                let hashAlg = try r.readString()
                let hash = try r.readData()
                guard r.remainingCount == 0, reserved.isEmpty, SocketIO.isValidLineContent(ns) else { return .raw }
                // Validate standard SSHSIG hash algorithm & length (L-04)
                let expectedLen: Int
                switch hashAlg {
                case "sha256": expectedLen = 32
                case "sha512": expectedLen = 64
                default: return .raw
                }
                guard hash.count == expectedLen else { return .raw }
                return .sshSig(SSHSigRequestInfo(namespace: ns, hashAlgorithm: hashAlg, hashLength: hash.count))
            } catch {
                return .raw
            }
        }

        do {
            let r = OpenSSHReader(data: data)
            let sessionID = try r.readData()
            let magic = try r.readUInt8()
            guard magic == userAuthMagic, !sessionID.isEmpty else { return .raw }
            let username = try r.readString()
            let service = try r.readString()
            let method = try r.readString()
            let hasSig = try r.readBool()
            // R2-H03: Require authentic userauth signature request & standard ssh-connection service
            guard hasSig, SocketIO.isValidLineContent(username), service == "ssh-connection" else { return .raw }
            let alg = try r.readString()
            let userPKBlob = try r.readData()
            var hostKeyBlob: Data? = nil
            if method == "publickey-hostbound-v00@openssh.com" {
                hostKeyBlob = try r.readData()
            } else if method != "publickey" {
                return .raw
            }
            guard r.remainingCount == 0 else { return .raw }
            return .sshConnection(SSHConnectionRequestInfo(
                sessionID: sessionID,
                username: username,
                serviceName: service,
                methodName: method,
                hasSignature: hasSig,
                publicKeyAlgorithm: alg,
                userPublicKeyBlob: userPKBlob,
                hostKeyBlob: hostKeyBlob
            ))
        } catch {
            return .raw
        }
    }

    static func resolve(
        payload: DecodedSignPayload,
        boundHostKeyBlob: Data?,
        peerIdentity: VerifiedPeerIdentity,
        sshConfigPath: String = VaultPaths.sshConfigPath,
        knownHostsPath: String = VaultPaths.knownHostsPath
    ) -> SSHResolvedTarget {
        let caller = peerIdentity.displayCaller

        switch payload {
        case .sshSig(let sig):
            let isGit = (sig.namespace == "git")
            let title = isGit ? "Git 提交签名" : "SSHSIG · \(sig.namespace)"
            let detail = "namespace: \(sig.namespace) · \(sig.hashAlgorithm)"
            return SSHResolvedTarget(
                primaryTitle: title,
                secondaryDetail: detail,
                caller: caller,
                isGitSig: isGit,
                isVerifiedTarget: true,
                purposeScope: "sshsig:\(sig.namespace)",
                hostKeyBlob: nil
            )

        case .sshConnection(let conn):
            // R2-H03 & R3-M03: ONLY cryptographically verified `boundHostKeyBlob` (from session-bind@openssh.com)
            // may resolve a trusted known_hosts alias or verified scope. Unbound requests NEVER display payload-claimed HostKey aliases!
            guard let boundHK = boundHostKeyBlob else {
                return SSHResolvedTarget(
                    primaryTitle: "未绑定 SSH 主机 · \(conn.username)",
                    secondaryDetail: "未验证主机密钥 · \(conn.publicKeyAlgorithm)",
                    caller: caller,
                    isGitSig: false,
                    isVerifiedTarget: false,
                    purposeScope: "ssh-unbound",
                    hostKeyBlob: nil
                )
            }

            let configHosts = parseSSHConfig(at: sshConfigPath)
            var resolvedAlias: String? = nil
            var resolvedEndpoint: String? = nil

            let khHosts = lookupKnownHostNames(forHostKeyBlob: boundHK, knownHostsPath: knownHostsPath)
            if let matched = matchAlias(knownHostEntries: khHosts, configHosts: configHosts, username: conn.username) {
                resolvedAlias = matched.alias
                resolvedEndpoint = "\(conn.username)@\(matched.hostName):\(matched.port)"
            } else if let firstKH = khHosts.first {
                resolvedAlias = firstKH
                resolvedEndpoint = "\(conn.username)@\(firstKH)"
            }

            if resolvedAlias == nil, peerIdentity.pid > 1 {
                let (exe, args) = ProcessInspector.execAndArgsFull(peerIdentity.pid, requiringExecutable: "ssh")
                if exe == "ssh", let argHost = extractSSHArgTarget(args: args) {
                    if let cfg = configHosts.first(where: { $0.alias == argHost }) {
                        resolvedAlias = "\(cfg.alias) · 推断"
                        resolvedEndpoint = "\(conn.username)@\(cfg.hostName):\(cfg.port)"
                    } else {
                        resolvedAlias = "\(argHost) · 推断"
                        resolvedEndpoint = "\(conn.username)@\(argHost)"
                    }
                }
            }

            let hkFP = SSHWireCodec.sha256Fingerprint(ofBlob: boundHK)
            let isHostboundVerified: Bool
            let purposeScope: String
            let titleSuffix: String
            if conn.methodName == "publickey-hostbound-v00@openssh.com" {
                isHostboundVerified = true
                purposeScope = "ssh-hostbound:\(conn.username)@\(hkFP)"
                titleSuffix = ""
            } else {
                isHostboundVerified = false
                purposeScope = "ssh-bound-legacy:\(conn.username)@\(hkFP)"
                titleSuffix = " · 未启用 hostbound"
            }

            let baseTitle = resolvedAlias ?? "SSH 主机 · \(conn.username)"
            let title = titleSuffix.isEmpty ? baseTitle : "\(baseTitle)\(titleSuffix)"
            let detail = resolvedEndpoint ?? "\(conn.username) · \(conn.publicKeyAlgorithm)"
            return SSHResolvedTarget(
                primaryTitle: title,
                secondaryDetail: detail,
                caller: caller,
                isGitSig: false,
                isVerifiedTarget: isHostboundVerified,
                purposeScope: purposeScope,
                hostKeyBlob: boundHK
            )

        case .raw:
            return SSHResolvedTarget(
                primaryTitle: "SSH Agent 原始签名请求",
                secondaryDetail: "未识别载荷 · 调用方：\(caller)",
                caller: caller,
                isGitSig: false,
                isVerifiedTarget: false,
                purposeScope: "raw-unverified",
                hostKeyBlob: boundHostKeyBlob
            )
        }
    }

    // MARK: session-bind@openssh.com Strict HostKey Signature Verification (L-02)

    static func verifyHostKeySignature(hostKeyBlob: Data, sessionID: Data, signatureBlob: Data) -> Bool {
        do {
            let hkReader = OpenSSHReader(data: hostKeyBlob)
            let hkType = try hkReader.readString()

            let sigReader = OpenSSHReader(data: signatureBlob)
            let sigAlg = try sigReader.readString()
            let sigBytes = try sigReader.readData()
            guard sigReader.remainingCount == 0 else { return false }

            switch hkType {
            case "ssh-ed25519":
                guard sigAlg == "ssh-ed25519" else { return false }
                let rawPK = try hkReader.readData()
                guard hkReader.remainingCount == 0, rawPK.count == 32 else { return false }
                let pk = try Curve25519.Signing.PublicKey(rawRepresentation: rawPK)
                return pk.isValidSignature(sigBytes, for: sessionID)

            case "ecdsa-sha2-nistp256":
                guard sigAlg == "ecdsa-sha2-nistp256" else { return false }
                let curve = try hkReader.readString()
                guard curve == "nistp256" else { return false }
                let x963 = try hkReader.readData()
                guard hkReader.remainingCount == 0 else { return false }
                let rawSig = try SSHWireCodec.decodeECDSAMPIntPair(sigBytes, componentLength: 32)
                let pk = try P256.Signing.PublicKey(x963Representation: x963)
                return pk.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: rawSig), for: sessionID)

            case "ecdsa-sha2-nistp384":
                guard sigAlg == "ecdsa-sha2-nistp384" else { return false }
                let curve = try hkReader.readString()
                guard curve == "nistp384" else { return false }
                let x963 = try hkReader.readData()
                guard hkReader.remainingCount == 0 else { return false }
                let rawSig = try SSHWireCodec.decodeECDSAMPIntPair(sigBytes, componentLength: 48)
                let pk = try P384.Signing.PublicKey(x963Representation: x963)
                return pk.isValidSignature(try P384.Signing.ECDSASignature(rawRepresentation: rawSig), for: sessionID)

            case "ecdsa-sha2-nistp521":
                guard sigAlg == "ecdsa-sha2-nistp521" else { return false }
                let curve = try hkReader.readString()
                guard curve == "nistp521" else { return false }
                let x963 = try hkReader.readData()
                guard hkReader.remainingCount == 0 else { return false }
                let rawSig = try SSHWireCodec.decodeECDSAMPIntPair(sigBytes, componentLength: 66)
                let pk = try P521.Signing.PublicKey(x963Representation: x963)
                return pk.isValidSignature(try P521.Signing.ECDSASignature(rawRepresentation: rawSig), for: sessionID)

            case "ssh-mldsa-65":
                guard #available(macOS 26.0, *), sigAlg == "ssh-mldsa-65" else { return false }
                let rawPK = try hkReader.readData()
                guard hkReader.remainingCount == 0, rawPK.count == 1952 else { return false }
                return try MLDSA65.PublicKey(rawRepresentation: rawPK).isValidSignature(sigBytes, for: sessionID)

            case "ssh-mldsa-87":
                guard #available(macOS 26.0, *), sigAlg == "ssh-mldsa-87" else { return false }
                let rawPK = try hkReader.readData()
                guard hkReader.remainingCount == 0, rawPK.count == 2592 else { return false }
                return try MLDSA87.PublicKey(rawRepresentation: rawPK).isValidSignature(sigBytes, for: sessionID)

            case "ssh-rsa":
                let secAlg: SecKeyAlgorithm
                switch sigAlg {
                case "rsa-sha2-512": secAlg = .rsaSignatureMessagePKCS1v15SHA512
                case "rsa-sha2-256": secAlg = .rsaSignatureMessagePKCS1v15SHA256
                default: return false
                }
                let eRaw = try hkReader.readData()
                let nRaw = try hkReader.readData()
                guard hkReader.remainingCount == 0 else { return false }
                // L-02 & R2-M08: strictly validate e and n as positive integers with exact RSA bit-length & oddness bounds
                let e = try validatePositiveRSAMPInt(eRaw, minBits: 2, maxBits: 64)
                let n = try validatePositiveRSAMPInt(nRaw, minBits: 2048, maxBits: 8192)
                guard ((e.last ?? 0) & 1) == 1, !(e.count == 1 && e[0] < 3), ((n.last ?? 0) & 1) == 1 else {
                    return false
                }
                let der = encodeRSAPublicKeyPKCS1DER(modulus: n, exponent: e)
                let attrs: [CFString: Any] = [
                    kSecAttrKeyType: kSecAttrKeyTypeRSA,
                    kSecAttrKeyClass: kSecAttrKeyClassPublic,
                ]
                var err: Unmanaged<CFError>?
                guard let secKey = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &err) else {
                    return false
                }
                return SecKeyVerifySignature(secKey, secAlg, sessionID as CFData, sigBytes as CFData, &err)

            default:
                return false
            }
        } catch {
            return false
        }
    }

    private static func validatePositiveRSAMPInt(_ mpint: Data, minBits: Int, maxBits: Int) throws -> Data {
        guard !mpint.isEmpty else { throw OpenSSHCodecError.invalidFormat("empty RSA mpint") }
        let first = mpint[mpint.startIndex]
        guard first < 0x80 else { throw OpenSSHCodecError.invalidFormat("negative RSA mpint") }
        var bytes = Data(mpint)
        if first == 0x00 {
            guard bytes.count >= 2, bytes[bytes.index(after: bytes.startIndex)] >= 0x80 else {
                throw OpenSSHCodecError.invalidFormat("non-minimal RSA mpint")
            }
            bytes = Data(bytes.dropFirst())
        }
        guard let topByte = bytes.first, topByte != 0 else {
            throw OpenSSHCodecError.invalidFormat("zero RSA mpint")
        }
        let bitLen = (bytes.count - 1) * 8 + (8 - topByte.leadingZeroBitCount)
        guard bitLen >= minBits, bitLen <= maxBits else {
            throw OpenSSHCodecError.invalidFormat("RSA mpint bit length out of bounds: \(bitLen)")
        }
        return bytes
    }

    private static func encodeDERLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var lenBytes: [UInt8] = []
        var v = length
        while v > 0 {
            lenBytes.insert(UInt8(v & 0xff), at: 0)
            v >>= 8
        }
        var out = Data([UInt8(0x80 | lenBytes.count)])
        out.append(contentsOf: lenBytes)
        return out
    }

    private static func encodeDERInteger(_ positiveBytes: Data) -> Data {
        // R2-M08: Rebuild 0-based Data and always insert at startIndex
        var bytes = Data(positiveBytes)
        if let first = bytes.first, first >= 0x80 {
            bytes.insert(0x00, at: bytes.startIndex)
        }
        var out = Data([0x02])
        out.append(encodeDERLength(bytes.count))
        out.append(bytes)
        return out
    }

    private static func encodeRSAPublicKeyPKCS1DER(modulus: Data, exponent: Data) -> Data {
        let body = encodeDERInteger(modulus) + encodeDERInteger(exponent)
        var out = Data([0x30])
        out.append(encodeDERLength(body.count))
        out.append(body)
        return out
    }

    // MARK: ~/.ssh/config & ~/.ssh/known_hosts Lookup

    private struct SSHHostEntry {
        let alias: String
        var hostName: String
        var user: String?
        var port: Int
    }

    // These files supply display hints only. Skip oversized and non-regular inputs.
    static func readSSHMetadata(at path: String) -> String? {
        let fd = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0, st.st_size <= 4 * 1024 * 1024,
              let bytes = try? FileSecurity.readAllFD(fd, maxBytes: Int(st.st_size)) else {
            return nil
        }
        return String(data: bytes, encoding: .utf8)
    }

    private static func parseSSHConfig(at path: String) -> [SSHHostEntry] {
        guard let text = readSSHMetadata(at: path) else { return [] }
        var entries: [SSHHostEntry] = []
        var currentAliases: [String] = []
        var hostName: String?
        var user: String?
        var port: Int = 22

        func flush() {
            for alias in currentAliases where !alias.contains("*") && !alias.contains("?") {
                entries.append(SSHHostEntry(alias: alias, hostName: hostName ?? alias, user: user, port: port))
            }
            currentAliases = []
            hostName = nil
            user = nil
            port = 22
        }

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let parts = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" }).map(String.init)
            guard parts.count >= 2 else { continue }
            let key = parts[0].lowercased()
            switch key {
            case "host":
                flush()
                currentAliases = Array(parts.dropFirst())
            case "match":
                flush()
            case "hostname":
                hostName = parts[1]
            case "user":
                user = parts[1]
            case "port":
                if let p = Int(parts[1]) { port = p }
            default:
                break
            }
        }
        flush()
        return entries
    }

    private static func lookupKnownHostNames(forHostKeyBlob blob: Data, knownHostsPath: String) -> [String] {
        guard let text = readSSHMetadata(at: knownHostsPath) else { return [] }
        let targetB64 = blob.base64EncodedString()
        var names: [String] = []
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("@") { continue }
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard fields.count >= 3 else { continue }
            if fields[2] == targetB64 {
                for pattern in fields[0].split(separator: ",").map(String.init) {
                    if !pattern.hasPrefix("|1|") {
                        names.append(pattern)
                    }
                }
            }
        }
        return names
    }

    private static func matchAlias(knownHostEntries: [String], configHosts: [SSHHostEntry], username: String) -> SSHHostEntry? {
        for kh in knownHostEntries {
            let (host, port) = parseKnownHostToken(kh)
            let candidates = configHosts.filter { $0.hostName.lowercased() == host.lowercased() && $0.port == port }
            if let exactUser = candidates.first(where: { $0.user == username }) {
                return exactUser
            }
            if let first = candidates.first {
                return first
            }
        }
        return nil
    }

    private static func parseKnownHostToken(_ token: String) -> (host: String, port: Int) {
        if token.hasPrefix("["), let closeIdx = token.firstIndex(of: "]") {
            let host = String(token[token.index(after: token.startIndex)..<closeIdx])
            let rest = token[token.index(after: closeIdx)...]
            if rest.hasPrefix(":"), let p = Int(rest.dropFirst()) {
                return (host, p)
            }
            return (host, 22)
        }
        return (token, 22)
    }

    private static func extractSSHArgTarget(args: [String]) -> String? {
        let valueFlags: Set<String> = ["-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"]
        var i = 1
        while i < args.count {
            let a = args[i]
            if a == "--" {
                return (i + 1 < args.count) ? args[i + 1] : nil
            }
            if a.hasPrefix("-") {
                if valueFlags.contains(a) { i += 2 } else { i += 1 }
                continue
            }
            if let atIdx = a.lastIndex(of: "@") {
                return String(a[a.index(after: atIdx)...])
            }
            return a
        }
        return nil
    }
}
