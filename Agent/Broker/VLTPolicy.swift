import Carbon.HIToolbox
import CryptoKit
import Darwin
import Foundation
import os

// MARK: - macOS Hardware / WindowServer Secure Keyboard Entry Guard (`EnableSecureEventInput`)

/// RAII guard for macOS WindowServer Secure Event Input (`EnableSecureEventInput` / `DisableSecureEventInput`).
/// Blocks passive HID/CGEventTap/Accessibility keystroke snooping and synthetic keystroke injection while
/// secrets are typed in Terminal (`沙盒录制`, `glassvault record`, `glassvault set`) or the `.vlt` sheet,
/// and deterministically releases on scope exit or deinit so normal system hotkeys never remain stuck.
final class SecureKeyboardGuard: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock()
    private var active = false

    init(activateImmediately: Bool = true) {
        if activateImmediately {
            enable()
        }
    }

    func enable() {
        lock.lock()
        defer { lock.unlock() }
        guard !active else { return }
        if EnableSecureEventInput() == noErr {
            active = true
        }
    }

    func disable() {
        lock.lock()
        defer { lock.unlock() }
        guard active else { return }
        active = false
        _ = DisableSecureEventInput()
    }

    var isActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return active
    }

    deinit {
        disable()
    }
}

// MARK: - Self-Contained `.vlt` Header Policy (`-> vlt-policy 2`, Dual-Locked by Header HMAC-SHA384 + SE ML-DSA-87+P384 Seal)

enum VLTCredentialKind: String, Codable, Equatable, Sendable {
    case sandboxSnapshot = "snapshot"
    case envOverride = "env"

    var displayBadge: String {
        switch self {
        case .sandboxSnapshot: return "沙盒快照"
        case .envOverride:     return "凭证覆写"
        }
    }
}

enum VLTProxyInjectionMode: String, Codable, Equatable, Sendable {
    case auto
    case disabled

    var displayLabel: String {
        switch self {
        case .auto:     return "自动"
        case .disabled: return "关闭"
        }
    }
}

/// Cryptographic identity bound to a managed CLI executable inside `vlt-policy 2`.
/// - Apple platform / Developer ID binaries bind `Team ID + Signing Identifier` so official updates stay seamless.
/// - Ad-hoc Mach-O binaries bind `CDHash`.
/// - Unsigned scripts (e.g. Homebrew Python/Bash wrappers) bind SHA-256 of the script and its `#!` interpreter.
struct VLTExecutableIdentity: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Equatable, Sendable {
        case applePlatform
        case developerTeam
        case cdhash
        case fileSHA256
    }

    let kind: Kind
    let signingIdentifier: String?
    let teamID: String?
    let digestHex: String?
    let interpreterSHA256: String?

    init(
        kind: Kind,
        signingIdentifier: String? = nil,
        teamID: String? = nil,
        digestHex: String? = nil,
        interpreterSHA256: String? = nil
    ) {
        self.kind = kind
        self.signingIdentifier = signingIdentifier
        self.teamID = teamID
        self.digestHex = digestHex
        self.interpreterSHA256 = interpreterSHA256
    }

    var displaySummary: String {
        switch kind {
        case .applePlatform:
            if let id = signingIdentifier, !id.isEmpty { return "Apple 签名 · \(id)" }
            return "Apple 签名"
        case .developerTeam:
            if let t = teamID, let id = signingIdentifier, !t.isEmpty, !id.isEmpty {
                return "开发者签名 · \(t) · \(id)"
            }
            return "开发者签名"
        case .cdhash:
            let short = String((digestHex ?? "").prefix(12))
            return short.isEmpty ? "CDHash 绑定" : "CDHash 绑定 · \(short)"
        case .fileSHA256:
            let short = String((digestHex ?? "").prefix(12))
            return short.isEmpty ? "文件哈希绑定" : "文件哈希绑定 · \(short)"
        }
    }

    func matches(_ actual: VLTExecutableIdentity) -> Bool {
        guard kind == actual.kind else { return false }
        switch kind {
        case .applePlatform:
            guard let expectedID = signingIdentifier, !expectedID.isEmpty else { return false }
            return expectedID == actual.signingIdentifier
        case .developerTeam:
            guard let expectedTeam = teamID, !expectedTeam.isEmpty,
                  let expectedID = signingIdentifier, !expectedID.isEmpty else { return false }
            return expectedTeam == actual.teamID && expectedID == actual.signingIdentifier
        case .cdhash:
            guard let expectedHash = digestHex, !expectedHash.isEmpty else { return false }
            return expectedHash.lowercased() == actual.digestHex?.lowercased()
        case .fileSHA256:
            guard let expectedHash = digestHex, !expectedHash.isEmpty else { return false }
            return expectedHash.lowercased() == actual.digestHex?.lowercased()
                && interpreterSHA256?.lowercased() == actual.interpreterSHA256?.lowercased()
        }
    }

    private static let appleAnchorReq: SecRequirement? = {
        var req: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple" as CFString, SecCSFlags(), &req) == errSecSuccess else { return nil }
        return req
    }()

    private static let appleGenericReq: SecRequirement? = {
        var req: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple generic" as CFString, SecCSFlags(), &req) == errSecSuccess else { return nil }
        return req
    }()

    private static func sha256Hex(ofFD fd: Int32, maxBytes: Int = 256 * 1024 * 1024) throws -> (digestHex: String, prefix: Data) {
        guard lseek(fd, 0, SEEK_SET) == 0 else {
            throw BrokerError.disallowedExecutable("failed to seek executable fd")
        }
        var hasher = SHA256()
        var prefix = Data()
        var buf = [UInt8](repeating: 0, count: 65_536)
        var total = 0
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                throw BrokerError.disallowedExecutable("failed to read executable fd (errno \(errno))")
            }
            if n == 0 { break }
            total += n
            guard total <= maxBytes else {
                throw BrokerError.disallowedExecutable("executable exceeds 256 MiB verification cap")
            }
            if prefix.count < 256 {
                let take = min(256 - prefix.count, n)
                prefix.append(contentsOf: buf[0..<take])
            }
            buf.withUnsafeBytes { raw in
                hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: raw[0..<n]))
            }
        }
        let hex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        return (hex, prefix)
    }

    private static func extractShebangInterpreterPath(from prefix: Data) -> String? {
        guard prefix.count >= 3, prefix[0] == 0x23, prefix[1] == 0x21 else { return nil }
        let lineEnd = prefix.firstIndex(where: { $0 == 0x0A || $0 == 0x0D }) ?? prefix.endIndex
        let raw = String(decoding: prefix[2..<lineEnd], as: UTF8.self).trimmingCharacters(in: .whitespaces)
        guard let firstToken = raw.split(whereSeparator: { $0 == " " || $0 == "\t" }).first else { return nil }
        let interp = String(firstToken)
        return interp.hasPrefix("/") ? interp : nil
    }

    static func capture(
        resolvedPath: String,
        verifiedFD: Int32,
        isolatedPrefix: ManagedBrewStore.VerifiedIsolatedPrefix? = nil
    ) throws -> VLTExecutableIdentity {
        var stBefore = stat()
        guard fstat(verifiedFD, &stBefore) == 0, (stBefore.st_mode & S_IFMT) == S_IFREG else {
            throw BrokerError.disallowedExecutable("target is not a regular file: \(resolvedPath)")
        }

        // First try Mach-O code signing verification on `resolvedPath`, cross-checked against `stBefore`
        let url = URL(fileURLWithPath: resolvedPath)
        var staticCode: SecStaticCode?
        if SecStaticCodeCreateWithPath(url as CFURL, SecCSFlags(), &staticCode) == errSecSuccess,
           let staticCode,
           SecStaticCodeCheckValidity(staticCode, SecCSFlags(), nil) == errSecSuccess {
            var stAfter = stat()
            if lstat(resolvedPath, &stAfter) == 0,
               stAfter.st_dev == stBefore.st_dev,
               stAfter.st_ino == stBefore.st_ino {
                var infoCF: CFDictionary?
                if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
                   let info = infoCF as? [CFString: Any] {
                    let identifier = info[kSecCodeInfoIdentifier] as? String
                    let teamID = info[kSecCodeInfoTeamIdentifier] as? String
                    let cdhashData = info[kSecCodeInfoUnique] as? Data
                    let cdhashHex = cdhashData?.map { String(format: "%02x", $0) }.joined()
                    if let appleReq = appleAnchorReq,
                       SecStaticCodeCheckValidity(staticCode, SecCSFlags(), appleReq) == errSecSuccess,
                       let identifier, !identifier.isEmpty {
                        return VLTExecutableIdentity(
                            kind: .applePlatform,
                            signingIdentifier: identifier,
                            teamID: teamID,
                            digestHex: cdhashHex
                        )
                    }
                    if let genericReq = appleGenericReq,
                       SecStaticCodeCheckValidity(staticCode, SecCSFlags(), genericReq) == errSecSuccess,
                       let teamID, !teamID.isEmpty,
                       let identifier, !identifier.isEmpty {
                        return VLTExecutableIdentity(
                            kind: .developerTeam,
                            signingIdentifier: identifier,
                            teamID: teamID,
                            digestHex: cdhashHex
                        )
                    }
                    if let cdhashHex, !cdhashHex.isEmpty {
                        return VLTExecutableIdentity(
                            kind: .cdhash,
                            signingIdentifier: identifier,
                            teamID: teamID,
                            digestHex: cdhashHex
                        )
                    }
                }
            }
        }

        // Unsigned script or non-signed binary: bind SHA-256 directly from the verified open FD (zero TOCTOU)
        let (fileHex, prefix) = try sha256Hex(ofFD: verifiedFD)
        var interpHex: String? = nil
        if let interpRaw = extractShebangInterpreterPath(from: prefix) {
            guard let interpCanonPtr = realpath(interpRaw, nil) else {
                if isolatedPrefix != nil {
                    throw BrokerError.disallowedExecutable("无法解析托管脚本解释器路径：\(interpRaw)")
                }
                return VLTExecutableIdentity(
                    kind: .fileSHA256,
                    signingIdentifier: nil,
                    teamID: nil,
                    digestHex: fileHex,
                    interpreterSHA256: nil
                )
            }
            let interpCanon = String(cString: interpCanonPtr)
            free(interpCanonPtr)
            let interpFD = open(interpCanon, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            if interpFD >= 0 {
                defer { close(interpFD) }
                if let isolatedPrefix {
                    try ManagedBrewStore.verifyShebangInterpreterIsolation(
                        interpreterResolvedPath: interpCanon,
                        interpreterFD: interpFD,
                        isolatedPrefix: isolatedPrefix
                    )
                }
                var ist = stat()
                if fstat(interpFD, &ist) == 0, (ist.st_mode & S_IFMT) == S_IFREG {
                    interpHex = try? sha256Hex(ofFD: interpFD).digestHex
                }
            } else if isolatedPrefix != nil {
                throw BrokerError.disallowedExecutable("无法安全打开托管脚本解释器：\(interpCanon) (errno \(errno))")
            }
        }
        return VLTExecutableIdentity(
            kind: .fileSHA256,
            signingIdentifier: nil,
            teamID: nil,
            digestHex: fileHex,
            interpreterSHA256: interpHex
        )
    }
}

enum VLTExecutableDriftStatus: Equatable, Sendable {
    case matched
    case changed(expected: VLTExecutableIdentity, actual: VLTExecutableIdentity)
    case invalidExecutable(reason: String)

    var needsRebind: Bool {
        if case .changed = self {
            return true
        }
        return false
    }
}

enum VLTExecutableTrustPosture: Equatable, Sendable {
    case managedBrewReadOnly(prefix: String, ownerUID: uid_t, ownerName: String)
    case rootReadOnly
    case currentUserWritable

    var isolatedReadOnlyPrefix: String? {
        if case .managedBrewReadOnly(let prefix, _, _) = self {
            return prefix
        }
        return nil
    }
}

enum VLTRebindItemStatus: String, Codable, Sendable {
    case rebound
    case needsRebind
    case unchanged
    case skipped
    case failed
}

struct VLTRebindItemResult: Codable, Sendable, Equatable {
    let fileName: String
    let displayName: String
    let cli: String
    let executablePath: String
    let status: VLTRebindItemStatus
    let previousIdentity: String?
    let newIdentity: String?
    let message: String?
}

struct VLTRebindResponse: Codable, Sendable {
    let items: [VLTRebindItemResult]
    let scannedCount: Int
    let changedCount: Int
    let reboundCount: Int
    let failedCount: Int
    let skippedCount: Int
}

struct VerifiedExecutableSnapshot: Sendable {
    let resolvedPath: String
    let device: dev_t
    let inode: ino_t
    let size: off_t
    let mtimeSec: Int
    let mtimeNsec: Int
    let identity: VLTExecutableIdentity
    let trustPosture: VLTExecutableTrustPosture

    var isolatedReadOnlyPrefix: String? {
        trustPosture.isolatedReadOnlyPrefix
    }

    func matchesLiveDisk() -> Bool {
        var st = stat()
        guard lstat(resolvedPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return false }
        return st.st_dev == device
            && st.st_ino == inode
            && st.st_size == size
            && st.st_mtimespec.tv_sec == mtimeSec
            && st.st_mtimespec.tv_nsec == mtimeNsec
    }
}

/// Minimal policy embedded directly inside each `.vlt` header (`-> vlt-policy 2`).
/// Readable without Touch ID for UI preview & `argv[0]` symlink dispatch, and cryptographically locked by BOTH:
///   1. Outer Secure Enclave `ML-DSA-87 + P-384` hardware seal (`GVLTSIG1`, verified before Touch ID), and
///   2. Inner 256-bit `fileKey` `HMAC-SHA384` Header MAC (verified upon Secure Enclave KEM unwrap).
struct VLTPolicy: Codable, Equatable, Sendable {
    static let stanzaType = "vlt-policy"
    static let stanzaVersion = "2"

    /// Generic shells, interpreters, raw HTTP/TCP tools, Keychain utilities, and secret dumpers can NEVER be bound in `.vlt`.
    static let forbiddenConsumerBinaries: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh",
        "env", "printenv", "cat", "head", "tail", "less", "more", "tee", "echo", "printf", "xxd", "hexdump", "base64",
        "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "sftp", "scp", "rsync", "ssh",
        "python", "python3", "node", "ruby", "perl", "php", "lua", "osascript", "expect",
        "security", "sandbox-exec", "glassvault", "GlassVault",
    ]

    let cli: String
    let executablePath: String
    let profile: String?
    let accountLabel: String?
    let allowedHosts: [String]
    let credentialKind: VLTCredentialKind?
    let protection: KeyProtectionLevel?
    let executableIdentity: VLTExecutableIdentity?
    let proxyInjectionMode: VLTProxyInjectionMode?
    let proxyProtocolHint: ProxyProtocolKind?
    let detectedProxyProtocol: ProxyProtocolKind?

    private enum CodingKeys: String, CodingKey {
        case cli
        case executablePath
        case profile
        case accountLabel
        case allowedHosts
        case credentialKind
        case protection
        case executableIdentity
        case proxyInjectionMode
        case proxyProtocolHint
        case detectedProxyProtocol
    }

    init(
        cli: String,
        executablePath: String,
        profile: String? = nil,
        accountLabel: String? = nil,
        allowedHosts: [String],
        credentialKind: VLTCredentialKind? = nil,
        protection: KeyProtectionLevel? = nil,
        executableIdentity: VLTExecutableIdentity? = nil,
        proxyInjectionMode: VLTProxyInjectionMode? = nil,
        proxyProtocolHint: ProxyProtocolKind? = nil,
        detectedProxyProtocol: ProxyProtocolKind? = nil
    ) {
        self.cli = cli
        self.executablePath = executablePath
        self.profile = (profile?.isEmpty == true) ? nil : profile
        self.accountLabel = (accountLabel?.isEmpty == true) ? nil : accountLabel
        self.allowedHosts = allowedHosts
        self.credentialKind = credentialKind
        self.protection = protection
        self.executableIdentity = executableIdentity
        self.proxyInjectionMode = proxyInjectionMode
        self.proxyProtocolHint = proxyProtocolHint
        self.detectedProxyProtocol = detectedProxyProtocol
    }

    var effectiveProtection: KeyProtectionLevel {
        protection ?? .userPresence
    }

    var effectiveProxyInjectionMode: VLTProxyInjectionMode {
        proxyInjectionMode ?? .auto
    }

    struct ProxyEnginePresentation: Equatable, Sendable {
        let title: String
        let headerBadge: String?
        let isZeroPlaintext: Bool
        let isPendingDetection: Bool
    }

    var proxyEnginePresentation: ProxyEnginePresentation {
        if effectiveProxyInjectionMode == .disabled || proxyProtocolHint == .disabled {
            return ProxyEnginePresentation(
                title: "已关闭 · 按需内存盘兜底",
                headerBadge: nil,
                isZeroPlaintext: false,
                isPendingDetection: false
            )
        }
        if let hint = proxyProtocolHint, hint != .auto {
            return ProxyEnginePresentation(
                title: "\(hint.displayName) · 手动指定",
                headerBadge: hint.shortAuditLabel,
                isZeroPlaintext: true,
                isPendingDetection: false
            )
        }
        if let detected = detectedProxyProtocol, detected != .auto {
            if detected == .disabled {
                return ProxyEnginePresentation(
                    title: "未命中代理协议 · 按需内存盘兜底",
                    headerBadge: nil,
                    isZeroPlaintext: false,
                    isPendingDetection: false
                )
            }
            return ProxyEnginePresentation(
                title: "\(detected.displayName) · 自动识别",
                headerBadge: detected.shortAuditLabel,
                isZeroPlaintext: true,
                isPendingDetection: false
            )
        }
        return ProxyEnginePresentation(
            title: "待首次解锁识别 · 自动匹配",
            headerBadge: nil,
            isZeroPlaintext: false,
            isPendingDetection: true
        )
    }

    func withCredentialKind(_ kind: VLTCredentialKind) -> VLTPolicy {
        VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: profile,
            accountLabel: accountLabel,
            allowedHosts: allowedHosts,
            credentialKind: kind,
            protection: protection,
            executableIdentity: executableIdentity,
            proxyInjectionMode: proxyInjectionMode,
            proxyProtocolHint: proxyProtocolHint,
            detectedProxyProtocol: detectedProxyProtocol
        )
    }

    func withProtection(_ newProtection: KeyProtectionLevel) -> VLTPolicy {
        VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: profile,
            accountLabel: accountLabel,
            allowedHosts: allowedHosts,
            credentialKind: credentialKind,
            protection: newProtection,
            executableIdentity: executableIdentity,
            proxyInjectionMode: proxyInjectionMode,
            proxyProtocolHint: proxyProtocolHint,
            detectedProxyProtocol: detectedProxyProtocol
        )
    }

    func withExecutableIdentity(_ identity: VLTExecutableIdentity?) -> VLTPolicy {
        VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: profile,
            accountLabel: accountLabel,
            allowedHosts: allowedHosts,
            credentialKind: credentialKind,
            protection: protection,
            executableIdentity: identity,
            proxyInjectionMode: proxyInjectionMode,
            proxyProtocolHint: proxyProtocolHint,
            detectedProxyProtocol: detectedProxyProtocol
        )
    }

    func withProxyInjectionMode(_ mode: VLTProxyInjectionMode?) -> VLTPolicy {
        VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: profile,
            accountLabel: accountLabel,
            allowedHosts: allowedHosts,
            credentialKind: credentialKind,
            protection: protection,
            executableIdentity: executableIdentity,
            proxyInjectionMode: mode,
            proxyProtocolHint: proxyProtocolHint,
            detectedProxyProtocol: detectedProxyProtocol
        )
    }

    func withProxyProtocolHint(_ hint: ProxyProtocolKind?) -> VLTPolicy {
        VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: profile,
            accountLabel: accountLabel,
            allowedHosts: allowedHosts,
            credentialKind: credentialKind,
            protection: protection,
            executableIdentity: executableIdentity,
            proxyInjectionMode: proxyInjectionMode,
            proxyProtocolHint: hint,
            detectedProxyProtocol: detectedProxyProtocol
        )
    }

    func withDetectedProxyProtocol(_ detected: ProxyProtocolKind?) -> VLTPolicy {
        VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: profile,
            accountLabel: accountLabel,
            allowedHosts: allowedHosts,
            credentialKind: credentialKind,
            protection: protection,
            executableIdentity: executableIdentity,
            proxyInjectionMode: proxyInjectionMode,
            proxyProtocolHint: proxyProtocolHint,
            detectedProxyProtocol: detected
        )
    }

    var pinnedDomainsDisplay: String {
        allowedHosts.joined(separator: ", ")
    }

    var accountDisplayLabel: String {
        if let p = profile, !p.isEmpty {
            return "\(cli) · \(p)"
        }
        return cli
    }

    var subtitleLabel: String {
        if let lbl = accountLabel, !lbl.isEmpty {
            return lbl
        }
        return accountDisplayLabel
    }

    /// Extracts an account classification hint from CLI arguments (`--gv-account`, `--profile`, `-p`).
    /// Account tags exist strictly inside GlassVault for multi-account routing; zero vendor host files are consulted.
    static func extractAccountHint(fromArgs args: [String]) -> String? {
        var i = 0
        while i < args.count {
            let a = args[i]
            if (a == "--gv-account" || a == "--profile" || a == "-p"), i + 1 < args.count, !args[i + 1].isEmpty {
                return args[i + 1]
            }
            if a.hasPrefix("--gv-account=") {
                let v = String(a.dropFirst("--gv-account=".count))
                if !v.isEmpty { return v }
            }
            if a.hasPrefix("--profile=") {
                let v = String(a.dropFirst("--profile=".count))
                if !v.isEmpty { return v }
            }
            i += 1
        }
        return nil
    }

    /// Strips arguments that match GlassVault's account classification tag (`--gv-account`, `--profile`, `-p`)
    /// so every `.vlt` snapshot always records and executes as the default account inside its isolated `$HOME`.
    static func stripMatchingAccountProfileArgs(_ args: [String], accountTag: String) -> [String] {
        guard !accountTag.isEmpty else { return args }
        var out: [String] = []
        var i = 0
        while i < args.count {
            let a = args[i]
            if (a == "--gv-account" || a == "--profile" || a == "-p"),
               i + 1 < args.count,
               args[i + 1] == accountTag {
                i += 2
                continue
            }
            if a == "--gv-account=\(accountTag)" || a == "--profile=\(accountTag)" {
                i += 1
                continue
            }
            out.append(a)
            i += 1
        }
        return out
    }

    func encodeCanonicalStanza() throws -> VLTStanza {
        try validateStructuralRules()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let jsonBytes = try encoder.encode(self)
        guard jsonBytes.count <= 8192 else {
            throw BrokerError.invalidPolicy("vlt-policy exceeds 8 KiB limit")
        }
        return VLTStanza(type: Self.stanzaType, args: [Self.stanzaVersion], body: jsonBytes)
    }

    static func decodeFromStanza(_ stanza: VLTStanza) throws -> VLTPolicy {
        guard stanza.type == stanzaType,
              stanza.args == [stanzaVersion],
              !stanza.body.isEmpty,
              stanza.body.count <= 8192 else {
            throw BrokerError.invalidPolicy("malformed vlt-policy stanza framing")
        }
        guard let policy = try? JSONDecoder().decode(VLTPolicy.self, from: stanza.body) else {
            throw BrokerError.invalidPolicy("invalid vlt-policy JSON body")
        }
        try policy.validateStructuralRules()
        return policy
    }

    /// Pure structural validation (safe during header parsing without touching the filesystem).
    func validateStructuralRules() throws {
        guard !cli.isEmpty, cli.count <= 48,
              cli.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else {
            throw BrokerError.invalidPolicy("cli name must be 1..48 ASCII [A-Za-z0-9_-]")
        }
        guard !Self.forbiddenConsumerBinaries.contains(cli.lowercased()) else {
            throw BrokerError.disallowedExecutable("'\(cli)' cannot be bound as a credential consumer")
        }
        guard executablePath.hasPrefix("/"), !executablePath.contains(".."),
              SocketIO.isValidLineContent(executablePath) else {
            throw BrokerError.disallowedExecutable("executablePath must be an absolute path without '..'")
        }
        let baseExe = ((executablePath as NSString).lastPathComponent).lowercased()
        if Self.forbiddenConsumerBinaries.contains(baseExe)
            || baseExe.hasPrefix("python3.")
            || baseExe.hasPrefix("python2.") {
            throw BrokerError.disallowedExecutable("generic shell, interpreter, or transfer binary '\(baseExe)' is forbidden")
        }
        if let p = profile {
            guard !p.isEmpty, p.count <= 64,
                  p.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else {
                throw BrokerError.invalidPolicy("invalid profile identifier '\(p)'")
            }
        }
        if let lbl = accountLabel {
            guard lbl.count <= 96, lbl.isEmpty || SocketIO.isValidLineContent(lbl) else {
                throw BrokerError.invalidPolicy("invalid accountLabel in vlt-policy")
            }
        }
        guard !allowedHosts.isEmpty else {
            throw BrokerError.invalidPolicy("allowedHosts cannot be empty")
        }
        for hostPat in allowedHosts {
            guard HostPatternMatcher.isValidHostPattern(hostPat) else {
                throw BrokerError.invalidPolicy("invalid allowed domain '\(hostPat)'")
            }
        }
    }

    /// Filesystem and cryptographic code-identity verification of the bound binary via an open FD (`O_NOFOLLOW`).
    @discardableResult
    func validateExecutableSnapshotOnDisk(
        enforceBoundIdentity: Bool = true,
        requireManagedStore: Bool = false,
        allowedManagedPrefix: String = ManagedBrewStore.defaultPrefix
    ) throws -> VerifiedExecutableSnapshot {
        try validateStructuralRules()
        guard let resolvedPtr = realpath(executablePath, nil) else {
            throw BrokerError.disallowedExecutable("executable not found at \(executablePath)")
        }
        defer { free(resolvedPtr) }
        let resolved = String(cString: resolvedPtr)

        let disallowedPrefixes = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/"]
        for pref in disallowedPrefixes where resolved.hasPrefix(pref) {
            throw BrokerError.disallowedExecutable("refusing executable inside temporary directory: \(resolved)")
        }
        let resolvedBase = ((resolved as NSString).lastPathComponent).lowercased()
        if Self.forbiddenConsumerBinaries.contains(resolvedBase)
            || resolvedBase.hasPrefix("python3.")
            || resolvedBase.hasPrefix("python2.") {
            throw BrokerError.disallowedExecutable("resolved binary '\(resolvedBase)' is a forbidden shell/interpreter/network tool")
        }

        let fd = open(resolved, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            throw BrokerError.disallowedExecutable("cannot safely open executable \(resolved) (errno \(errno))")
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw BrokerError.disallowedExecutable("target is not a regular file: \(resolved)")
        }

        let trustPosture: VLTExecutableTrustPosture
        let verifiedIsolatedPrefix: ManagedBrewStore.VerifiedIsolatedPrefix?

        if st.st_uid == 0 {
            guard (st.st_mode & 0o022) == 0 else {
                throw BrokerError.disallowedExecutable("executable is group- or world-writable: \(resolved)")
            }
            guard (st.st_mode & 0o111) != 0 else {
                throw BrokerError.disallowedExecutable("file is not executable: \(resolved)")
            }
            if requireManagedStore {
                throw BrokerError.disallowedExecutable("请从 Glass Vault 托管隔离仓库（\(allowedManagedPrefix)）选择 CLI 程序")
            }
            trustPosture = .rootReadOnly
            verifiedIsolatedPrefix = nil
        } else if st.st_uid == getuid() {
            guard (st.st_mode & 0o022) == 0 else {
                throw BrokerError.disallowedExecutable("executable is group- or world-writable: \(resolved)")
            }
            guard (st.st_mode & 0o111) != 0 else {
                throw BrokerError.disallowedExecutable("file is not executable: \(resolved)")
            }
            if requireManagedStore {
                throw BrokerError.disallowedExecutable("禁止绑定当前用户可写的外部路径，请从托管隔离仓库（\(allowedManagedPrefix)）选择 CLI 程序")
            }
            trustPosture = .currentUserWritable
            verifiedIsolatedPrefix = nil
        } else {
            switch ManagedBrewStore.verifyIsolatedReadOnlyExecutable(
                executablePath: executablePath,
                resolvedPath: resolved,
                verifiedFD: fd,
                allowedPrefix: allowedManagedPrefix
            ) {
            case .success(let verified):
                trustPosture = .managedBrewReadOnly(
                    prefix: verified.prefix,
                    ownerUID: verified.ownerUID,
                    ownerName: verified.ownerName
                )
                verifiedIsolatedPrefix = verified
            case .failure(let err):
                throw err
            }
        }

        let actualIdentity = try VLTExecutableIdentity.capture(
            resolvedPath: resolved,
            verifiedFD: fd,
            isolatedPrefix: verifiedIsolatedPrefix
        )
        if enforceBoundIdentity, let expectedIdentity = executableIdentity, !expectedIdentity.matches(actualIdentity) {
            throw BrokerError.executableIdentityMismatch(
                cli: cli,
                resolvedPath: resolved,
                expected: expectedIdentity,
                actual: actualIdentity
            )
        }
        return VerifiedExecutableSnapshot(
            resolvedPath: resolved,
            device: st.st_dev,
            inode: st.st_ino,
            size: st.st_size,
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec,
            identity: actualIdentity,
            trustPosture: trustPosture
        )
    }

    /// Filesystem verification of the bound binary right before creation, login recording, or execution.
    @discardableResult
    func validateExecutableOnDisk() throws -> String {
        try validateExecutableSnapshotOnDisk(enforceBoundIdentity: true).resolvedPath
    }

    func inspectExecutableDrift(cache: inout [String: Result<VerifiedExecutableSnapshot, Error>]) -> VLTExecutableDriftStatus {
        let result: Result<VerifiedExecutableSnapshot, Error>
        if let cached = cache[executablePath] {
            result = cached
        } else {
            let computed = Result {
                try self.validateExecutableSnapshotOnDisk(enforceBoundIdentity: false)
            }
            cache[executablePath] = computed
            result = computed
        }
        switch result {
        case .failure(let err):
            return .invalidExecutable(reason: err.localizedDescription)
        case .success(let snap):
            if let expected = executableIdentity {
                return expected.matches(snap.identity)
                    ? .matched
                    : .changed(expected: expected, actual: snap.identity)
            }
            return .invalidExecutable(reason: "缺少程序身份校验信息")
        }
    }

    func inspectExecutableDrift() -> VLTExecutableDriftStatus {
        var cache: [String: Result<VerifiedExecutableSnapshot, Error>] = [:]
        return inspectExecutableDrift(cache: &cache)
    }

    /// Validates `(cli, executablePath)` on disk before domains have been auto-discovered during sandbox login recording.
    @discardableResult
    static func validateExecutableBindingOnDisk(cli: String, executablePath: String) throws -> String {
        let probe = VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: nil,
            accountLabel: nil,
            allowedHosts: ["probe.example.com"]
        )
        return try probe.validateExecutableOnDisk()
    }

    /// Strictly validates that `(cli, executablePath)` resides inside GlassVault's kernel-read-only Managed Brew Store.
    @discardableResult
    static func validateManagedExecutableBindingOnDisk(
        cli: String,
        executablePath: String,
        allowedPrefix: String = ManagedBrewStore.defaultPrefix
    ) throws -> VerifiedExecutableSnapshot {
        let probe = VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            profile: nil,
            accountLabel: nil,
            allowedHosts: ["probe.example.com"]
        )
        return try probe.validateExecutableSnapshotOnDisk(
            enforceBoundIdentity: false,
            requireManagedStore: true,
            allowedManagedPrefix: allowedPrefix
        )
    }

    /// Strictly resolves a CLI executable from GlassVault's Managed Isolated Brew Store (`/opt/vbrew/bin/<cli>`).
    /// External Homebrew, `/usr/local`, `$PATH`, and user-writable toolchain paths are never searched.
    static func resolveManagedExecutablePath(
        forCLI rawCLI: String,
        prefix: String = ManagedBrewStore.defaultPrefix
    ) -> String? {
        ManagedBrewStore.managedExecutablePath(forCLI: rawCLI, prefix: prefix)
    }
}

// MARK: - Encrypted `.vlt` Snapshot Payload (`VLTSnapshotPayload`: Env Vars + Differential Sandbox Files)

struct VLTSnapshotEnvVar: Codable, Equatable, Sendable {
    let name: String
    let value: String
}

struct VLTSnapshotFile: Codable, Equatable, Sendable {
    let relativePath: String
    var data: Data
    let mode: UInt16

    init(relativePath: String, data: Data, mode: UInt16 = 0o600) {
        self.relativePath = relativePath
        self.data = data
        self.mode = mode
    }
}

struct VLTSnapshotPayload: Codable, Equatable, Sendable {
    static let currentVersion = 1
    static let maxUncompressedBytes = 60 * 1024
    static let maxFileCount = 64

    static let reservedEnvNames: Set<String> = [
        "HOME", "PATH", "USER", "LOGNAME", "SHELL", "TMPDIR", "PWD", "OLDPWD",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
        "AWS_CA_BUNDLE", "ALIBABA_CLOUD_CA_BUNDLE", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", "GIT_SSL_CAINFO",
        "GH_CONFIG_DIR", "SSLKEYLOGFILE", "BASH_ENV", "ENV", "NODE_OPTIONS", "NODE_PATH",
        "PYTHONPATH", "PYTHONHOME", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS", "GIT_CONFIG",
        "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
    ]

    var version: Int
    var envVars: [VLTSnapshotEnvVar]
    var files: [VLTSnapshotFile]
    var proxyRecipe: ProxyProtocolRecipe?
    var proxyPolicy: VLTAuthoritativeProxyPolicy?

    init(
        version: Int = Self.currentVersion,
        envVars: [VLTSnapshotEnvVar] = [],
        files: [VLTSnapshotFile] = [],
        proxyRecipe: ProxyProtocolRecipe? = nil,
        proxyPolicy: VLTAuthoritativeProxyPolicy? = nil
    ) {
        self.version = version
        self.envVars = envVars
        self.files = files
        self.proxyRecipe = proxyRecipe
        self.proxyPolicy = proxyPolicy
    }

    mutating func clearContents() {
        for index in files.indices { zeroData(&files[index].data) }
        files.removeAll()
        envVars.removeAll()
        proxyRecipe = nil
        proxyPolicy = nil
    }

    var totalContentBytes: Int {
        let envBytes = envVars.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count }
        let fileBytes = files.reduce(0) { $0 + $1.relativePath.utf8.count + $1.data.count }
        return envBytes + fileBytes
    }

    static func isValidEnvName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        guard let first = name.first, first.isASCII && (first.isLetter || first == "_") else { return false }
        guard name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }) else { return false }
        let upper = name.uppercased()
        if upper.hasPrefix("DYLD_") || upper.hasPrefix("LD_") { return false }
        if reservedEnvNames.contains(name) || reservedEnvNames.contains(upper) { return false }
        return true
    }

    static func normalizeAndValidateRelativePath(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 240,
              !trimmed.hasPrefix("/"), !trimmed.hasSuffix("/"),
              !trimmed.contains("\\"), !trimmed.contains("\0") else {
            return nil
        }
        guard trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }) else {
            return nil
        }
        let parts = trimmed.utf8.split(separator: 47, omittingEmptySubsequences: false)
        guard parts.count <= 16, parts.allSatisfy({ part in
            !part.isEmpty && part.count <= 255 && !part.elementsEqual(".".utf8) && !part.elementsEqual("..".utf8)
        }) else { return nil }
        return trimmed
    }

    func validate() throws {
        guard version == Self.currentVersion else {
            throw BrokerError.malformedCredential("unsupported snapshot payload version \(version)")
        }
        guard !envVars.isEmpty || !files.isEmpty else {
            throw BrokerError.malformedCredential("snapshot payload cannot be empty (provide at least one variable or recorded file)")
        }
        guard files.count <= Self.maxFileCount else {
            throw BrokerError.malformedCredential("snapshot exceeds \(Self.maxFileCount) files limit")
        }
        guard totalContentBytes <= Self.maxUncompressedBytes else {
            throw BrokerError.malformedCredential("snapshot exceeds 60 KiB size limit")
        }

        var seenEnv = Set<String>()
        for ev in envVars {
            guard Self.isValidEnvName(ev.name) else {
                throw BrokerError.malformedCredential("invalid or reserved environment variable name '\(ev.name)'")
            }
            guard !ev.value.isEmpty, !ev.value.contains("\0") else {
                throw BrokerError.malformedCredential("environment variable '\(ev.name)' cannot have an empty value or NUL byte")
            }
            guard seenEnv.insert(ev.name).inserted else {
                throw BrokerError.malformedCredential("duplicate environment variable '\(ev.name)'")
            }
        }

        var seenPaths = Set<String>()
        for f in files {
            guard let norm = Self.normalizeAndValidateRelativePath(f.relativePath), norm == f.relativePath else {
                throw BrokerError.malformedCredential("invalid snapshot relative file path '\(f.relativePath)'")
            }
            guard seenPaths.insert(norm).inserted else {
                throw BrokerError.malformedCredential("duplicate snapshot file path '\(norm)'")
            }
        }
    }

    func encodeCanonical() throws -> Data {
        try validate()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let out = try encoder.encode(self)
        guard out.count <= Int(VaultLimits.maxEncryptedCredentialBytes) else {
            throw BrokerError.malformedCredential("encoded snapshot exceeds size ceiling")
        }
        return out
    }

    static func decode(from plaintext: Data) throws -> VLTSnapshotPayload {
        guard !plaintext.isEmpty else {
            throw BrokerError.malformedCredential("此 .vlt 凭据内容为空，请打开编辑界面重新录入密钥或执行沙盒登录录制")
        }
        if let payload = try? JSONDecoder().decode(VLTSnapshotPayload.self, from: plaintext) {
            try payload.validate()
            return payload
        }
        throw BrokerError.malformedCredential("此 .vlt 载荷不是有效的加密快照格式，请在编辑界面重新封存密钥")
    }

    // MARK: Sensitive Secret Extraction for Live `stdout`/`stderr` Redaction (Aligned with `yetone/magpie`)

    /// Extracts sensitive credential strings from both `envVars` and `files` using `MagpieRedactor`
    /// (`yetone/magpie` `internal/redact` rules) so `StreamingSecretRedactor` masks them across raw,
    /// Base64, URL-safe Base64, JSON-escaped, and percent-encoded streams without false positives on IDs/JSON.
    func extractSensitiveValues() -> [Data] {
        MagpieRedactor.extractKnownSecrets(
            envVars: envVars.map { ($0.name, $0.value) },
            files: files.map { ($0.relativePath, $0.data) },
            maxBytes: Self.maxUncompressedBytes
        )
    }
}

// MARK: - Daemon-to-Client Sandbox Control Channel Opcodes (Zero Secrets Cross Process Boundary)

enum SandboxControlOpcode {
    static let windowResize: UInt8 = 0x01 // + 4 bytes big-endian (rows: UInt16, cols: UInt16)
    static let sigInt: UInt8 = 0x02
    static let sigTerm: UInt8 = 0x0F
    static let revokeKill: UInt8 = 0xFF
}

enum BrokerError: LocalizedError {
    case invalidPolicy(String)
    case noMatchingVLTAccount(String)
    case ambiguousVLTAccount(String, [String])
    case disallowedExecutable(String)
    case executableIdentityMismatch(cli: String, resolvedPath: String, expected: VLTExecutableIdentity, actual: VLTExecutableIdentity)
    case malformedCredential(String)
    case listenerBindFailed(String)
    case sandboxWorkspaceFailed(String)
    case upstreamConnectionFailed(String)
    case unpinnedDomainBlocked(String)

    var errorDescription: String? {
        switch self {
        case .invalidPolicy(let m):             return "Invalid .vlt policy: \(m)"
        case .noMatchingVLTAccount(let m):      return "No verified .vlt account matched \(m)"
        case .ambiguousVLTAccount(let q, let f): return "Multiple .vlt accounts matched \(q): \(f.joined(separator: ", ")); specify --account <tag> or --vlt <file.vlt>"
        case .disallowedExecutable(let m):      return "Disallowed CLI executable: \(m)"
        case .executableIdentityMismatch(let cli, _, let exp, let act):
            return "Bound executable '\(cli)' identity changed (expected \(exp.displaySummary), got \(act.displaySummary))"
        case .malformedCredential(let m):       return m
        case .listenerBindFailed(let m):        return "Failed to bind local SNI gateway: \(m)"
        case .sandboxWorkspaceFailed(let m):    return "Failed to prepare ephemeral sandbox workspace: \(m)"
        case .upstreamConnectionFailed(let m):  return "Failed to connect upstream via SNI gateway: \(m)"
        case .unpinnedDomainBlocked(let h):     return "Blocked connection to unallowed domain '\(h)'"
        }
    }
}

