import CryptoKit
import Darwin
import Foundation
import Security
import os

// MARK: - Process & Caller Identity Inspector (H-01, R2-H01, R2-M09)

struct SelfCodeIdentity: Sendable, Equatable {
    let identifier: String
    let teamID: String?
    let cdhash: Data
    let cdhashHex: String
}

/// Two-tier caller classification derived from verified XNU BSD process ancestry (`PROC_PIDTBSDINFO`):
/// strictly distinguishes `常规终端` (`.terminal`) vs `Agent` (`.agent`), isolating their `LAContext` leases.
enum CallerTrustPosture: Equatable, Sendable {
    case terminal
    case agent

    var isAIAgent: Bool {
        self == .agent
    }

    var allowsGlobalBypass: Bool {
        true
    }

    var principalScopePrefix: String {
        switch self {
        case .terminal: return "terminal"
        case .agent:    return "agent"
        }
    }

    var hudCallerLabel: String {
        switch self {
        case .terminal: return "常规终端"
        case .agent:    return "Agent"
        }
    }
}

enum HarnessTrustTier: String, Codable, Equatable, Sendable {
    case applePlatform
    case developerTeam
    case pinnedCDHash
    case unverified

    var shortBadge: String {
        switch self {
        case .applePlatform: return "Apple 签名"
        case .developerTeam: return "开发者签名"
        case .pinnedCDHash:  return "CDHash 绑定"
        case .unverified:    return "未验签"
        }
    }
}

struct VerifiedHarnessIdentity: Equatable, Hashable, Sendable {
    /// Canonical cryptographic identity:
    /// - `apple:<identifier>`
    /// - `team:<teamID>:<identifier>`
    /// - `cdhash:<cdhashHex>`
    /// - `nil` when `.unverified`
    let canonicalID: String?
    let displayName: String
    let trustTier: HarnessTrustTier
    let identifier: String?
    let teamID: String?
    let cdhashPrefix: String?
    let trustPosture: CallerTrustPosture

    var isCryptographicallyVerified: Bool {
        canonicalID != nil && trustTier != .unverified
    }

    /// Only Apple platform binaries and Apple-chained Developer Team IDs are eligible for automatic
    /// passive whitelisting after a normal user approval; local ad-hoc CDHash pins must not auto-whitelist.
    var isEligibleForAutoWhitelist: Bool {
        guard isCryptographicallyVerified else { return false }
        switch trustTier {
        case .applePlatform, .developerTeam: return true
        case .pinnedCDHash, .unverified: return false
        }
    }

    var secCodeDisplayBadge: String {
        switch trustTier {
        case .applePlatform:
            if let id = identifier, !id.isEmpty { return "Apple 签名 · \(id)" }
            return "Apple 签名"
        case .developerTeam:
            if let t = teamID, let id = identifier, !t.isEmpty, !id.isEmpty {
                return "Team \(t) · \(id)"
            }
            return "开发者签名"
        case .pinnedCDHash:
            if let p = cdhashPrefix, !p.isEmpty { return "CDHash · \(p)" }
            return "CDHash 绑定"
        case .unverified:
            return "未验签调用方 · 强制单次"
        }
    }

    static func unverified(displayName: String, trustPosture: CallerTrustPosture = .agent) -> VerifiedHarnessIdentity {
        VerifiedHarnessIdentity(
            canonicalID: nil,
            displayName: displayName,
            trustTier: .unverified,
            identifier: nil,
            teamID: nil,
            cdhashPrefix: nil,
            trustPosture: trustPosture
        )
    }
}

struct VerifiedPeerIdentity: Sendable, Equatable {
    let pid: pid_t
    /// Human-readable description strictly for HUD/notification display (never used as lease principal).
    let displayCaller: String
    /// Cryptographically verified principal used to isolate leases per caller & trust posture (R2-H01).
    /// Nil whenever audit token / SecCode / requirement validation fails -> forces single-use authorization.
    let leasePrincipal: String?
    /// Kernel-ancestry trust posture isolating AI Agents and non-interactive pipes from human leases.
    let trustPosture: CallerTrustPosture
    /// Ancestor Harness verified via kernel process tree + `SecCodeCheckValidity`.
    let harness: VerifiedHarnessIdentity

    var isSelfBinary: Bool {
        guard let me = ProcessInspector.selfIdentity else { return false }
        return leasePrincipal == "\(trustPosture.principalScopePrefix):self:\(me.cdhashHex)"
    }

    init(
        pid: pid_t,
        displayCaller: String,
        leasePrincipal: String?,
        trustPosture: CallerTrustPosture? = nil,
        harness: VerifiedHarnessIdentity? = nil
    ) {
        let resolvedPosture = trustPosture ?? .terminal
        self.pid = pid
        self.displayCaller = displayCaller
        self.leasePrincipal = leasePrincipal
        self.trustPosture = resolvedPosture
        self.harness = harness ?? VerifiedHarnessIdentity.unverified(
            displayName: displayCaller,
            trustPosture: resolvedPosture
        )
    }
}

enum ProcessInspector {
    private static let appleAnchorRequirement: SecRequirement? = {
        var req: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple" as CFString, SecCSFlags(), &req) == errSecSuccess else {
            return nil
        }
        return req
    }()

    private static let appleGenericRequirement: SecRequirement? = {
        var req: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple generic" as CFString, SecCSFlags(), &req) == errSecSuccess else {
            return nil
        }
        return req
    }()

    static let selfIdentity: SelfCodeIdentity? = {
        var selfCode: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &selfCode) == errSecSuccess, let selfCode else { return nil }
        guard SecCodeCheckValidity(selfCode, SecCSFlags(), nil) == errSecSuccess else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, SecCSFlags(), &staticCode) == errSecSuccess, let staticCode else { return nil }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [CFString: Any],
              let identifier = info[kSecCodeInfoIdentifier] as? String, !identifier.isEmpty,
              let cdhash = info[kSecCodeInfoUnique] as? Data, !cdhash.isEmpty else {
            return nil
        }
        let teamID = info[kSecCodeInfoTeamIdentifier] as? String
        let hex = cdhash.map { String(format: "%02x", $0) }.joined()
        return SelfCodeIdentity(identifier: identifier, teamID: teamID, cdhash: cdhash, cdhashHex: hex)
    }()

    /// Apple Code Signing Requirement Language (`CSRL`) string pinning our exact runtime `identifier` and `CDHash`,
    /// enforced by `NSXPCConnection.setCodeSigningRequirement(_:)` against the kernel Mach message `audit_token_t`.
    static let selfCodeSigningRequirementString: String? = {
        guard let me = selfIdentity else { return nil }
        let escapedID = me.identifier
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        for candidate in [
            "identifier \"\(escapedID)\" and cdhash H\"\(me.cdhashHex)\"",
            "cdhash H\"\(me.cdhashHex)\""
        ] {
            var req: SecRequirement?
            if SecRequirementCreateWithString(candidate as CFString, SecCSFlags(), &req) == errSecSuccess, req != nil {
                return candidate
            }
        }
        return nil
    }()

    static func processStartMicros(pid: pid_t) -> UInt64? {
        guard pid > 1 else { return nil }
        return processLink(pid)?.startMicros
    }

    static func resolvePeerPID(fd: Int32) -> pid_t? {
        var peerPid: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPid, &pidLen) == 0, peerPid > 1 else {
            return nil
        }
        return peerPid
    }

    private struct SigningMetadata {
        let start: UInt64
        let expires: UInt64
        let identifier: String
        let teamID: String?
        let cdhash: Data
    }

    private static let signatureLock = OSAllocatedUnfairLock()
    private static var signatures: [Data: SigningMetadata] = [:]

    private static func copyVerifiedPeerCode(fd: Int32) -> (guest: SecCode, identifier: String, teamID: String?, cdhash: Data)? {
        var token = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenLen) == 0,
              Int(tokenLen) == MemoryLayout<audit_token_t>.size else {
            return nil
        }
        guard let pid = resolvePeerPID(fd: fd), token.val.5 == UInt32(pid),
              let start = processLink(pid)?.startMicros else { return nil }
        let tokenData = withUnsafeBytes(of: &token) { Data($0) }
        let attrs: [CFString: Any] = [kSecGuestAttributeAudit: tokenData]
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(), &guest) == errSecSuccess,
              let guest else {
            return nil
        }
        guard SecCodeCheckValidity(guest, SecCSFlags(), nil) == errSecSuccess else {
            return nil
        }
        // Revalidate the live guest every time. Cache only static signing metadata for this audit token.
        let now = clock_gettime_nsec_np(CLOCK_MONOTONIC)
        if let hit = signatureLock.withLockUnchecked({ signatures[tokenData] }),
           hit.start == start, now < hit.expires {
            return (guest, hit.identifier, hit.teamID, hit.cdhash)
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode else {
            return nil
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [CFString: Any],
              let identifier = info[kSecCodeInfoIdentifier] as? String, !identifier.isEmpty,
              let cdhash = info[kSecCodeInfoUnique] as? Data, !cdhash.isEmpty else {
            return nil
        }
        let teamID = info[kSecCodeInfoTeamIdentifier] as? String
        guard processLink(pid)?.startMicros == start else { return nil }
        signatureLock.withLockUnchecked {
            if signatures.count >= 128 { signatures.removeAll(keepingCapacity: true) }
            signatures[tokenData] = SigningMetadata(start: start, expires: now + 750_000_000,
                                                    identifier: identifier, teamID: teamID, cdhash: cdhash)
        }
        return (guest, identifier, teamID, cdhash)
    }

    private static func copyVerifiedPeerCode(
        pid: pid_t,
        euid: uid_t,
        expectedStartMicros: UInt64? = nil
    ) -> (guest: SecCode, identifier: String, teamID: String?, cdhash: Data)? {
        guard pid > 1, euid == getuid(),
              let start = processLink(pid)?.startMicros,
              expectedStartMicros == nil || expectedStartMicros == start else {
            return nil
        }
        let attrs: [CFString: Any] = [kSecGuestAttributePid: NSNumber(value: pid)]
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(), &guest) == errSecSuccess,
              let guest,
              SecCodeCheckValidity(guest, SecCSFlags(), nil) == errSecSuccess else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode else {
            return nil
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [CFString: Any],
              let identifier = info[kSecCodeInfoIdentifier] as? String, !identifier.isEmpty,
              let cdhash = info[kSecCodeInfoUnique] as? Data, !cdhash.isEmpty,
              processLink(pid)?.startMicros == start else {
            return nil
        }
        let teamID = info[kSecCodeInfoTeamIdentifier] as? String
        return (guest, identifier, teamID, cdhash)
    }

    /// Resolves peer audit token (`LOCAL_PEERTOKEN`), verifies explicit code-signing identity (R2-H01),
    /// and classifies kernel process-tree trust posture to isolate AI Agents & non-TTY pipes from human leases.
    static func resolvePeerIdentity(
        fd: Int32,
        trustResolver: (pid_t) -> CallerTrustPosture = { classifyCallerTrust(fromStartPID: $0) },
        harnessResolver: ((pid_t) -> VerifiedHarnessIdentity)? = nil
    ) -> VerifiedPeerIdentity {
        let pid = resolvePeerPID(fd: fd) ?? 0
        let posture = trustResolver(pid)
        let originLabel = resolveOriginCallerLabel(fromStartPID: pid)
        let harness = harnessResolver?(pid) ?? resolveHarnessIdentity(fromStartPID: pid, trustResolver: trustResolver)
        let display = (originLabel.isEmpty || originLabel == "未知来源" || originLabel.hasPrefix("pid "))
            ? posture.hudCallerLabel
            : originLabel

        guard let peer = copyVerifiedPeerCode(fd: fd) else {
            return VerifiedPeerIdentity(pid: pid, displayCaller: display, leasePrincipal: nil, trustPosture: posture, harness: harness)
        }

        let scope = posture.principalScopePrefix

        // Exact bit-identical self-binary (GlassVault --get / proxy-exec / GlassVaultTests) pinned to runtime CDHash
        if let me = selfIdentity,
           peer.identifier == me.identifier,
           peer.teamID == me.teamID,
           constantTimeEqual(peer.cdhash, me.cdhash) {
            return VerifiedPeerIdentity(
                pid: pid,
                displayCaller: display,
                leasePrincipal: "\(scope):self:\(me.cdhashHex)",
                trustPosture: posture,
                harness: harness
            )
        }

        // 1. Apple platform binary (e.g., /usr/bin/ssh, /usr/bin/ssh-keygen) verified via `anchor apple`
        if let appleReq = appleAnchorRequirement,
           SecCodeCheckValidity(peer.guest, SecCSFlags(), appleReq) == errSecSuccess {
            return VerifiedPeerIdentity(
                pid: pid,
                displayCaller: display,
                leasePrincipal: "\(scope):apple:\(peer.identifier)",
                trustPosture: posture,
                harness: harness
            )
        }

        // 2. Trusted third-party signed binary with Apple-chained cert & Team ID
        if let teamID = peer.teamID, !teamID.isEmpty,
           let genericReq = appleGenericRequirement,
           SecCodeCheckValidity(peer.guest, SecCSFlags(), genericReq) == errSecSuccess {
            return VerifiedPeerIdentity(
                pid: pid,
                displayCaller: display,
                leasePrincipal: "\(scope):team:\(teamID):\(peer.identifier)",
                trustPosture: posture,
                harness: harness
            )
        }

        // All other unsigned / third-party ad-hoc / unverified peers -> forced single-use
        return VerifiedPeerIdentity(pid: pid, displayCaller: display, leasePrincipal: nil, trustPosture: posture, harness: harness)
    }

    /// Verifies that the connected UNIX socket peer (e.g., GlassVault daemon) runs under the same UID
    /// AND matches our exact binary code identity (`identifier`, `teamID`, `cdhash`) (R2-M09).
    static func verifyPeerMatchesSelfBinary(fd: Int32) -> Bool {
        guard SocketIO.verifySameUIDPeer(fd: fd),
              let me = selfIdentity,
              let peer = copyVerifiedPeerCode(fd: fd) else {
            return false
        }
        return peer.identifier == me.identifier
            && peer.teamID == me.teamID
            && constantTimeEqual(peer.cdhash, me.cdhash)
    }

    /// Resolves peer identity for an incoming `NSXPCConnection` (already enforced by `setCodeSigningRequirement` over Mach `audit_token_t`)
    /// with pinned `(pid, expectedStartMicros)` anti-PID-reuse verification.
    static func resolvePeerIdentity(
        pid: pid_t,
        euid: uid_t,
        expectedStartMicros: UInt64? = nil,
        trustResolver: (pid_t) -> CallerTrustPosture = { classifyCallerTrust(fromStartPID: $0) },
        harnessResolver: ((pid_t) -> VerifiedHarnessIdentity)? = nil
    ) -> VerifiedPeerIdentity {
        let posture = trustResolver(pid)
        let originLabel = resolveOriginCallerLabel(fromStartPID: pid)
        let harness = harnessResolver?(pid) ?? resolveHarnessIdentity(fromStartPID: pid, trustResolver: trustResolver)
        let display = (originLabel.isEmpty || originLabel == "未知来源" || originLabel.hasPrefix("pid "))
            ? posture.hudCallerLabel
            : originLabel

        guard let peer = copyVerifiedPeerCode(pid: pid, euid: euid, expectedStartMicros: expectedStartMicros) else {
            return VerifiedPeerIdentity(pid: pid, displayCaller: display, leasePrincipal: nil, trustPosture: posture, harness: harness)
        }
        let scope = posture.principalScopePrefix
        if let me = selfIdentity,
           peer.identifier == me.identifier,
           peer.teamID == me.teamID,
           constantTimeEqual(peer.cdhash, me.cdhash) {
            return VerifiedPeerIdentity(
                pid: pid,
                displayCaller: display,
                leasePrincipal: "\(scope):self:\(me.cdhashHex)",
                trustPosture: posture,
                harness: harness
            )
        }
        if let appleReq = appleAnchorRequirement,
           SecCodeCheckValidity(peer.guest, SecCSFlags(), appleReq) == errSecSuccess {
            return VerifiedPeerIdentity(
                pid: pid,
                displayCaller: display,
                leasePrincipal: "\(scope):apple:\(peer.identifier)",
                trustPosture: posture,
                harness: harness
            )
        }
        if let teamID = peer.teamID, !teamID.isEmpty,
           let genericReq = appleGenericRequirement,
           SecCodeCheckValidity(peer.guest, SecCSFlags(), genericReq) == errSecSuccess {
            return VerifiedPeerIdentity(
                pid: pid,
                displayCaller: display,
                leasePrincipal: "\(scope):team:\(teamID):\(peer.identifier)",
                trustPosture: posture,
                harness: harness
            )
        }
        return VerifiedPeerIdentity(pid: pid, displayCaller: display, leasePrincipal: nil, trustPosture: posture, harness: harness)
    }

    static func verifyProcessMatchesSelfBinary(pid: pid_t, euid: uid_t, expectedStartMicros: UInt64? = nil) -> Bool {
        guard let me = selfIdentity,
              let peer = copyVerifiedPeerCode(pid: pid, euid: euid, expectedStartMicros: expectedStartMicros) else {
            return false
        }
        return peer.identifier == me.identifier
            && peer.teamID == me.teamID
            && constantTimeEqual(peer.cdhash, me.cdhash)
    }

    static func executablePath(_ pid: pid_t) -> String {
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let len = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
        guard len > 0 else { return "" }
        return String(cString: pathBuf)
    }

    /// Extracts the outermost macOS `.app` bundle display name from an executable path
    /// (e.g., `/Applications/Antigravity.app/Contents/...` -> `"Antigravity"`),
    /// ignoring `.app` bundles nested inside `.framework/` (such as `Python3.framework/.../Python.app`).
    static func topLevelAppName(fromExecutablePath path: String) -> String? {
        guard !path.isEmpty else { return nil }
        for component in path.split(separator: "/") {
            if component.hasSuffix(".framework") {
                return nil
            }
            if component.hasSuffix(".app") {
                let name = String(component.dropLast(4))
                return name.isEmpty ? nil : name
            }
        }
        return nil
    }

    struct ProcessLink: Equatable {
        let parent: pid_t
        let euid: uid_t
        let ruid: uid_t
        let shortName: String
        let startMicros: UInt64?
        let hasControllingTTY: Bool

        init(
            parent: pid_t,
            euid: uid_t,
            ruid: uid_t,
            shortName: String,
            startMicros: UInt64?,
            hasControllingTTY: Bool = true
        ) {
            self.parent = parent
            self.euid = euid
            self.ruid = ruid
            self.shortName = shortName
            self.startMicros = startMicros
            self.hasControllingTTY = hasControllingTTY
        }
    }

    // Kernel command names are fixed-width buffers and may have no trailing NUL.
    private static func commandName<T>(_ buffer: T) -> String {
        withUnsafeBytes(of: buffer) { bytes in
            String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
        }
    }

    private static func processLink(_ pid: pid_t) -> ProcessLink? {
        guard pid > 1 else { return nil }
        var bsd = proc_bsdinfo()
        let length = Int32(MemoryLayout.size(ofValue: bsd))
        if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, length) == length,
           bsd.pbi_pid == UInt32(pid), let parent = pid_t(exactly: bsd.pbi_ppid) {
            let name = commandName(bsd.pbi_name)
            let hasTTY = (bsd.e_tdev != UInt32.max && bsd.e_tdev != 0)
            return ProcessLink(parent: parent, euid: bsd.pbi_uid, ruid: bsd.pbi_ruid,
                               shortName: name.isEmpty ? commandName(bsd.pbi_comm) : name,
                               startMicros: bsd.pbi_start_tvsec * 1_000_000 + bsd.pbi_start_tvusec,
                               hasControllingTTY: hasTTY)
        }

        // A restricted process may expose just the short record, without a start time or controlling TTY.
        var brief = proc_bsdshortinfo()
        let briefLength = Int32(MemoryLayout.size(ofValue: brief))
        if proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &brief, briefLength) == briefLength,
           brief.pbsi_pid == UInt32(pid), let parent = pid_t(exactly: brief.pbsi_ppid) {
            return ProcessLink(parent: parent, euid: brief.pbsi_uid, ruid: brief.pbsi_ruid,
                               shortName: commandName(brief.pbsi_comm), startMicros: nil,
                               hasControllingTTY: false)
        }

        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        guard sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0,
              size == MemoryLayout<kinfo_proc>.size, info.kp_proc.p_pid == pid else { return nil }
        let rawTdev = info.kp_eproc.e_tdev
        let hasTTY = (rawTdev != -1 && rawTdev != 0)
        return ProcessLink(parent: info.kp_eproc.e_ppid, euid: info.kp_eproc.e_ucred.cr_uid,
                           ruid: info.kp_eproc.e_pcred.p_ruid, shortName: commandName(info.kp_proc.p_comm),
                           startMicros: nil, hasControllingTTY: hasTTY)
    }

    private static let humanInteractiveApps: Set<String> = [
        "terminal", "iterm2", "iterm", "ghostty", "warp", "alacritty",
        "kitty", "wezterm", "wezterm-gui", "hyper", "tabby", "rio",
    ]

    private static let nonInteractiveDaemons: Set<String> = [
        "cron", "sshd", "sshd-session", "launchd", "xpcproxy",
    ]

    /// Detects if a single process step belongs to a known AI Agent / Coding Assistant host or CLI.
    static func detectAIAgentName(shortName: String, executablePath: String) -> String? {
        let lowerShort = shortName.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerPath = executablePath.lowercased()
        let baseExe = (lowerPath as NSString).lastPathComponent

        let exactRules: [(tokens: Set<String>, prefixes: [String], pathSubstrings: [String], label: String)] = [
            (["antigravity", "antigravity ide", "language_server_macos_arm", "language_server_macos_x64"],
             ["antigravity "],
             ["/antigravity.app/", "/antigravity ide.app/"], "Antigravity"),
            (["codex", "codex-cli", "codexcli"],
             ["codex ", "codex-"],
             ["/codexcli.app/", "/codex.app/", "/codex-cli/", "/application support/codex"], "Codex"),
            (["claude", "claude-code"],
             ["claude "],
             ["/claude.app/", "/@anthropic-ai/claude-code/", "/.claude/local/"], "Claude"),
            (["cursor", "cursor-agent"],
             ["cursor "],
             ["/cursor.app/"], "Cursor"),
            (["windsurf", "codeium"],
             ["windsurf "],
             ["/windsurf.app/"], "Windsurf"),
            (["openclaw"],
             ["openclaw "],
             ["/openclaw.app/", "/openclaw/"], "OpenClaw"),
            (["opencode"],
             ["opencode "],
             ["/opencode/"], "OpenCode"),
            (["aider"],
             [],
             ["/bin/aider"], "Aider"),
            (["goose"],
             ["goose "],
             ["/goose.app/", "/bin/goose"], "Goose"),
            (["gemini", "gemini-cli"],
             ["gemini "],
             ["/@google/gemini-cli/"], "Gemini"),
            (["chatgpt"],
             ["chatgpt "],
             ["/chatgpt.app/"], "ChatGPT"),
        ]

        for rule in exactRules {
            if rule.tokens.contains(lowerShort) || rule.tokens.contains(baseExe) {
                return rule.label
            }
            for pref in rule.prefixes where lowerShort.hasPrefix(pref) || baseExe.hasPrefix(pref) {
                return rule.label
            }
            for sub in rule.pathSubstrings where !sub.isEmpty && lowerPath.contains(sub) {
                return rule.label
            }
        }
        return nil
    }

    /// Cleans a caller app/process label for UI display, stripping any parenthetical helper suffix like `"Codex (Aperitif)"` -> `"Codex"`.
    static func normalizeCallerDisplayLabel(_ raw: String) -> String {
        var clean = AuditSanitizer.stripControlChars(raw).trimmingCharacters(in: .whitespacesAndNewlines)
        if let parenIdx = clean.firstIndex(where: { $0 == "(" || $0 == "（" }) {
            let prefix = clean[..<parenIdx].trimmingCharacters(in: .whitespacesAndNewlines)
            if !prefix.isEmpty {
                clean = prefix
            }
        }
        clean = clean.replacingOccurrences(of: "(", with: "")
            .replacingOccurrences(of: ")", with: "")
            .replacingOccurrences(of: "（", with: "")
            .replacingOccurrences(of: "）", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasSuffix(" Helper") {
            let stripped = String(clean.dropLast(" Helper".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if !stripped.isEmpty { clean = stripped }
        }
        if let agent = detectAIAgentName(shortName: clean, executablePath: clean) {
            return agent
        }
        switch clean.lowercased() {
        case "terminal": return "Terminal"
        case "iterm", "iterm2": return "iTerm2"
        case "ghostty": return "Ghostty"
        case "warp": return "Warp"
        case "wezterm", "wezterm-gui": return "WezTerm"
        case "alacritty": return "Alacritty"
        case "kitty": return "Kitty"
        case "code", "visual studio code": return "VS Code"
        case "glassvault": return "GlassVault"
        default:
            return clean.isEmpty ? "未知来源" : String(clean.prefix(32))
        }
    }

    static func isKnownAIAgentCallerLabel(_ label: String) -> Bool {
        detectAIAgentName(shortName: label, executablePath: label) != nil
    }

    /// Resolves the specific human-facing originating caller app or AI Agent name (e.g. `"Codex"`, `"Antigravity"`, `"Terminal"`, `"iTerm2"`).
    /// Prefers the most specific AI Agent ancestor when present (so `ChatGPT.app -> codex` resolves to `"Codex"`),
    /// otherwise falls back to the outermost verified app/process name.
    static let scriptInterpreterNames: Set<String> = [
        "node", "python", "python3", "ruby", "perl", "php", "lua",
        "osascript", "bun", "deno", "expect",
    ]

    static let transparentWrapperNames: Set<String> = [
        "glassvault", "ssh", "ssh-keygen", "git", "git-remote-ssh",
        "scp", "sftp", "rsync", "sh", "bash", "zsh", "dash", "fish",
        "ksh", "csh", "tcsh", "login", "env", "tmux", "screen",
    ]

    struct VerifiedCodeIdentity: Equatable, Sendable {
        let tier: HarnessTrustTier
        let canonicalID: String
        let identifier: String
        let teamID: String?
        let cdhashHex: String
    }

    static func isScriptInterpreter(shortName: String, executablePath: String) -> Bool {
        let lowerShort = shortName.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let baseExe = (executablePath.lowercased() as NSString).lastPathComponent
        for token in [lowerShort, baseExe] where !token.isEmpty {
            if scriptInterpreterNames.contains(token) { return true }
            if token.hasPrefix("python3.") || token.hasPrefix("python2.") || token.hasPrefix("node-") {
                return true
            }
        }
        return false
    }

    private static func isTransparentWrapper(shortName: String, executablePath: String) -> Bool {
        let lowerShort = shortName.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let baseExe = (executablePath.lowercased() as NSString).lastPathComponent
        if transparentWrapperNames.contains(lowerShort) || transparentWrapperNames.contains(baseExe) {
            return true
        }
        return false
    }

    static func verifyCodeIdentityForPID(
        pid: pid_t,
        euid: uid_t,
        expectedStartMicros: UInt64? = nil
    ) -> VerifiedCodeIdentity? {
        guard let peer = copyVerifiedPeerCode(pid: pid, euid: euid, expectedStartMicros: expectedStartMicros) else {
            return nil
        }
        let cdhashHex = peer.cdhash.map { String(format: "%02x", $0) }.joined()
        if let appleReq = appleAnchorRequirement,
           SecCodeCheckValidity(peer.guest, SecCSFlags(), appleReq) == errSecSuccess {
            return VerifiedCodeIdentity(
                tier: .applePlatform,
                canonicalID: "apple:\(peer.identifier)",
                identifier: peer.identifier,
                teamID: nil,
                cdhashHex: cdhashHex
            )
        }
        if let teamID = peer.teamID, !teamID.isEmpty,
           let genericReq = appleGenericRequirement,
           SecCodeCheckValidity(peer.guest, SecCSFlags(), genericReq) == errSecSuccess {
            return VerifiedCodeIdentity(
                tier: .developerTeam,
                canonicalID: "team:\(teamID):\(peer.identifier)",
                identifier: peer.identifier,
                teamID: teamID,
                cdhashHex: cdhashHex
            )
        }
        return VerifiedCodeIdentity(
            tier: .pinnedCDHash,
            canonicalID: "cdhash:\(cdhashHex)",
            identifier: peer.identifier,
            teamID: peer.teamID,
            cdhashHex: cdhashHex
        )
    }

    /// Resolves and cryptographically verifies the originating Harness along the XNU BSD parent chain.
    /// - Innermost AI Agents take precedence over outer Terminals (e.g. `codex` inside `Terminal.app` resolves to `Codex`).
    /// - Same-agent same-Team helper binaries collapse to their enclosing app bundle (e.g. `Antigravity` `language_server` -> `com.google.antigravity`).
    /// - Dynamic script interpreters (`node`, `python3`, etc.) are NEVER allowed to inherit outer Terminal trust and are forced `.unverified`.
    static func resolveHarnessIdentity(
        fromStartPID startPID: pid_t,
        trustResolver: (pid_t) -> CallerTrustPosture = { classifyCallerTrust(fromStartPID: $0) },
        lookup: (pid_t) -> ProcessLink? = processLink,
        pathForPID: (pid_t) -> String = executablePath,
        codeVerifier: (pid_t, uid_t, UInt64?) -> VerifiedCodeIdentity? = verifyCodeIdentityForPID
    ) -> VerifiedHarnessIdentity {
        guard startPID > 1 else {
            return .unverified(displayName: "未知来源", trustPosture: .agent)
        }
        let uid = getuid()
        var visited = Set<pid_t>()
        var candidates: [(pid: pid_t, link: ProcessLink, path: String)] = []
        var pid = startPID
        var childStart = UInt64.max

        while pid > 1, visited.count < 256, visited.insert(pid).inserted {
            guard let link = lookup(pid), link.euid == uid || link.ruid == uid else { break }
            if let start = link.startMicros {
                guard start <= childStart else { break }
                childStart = start
            }
            if link.euid == uid {
                let rawPath = pathForPID(pid)
                let verifiedPath = (!rawPath.isEmpty && lookup(pid) == link) ? rawPath : ""
                candidates.append((pid, link, verifiedPath))
            }
            pid = link.parent
        }

        guard !candidates.isEmpty else {
            return .unverified(displayName: "未知来源", trustPosture: .agent)
        }

        // Step A: Innermost-first AI Agent identity (never collapses across different agents, e.g. Codex inside ChatGPT)
        for (index, cand) in candidates.enumerated() {
            if let agentName = detectAIAgentName(shortName: cand.link.shortName, executablePath: cand.path) {
                if isScriptInterpreter(shortName: cand.link.shortName, executablePath: cand.path) {
                    return .unverified(displayName: "\(agentName) · 脚本", trustPosture: .agent)
                }
                guard let baseCode = codeVerifier(cand.pid, cand.link.euid, cand.link.startMicros) else {
                    return .unverified(displayName: agentName, trustPosture: .agent)
                }
                var chosen = baseCode
                if let baseTeam = baseCode.teamID, !baseTeam.isEmpty {
                    var j = index + 1
                    while j < candidates.count {
                        let outer = candidates[j]
                        if detectAIAgentName(shortName: outer.link.shortName, executablePath: outer.path) == agentName,
                           let outerCode = codeVerifier(outer.pid, outer.link.euid, outer.link.startMicros),
                           outerCode.teamID == baseTeam,
                           outerCode.tier == .developerTeam || outerCode.tier == .applePlatform {
                            chosen = outerCode
                        }
                        j += 1
                    }
                }
                return VerifiedHarnessIdentity(
                    canonicalID: chosen.canonicalID,
                    displayName: agentName,
                    trustTier: chosen.tier,
                    identifier: chosen.identifier,
                    teamID: chosen.teamID,
                    cdhashPrefix: String(chosen.cdhashHex.prefix(12)),
                    trustPosture: .agent
                )
            }
        }

        // Step B: Isolate script interpreters so `node`/`python3` scripts cannot inherit outer Terminal.app whitelist
        for (index, cand) in candidates.enumerated() {
            if index == 0 && isTransparentWrapper(shortName: cand.link.shortName, executablePath: cand.path) {
                continue
            }
            if isScriptInterpreter(shortName: cand.link.shortName, executablePath: cand.path) {
                let rawInterp = (cand.path as NSString).lastPathComponent
                let interpName = rawInterp.isEmpty ? cand.link.shortName : rawInterp
                return .unverified(displayName: "\(interpName) · 未验签脚本", trustPosture: .agent)
            }
        }

        // Step C: Outermost non-wrapper host app / terminal
        let hostCandidate = candidates.reversed().first { cand in
            if topLevelAppName(fromExecutablePath: cand.path) != nil { return true }
            return !isTransparentWrapper(shortName: cand.link.shortName, executablePath: cand.path)
        } ?? candidates.last!

        let rawHostName = !hostCandidate.path.isEmpty
            ? (topLevelAppName(fromExecutablePath: hostCandidate.path) ?? (hostCandidate.path as NSString).lastPathComponent)
            : hostCandidate.link.shortName
        let displayName = normalizeCallerDisplayLabel(rawHostName)
        let posture = trustResolver(startPID)

        guard let hostCode = codeVerifier(hostCandidate.pid, hostCandidate.link.euid, hostCandidate.link.startMicros) else {
            return .unverified(displayName: displayName, trustPosture: posture)
        }

        return VerifiedHarnessIdentity(
            canonicalID: hostCode.canonicalID,
            displayName: displayName,
            trustTier: hostCode.tier,
            identifier: hostCode.identifier,
            teamID: hostCode.teamID,
            cdhashPrefix: String(hostCode.cdhashHex.prefix(12)),
            trustPosture: posture
        )
    }

    static func resolveOriginCallerLabel(
        fromStartPID startPID: pid_t,
        lookup: (pid_t) -> ProcessLink? = processLink,
        pathForPID: (pid_t) -> String = executablePath
    ) -> String {
        guard startPID > 1 else { return "未知来源" }
        let uid = getuid()
        var visited = Set<pid_t>()
        var candidates: [(pid: pid_t, link: ProcessLink)] = []
        var pid = startPID
        var childStart = UInt64.max

        while pid > 1, visited.count < 256, visited.insert(pid).inserted {
            guard let link = lookup(pid), link.euid == uid || link.ruid == uid else { break }
            if let start = link.startMicros {
                guard start <= childStart else { break }
                childStart = start
            }
            if link.euid == uid {
                candidates.append((pid, link))
            }
            pid = link.parent
        }

        // Innermost-first scan for specific AI Agent identity (e.g. `codex` inside `ChatGPT.app` -> `"Codex"`)
        for candidate in candidates {
            let rawPath = pathForPID(candidate.pid)
            let verifiedPath = (!rawPath.isEmpty && lookup(candidate.pid) == candidate.link) ? rawPath : ""
            if let agentName = detectAIAgentName(shortName: candidate.link.shortName, executablePath: verifiedPath) {
                return agentName
            }
        }

        guard let outer = candidates.last else { return "未知来源" }
        let path = pathForPID(outer.pid)
        let name = !path.isEmpty && lookup(outer.pid) == outer.link
            ? topLevelAppName(fromExecutablePath: path) ?? (path as NSString).lastPathComponent
            : outer.link.shortName
        return normalizeCallerDisplayLabel(name)
    }

    private static func signedTerminal(_ pid: pid_t, path: String) -> Bool {
        let attributes: [CFString: Any] = [kSecGuestAttributePid: NSNumber(value: pid)]
        var code: SecCode?
        guard let app = topLevelAppName(fromExecutablePath: path)?.lowercased(),
              let requirement = app == "terminal" ? appleAnchorRequirement : appleGenericRequirement,
              SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, SecCSFlags(), &code) == errSecSuccess,
              let code, SecCodeCheckValidity(code, SecCSFlags(), requirement) == errSecSuccess else { return false }
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let fields = info as? [CFString: Any],
              let identifier = fields[kSecCodeInfoIdentifier] as? String, executablePath(pid) == path else { return false }
        return matchesTerminalIdentifier(app: app, identifier: identifier)
    }

    static func matchesTerminalIdentifier(app: String, identifier: String) -> Bool {
        if app == "terminal" { return identifier == "com.apple.Terminal" }
        let name = identifier.lowercased().split(separator: ".").last
        switch app {
        case "iterm", "iterm2": return name == "iterm2" || name == "iterm"
        case "warp": return name == "warp-stable" || name == "warp"
        case "wezterm", "wezterm-gui": return name == "wezterm" || name == "wezterm-gui"
        default: return humanInteractiveApps.contains(app) && name == Substring(app)
        }
    }

    /// Walks verified kernel BSD process ancestry (`PROC_PIDTBSDINFO` with monotonic start-time anti-reuse)
    /// to classify whether the request comes from an interactive human terminal, an AI Agent tree, or a detached pipe.
    static func classifyCallerTrust(
        fromStartPID startPID: pid_t,
        lookup: (pid_t) -> ProcessLink? = processLink,
        pathForPID: (pid_t) -> String = executablePath,
        verifyTerminal: (pid_t, String) -> Bool = signedTerminal
    ) -> CallerTrustPosture {
        guard startPID > 1 else {
            return .agent
        }

        let uid = getuid()
        var visited = Set<pid_t>()
        var candidates: [(pid: pid_t, link: ProcessLink)] = []
        var pid = startPID
        var childStart = UInt64.max

        while pid > 1, visited.count < 256, visited.insert(pid).inserted {
            guard let link = lookup(pid), link.euid == uid || link.ruid == uid else { break }
            if let start = link.startMicros {
                guard start <= childStart else { break }
                childStart = start
            }
            if link.euid == uid {
                candidates.append((pid, link))
            }
            pid = link.parent
        }

        guard pid == 1, let outer = candidates.last, outer.pid != startPID, outer.link.startMicros != nil else {
            return .agent
        }

        var anyTTY = false
        var hasDaemonAncestor = false

        // Inspect from outermost ancestor inward so AI Agent hosts (Antigravity / Codex / Claude / Cursor / ChatGPT) classify as `.agent`
        for candidate in candidates.reversed() {
            if candidate.link.hasControllingTTY {
                anyTTY = true
            }
            let rawPath = pathForPID(candidate.pid)
            guard lookup(candidate.pid) == candidate.link else { return .agent }
            if detectAIAgentName(shortName: candidate.link.shortName, executablePath: rawPath) != nil {
                return .agent
            }
            let lowerShort = candidate.link.shortName.lowercased()
            let lowerBase = ((rawPath as NSString).lastPathComponent).lowercased()
            if nonInteractiveDaemons.contains(lowerShort) || nonInteractiveDaemons.contains(lowerBase) {
                hasDaemonAncestor = true
            }
        }

        if hasDaemonAncestor {
            return .agent
        }

        let path = pathForPID(outer.pid)
        if anyTTY, lookup(outer.pid) == outer.link,
           let app = topLevelAppName(fromExecutablePath: path)?.lowercased(),
           humanInteractiveApps.contains(app),
           (path.hasPrefix("/System/Applications/") || path.hasPrefix("/Applications/") || path.hasPrefix(VaultPaths.homeDir + "/Applications/")),
           verifyTerminal(outer.pid, path), lookup(outer.pid) == outer.link {
            return .terminal
        }

        return .agent
    }

    /// Display only. Follow the socket peer's ancestry without reading arguments or listing processes.
    static func resolveCallerDescription(
        fromStartPID startPID: pid_t,
        lookup: (pid_t) -> ProcessLink? = processLink,
        pathForPID: (pid_t) -> String = executablePath
    ) -> String {
        guard startPID > 1 else { return "未知进程" }
        let uid = getuid()
        var visited = Set<pid_t>()
        var candidates: [(pid: pid_t, link: ProcessLink)] = []
        var pid = startPID
        var childStart = UInt64.max

        // Bound work on a busy or changing process tree. PID 1 is the system supervisor.
        while pid > 1, visited.count < 256, visited.insert(pid).inserted {
            guard let link = lookup(pid), link.euid == uid || link.ruid == uid else { break }
            if let start = link.startMicros {
                guard start <= childStart else { break }
                childStart = start
            }
            // Cross a setuid transition for this user without displaying the privileged process.
            if link.euid == uid {
                candidates.append((pid, link))
            }
            pid = link.parent
        }

        for candidate in candidates.reversed() {
            let path = pathForPID(candidate.pid)
            var name = candidate.link.shortName
            // A process can exit and its PID can be reused while resolving the path.
            if !path.isEmpty, lookup(candidate.pid) == candidate.link {
                name = topLevelAppName(fromExecutablePath: path) ?? (path as NSString).lastPathComponent
            }
            let clean = AuditSanitizer.stripControlChars(name).trimmingCharacters(in: .whitespacesAndNewlines)
            if !clean.isEmpty { return String(clean.prefix(48)) }
        }
        return "pid \(startPID)"
    }

    static func workingDirectory(_ pid: pid_t) -> String {
        guard pid > 1 else { return "" }
        var vinfo = proc_vnodepathinfo()
        let expected = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        let res = proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vinfo, expected)
        guard res == expected else { return "" }
        return withUnsafePointer(to: &vinfo.pvi_cdir.vip_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cstr in
                String(cString: cstr)
            }
        }
    }

    /// Reads argv[0..<min(argc, maxArgs)] for any same-UID process via KERN_PROCARGS2.
    /// Parse at most argc entries and wipe the full kernel buffer on return.
    static func execAndArgsFull(_ pid: pid_t, maxArgs: Int = 32, requiringExecutable: String? = nil) -> (exe: String, args: [String]) {
        let fullPath = executablePath(pid)
        let exeName = fullPath.isEmpty ? "pid-\(pid)" : URL(fileURLWithPath: fullPath).lastPathComponent
        guard pid > 1, requiringExecutable == nil || requiringExecutable == exeName else { return (exeName, []) }
        return (exeName, readArguments(pid, maxArgs: maxArgs))
    }

    static func readArguments(_ pid: pid_t, maxArgs: Int) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: Int = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0,
              size > MemoryLayout<Int32>.size,
              size <= 131_072 else {
            return []
        }
        var buf = [UInt8](repeating: 0, count: size)
        defer { zeroBytes(&buf) }
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return []
        }
        let argc = buf.withUnsafeBytes { $0.load(as: Int32.self) }
        guard argc >= 0 else { return [] }

        var idx = MemoryLayout<Int32>.size
        while idx < size && buf[idx] != 0 { idx += 1 }
        while idx < size && buf[idx] == 0 { idx += 1 }

        var args: [String] = []
        let limit = Int(min(Int(argc), maxArgs))
        for _ in 0..<limit {
            guard idx < size else { break }
            let start = idx
            while idx < size && buf[idx] != 0 { idx += 1 }
            guard let arg = String(bytes: buf[start..<idx], encoding: .utf8) else { break }
            args.append(arg)
            idx += 1
        }
        return args
    }

    /// Locates the invoking outer `ssh` process (skipping `sh -c` spawned by OpenSSH `Match exec`) along the XNU parent chain.
    static func findOuterSSHProcess(fromStartPID startPID: pid_t) -> (pid: pid_t, startMicros: UInt64, executablePath: String, argv: [String])? {
        guard startPID > 1 else { return nil }
        let myUID = getuid()
        var visited = Set<pid_t>()
        var cur = startPID
        var childStart = UInt64.max
        for _ in 0..<12 {
            guard cur > 1, visited.insert(cur).inserted else { break }
            guard let link = processLink(cur), link.euid == myUID else { break }
            if let st = link.startMicros {
                guard st <= childStart else { break }
                childStart = st
            }
            let path = executablePath(cur)
            let exe = path.isEmpty ? link.shortName : (path as NSString).lastPathComponent
            if exe == "ssh" || exe == "vault-ssh" {
                guard let st = link.startMicros else { return nil }
                let args = readArguments(cur, maxArgs: 64)
                guard processLink(cur) == link else { return nil }
                return (cur, st, path, args)
            }
            cur = link.parent
        }
        return nil
    }

    /// Captures a sanitized process invocation chain + originating caller app/agent + cwd for audit logging.
    static func captureInvocationSnapshot(fromStartPID startPid: pid_t, caller: String? = nil) -> ProcessInvocationSnapshot {
        guard startPid > 1 else {
            return ProcessInvocationSnapshot(caller: "未知来源", command: "unknown", redactedCount: 0, processChain: [], cwd: "")
        }

        let callerLabel = caller ?? resolveOriginCallerLabel(fromStartPID: startPid)
        let myUID = getuid()
        let shells: Set<String> = ["sh", "bash", "zsh", "fish", "dash", "env", "login"]
        let wrappers: Set<String> = ["GlassVault", "glassvault"]
        let sshInvokers: Set<String> = ["scp", "sftp", "rsync", "git"]
        var chain: [ProcessStepRecord] = []
        var steps: [(pid: pid_t, exe: String, scriptName: String?, redactions: Int)] = []
        var visited: Set<pid_t> = []
        var cur = startPid

        for _ in 0..<8 {
            guard cur > 1, !visited.contains(cur) else { break }
            guard let link = processLink(cur), link.euid == myUID else { break }
            visited.insert(cur)

            let path = executablePath(cur)
            let exe = path.isEmpty ? link.shortName : (path as NSString).lastPathComponent
            let needsCommand = chain.isEmpty || sshInvokers.contains(exe) || wrappers.contains(exe)
            let needsScript = shells.contains(exe) || exe.hasPrefix("python")
            let args = needsCommand || needsScript ? readArguments(cur, maxArgs: needsCommand ? 32 : 2) : []
            guard processLink(cur) == link else { break }
            let isSSH = (exe == "ssh" || exe == "vault-ssh" || exe == "scp" || exe == "sftp" || exe == "rsync")
            var scriptName: String? = nil
            var effectiveArg0 = exe

            // If GlassVault was invoked via an `argv[0]` `.vlt` symlink shim (e.g. `~/.local/bin/gh auth status`)
            // or via `glassvault run <cli> ...`, preserve the target CLI command instead of skipping up to Electron helpers!
            if wrappers.contains(exe), let firstArg = args.first {
                let base0 = URL(fileURLWithPath: firstArg).lastPathComponent
                if !base0.isEmpty && !wrappers.contains(base0) {
                    scriptName = base0
                    effectiveArg0 = base0
                } else if args.count >= 3 && args[1] == "run" {
                    scriptName = "glassvault"
                    effectiveArg0 = "glassvault"
                }
            } else if (exe == "sh" || exe == "bash" || exe == "zsh" || exe.hasPrefix("python")), args.count >= 2 {
                let a1 = args[1]
                if !a1.hasPrefix("-") && !a1.isEmpty {
                    let base = URL(fileURLWithPath: a1).lastPathComponent
                    if !base.isEmpty { scriptName = base }
                }
            }

            let displayExe = scriptName ?? exe
            let (sanitizedArgv, redactions) = AuditSanitizer.sanitizeArgs([effectiveArg0] + args.dropFirst(), isSSH: isSSH)
            chain.append(ProcessStepRecord(pid: Int(cur), exe: displayExe, argv: sanitizedArgv))
            steps.append((cur, exe, scriptName, redactions))

            // Stop once we've captured a shell/terminal ancestor past at least one real command
            if chain.count >= 2 && shells.contains(exe) && scriptName == nil {
                break
            }

            cur = link.parent
        }

        // Choose the most meaningful user-facing command from the captured chain
        var chosenIndex = 0
        for (idx, step) in steps.enumerated() {
            let label = step.scriptName ?? step.exe
            if step.exe == "ssh-keygen" {
                if idx + 1 < steps.count && steps[idx + 1].exe == "git" {
                    chosenIndex = idx + 1
                    break
                }
                chosenIndex = idx
                break
            }
            if step.exe == "ssh" || step.exe == "vault-ssh" {
                // When `scp`, `sftp`, `rsync`, or `git` spawns `ssh` as an internal transport helper,
                // lift the displayed command to the user-facing parent invocation instead of showing
                // OpenSSH's internal `-x -oPermitLocalCommand=no ...` flags.
                if idx + 1 < steps.count {
                    let parentExe = steps[idx + 1].exe
                    if sshInvokers.contains(parentExe) {
                        chosenIndex = idx + 1
                        break
                    }
                    if parentExe.hasPrefix("git-"), idx + 2 < steps.count, steps[idx + 2].exe == "git" {
                        chosenIndex = idx + 2
                        break
                    }
                }
                chosenIndex = idx
                break
            }
            if step.scriptName == "glassvault" || (!wrappers.contains(label) && !(shells.contains(step.exe) && step.scriptName == nil)) {
                chosenIndex = idx
                break
            }
        }

        guard chosenIndex < steps.count else {
            return ProcessInvocationSnapshot(
                caller: callerLabel,
                command: "pid \(startPid)",
                redactedCount: 0,
                processChain: chain,
                cwd: workingDirectory(startPid)
            )
        }

        let picked = steps[chosenIndex]
        var displayArgs = chain[chosenIndex].argv
        // For shell wrapper scripts like `/bin/sh ~/.local/bin/mytool status`, present `mytool status` cleanly
        if let script = picked.scriptName, displayArgs.count >= 2, shells.contains(picked.exe) {
            displayArgs = [script] + Array(displayArgs.dropFirst(2))
        }
        let formattedCmd = AuditSanitizer.formatCommand(displayArgs)
        let cwd = workingDirectory(picked.pid)
        let finalCwd = cwd.isEmpty ? workingDirectory(startPid) : cwd

        return ProcessInvocationSnapshot(
            caller: callerLabel,
            command: formattedCmd,
            redactedCount: picked.redactions,
            processChain: chain,
            cwd: finalCwd
        )
    }
}

// MARK: - Audit Command Sanitizer & Invocation Models

struct ProcessStepRecord: Codable, Hashable, Sendable, Identifiable {
    var id: String { "\(pid)-\(exe)" }
    let pid: Int
    let exe: String
    let argv: [String]
}

struct ProcessInvocationSnapshot: Sendable {
    let caller: String
    let command: String
    let redactedCount: Int
    let processChain: [ProcessStepRecord]
    let cwd: String

    init(
        caller: String = "",
        command: String,
        redactedCount: Int,
        processChain: [ProcessStepRecord],
        cwd: String
    ) {
        self.caller = caller
        self.command = command
        self.redactedCount = redactedCount
        self.processChain = processChain
        self.cwd = cwd
    }

    /// Cross-scrubs known `.vlt` credential values (`>= 8` bytes) across `command` and `processChain`
    /// so even unprefixed bare positional custom secrets never reach `audit.jsonl`.
    func scrubbingKnownSecrets(_ secrets: [Data]) -> ProcessInvocationSnapshot {
        let needles: [String] = Array(
            Set(
                secrets.compactMap { raw -> String? in
                    guard raw.count >= 8, let s = String(data: raw, encoding: .utf8), !s.isEmpty else { return nil }
                    return s
                }
            )
        ).sorted { $0.utf8.count > $1.utf8.count }
        guard !needles.isEmpty else { return self }

        func scrubLiteral(_ text: String) -> (String, Int) {
            var current = text
            var hits = 0
            for needle in needles where current.contains(needle) {
                let parts = current.components(separatedBy: needle)
                if parts.count > 1 {
                    hits += (parts.count - 1)
                    current = parts.joined(separator: "[REDACTED]")
                }
            }
            return (current, hits)
        }

        let (newCmd, cmdHits) = scrubLiteral(command)
        var chainChanged = false
        let newChain = processChain.map { step -> ProcessStepRecord in
            var stepArgv: [String] = []
            stepArgv.reserveCapacity(step.argv.count)
            var stepHits = 0
            for arg in step.argv {
                let (cleanArg, h) = scrubLiteral(arg)
                stepHits += h
                stepArgv.append(cleanArg)
            }
            if stepHits > 0 {
                chainChanged = true
                return ProcessStepRecord(pid: step.pid, exe: step.exe, argv: stepArgv)
            }
            return step
        }
        guard cmdHits > 0 || chainChanged else { return self }
        return ProcessInvocationSnapshot(
            caller: caller,
            command: newCmd,
            redactedCount: redactedCount + max(cmdHits, chainChanged ? 1 : 0),
            processChain: newChain,
            cwd: cwd
        )
    }
}

enum AuditSanitizer {
    private enum NextArgAction {
        case none
        case wholeSecret
        case headerLine
        case keyValuePayload
    }

    /// Sanitizes command-line arguments using `MagpieRedactor` (`yetone/magpie` `internal/redact` rules):
    /// - Redacts values of explicit credential flags (`SecretName` / `SecretHeader` / `-u` / `--user` / `--auth`)
    /// - Scrubs HTTP headers via `MagpieRedactor.scrubHeaderLine` (`-H "Accept: ..."` stays readable, `-H "Authorization: ..."` -> `[REDACTED]`)
    /// - Scrubs URLs via `MagpieRedactor.scrubURLOrText` (preserving clean URLs while masking `user:pass@host` & `?api_key=...`)
    /// - Scrubs JSON / inline scripts / `KEY=VALUE` env pairs via `MagpieRedactor.scrubJSONOrText` without wiping harmless flags like `--repo=...`
    static func sanitizeArgs(_ args: [String], isSSH: Bool = false) -> (sanitized: [String], redactedCount: Int) {
        var out: [String] = []
        var count = 0
        var nextAction: NextArgAction = .none

        for (index, rawArg) in args.enumerated() {
            if rawArg.utf8.count > 4096 {
                out.append(MagpieRedactor.replacement)
                count += 1
                nextAction = .none
                continue
            }

            let arg = stripControlChars(rawArg)
            let lower = arg.lowercased()

            switch nextAction {
            case .wholeSecret:
                out.append(MagpieRedactor.replacement)
                count += 1
                nextAction = .none
                continue
            case .headerLine:
                let (scr, n) = MagpieRedactor.scrubHeaderLine(arg)
                out.append(scr)
                count += n
                nextAction = .none
                continue
            case .keyValuePayload:
                let (scr, n) = sanitizeKeyValueOrStructured(arg)
                out.append(scr)
                count += n
                nextAction = .none
                continue
            case .none:
                break
            }

            if index == 0 {
                out.append(arg)
                continue
            }

            // 1. Standalone flags that govern the next argument
            if !isSSH && (arg == "-H" || lower == "--header") {
                out.append(arg)
                nextAction = .headerLine
                continue
            }
            if !isSSH && (arg == "-b" || lower == "--cookie" || arg == "-u" || lower == "--user" || lower == "--proxy-user") {
                out.append(arg)
                nextAction = .wholeSecret
                continue
            }
            if !isSSH && (arg == "-F" || lower == "--form" || lower == "--env" || lower == "--env-var"
                          || lower == "--set-env" || lower == "--field" || lower == "--raw-field") {
                out.append(arg)
                nextAction = .keyValuePayload
                continue
            }
            if arg.hasPrefix("-") && !arg.contains("=") {
                if MagpieRedactor.isSecretFlagName(arg) {
                    out.append(arg)
                    nextAction = .wholeSecret
                    continue
                }
                if !isSSH && arg.hasPrefix("-H") && arg.utf8.count > 2 {
                    let (scr, n) = MagpieRedactor.scrubHeaderLine(String(arg.dropFirst(2)))
                    out.append("-H" + scr)
                    count += n
                    continue
                }
                if !isSSH && arg.hasPrefix("-u") && arg.utf8.count > 2 {
                    out.append("-u" + MagpieRedactor.replacement)
                    count += 1
                    continue
                }
                if !isSSH && arg.hasPrefix("-b") && arg.utf8.count > 2 {
                    out.append("-b" + MagpieRedactor.replacement)
                    count += 1
                    continue
                }
                if !isSSH && arg.hasPrefix("-F") && arg.utf8.count > 2 {
                    let (scr, n) = sanitizeKeyValueOrStructured(String(arg.dropFirst(2)))
                    out.append("-F" + scr)
                    count += n
                    continue
                }
                out.append(arg)
                continue
            }

            // 2. `--flag=value` / `-f=value`
            if arg.hasPrefix("-"), let eqIdx = arg.firstIndex(of: "=") {
                let flagPart = String(arg[..<eqIdx])
                let valPart = String(arg[arg.index(after: eqIdx)...])
                let flagLower = flagPart.lowercased()
                if flagLower == "--header" || (!isSSH && flagPart == "-H") {
                    let (scr, n) = MagpieRedactor.scrubHeaderLine(valPart)
                    out.append("\(flagPart)=\(scr)")
                    count += n
                    continue
                }
                if flagLower == "--cookie" || flagLower == "--user" || flagLower == "--proxy-user"
                    || (MagpieRedactor.isSecretFlagName(flagPart) && !MagpieRedactor.pathValue(valPart) && !MagpieRedactor.timestampValue(valPart)) {
                    out.append("\(flagPart)=\(MagpieRedactor.replacement)")
                    count += 1
                    continue
                }
                let (scr, n) = sanitizeStructuredOrURL(valPart)
                out.append("\(flagPart)=\(scr)")
                count += n
                continue
            }

            // 3. `Bearer ...` / `Basic ...`
            if lower.hasPrefix("bearer ") {
                out.append("Bearer \(MagpieRedactor.replacement)")
                count += 1
                continue
            }
            if lower.hasPrefix("basic ") {
                out.append("Basic \(MagpieRedactor.replacement)")
                count += 1
                continue
            }

            // 4. Positional URLs, `KEY=VALUE` assignments, JSON payloads, or inline scripts
            let (scr, n) = sanitizeKeyValueOrStructured(arg)
            out.append(scr)
            count += n
        }
        return (out, count)
    }

    private static func sanitizeKeyValueOrStructured(_ text: String) -> (String, Int) {
        if !text.hasPrefix("-"),
           !text.contains("://"),
           !text.hasPrefix("{"),
           !text.hasPrefix("["),
           let eqIdx = text.firstIndex(of: "=") {
            let key = String(text[..<eqIdx]).trimmingCharacters(in: .whitespaces)
            let val = String(text[text.index(after: eqIdx)...])
            if !key.isEmpty,
               !key.contains(" "),
               !val.isEmpty,
               val != MagpieRedactor.replacement,
               MagpieRedactor.notAVariable(val),
               !MagpieRedactor.pathValue(val),
               !MagpieRedactor.timestampValue(val),
               !MagpieRedactor.versionValue(val),
               (MagpieRedactor.isSecretName(key) || MagpieRedactor.isSecretHeader(key)),
               MagpieRedactor.isCredentialFieldName(key, allowBareKey: false, allowAccessKeyIDForNonHex: true, value: val) {
                if !MagpieRedactor.isIDShaped(val) || MagpieRedactor.isCredentialFieldName(key, allowBareKey: false, allowAccessKeyIDForNonHex: false) {
                    return ("\(text[..<eqIdx])=\(MagpieRedactor.replacement)", 1)
                }
            }
        }
        return sanitizeStructuredOrURL(text)
    }

    private static func sanitizeStructuredOrURL(_ text: String) -> (String, Int) {
        if text.contains("://") {
            return MagpieRedactor.scrubURLOrText(text)
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
            return MagpieRedactor.scrubJSONOrText(text)
        }
        return MagpieRedactor.scrub(text)
    }

    static func formatCommand(_ args: [String], maxChars: Int = 512) -> String {
        let joined = args.map { a -> String in
            let clean = stripControlChars(a)
            return clean.contains(" ") ? "\"\(clean)\"" : clean
        }.joined(separator: " ")
        if joined.count > maxChars {
            return String(joined.prefix(maxChars - 3)) + "..."
        }
        return joined
    }

    static func stripControlChars(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.map { scalar in
            switch scalar.value {
            case 0...31, 127...159, 0x2028...0x202E, 0x2066...0x2069: return " "
            default: return scalar
            }
        }))
    }
}
