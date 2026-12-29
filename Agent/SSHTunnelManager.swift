import Darwin
import Foundation
import LocalAuthentication
import os

// MARK: - Private `vault-ssh` Tunnel Manager & Single Short-Path Mux Gateway (`~/.local/run/glassvault/mux`)

enum TunnelKEXMode: Equatable, Sendable {
    case postQuantum(String)
    case classicalFallback(String)

    var algorithm: String {
        switch self {
        case .postQuantum(let alg), .classicalFallback(let alg): return alg
        }
    }

    var isPostQuantum: Bool {
        if case .postQuantum = self { return true }
        return false
    }

    var shortBadge: String {
        switch self {
        case .postQuantum(let alg):
            if alg.hasPrefix("mlkem768") { return "PQ · mlkem768" }
            if alg.hasPrefix("sntrup761") { return "PQ · sntrup761" }
            return "PQ · \(alg)"
        case .classicalFallback:
            return "经典降级 · 对端不支持 PQ"
        }
    }
}

struct ActiveTunnelSnapshot: Identifiable, Equatable, Sendable {
    let id: UUID
    let alias: String
    let host: String
    let port: Int
    let user: String
    let keyID: UUID
    let keyName: String
    let kexMode: TunnelKEXMode
    let createdAt: Date
    let expiresAt: Date
    let multiplexedCount: Int
    let isSingleSession: Bool

    var remainingSeconds: Int {
        max(0, Int(ceil(expiresAt.timeIntervalSinceNow)))
    }

    var targetDisplay: String {
        if port == 22 { return "\(user)@\(host)" }
        return "\(user)@\(host):\(port)"
    }
}

struct SSHEnsureRequest: Codable, Sendable {
    let host: String
    let port: Int
    let user: String
    let alias: String
    let sshPID: Int32
    let sshStartMicros: UInt64
}

struct SSHEnsureResponse: Codable, Sendable {
    enum Outcome: String, Codable, Sendable {
        case ready
        case fallbackDirect
        case denied
    }
    let outcome: Outcome
    let message: String?
}

final class SSHTunnelManager: ObservableObject {
    @Published private(set) var activeTunnels: [ActiveTunnelSnapshot] = []

    static let strictPQKEX = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
    static let classicalFallbackKEX = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp384,ecdh-sha2-nistp256"

    private static let maxTransferredFDs = 8
    private static func darwinAlign32(_ n: Int) -> Int { (n + 3) & ~3 }
    private static let cmsgHeaderLen = darwinAlign32(MemoryLayout<cmsghdr>.size)
    private static func cmsgLen(fdCount: Int) -> Int { cmsgHeaderLen + fdCount * MemoryLayout<Int32>.size }
    private static func cmsgSpace(fdCount: Int) -> Int { cmsgHeaderLen + darwinAlign32(fdCount * MemoryLayout<Int32>.size) }

    private struct ClientRouteKey: Hashable {
        let pid: pid_t
        let startMicros: UInt64
    }

    private struct PendingRoute {
        let tunnelID: UUID
        let expiresAtNs: UInt64
    }

    private final class ActiveTunnelEntry {
        let id: UUID
        let routeKey: String
        let alias: String
        let host: String
        let port: Int
        let user: String
        let keyID: UUID
        let keyName: String
        let kexMode: TunnelKEXMode
        let pid: pid_t
        var muxFeedFD: Int32
        let feedLock = OSAllocatedUnfairLock()
        var stderrReadFD: Int32
        let stderrSource: DispatchSourceRead?
        let exitSource: DispatchSourceProcess?
        var jumpControlFD: Int32?
        let originBypassID: UUID?
        let createdAt: Date
        var monotonicExpirationNs: UInt64
        var expiresAt: Date
        var multiplexedCount: Int
        let isSingleSession: Bool
        var activeBridgeFDs: Set<Int32> = []
        var isTerminated = false

        init(
            id: UUID,
            routeKey: String,
            alias: String,
            host: String,
            port: Int,
            user: String,
            keyID: UUID,
            keyName: String,
            kexMode: TunnelKEXMode,
            pid: pid_t,
            muxFeedFD: Int32,
            stderrReadFD: Int32 = -1,
            stderrSource: DispatchSourceRead? = nil,
            exitSource: DispatchSourceProcess? = nil,
            jumpControlFD: Int32? = nil,
            originBypassID: UUID? = nil,
            createdAt: Date,
            monotonicExpirationNs: UInt64,
            expiresAt: Date,
            multiplexedCount: Int,
            isSingleSession: Bool
        ) {
            self.id = id
            self.routeKey = routeKey
            self.alias = alias
            self.host = host
            self.port = port
            self.user = user
            self.keyID = keyID
            self.keyName = keyName
            self.kexMode = kexMode
            self.pid = pid
            self.muxFeedFD = muxFeedFD
            self.stderrReadFD = stderrReadFD
            self.stderrSource = stderrSource
            self.exitSource = exitSource
            self.jumpControlFD = jumpControlFD
            self.originBypassID = originBypassID
            self.createdAt = createdAt
            self.monotonicExpirationNs = monotonicExpirationNs
            self.expiresAt = expiresAt
            self.multiplexedCount = multiplexedCount
            self.isSingleSession = isSingleSession
        }

        var isProcessAlive: Bool {
            if isTerminated { return false }
            if pid <= 0 { return true } // direct mock master in unit tests
            return kill(pid, 0) == 0 || errno == EPERM
        }

        var targetDisplay: String {
            if port == 22 { return "\(user)@\(host)" }
            return "\(user)@\(host):\(port)"
        }

        func snapshot() -> ActiveTunnelSnapshot {
            ActiveTunnelSnapshot(
                id: id,
                alias: alias,
                host: host,
                port: port,
                user: user,
                keyID: keyID,
                keyName: keyName,
                kexMode: kexMode,
                createdAt: createdAt,
                expiresAt: expiresAt,
                multiplexedCount: multiplexedCount,
                isSingleSession: isSingleSession
            )
        }
    }

    struct ResolvedSSHConfig: Sendable {
        let alias: String
        let hostName: String
        let port: Int
        let user: String
        let identityFiles: [String]
        let proxyJump: String?
        let proxyCommand: String?
        let hostKeyAlias: String?
    }

    // MARK: - Pure Testable PQ KEX Negotiation Helpers

    static func parseNegotiatedKEX(fromStderr text: String) -> String? {
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if let range = line.range(of: "kex: algorithm:") {
                let alg = line[range.upperBound...].trimmingCharacters(in: .whitespaces)
                if !alg.isEmpty {
                    return alg.split(separator: " ").first.map(String.init) ?? alg
                }
            }
        }
        return nil
    }

    static func isPostQuantumKEX(_ alg: String) -> Bool {
        let lower = alg.lowercased()
        return lower.contains("mlkem768") || lower.contains("mlkem1024") || lower.contains("sntrup761")
    }

    /// Permits classical KEX fallback **strictly** when OpenSSH reported `no matching key exchange method found`
    /// AND the remote peer's `Their offer:` list advertises ZERO post-quantum algorithms.
    static func shouldAllowClassicalKEXFallback(stderrText: String) -> Bool {
        let lower = stderrText.lowercased()
        guard lower.contains("no matching key exchange method found") else { return false }
        guard let offerRange = lower.range(of: "their offer:") else { return false }
        let afterOffer = lower[offerRange.upperBound...]
        let firstLine = afterOffer.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        let trimmed = firstLine.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return false }
        return !trimmed.contains("mlkem768") && !trimmed.contains("mlkem1024") && !trimmed.contains("sntrup761")
    }

    // MARK: - Dependencies & State

    let muxSocketPath: String
    let vaultSSHPath: String
    let sshAgentSocketPath: String
    let sshConfigPath: String
    private let keyStore: VaultKeyStore
    private let leaseManager: AuthLeaseManager
    private let sshAgent: UnifiedSSHAgent
    private let auditLog: AuditLogStore

    private let lock = OSAllocatedUnfairLock()
    private let establishLock = OSAllocatedUnfairLock()
    private let acceptQueue = DispatchQueue(label: "com.uplayyou.glassvault.mux.accept", attributes: .concurrent)
    private let relayQueue = DispatchQueue(label: "com.uplayyou.glassvault.mux.relay", attributes: .concurrent)
    private var muxBoundSocket: BoundSocket?
    private var isStopped = false
    private var tunnelsByID: [UUID: ActiveTunnelEntry] = [:]
    private var tunnelIDByRouteKey: [String: UUID] = [:]
    private var pendingRoutes: [ClientRouteKey: PendingRoute] = [:]
    private var deniedRoutes: [ClientRouteKey: UInt64] = [:]
    private var sweepTimer: DispatchSourceTimer?

    init(
        muxSocketPath: String = VaultPaths.sshMuxGatewaySocketPath,
        vaultSSHPath: String = VaultPaths.bundledVaultSSHPath,
        sshAgentSocketPath: String = VaultPaths.sshAgentSocketPath,
        sshConfigPath: String = VaultPaths.sshConfigPath,
        keyStore: VaultKeyStore,
        leaseManager: AuthLeaseManager,
        sshAgent: UnifiedSSHAgent,
        auditLog: AuditLogStore
    ) {
        self.muxSocketPath = muxSocketPath
        self.vaultSSHPath = vaultSSHPath
        self.sshAgentSocketPath = sshAgentSocketPath
        self.sshConfigPath = sshConfigPath
        self.keyStore = keyStore
        self.leaseManager = leaseManager
        self.sshAgent = sshAgent
        self.auditLog = auditLog
    }

    deinit {
        stop()
    }

    private static func monotonicNowNs() -> UInt64 {
        clock_gettime_nsec_np(CLOCK_MONOTONIC)
    }

    private static func secondsToNs(_ seconds: TimeInterval) -> UInt64 {
        let clamped = max(0, min(AuthLeaseManager.maxCumulativeLeaseDuration, seconds))
        return UInt64(clamped * 1_000_000_000.0)
    }

    func start() throws {
        let parentDir = (muxSocketPath as NSString).deletingLastPathComponent
        try FileSecurity.ensurePrivateDirectory(parentDir, mode: 0o700)

        let bound = try SocketIO.bindPrivateUnixSocket(path: muxSocketPath, backlog: 32)
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "com.uplayyou.glassvault.tunnel.sweep"))
        timer.schedule(deadline: .now() + .seconds(10), repeating: .seconds(10))
        timer.setEventHandler { [weak self] in
            self?.sweepExpired()
        }
        timer.resume()

        lock.lock()
        self.muxBoundSocket = bound
        self.sweepTimer = timer
        self.isStopped = false
        lock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: bound.fd)
        }
    }

    func stop() {
        lock.lock()
        isStopped = true
        let bound = muxBoundSocket
        muxBoundSocket = nil
        let timer = sweepTimer
        sweepTimer = nil
        pendingRoutes.removeAll()
        deniedRoutes.removeAll()
        lock.unlock()

        timer?.cancel()
        if let bound {
            _ = Darwin.shutdown(bound.fd, SHUT_RDWR)
            close(bound.fd)
            SocketIO.safeUnlinkBoundSocket(bound)
        }
        disconnectAll(reason: "daemon stop")
    }

    // MARK: - Testing Helpers for Mux Gateway Routing

    func registerPendingRouteForTesting(pid: pid_t, startMicros: UInt64, tunnelID: UUID, ttl: TimeInterval = 10) {
        let key = ClientRouteKey(pid: pid, startMicros: startMicros)
        let exp = Self.monotonicNowNs() &+ Self.secondsToNs(ttl)
        lock.lock()
        pendingRoutes[key] = PendingRoute(tunnelID: tunnelID, expiresAtNs: exp)
        lock.unlock()
    }

    func registerDeniedRouteForTesting(pid: pid_t, startMicros: UInt64, ttl: TimeInterval = 10) {
        let key = ClientRouteKey(pid: pid, startMicros: startMicros)
        let exp = Self.monotonicNowNs() &+ Self.secondsToNs(ttl)
        lock.lock()
        deniedRoutes[key] = exp
        lock.unlock()
    }

    func registerDirectMasterForTesting(
        muxFeedFD: Int32,
        keyID: UUID = UUID(),
        ttl: TimeInterval = 60,
        originBypassID: UUID? = nil
    ) -> UUID {
        let id = UUID()
        let now = Date()
        let entry = ActiveTunnelEntry(
            id: id,
            routeKey: "test:\(id.uuidString)",
            alias: "test",
            host: "127.0.0.1",
            port: 22,
            user: "test",
            keyID: keyID,
            keyName: "test",
            kexMode: .postQuantum("mlkem768x25519-sha256"),
            pid: -1,
            muxFeedFD: muxFeedFD,
            originBypassID: originBypassID,
            createdAt: now,
            monotonicExpirationNs: Self.monotonicNowNs() &+ Self.secondsToNs(ttl),
            expiresAt: now.addingTimeInterval(ttl),
            multiplexedCount: 0,
            isSingleSession: false
        )
        lock.lock()
        tunnelsByID[id] = entry
        tunnelIDByRouteKey[entry.routeKey] = id
        lock.unlock()
        return id
    }

    func authorizeExistingTunnelJoinForTesting(
        alias: String,
        host: String,
        port: Int,
        user: String,
        routeKey: String,
        record: VaultKeyRecord,
        harness: VerifiedHarnessIdentity
    ) -> Bool {
        let now = Date()
        let entry = ActiveTunnelEntry(
            id: UUID(),
            routeKey: routeKey,
            alias: alias,
            host: host,
            port: port,
            user: user,
            keyID: record.id,
            keyName: record.name,
            kexMode: .postQuantum("mlkem768x25519-sha256"),
            pid: -1,
            muxFeedFD: -1,
            createdAt: now,
            monotonicExpirationNs: Self.monotonicNowNs() &+ Self.secondsToNs(60),
            expiresAt: now.addingTimeInterval(60),
            multiplexedCount: 0,
            isSingleSession: false
        )
        let cfg = ResolvedSSHConfig(alias: alias, hostName: host, port: port, user: user, identityFiles: [], proxyJump: nil, proxyCommand: nil, hostKeyAlias: nil)
        let aclStatus = keyStore.verifyHarnessACLSeal(for: record)
        let inv = ProcessInvocationSnapshot(caller: harness.displayName, command: "ssh \(alias)", redactedCount: 0, processChain: [], cwd: "")
        let res = authorizeExistingTunnelJoin(
            existing: entry,
            config: cfg,
            record: record,
            harness: harness,
            aclSealStatus: aclStatus,
            isHarnessVerified: harness.isCryptographicallyVerified,
            isWhitelisted: false,
            peerVerified: false,
            verifiedPrincipal: harness.canonicalID ?? "unverified",
            invocation: inv
        )
        if case .success = res { return true }
        return false
    }

    func registerDirectMasterForTesting(masterSocketPath: String) -> UUID {
        _ = masterSocketPath
        var sv: [Int32] = [-1, -1]
        _ = Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &sv)
        if sv[1] >= 0 { close(sv[1]) }
        return registerDirectMasterForTesting(muxFeedFD: sv[0])
    }

    /// Rejects empty tokens, leading `-` (OpenSSH CLI option injection), whitespace, or ASCII control chars.
    static func isSafeSSHTargetToken(_ token: String) -> Bool {
        guard !token.isEmpty, token.utf8.count <= 255, !token.hasPrefix("-") else {
            return false
        }
        return token.utf8.allSatisfy { b in
            b > 0x20 && b != 0x7F
        }
    }

    // MARK: - SSH Config Resolution (`vault-ssh -G`)

    private func resolveConfig(for target: String, fallbackHost: String, fallbackPort: Int, fallbackUser: String) -> ResolvedSSHConfig? {
        guard Self.isSafeSSHTargetToken(target),
              FileManager.default.isExecutableFile(atPath: vaultSSHPath) else { return nil }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: vaultSSHPath)
        proc.arguments = ["-F", sshConfigPath, "-G", "--", target]
        var env = ProcessInfo.processInfo.environment
        env["VAULT_SSH_MANAGED_MASTER"] = "1"
        proc.environment = env
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return nil
        }
        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return nil }
        let text = String(decoding: data, as: UTF8.self)

        var hostName = fallbackHost
        var port = fallbackPort
        var user = fallbackUser
        var idFiles: [String] = []
        var proxyJump: String? = nil
        var proxyCommand: String? = nil
        var hostKeyAlias: String? = nil

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let parts = rawLine.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            let val = String(parts[1]).trimmingCharacters(in: .whitespaces)
            switch key {
            case "hostname": hostName = val
            case "port": if let p = Int(val), p > 0 { port = p }
            case "user": user = val
            case "identityfile":
                let expanded = (val as NSString).expandingTildeInPath
                idFiles.append(expanded)
            case "proxyjump":
                if !val.isEmpty && val.lowercased() != "none" { proxyJump = val }
            case "proxycommand":
                if !val.isEmpty && val.lowercased() != "none" { proxyCommand = val }
            case "hostkeyalias":
                if !val.isEmpty && val.lowercased() != "none" { hostKeyAlias = val }
            default:
                break
            }
        }
        return ResolvedSSHConfig(
            alias: target,
            hostName: hostName,
            port: port,
            user: user,
            identityFiles: idFiles,
            proxyJump: proxyJump,
            proxyCommand: proxyCommand,
            hostKeyAlias: hostKeyAlias
        )
    }

    private static func shellSingleQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func matchManagedKey(for config: ResolvedSSHConfig) -> VaultKeyRecord? {
        let exposed = keyStore.sshExposedKeys()
        for idPath in config.identityFiles {
            var candidates = [idPath]
            if !idPath.hasSuffix(".pub") {
                candidates.append(idPath + ".pub")
            }
            for path in candidates {
                guard let raw = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                if let rec = exposed.first(where: { $0.openSSHPublicKeyLine.trimmingCharacters(in: .whitespacesAndNewlines) == trimmed }) {
                    return rec
                }
            }
        }
        return nil
    }

    // MARK: - Pre-Auth Port-Forwarding Detection (Avoids Redundant Mux Touch ID Before Direct Fallback)

    /// Parses OpenSSH client `argv` using `ssh(1)`'s exact option grammar (stopping at `--` or the
    /// destination host before any remote command) to detect port-forwarding invocations (`-L`, `-R`,
    /// `-D`, or `-o LocalForward/RemoteForward/DynamicForward`).
    ///
    /// Because the shared mux gateway intentionally blocks `MUX_C_OPEN_FWD`, returning `.fallbackDirect`
    /// during `Match exec` lets OpenSSH go straight to a standalone direct SSH connection with a single
    /// Touch ID hardware signature instead of prompting once for mux join and a second time on fallback.
    static func sshArgsRequireDirectConnection(_ argv: [String]) -> Bool {
        guard argv.count >= 2 else { return false }
        let optionsWithArg: Set<Character> = [
            "B", "b", "c", "D", "E", "e", "F", "I", "i", "J",
            "L", "l", "m", "O", "o", "P", "p", "Q", "R", "S", "W", "w",
        ]
        let forwardFlags: Set<Character> = ["L", "R", "D"]
        let forwardOptionKeys: Set<String> = ["localforward", "remoteforward", "dynamicforward"]

        func optionValueRequestsForward(_ raw: String) -> Bool {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return false }
            let key: String
            if let sepIdx = trimmed.firstIndex(where: { $0 == "=" || $0 == " " || $0 == "\t" }) {
                key = String(trimmed[..<sepIdx]).lowercased()
            } else {
                key = trimmed.lowercased()
            }
            return forwardOptionKeys.contains(key)
        }

        var i = 1
        while i < argv.count {
            let arg = argv[i]
            if arg == "--" { break }
            guard arg.hasPrefix("-"), arg.count >= 2 else {
                // First positional argument is the destination host; anything after is the remote command.
                break
            }
            let chars = Array(arg.dropFirst())
            var j = 0
            while j < chars.count {
                let ch = chars[j]
                if forwardFlags.contains(ch) {
                    return true
                }
                if optionsWithArg.contains(ch) {
                    let rest = String(chars[(j + 1)...])
                    let optVal: String?
                    if !rest.isEmpty {
                        optVal = rest
                    } else if i + 1 < argv.count {
                        i += 1
                        optVal = argv[i]
                    } else {
                        optVal = nil
                    }
                    if ch == "o", let optVal, optionValueRequestsForward(optVal) {
                        return true
                    }
                    break
                }
                j += 1
            }
            i += 1
        }
        return false
    }

    // MARK: - Ensure Tunnel (Called by `glassvault ssh-ensure`)

    func handleSSHEnsure(
        request req: SSHEnsureRequest,
        harness: VerifiedHarnessIdentity,
        trustPosture: CallerTrustPosture,
        invocation: ProcessInvocationSnapshot
    ) -> SSHEnsureResponse {
        guard FileManager.default.isExecutableFile(atPath: vaultSSHPath) else {
            return SSHEnsureResponse(outcome: .fallbackDirect, message: nil)
        }
        // If the invoking `ssh` requests port forwarding (`-L`/`-R`/`-D` or `-o Local/Remote/DynamicForward`),
        // skip shared mux immediately BEFORE any Touch ID prompt so OpenSSH opens a standalone direct session
        // (1 Touch ID via UnifiedSSHAgent, zero redundant mux-join prompt). Gateway packet blocking stays active.
        if req.sshPID > 1,
           ProcessInspector.processStartMicros(pid: pid_t(req.sshPID)) == req.sshStartMicros {
            let sshArgs = ProcessInspector.readArguments(pid_t(req.sshPID), maxArgs: 64)
            if Self.sshArgsRequireDirectConnection(sshArgs) {
                return SSHEnsureResponse(outcome: .fallbackDirect, message: nil)
            }
        }
        let targetAlias = req.alias.isEmpty ? req.host : req.alias
        guard Self.isSafeSSHTargetToken(req.host),
              Self.isSafeSSHTargetToken(targetAlias) else {
            return SSHEnsureResponse(outcome: .denied, message: "拒绝非法 SSH 目标名称")
        }
        guard let resolved = resolveConfig(
            for: targetAlias,
            fallbackHost: req.host,
            fallbackPort: req.port,
            fallbackUser: req.user
        ) else {
            return SSHEnsureResponse(outcome: .fallbackDirect, message: nil)
        }
        guard matchManagedKey(for: resolved) != nil else {
            return SSHEnsureResponse(outcome: .fallbackDirect, message: nil)
        }

        let clientKey = ClientRouteKey(pid: pid_t(req.sshPID), startMicros: req.sshStartMicros)
        var visited = Set<String>()
        switch ensureTunnelRecursive(
            config: resolved,
            harness: harness,
            trustPosture: trustPosture,
            invocation: invocation,
            visitedAliases: &visited,
            depth: 0
        ) {
        case .success(let tunnelID):
            let expNs = Self.monotonicNowNs() &+ Self.secondsToNs(10)
            lock.lock()
            deniedRoutes.removeValue(forKey: clientKey)
            pendingRoutes[clientKey] = PendingRoute(tunnelID: tunnelID, expiresAtNs: expNs)
            lock.unlock()
            return SSHEnsureResponse(outcome: .ready, message: nil)

        case .fallbackDirect:
            return SSHEnsureResponse(outcome: .fallbackDirect, message: nil)

        case .denied(let msg):
            let expNs = Self.monotonicNowNs() &+ Self.secondsToNs(10)
            lock.lock()
            pendingRoutes.removeValue(forKey: clientKey)
            deniedRoutes[clientKey] = expNs
            lock.unlock()
            return SSHEnsureResponse(outcome: .denied, message: msg)
        }
    }

    private enum InternalEnsureResult {
        case success(UUID)
        case fallbackDirect
        case denied(String)
    }

    private func authorizeExistingTunnelJoin(
        existing: ActiveTunnelEntry,
        config: ResolvedSSHConfig,
        record: VaultKeyRecord,
        harness: VerifiedHarnessIdentity,
        aclSealStatus: SSHACLSealStatus,
        isHarnessVerified: Bool,
        isWhitelisted: Bool,
        peerVerified: Bool,
        verifiedPrincipal: String,
        invocation: ProcessInvocationSnapshot
    ) -> InternalEnsureResult {
        if isWhitelisted {
            auditLog.record(
                category: .ssh,
                credential: SSHWireCodec.comment(for: record),
                target: "复用隧道 · \(existing.alias) → \(existing.targetDisplay)",
                outcome: .approvedLease,
                leaseSummary: "白名单免认证 · \(existing.kexMode.shortBadge)",
                verifiedPrincipal: verifiedPrincipal,
                invocation: invocation
            )
            return .success(existing.id)
        }
        // Non-whitelisted caller must pass 1x authorization before joining existing tunnel
        let resource = LeaseResource.sshKey(id: record.id, name: record.name, callerCategory: "tunnel-join")
        let prepared: PreparedAuthContext
        do {
            prepared = try leaseManager.prepareContext(
                for: resource,
                protection: record.protection,
                reason: "\(harness.displayName) 请求复用 SSH 隧道「\(existing.alias)」",
                requestedTTL: 0,
                callerVerified: false,
                hudBadge: record.algorithm.shortBadge,
                hudPrimary: existing.alias,
                hudSecondary: "\(harness.displayName) 请求复用已建立的隧道",
                hudFooter: "",
                callerDisplay: harness.displayName,
                notificationTitle: nil,
                forcePrompt: true,
                allowLeaseCaching: false,
                allowExistingLeaseReuse: false,
                allowGlobalBypass: peerVerified,
                allowCompanion: record.supportsCompanionUnlock,
                secCodeBadgeText: harness.secCodeDisplayBadge,
                secCodeVerified: isHarnessVerified,
                onDenyAndBlacklist: makeBlacklistClosure(record: record, harness: harness, aclSealStatus: aclSealStatus, invocation: invocation)
            )
        } catch {
            return .denied(error.localizedDescription)
        }
        var finalized = false
        defer {
            if !finalized { leaseManager.abortPrepared(prepared) }
        }
        do {
            try leaseManager.finalizeAndCommit(prepared, deferOneShotInvalidation: true)
            finalized = true
        } catch {
            return .denied(error.localizedDescription)
        }
        defer { leaseManager.releaseDeferredOneShotContext(prepared) }
        guard leaseManager.isGenerationValid(for: prepared), liveTunnel(id: existing.id) != nil else {
            return .denied("授权或目标隧道已失效")
        }
        let shouldAutoWhitelist = peerVerified
            && harness.isEligibleForAutoWhitelist
            && prepared.usedGlobalBypassID == nil
            && (prepared.didEvaluatePolicy || !record.protection.requiresAuthentication)
        if shouldAutoWhitelist {
            _ = try? keyStore.mutateHarnessACL(
                keyID: record.id,
                laContext: record.protection.requiresAuthentication ? prepared.context : nil
            ) { entries in
                HarnessACLHelper.recordAllowedAccess(in: &entries, harness: harness)
            }
        }
        auditLog.record(
            category: .ssh,
            credential: SSHWireCodec.comment(for: record),
            target: "复用隧道 · \(existing.alias) → \(existing.targetDisplay)",
            outcome: prepared.usedGlobalBypassID != nil ? .approvedBypass : (prepared.didEvaluatePolicy ? .approvedBiometric : .unlockedDevice),
            leaseSummary: "已批准加入隧道 · \(existing.kexMode.shortBadge)",
            verifiedPrincipal: verifiedPrincipal,
            invocation: invocation
        )
        return .success(existing.id)
    }

    private func ensureTunnelRecursive(
        config: ResolvedSSHConfig,
        harness: VerifiedHarnessIdentity,
        trustPosture: CallerTrustPosture,
        invocation: ProcessInvocationSnapshot,
        visitedAliases: inout Set<String>,
        depth: Int
    ) -> InternalEnsureResult {
        guard depth <= 4 else {
            return .denied("ProxyJump 层级过深，已拒绝")
        }
        guard let record = matchManagedKey(for: config) else {
            return .fallbackDirect
        }
        let routeKey = "\(config.user)@\(config.hostName):\(config.port)|\(record.id.uuidString)"
        guard visitedAliases.insert(routeKey).inserted else {
            return .denied("检测到 ProxyJump 循环依赖")
        }

        let aclSealStatus = keyStore.verifyHarnessACLSeal(for: record)
        let isHarnessVerified = harness.isCryptographicallyVerified
        let verifiedPrincipal = harness.canonicalID ?? "unverified"
        if aclSealStatus == .invalid {
            auditLog.record(
                category: .ssh,
                credential: SSHWireCodec.comment(for: record),
                target: "\(config.user)@\(config.hostName):\(config.port)",
                outcome: .tamperedBlocked,
                leaseSummary: "访问名单硬件封条校验失败 · 已拦截",
                verifiedPrincipal: verifiedPrincipal,
                invocation: invocation
            )
            return .denied("访问名单硬件封条校验失败")
        }
        let effectiveEntries = record.harnessACL ?? []
        let accessRule = HarnessACLHelper.decision(in: effectiveEntries, for: harness)
        if accessRule == .deny {
            auditLog.record(
                category: .ssh,
                credential: SSHWireCodec.comment(for: record),
                target: "SSH 隧道 · \(config.alias) → \(config.user)@\(config.hostName):\(config.port)",
                outcome: .policyBlocked,
                leaseSummary: "黑名单拦截 · 已禁止 \(harness.displayName) 访问",
                verifiedPrincipal: verifiedPrincipal,
                invocation: invocation
            )
            return .denied("Glass Vault 已禁止「\(harness.displayName)」访问此 SSH 密钥")
        }

        let peerVerified = trustPosture.allowsGlobalBypass && isHarnessVerified
        let isWhitelisted = (accessRule == .allowAfterUnlock)

        // Check existing live tunnel first
        if let existing = liveTunnel(forRouteKey: routeKey) {
            return authorizeExistingTunnelJoin(
                existing: existing,
                config: config,
                record: record,
                harness: harness,
                aclSealStatus: aclSealStatus,
                isHarnessVerified: isHarnessVerified,
                isWhitelisted: isWhitelisted,
                peerVerified: peerVerified,
                verifiedPrincipal: verifiedPrincipal,
                invocation: invocation
            )
        }

        // Ensure ProxyJump tunnel first (zero-disk anonymous stdio forward)
        var jumpEntry: ActiveTunnelEntry? = nil
        if let jumpTarget = config.proxyJump?.split(separator: ",").first.map(String.init), !jumpTarget.isEmpty {
            guard let jumpCfg = resolveConfig(for: jumpTarget, fallbackHost: jumpTarget, fallbackPort: 22, fallbackUser: config.user) else {
                return .denied("无法解析 ProxyJump 目标 \(jumpTarget)")
            }
            switch ensureTunnelRecursive(
                config: jumpCfg,
                harness: harness,
                trustPosture: trustPosture,
                invocation: invocation,
                visitedAliases: &visitedAliases,
                depth: depth + 1
            ) {
            case .success(let jumpID):
                jumpEntry = liveTunnel(id: jumpID)
            case .fallbackDirect:
                break
            case .denied(let msg):
                return .denied(msg)
            }
        }

        establishLock.lock()
        var holdingEstablishLock = true
        defer {
            if holdingEstablishLock { establishLock.unlock() }
        }
        // Re-check after acquiring `establishLock`. Unlock BEFORE authorizing so concurrent callers never deadlock.
        if let raceWinner = liveTunnel(forRouteKey: routeKey) {
            establishLock.unlock()
            holdingEstablishLock = false
            return authorizeExistingTunnelJoin(
                existing: raceWinner,
                config: config,
                record: record,
                harness: harness,
                aclSealStatus: aclSealStatus,
                isHarnessVerified: isHarnessVerified,
                isWhitelisted: isWhitelisted,
                peerVerified: peerVerified,
                verifiedPrincipal: verifiedPrincipal,
                invocation: invocation
            )
        }

        // Prompt 0s instant hardware authentication to establish the new zero-disk `vault-ssh` master tunnel
        let resource = LeaseResource.sshKey(id: record.id, name: record.name, callerCategory: "tunnel")
        let defaultTTL = leaseManager.defaultSSHTTLSeconds
        let prepared: PreparedAuthContext
        do {
            prepared = try leaseManager.prepareContext(
                for: resource,
                protection: record.protection,
                reason: "\(harness.displayName) 希望建立 SSH 隧道「\(config.alias)」",
                requestedTTL: defaultTTL,
                callerVerified: peerVerified,
                hudBadge: record.algorithm.shortBadge,
                hudPrimary: config.alias,
                hudSecondary: "\(harness.displayName) 希望连接 \(config.user)@\(config.hostName)",
                hudFooter: "",
                callerDisplay: harness.displayName,
                notificationTitle: "隧道已建立 · \(config.alias)",
                forcePrompt: false,
                allowLeaseCaching: peerVerified,
                allowExistingLeaseReuse: false,
                allowGlobalBypass: peerVerified,
                allowCompanion: record.supportsCompanionUnlock,
                secCodeBadgeText: harness.secCodeDisplayBadge,
                secCodeVerified: isHarnessVerified,
                onDenyAndBlacklist: makeBlacklistClosure(record: record, harness: harness, aclSealStatus: aclSealStatus, invocation: invocation)
            )
        } catch {
            auditLog.record(
                category: .ssh,
                credential: SSHWireCodec.comment(for: record),
                target: "SSH 隧道 · \(config.alias) → \(config.user)@\(config.hostName):\(config.port)",
                outcome: (error is AuthLeaseError) ? .denied : .error,
                leaseSummary: error.localizedDescription,
                verifiedPrincipal: verifiedPrincipal,
                invocation: invocation
            )
            return .denied(error.localizedDescription)
        }
        var finalized = false
        defer {
            if !finalized { leaseManager.abortPrepared(prepared) }
        }

        // If ProxyJump is active, open an anonymous `MUX_C_NEW_STDIO_FWD` channel over the jump master's socketpair
        var jumpTransportFD: Int32? = nil
        var jumpControlFD: Int32? = nil
        if let jumpEntry {
            guard let fwd = openJumpStdioForward(via: jumpEntry, targetHost: config.hostName, targetPort: config.port) else {
                auditLog.record(
                    category: .ssh,
                    credential: SSHWireCodec.comment(for: record),
                    target: "SSH 隧道 · \(config.alias) → \(config.user)@\(config.hostName):\(config.port)",
                    outcome: .error,
                    leaseSummary: "ProxyJump 匿名转发通道建立失败",
                    verifiedPrincipal: verifiedPrincipal,
                    invocation: invocation
                )
                return .denied("ProxyJump 匿名转发通道建立失败")
            }
            jumpTransportFD = fwd.transportFD
            jumpControlFD = fwd.jumpControlFD
        }
        var consumedJumpFDs = false
        defer {
            if !consumedJumpFDs {
                if let fd = jumpTransportFD, fd >= 0 { close(fd) }
                if let fd = jumpControlFD, fd >= 0 { close(fd) }
            }
        }

        // First attempt: STRICT Post-Quantum KEX over zero-disk anonymous socketpair
        let firstAttempt = launchVaultSSHMaster(
            config: config,
            record: record,
            kexList: Self.strictPQKEX,
            jumpTransportFD: jumpTransportFD,
            laContext: prepared.context
        )

        let launched: LaunchedMaster
        let kexMode: TunnelKEXMode
        switch firstAttempt {
        case .success(let info, let negotiated):
            launched = info
            kexMode = Self.isPostQuantumKEX(negotiated) ? .postQuantum(negotiated) : .classicalFallback(negotiated)

        case .failure(let stderrText):
            if Self.shouldAllowClassicalKEXFallback(stderrText: stderrText) {
                // Re-open fresh jump transport FD if first attempt consumed/closed the jump stream
                if let jumpEntry {
                    if let fd = jumpTransportFD, fd >= 0 { close(fd) }
                    if let fd = jumpControlFD, fd >= 0 { close(fd) }
                    jumpTransportFD = nil
                    jumpControlFD = nil
                    if let fwd = openJumpStdioForward(via: jumpEntry, targetHost: config.hostName, targetPort: config.port) {
                        jumpTransportFD = fwd.transportFD
                        jumpControlFD = fwd.jumpControlFD
                    } else {
                        return .denied("ProxyJump 降级重试通道建立失败")
                    }
                }
                let fallbackAttempt = launchVaultSSHMaster(
                    config: config,
                    record: record,
                    kexList: Self.classicalFallbackKEX,
                    jumpTransportFD: jumpTransportFD,
                    laContext: prepared.context
                )
                switch fallbackAttempt {
                case .success(let info, let negotiated):
                    launched = info
                    kexMode = .classicalFallback(negotiated)
                case .failure(let err2):
                    auditLog.record(
                        category: .ssh,
                        credential: SSHWireCodec.comment(for: record),
                        target: "SSH 隧道 · \(config.alias) → \(config.user)@\(config.hostName):\(config.port)",
                        outcome: .error,
                        leaseSummary: "隧道建立失败",
                        verifiedPrincipal: verifiedPrincipal,
                        invocation: invocation
                    )
                    return .denied("vault-ssh 连接失败：\(Self.summarizeSSHError(err2))")
                }
            } else {
                auditLog.record(
                    category: .ssh,
                    credential: SSHWireCodec.comment(for: record),
                    target: "SSH 隧道 · \(config.alias) → \(config.user)@\(config.hostName):\(config.port)",
                    outcome: .error,
                    leaseSummary: "PQ 建连失败 · 已拒绝非 PQ 降级",
                    verifiedPrincipal: verifiedPrincipal,
                    invocation: invocation
                )
                return .denied("vault-ssh 连接失败：\(Self.summarizeSSHError(stderrText))")
            }
        }
        // Parent copy of `jumpTransportFD` is no longer needed once child inherited it
        if let fd = jumpTransportFD, fd >= 0 { close(fd) }
        jumpTransportFD = nil
        consumedJumpFDs = true

        // Validate generation, global bypass ceiling & deadlines BEFORE publishing tunnel
        let committed: AuthLeaseManager.CommittedSessionLease
        do {
            committed = try leaseManager.commitAndExtractSessionLease(prepared)
            finalized = true
        } catch {
            cleanupFailedMaster(launched: launched, jumpControlFD: jumpControlFD)
            return .denied(error.localizedDescription)
        }
        defer {
            // 0s instant auth model: invalidate ONLY freshly evaluated `LAContext`, NEVER shared Global Bypass!
            if prepared.didEvaluatePolicy {
                prepared.context.invalidate()
            }
        }

        // Re-verify generation and key exposure right before publishing into `tunnelsByID`
        guard leaseManager.isGenerationValid(for: prepared),
              let liveKey = keyStore.key(id: record.id),
              liveKey.exposedToSSHAgent else {
            cleanupFailedMaster(launched: launched, jumpControlFD: jumpControlFD)
            return .denied("授权在建隧期间已撤销")
        }

        // Persist caller into SSH `harnessACL` ONLY when normally approved (NEVER under Global Bypass) and Apple/Team-signed
        let shouldAutoWhitelist = peerVerified
            && harness.isEligibleForAutoWhitelist
            && prepared.usedGlobalBypassID == nil
            && (prepared.didEvaluatePolicy || !record.protection.requiresAuthentication)
        if shouldAutoWhitelist {
            _ = try? keyStore.mutateHarnessACL(
                keyID: record.id,
                laContext: record.protection.requiresAuthentication ? prepared.context : nil
            ) { entries in
                HarnessACLHelper.recordAllowedAccess(in: &entries, harness: harness)
            }
        }

        let tunnelID = UUID()
        let chosenTTL = peerVerified ? committed.ttl : 0
        let wallNow = Date()
        let effectiveTTL = chosenTTL > 0 ? chosenTTL : 120 // Single-session still gets 120s safety cap until mux closes
        let expNs = Self.monotonicNowNs() &+ Self.secondsToNs(effectiveTTL)
        let expWall = wallNow.addingTimeInterval(effectiveTTL)

        let exitSrc = DispatchSource.makeProcessSource(identifier: launched.pid, eventMask: .exit, queue: DispatchQueue.global(qos: .utility))
        exitSrc.setEventHandler { [weak self] in
            var status: Int32 = 0
            _ = waitpid(launched.pid, &status, WNOHANG)
            self?.handleTunnelProcessExited(id: tunnelID)
        }
        exitSrc.resume()

        let entry = ActiveTunnelEntry(
            id: tunnelID,
            routeKey: routeKey,
            alias: config.alias,
            host: config.hostName,
            port: config.port,
            user: config.user,
            keyID: record.id,
            keyName: record.name,
            kexMode: kexMode,
            pid: launched.pid,
            muxFeedFD: launched.muxFeedFD,
            stderrReadFD: launched.stderrReadFD,
            stderrSource: launched.stderrSource,
            exitSource: exitSrc,
            jumpControlFD: jumpControlFD,
            originBypassID: committed.originBypassID,
            createdAt: wallNow,
            monotonicExpirationNs: expNs,
            expiresAt: expWall,
            multiplexedCount: 0,
            isSingleSession: (chosenTTL <= 0)
        )

        var replacedEntry: ActiveTunnelEntry? = nil
        lock.lock()
        if let oldID = tunnelIDByRouteKey.removeValue(forKey: routeKey),
           let oldEntry = tunnelsByID.removeValue(forKey: oldID) {
            replacedEntry = oldEntry
        }
        tunnelsByID[tunnelID] = entry
        tunnelIDByRouteKey[routeKey] = tunnelID
        publishLocked()
        lock.unlock()
        if let replacedEntry {
            terminateTunnelEntry(replacedEntry)
        }

        let leaseSummary: String
        if committed.originBypassID != nil {
            leaseSummary = "全局免验证 vault-ssh 隧道 · 保活 \(AuthLeaseManager.formatRemaining(Int(effectiveTTL))) · \(kexMode.shortBadge)"
        } else if chosenTTL > 0 {
            leaseSummary = "新建 vault-ssh 隧道 · 保活 \(AuthLeaseManager.formatRemaining(Int(chosenTTL))) · \(kexMode.shortBadge)"
        } else {
            leaseSummary = "单次 vault-ssh 隧道 · \(kexMode.shortBadge)"
        }
        auditLog.record(
            category: .ssh,
            credential: SSHWireCodec.comment(for: record),
            target: "SSH 隧道 · \(config.alias) → \(config.user)@\(config.hostName):\(config.port)",
            outcome: prepared.usedGlobalBypassID != nil ? .approvedBypass : (prepared.didEvaluatePolicy ? .approvedBiometric : .unlockedDevice),
            leaseSummary: leaseSummary,
            verifiedPrincipal: verifiedPrincipal,
            invocation: invocation
        )
        return .success(tunnelID)
    }

    private func cleanupFailedMaster(launched: LaunchedMaster, jumpControlFD: Int32?) {
        launched.stderrSource?.cancel()
        if launched.stderrSource == nil && launched.stderrReadFD >= 0 { close(launched.stderrReadFD) }
        if launched.muxFeedFD >= 0 { close(launched.muxFeedFD) }
        if let jfd = jumpControlFD, jfd >= 0 { close(jfd) }
        if launched.pid > 0 {
            _ = kill(launched.pid, SIGTERM)
            usleep(100_000)
            var status: Int32 = 0
            if waitpid(launched.pid, &status, WNOHANG) == 0 {
                _ = kill(launched.pid, SIGKILL)
                _ = waitpid(launched.pid, &status, 0)
            }
        }
    }

    private func makeBlacklistClosure(
        record: VaultKeyRecord,
        harness: VerifiedHarnessIdentity,
        aclSealStatus: SSHACLSealStatus,
        invocation: ProcessInvocationSnapshot
    ) -> (() -> Void)? {
        guard harness.isCryptographicallyVerified else { return nil }
        let ks = keyStore
        let lm = leaseManager
        let log = auditLog
        let principal = harness.canonicalID ?? "unverified"
        return {
            let writeDeny = { (ctx: LAContext?) throws in
                _ = try ks.mutateHarnessACL(
                    keyID: record.id,
                    laContext: ctx
                ) { entries in
                    HarnessACLHelper.setRule(.deny, in: &entries, harness: harness)
                }
            }
            var ok = false
            if !record.protection.requiresAuthentication {
                ok = ((try? writeDeny(nil)) != nil)
            } else {
                let res = LeaseResource.sshKey(id: record.id, name: record.name, callerCategory: "ui-acl")
                if let prep = try? lm.prepareContext(
                    for: res,
                    protection: record.protection,
                    reason: "确认拉黑「\(harness.displayName)」并签发「\(record.name)」名单硬件封条",
                    requestedTTL: 0,
                    callerVerified: false,
                    hudBadge: record.algorithm.shortBadge,
                    hudPrimary: "拉黑 \(harness.displayName)",
                    hudSecondary: "确认将其写入「\(record.name)」黑名单",
                    hudFooter: "",
                    callerDisplay: harness.displayName,
                    notificationTitle: nil,
                    forcePrompt: true,
                    allowLeaseCaching: false,
                    allowExistingLeaseReuse: false,
                    allowGlobalBypass: false,
                    allowCompanion: record.supportsCompanionUnlock
                ) {
                    defer { lm.abortPrepared(prep) }
                    ok = ((try? writeDeny(prep.context)) != nil)
                }
            }
            if ok {
                self.disconnectTunnels(forKeyID: record.id, reason: "caller blacklisted")
                lm.lockBaseResource("ssh:\(record.id.uuidString)")
            }
            log.record(
                category: .ssh,
                credential: SSHWireCodec.comment(for: record),
                target: "SSH 隧道黑名单",
                outcome: ok ? .policyBlocked : .denied,
                leaseSummary: ok ? "用户在审批弹窗拉黑 · \(harness.secCodeDisplayBadge)" : "拉黑未完成",
                verifiedPrincipal: principal,
                invocation: invocation
            )
        }
    }

    private struct LaunchedMaster {
        let pid: pid_t
        let muxFeedFD: Int32
        let stderrReadFD: Int32
        let stderrSource: DispatchSourceRead?
    }

    private enum MasterLaunchResult {
        case success(LaunchedMaster, String)
        case failure(String)
    }

    private static func sendFD(_ fdToSend: Int32, over controlFD: Int32) -> Bool {
        var oneByte: UInt8 = 0x46 // 'F'
        let space = cmsgSpace(fdCount: 1)
        let len = cmsgLen(fdCount: 1)
        var ctrl = [UInt8](repeating: 0, count: space)
        let sent: Int = withUnsafeMutablePointer(to: &oneByte) { bp in
            var iov = iovec(iov_base: bp, iov_len: 1)
            return withUnsafeMutablePointer(to: &iov) { iovPtr in
                ctrl.withUnsafeMutableBytes { ctrlRaw in
                    var msg = msghdr()
                    msg.msg_iov = iovPtr
                    msg.msg_iovlen = 1
                    msg.msg_control = ctrlRaw.baseAddress
                    msg.msg_controllen = socklen_t(space)
                    if let cmsg = ctrlRaw.baseAddress?.assumingMemoryBound(to: cmsghdr.self) {
                        cmsg.pointee.cmsg_len = socklen_t(len)
                        cmsg.pointee.cmsg_level = SOL_SOCKET
                        cmsg.pointee.cmsg_type = SCM_RIGHTS
                        var f = fdToSend
                        memcpy(UnsafeMutableRawPointer(cmsg).advanced(by: cmsgHeaderLen), &f, MemoryLayout<Int32>.size)
                    }
                    let dl = monotonicNowNs() &+ 2_000_000_000
                    while true {
                        let n = Darwin.sendmsg(controlFD, &msg, 0)
                        if n == 1 { return 1 }
                        if n < 0 && (errno == EINTR) { continue }
                        if n < 0 && (errno == EAGAIN) && SocketIO.waitForIO(fd: controlFD, events: POLLOUT, deadlineNs: dl) { continue }
                        return -1
                    }
                }
            }
        }
        return sent == 1
    }

    private static func sendMuxString(_ s: String, into data: inout Data) {
        let bytes = Data(s.utf8)
        appendUInt32BE(UInt32(bytes.count), to: &data)
        data.append(bytes)
    }

    private func openJumpStdioForward(
        via jumpEntry: ActiveTunnelEntry,
        targetHost: String,
        targetPort: Int
    ) -> (transportFD: Int32, jumpControlFD: Int32)? {
        var ctrlPair: [Int32] = [-1, -1]
        var dataPair: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &ctrlPair) == 0 else { return nil }
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &dataPair) == 0 else {
            close(ctrlPair[0]); close(ctrlPair[1])
            return nil
        }
        for fd in ctrlPair + dataPair { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }

        let fed = jumpEntry.feedLock.withLockUnchecked { () -> Bool in
            guard jumpEntry.muxFeedFD >= 0 else { return false }
            return Self.sendFD(ctrlPair[1], over: jumpEntry.muxFeedFD)
        }
        close(ctrlPair[1])
        guard fed else {
            close(ctrlPair[0]); close(dataPair[0]); close(dataPair[1])
            return nil
        }

        // Speak OpenSSH mux v4: HELLO -> MUX_C_NEW_STDIO_FWD (passes `dataPair[1]` twice for stdin/stdout)
        guard let masterHello = Self.readMuxPacket(fd: ctrlPair[0], timeoutMs: 3_000),
              Self.readUInt32BE(masterHello, at: 0) == Self.muxMsgHello else {
            close(ctrlPair[0]); close(dataPair[0]); close(dataPair[1])
            return nil
        }
        var clientHello = Data()
        Self.appendUInt32BE(Self.muxMsgHello, to: &clientHello)
        Self.appendUInt32BE(4, to: &clientHello)
        guard Self.writeMuxPacket(fd: ctrlPair[0], payload: clientHello) else {
            close(ctrlPair[0]); close(dataPair[0]); close(dataPair[1])
            return nil
        }
        var fwdReq = Data()
        Self.appendUInt32BE(Self.muxCNewStdioFwd, to: &fwdReq)
        Self.appendUInt32BE(1, to: &fwdReq)
        Self.sendMuxString("", into: &fwdReq) // reserved
        Self.sendMuxString(targetHost, into: &fwdReq)
        Self.appendUInt32BE(UInt32(targetPort), to: &fwdReq)
        guard Self.writeMuxPacket(fd: ctrlPair[0], payload: fwdReq),
              Self.sendFD(dataPair[1], over: ctrlPair[0]),
              Self.sendFD(dataPair[1], over: ctrlPair[0]) else {
            close(ctrlPair[0]); close(dataPair[0]); close(dataPair[1])
            return nil
        }
        close(dataPair[1])
        guard let reply = Self.readMuxPacket(fd: ctrlPair[0], timeoutMs: 10_000),
              Self.readUInt32BE(reply, at: 0) == Self.muxSSessionOpened else {
            close(ctrlPair[0]); close(dataPair[0])
            return nil
        }
        return (transportFD: dataPair[0], jumpControlFD: ctrlPair[0])
    }

    private func launchVaultSSHMaster(
        config: ResolvedSSHConfig,
        record: VaultKeyRecord,
        kexList: String,
        jumpTransportFD: Int32?,
        laContext: LAContext
    ) -> MasterLaunchResult {
        var feedPair: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &feedPair) == 0 else {
            return .failure("socketpair failed (errno \(errno))")
        }
        var errPipe: [Int32] = [-1, -1]
        guard Darwin.pipe(&errPipe) == 0 else {
            close(feedPair[0]); close(feedPair[1])
            return .failure("pipe failed (errno \(errno))")
        }
        for fd in feedPair + errPipe { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }

        var args: [String] = [
            vaultSSHPath,
            "-F", sshConfigPath,
            "-v",
            "-M",
            "-N",
            "-o", "ControlPath=none",
            "-o", "ControlPersist=no",
            "-o", "PermitLocalCommand=no",
            "-o", "ForwardAgent=no",
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-o", "IdentityAgent=\(sshAgentSocketPath)",
            "-o", "IdentitiesOnly=yes",
            "-o", "KexAlgorithms=\(kexList)",
        ]
        guard Self.isSafeSSHTargetToken(config.alias) else {
            close(feedPair[0]); close(feedPair[1])
            close(errPipe[0]); close(errPipe[1])
            return .failure("unsafe ssh target alias")
        }
        if jumpTransportFD != nil {
            args.append(contentsOf: ["-o", "ProxyJump=none", "-o", "ProxyCommand=-"])
        }
        args.append("--")
        args.append(config.alias)

        var env = ProcessInfo.processInfo.environment
        env["VAULT_SSH_MANAGED_MASTER"] = "1"
        env["SSH_AUTH_SOCK"] = sshAgentSocketPath
        env["GLASSVAULT_MUX_FEED_FD"] = "3"

        var fileActions: posix_spawn_file_actions_t? = nil
        guard posix_spawn_file_actions_init(&fileActions) == 0 else {
            for fd in feedPair + errPipe { close(fd) }
            return .failure("posix_spawn_file_actions_init failed")
        }
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        let ioOK: Bool = {
            if let jfd = jumpTransportFD {
                if posix_spawn_file_actions_adddup2(&fileActions, jfd, STDIN_FILENO) != 0 { return false }
                if posix_spawn_file_actions_adddup2(&fileActions, jfd, STDOUT_FILENO) != 0 { return false }
            } else {
                if posix_spawn_file_actions_addopen(&fileActions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) != 0 { return false }
                if posix_spawn_file_actions_addopen(&fileActions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) != 0 { return false }
            }
            if posix_spawn_file_actions_adddup2(&fileActions, errPipe[1], STDERR_FILENO) != 0 { return false }
            if posix_spawn_file_actions_adddup2(&fileActions, feedPair[1], 3) != 0 { return false }
            return true
        }()
        guard ioOK else {
            for fd in feedPair + errPipe { close(fd) }
            return .failure("failed to prepare vault-ssh spawn file actions")
        }

        var spawnAttr: posix_spawnattr_t? = nil
        guard posix_spawnattr_init(&spawnAttr) == 0 else {
            for fd in feedPair + errPipe { close(fd) }
            return .failure("posix_spawnattr_init failed")
        }
        defer { posix_spawnattr_destroy(&spawnAttr) }
        _ = posix_spawnattr_setflags(&spawnAttr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))

        var cArgv: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) } + [nil]
        var cEnvp: [UnsafeMutablePointer<CChar>?] = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer {
            for p in cArgv { if let p { free(p) } }
            for p in cEnvp { if let p { free(p) } }
        }

        var childPID: pid_t = 0
        let spawnRC = Darwin.posix_spawn(&childPID, vaultSSHPath, &fileActions, &spawnAttr, &cArgv, &cEnvp)
        close(feedPair[1])
        close(errPipe[1])
        guard spawnRC == 0, childPID > 0 else {
            close(feedPair[0])
            close(errPipe[0])
            return .failure("posix_spawn vault-ssh failed (rc=\(spawnRC))")
        }

        // Continuously drain stderr asynchronously so `vault-ssh -v` never stalls on a full 64 KB pipe buffer.
        _ = SocketIO.configureStream(errPipe[0])
        let stderrBuf = OSAllocatedUnfairLock(initialState: Data())
        let capturingStderr = OSAllocatedUnfairLock(initialState: true)
        let errReadFD = errPipe[0]
        let errSrc = DispatchSource.makeReadSource(fileDescriptor: errReadFD, queue: DispatchQueue.global(qos: .utility))
        errSrc.setEventHandler {
            var tmp = [UInt8](repeating: 0, count: 4096)
            while true {
                let n = Darwin.read(errReadFD, &tmp, tmp.count)
                if n > 0 {
                    if capturingStderr.withLockUnchecked({ $0 }) {
                        stderrBuf.withLockUnchecked { buf in
                            if buf.count < 65_536 {
                                buf.append(contentsOf: tmp[0..<n])
                            }
                        }
                    }
                } else if n == 0 {
                    errSrc.cancel()
                    break
                } else if errno == EAGAIN || errno == EINTR {
                    break
                } else {
                    errSrc.cancel()
                    break
                }
            }
        }
        errSrc.setCancelHandler {
            close(errReadFD)
        }
        errSrc.resume()

        sshAgent.registerManagedTunnelHandshake(vaultSSHPID: childPID, keyID: record.id, laContext: laContext, expiresIn: 30)

        // Wait for single ready byte `'R'` written by patched `vault-ssh` `muxserver_listen` over `feedPair[0]`
        let deadlineNs = Self.monotonicNowNs() &+ 20_000_000_000
        var ready = false
        while Self.monotonicNowNs() < deadlineNs {
            let remMs = max(1, min(200, Int((deadlineNs - Self.monotonicNowNs()) / 1_000_000)))
            var pfd = pollfd(fd: feedPair[0], events: Int16(POLLIN), revents: 0)
            let pr = Darwin.poll(&pfd, 1, Int32(remMs))
            if pr > 0 {
                var b: UInt8 = 0
                let rn = Darwin.read(feedPair[0], &b, 1)
                if rn == 1 && b == 0x52 { // 'R'
                    ready = true
                    break
                }
                if rn <= 0 && errno != EINTR && errno != EAGAIN {
                    break
                }
            } else if pr < 0 && errno != EINTR {
                break
            }
        }

        sshAgent.unregisterManagedTunnelHandshake(vaultSSHPID: childPID)
        capturingStderr.withLockUnchecked { $0 = false }

        if ready {
            // Brief settle so any final KEX debug line is flushed into `stderrBuf`
            usleep(15_000)
            let captured = String(decoding: stderrBuf.withLockUnchecked { $0 }, as: UTF8.self)
            let negotiated = Self.parseNegotiatedKEX(fromStderr: captured) ?? kexList.split(separator: ",").first.map(String.init) ?? "unknown"
            return .success(LaunchedMaster(pid: childPID, muxFeedFD: feedPair[0], stderrReadFD: errReadFD, stderrSource: errSrc), negotiated)
        }

        close(feedPair[0])
        _ = kill(childPID, SIGTERM)
        usleep(100_000)
        var status: Int32 = 0
        if waitpid(childPID, &status, WNOHANG) == 0 {
            _ = kill(childPID, SIGKILL)
            _ = waitpid(childPID, &status, 0)
        }
        usleep(20_000)
        let captured = String(decoding: stderrBuf.withLockUnchecked { $0 }, as: UTF8.self)
        errSrc.cancel()
        return .failure(captured.isEmpty ? "vault-ssh exited unexpectedly" : captured)
    }

    private static func summarizeSSHError(_ raw: String) -> String {
        let lines = raw.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        if let hit = lines.last(where: { $0.contains("no matching") || $0.contains("Permission denied") || $0.contains("Connection refused") || $0.contains("timed out") || $0.contains("Host key verification failed") }) {
            return String(hit.prefix(160))
        }
        return String((lines.last ?? "unknown error").prefix(160))
    }

    // MARK: - Mux Gateway (`~/.local/run/glassvault/mux`) Accept & Bidirectional `SCM_RIGHTS` FD Relay

    private func acceptLoop(listenFD: Int32) {
        while true {
            let stopped = lock.withLockUnchecked { isStopped }
            if stopped { break }
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                if lock.withLockUnchecked({ isStopped }) { break }
                usleep(30_000)
                continue
            }
            guard SocketIO.configureStream(clientFD) else {
                close(clientFD)
                continue
            }
            relayQueue.async { [weak self] in
                self?.handleMuxClient(clientFD: clientFD)
            }
        }
    }

    private func handleMuxClient(clientFD: Int32) {
        guard SocketIO.verifySameUIDPeer(fd: clientFD),
              let peerPID = ProcessInspector.resolvePeerPID(fd: clientFD),
              let peerStart = ProcessInspector.processStartMicros(pid: peerPID) else {
            close(clientFD)
            return
        }
        let key = ClientRouteKey(pid: peerPID, startMicros: peerStart)
        let nowNs = Self.monotonicNowNs()

        var matchedTunnel: ActiveTunnelEntry? = nil
        lock.lock()
        pendingRoutes = pendingRoutes.filter { $0.value.expiresAtNs > nowNs }
        deniedRoutes = deniedRoutes.filter { $0.value > nowNs }
        if deniedRoutes.removeValue(forKey: key) != nil {
            lock.unlock()
            handleDeniedMuxClient(clientFD: clientFD)
            close(clientFD)
            return
        }
        if let route = pendingRoutes.removeValue(forKey: key),
           let entry = tunnelsByID[route.tunnelID] {
            entry.multiplexedCount += 1
            matchedTunnel = entry
            publishLocked()
        }
        lock.unlock()

        guard let entry = matchedTunnel else {
            close(clientFD)
            return
        }

        // Create an anonymous socketpair and feed the remote end directly into `vault-ssh`'s zero-disk mux loop
        var bridgePair: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &bridgePair) == 0 else {
            close(clientFD)
            return
        }
        _ = fcntl(bridgePair[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(bridgePair[1], F_SETFD, FD_CLOEXEC)
        let fed = entry.feedLock.withLockUnchecked { () -> Bool in
            guard entry.muxFeedFD >= 0 else { return false }
            return Self.sendFD(bridgePair[1], over: entry.muxFeedFD)
        }
        close(bridgePair[1])
        guard fed else {
            close(bridgePair[0])
            close(clientFD)
            return
        }
        let masterFD = bridgePair[0]
        _ = SocketIO.configureStream(masterFD)

        // Inspect initial OpenSSH mux v4 HELLO + first command packet to block forbidden forwarding / control ops at gateway
        guard performGatewayFirstPacketPolicyCheck(clientFD: clientFD, masterFD: masterFD, entry: entry) else {
            close(clientFD)
            close(masterFD)
            lock.lock()
            let shouldDropSingle = entry.isSingleSession && entry.activeBridgeFDs.isEmpty
            if shouldDropSingle {
                tunnelsByID.removeValue(forKey: entry.id)
                if tunnelIDByRouteKey[entry.routeKey] == entry.id {
                    tunnelIDByRouteKey.removeValue(forKey: entry.routeKey)
                }
                publishLocked()
            }
            lock.unlock()
            if shouldDropSingle {
                terminateTunnelEntry(entry)
            }
            return
        }

        lock.lock()
        let alreadyTerminated = entry.isTerminated
        if !alreadyTerminated {
            entry.activeBridgeFDs.insert(clientFD)
            entry.activeBridgeFDs.insert(masterFD)
        }
        lock.unlock()
        if alreadyTerminated {
            close(clientFD)
            close(masterFD)
            return
        }

        relayBidirectionalWithSCMRights(fdA: clientFD, fdB: masterFD)

        lock.lock()
        entry.activeBridgeFDs.remove(clientFD)
        entry.activeBridgeFDs.remove(masterFD)
        let shouldTearDownSingle = entry.isSingleSession && !entry.isTerminated && entry.activeBridgeFDs.isEmpty
        if shouldTearDownSingle {
            tunnelsByID.removeValue(forKey: entry.id)
            if tunnelIDByRouteKey[entry.routeKey] == entry.id {
                tunnelIDByRouteKey.removeValue(forKey: entry.routeKey)
            }
            publishLocked()
        }
        lock.unlock()

        close(clientFD)
        close(masterFD)

        if shouldTearDownSingle {
            terminateTunnelEntry(entry)
        }
    }

    // MARK: - OpenSSH Mux v4 Clean Deny Handshake (prevents OpenSSH direct fallback)

    private static let muxMsgHello: UInt32 = 0x0000_0001
    private static let muxCNewSession: UInt32 = 0x1000_0002
    private static let muxCAliveCheck: UInt32 = 0x1000_0004
    private static let muxCTerminate: UInt32 = 0x1000_0005
    private static let muxCOpenFwd: UInt32 = 0x1000_0006
    private static let muxCCloseFwd: UInt32 = 0x1000_0007
    private static let muxCNewStdioFwd: UInt32 = 0x1000_0008
    private static let muxCStopListening: UInt32 = 0x1000_0009
    private static let muxCProxy: UInt32 = 0x1000_000f
    private static let muxSOk: UInt32 = 0x8000_0001
    private static let muxSPermissionDenied: UInt32 = 0x8000_0002
    private static let muxSExitMessage: UInt32 = 0x8000_0004
    private static let muxSAlive: UInt32 = 0x8000_0005
    private static let muxSSessionOpened: UInt32 = 0x8000_0006

    private static let forbiddenGatewayMuxCommands: Set<UInt32> = [
        muxCOpenFwd,
        muxCCloseFwd,
        muxCTerminate,
        muxCStopListening,
        muxCProxy,
    ]

    /// Exchanges mux v4 HELLO and inspects the client's first request packet before entering raw relay,
    /// blocking port-forwarding / terminate / stop-listening / proxy commands at the gateway boundary.
    private func performGatewayFirstPacketPolicyCheck(clientFD: Int32, masterFD: Int32, entry: ActiveTunnelEntry) -> Bool {
        guard let masterHello = Self.readMuxPacket(fd: masterFD, timeoutMs: 2_500),
              Self.writeMuxPacket(fd: clientFD, payload: masterHello),
              let clientHello = Self.readMuxPacket(fd: clientFD, timeoutMs: 2_500),
              Self.writeMuxPacket(fd: masterFD, payload: clientHello) else {
            return false
        }
        // Inspect up to 4 initial control messages (handles `MUX_C_ALIVE_CHECK` before the real request)
        for _ in 0..<4 {
            guard let pkt = Self.readMuxPacket(fd: clientFD, timeoutMs: 5_000),
                  let type = Self.readUInt32BE(pkt, at: 0) else {
                return false
            }
            if Self.forbiddenGatewayMuxCommands.contains(type) {
                let rid = Self.readUInt32BE(pkt, at: 4) ?? 0
                let reasonBytes = Data("Blocked by Glass Vault mux policy".utf8)
                var reply = Data()
                Self.appendUInt32BE(Self.muxSPermissionDenied, to: &reply)
                Self.appendUInt32BE(rid, to: &reply)
                Self.appendUInt32BE(UInt32(reasonBytes.count), to: &reply)
                reply.append(reasonBytes)
                _ = Self.writeMuxPacket(fd: clientFD, payload: reply)
                auditLog.record(
                    category: .ssh,
                    credential: entry.keyName,
                    target: "SSH 隧道网关拦截 · \(entry.alias)",
                    outcome: .policyBlocked,
                    leaseSummary: String(format: "已阻断非预期 mux 控制请求 0x%08x", type),
                    verifiedPrincipal: "mux-gateway",
                    invocation: ProcessInvocationSnapshot(caller: "mux-gateway", command: "ssh mux control", redactedCount: 0, processChain: [], cwd: "")
                )
                return false
            }
            guard Self.writeMuxPacket(fd: masterFD, payload: pkt) else {
                return false
            }
            if type == Self.muxCAliveCheck {
                guard let aliveReply = Self.readMuxPacket(fd: masterFD, timeoutMs: 2_500),
                      Self.writeMuxPacket(fd: clientFD, payload: aliveReply) else {
                    return false
                }
                continue
            }
            // Normal session / stdio forward / ext-info proceeds into raw bidirectional `SCM_RIGHTS` relay
            return true
        }
        return true
    }

    private static func appendUInt32BE(_ value: UInt32, to data: inout Data) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    private static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= data.count else { return nil }
        return data.withUnsafeBytes { raw in
            let b0 = UInt32(raw[offset])
            let b1 = UInt32(raw[offset + 1])
            let b2 = UInt32(raw[offset + 2])
            let b3 = UInt32(raw[offset + 3])
            return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
        }
    }

    private static func readExact(fd: Int32, count: Int, deadlineNs: UInt64) -> Data? {
        var out = Data()
        out.reserveCapacity(count)
        var buf = [UInt8](repeating: 0, count: min(count, 4096))
        while out.count < count {
            guard SocketIO.waitForIO(fd: fd, events: POLLIN, deadlineNs: deadlineNs) else { return nil }
            let want = min(buf.count, count - out.count)
            let n = Darwin.read(fd, &buf, want)
            if n > 0 {
                out.append(contentsOf: buf[0..<n])
            } else if n == 0 {
                return nil
            } else if errno != EINTR && errno != EAGAIN {
                return nil
            }
        }
        return out
    }

    private static func readMuxPacket(fd: Int32, timeoutMs: UInt64) -> Data? {
        let deadlineNs = Self.monotonicNowNs() &+ timeoutMs * 1_000_000
        guard let lenData = readExact(fd: fd, count: 4, deadlineNs: deadlineNs),
              let len = readUInt32BE(lenData, at: 0),
              len >= 4, len <= 65_536 else {
            return nil
        }
        return readExact(fd: fd, count: Int(len), deadlineNs: deadlineNs)
    }

    @discardableResult
    private static func writeMuxPacket(fd: Int32, payload: Data) -> Bool {
        var frame = Data()
        frame.reserveCapacity(4 + payload.count)
        appendUInt32BE(UInt32(payload.count), to: &frame)
        frame.append(payload)
        let deadlineNs = Self.monotonicNowNs() &+ 2_000_000_000
        return SocketIO.sendAll(fd: fd, data: frame, deadlineNs: deadlineNs)
    }

    private static func drainOneMMFD(fd: Int32, timeoutMs: UInt64) {
        let deadlineNs = Self.monotonicNowNs() &+ timeoutMs * 1_000_000
        guard SocketIO.waitForIO(fd: fd, events: POLLIN, deadlineNs: deadlineNs) else { return }
        var oneByte: UInt8 = 0
        let space = Self.cmsgSpace(fdCount: 1)
        var ctrl = [UInt8](repeating: 0, count: space)
        withUnsafeMutablePointer(to: &oneByte) { bp in
            var iov = iovec(iov_base: bp, iov_len: 1)
            withUnsafeMutablePointer(to: &iov) { iovPtr in
                ctrl.withUnsafeMutableBytes { ctrlRaw in
                    var msg = msghdr()
                    msg.msg_iov = iovPtr
                    msg.msg_iovlen = 1
                    msg.msg_control = ctrlRaw.baseAddress
                    msg.msg_controllen = socklen_t(ctrlRaw.count)
                    while true {
                        let n = Darwin.recvmsg(fd, &msg, 0)
                        if n < 0 && errno == EINTR { continue }
                        if n >= 0 && msg.msg_controllen >= socklen_t(Self.cmsgLen(fdCount: 1)),
                           let cmsg = ctrlRaw.baseAddress?.assumingMemoryBound(to: cmsghdr.self),
                           cmsg.pointee.cmsg_level == SOL_SOCKET,
                           cmsg.pointee.cmsg_type == SCM_RIGHTS,
                           Int(cmsg.pointee.cmsg_len) >= Self.cmsgLen(fdCount: 1) {
                            let rawBytes = min(Int(cmsg.pointee.cmsg_len), Int(msg.msg_controllen)) - Self.cmsgHeaderLen
                            let count = max(0, min(Self.maxTransferredFDs, rawBytes / MemoryLayout<Int32>.size))
                            let dataPtr = UnsafeRawPointer(cmsg).advanced(by: Self.cmsgHeaderLen)
                            for i in 0..<count {
                                var rfd: Int32 = -1
                                memcpy(&rfd, dataPtr.advanced(by: i * MemoryLayout<Int32>.size), MemoryLayout<Int32>.size)
                                if rfd >= 0 { close(rfd) }
                            }
                        }
                        break
                    }
                }
            }
        }
    }

    private func handleDeniedMuxClient(clientFD: Int32) {
        // Initial 500 ms timeout ensures non-mux raw probes still receive a prompt EOF.
        guard let hello = Self.readMuxPacket(fd: clientFD, timeoutMs: 500),
              let helloType = Self.readUInt32BE(hello, at: 0), helloType == Self.muxMsgHello,
              let ver = Self.readUInt32BE(hello, at: 4) else {
            return
        }
        var helloReply = Data()
        Self.appendUInt32BE(Self.muxMsgHello, to: &helloReply)
        Self.appendUInt32BE(ver, to: &helloReply)
        guard Self.writeMuxPacket(fd: clientFD, payload: helloReply) else { return }

        for _ in 0..<8 {
            guard let pkt = Self.readMuxPacket(fd: clientFD, timeoutMs: 2_000),
                  let type = Self.readUInt32BE(pkt, at: 0) else {
                return
            }
            switch type {
            case Self.muxCAliveCheck:
                guard let rid = Self.readUInt32BE(pkt, at: 4) else { return }
                var reply = Data()
                Self.appendUInt32BE(Self.muxSAlive, to: &reply)
                Self.appendUInt32BE(rid, to: &reply)
                Self.appendUInt32BE(UInt32(getpid()), to: &reply)
                guard Self.writeMuxPacket(fd: clientFD, payload: reply) else { return }

            case Self.muxCOpenFwd:
                guard let rid = Self.readUInt32BE(pkt, at: 4) else { return }
                var reply = Data()
                Self.appendUInt32BE(Self.muxSOk, to: &reply)
                Self.appendUInt32BE(rid, to: &reply)
                guard Self.writeMuxPacket(fd: clientFD, payload: reply) else { return }

            case Self.muxCNewSession:
                guard let rid = Self.readUInt32BE(pkt, at: 4) else { return }
                for _ in 0..<3 { Self.drainOneMMFD(fd: clientFD, timeoutMs: 2_000) }
                var opened = Data()
                Self.appendUInt32BE(Self.muxSSessionOpened, to: &opened)
                Self.appendUInt32BE(rid, to: &opened)
                Self.appendUInt32BE(1, to: &opened)
                _ = Self.writeMuxPacket(fd: clientFD, payload: opened)
                var exitMsg = Data()
                Self.appendUInt32BE(Self.muxSExitMessage, to: &exitMsg)
                Self.appendUInt32BE(1, to: &exitMsg)
                Self.appendUInt32BE(255, to: &exitMsg)
                _ = Self.writeMuxPacket(fd: clientFD, payload: exitMsg)
                return

            case Self.muxCNewStdioFwd:
                guard let rid = Self.readUInt32BE(pkt, at: 4) else { return }
                for _ in 0..<2 { Self.drainOneMMFD(fd: clientFD, timeoutMs: 2_000) }
                let msgBytes = Data("denied by Glass Vault".utf8)
                var denied = Data()
                Self.appendUInt32BE(Self.muxSPermissionDenied, to: &denied)
                Self.appendUInt32BE(rid, to: &denied)
                Self.appendUInt32BE(UInt32(msgBytes.count), to: &denied)
                denied.append(msgBytes)
                _ = Self.writeMuxPacket(fd: clientFD, payload: denied)
                return

            default:
                return
            }
        }
    }

    private func connectUnixSocket(path: String) -> Int32 {
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: sockaddr_un().sun_path) else {
            return -1
        }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return -1 }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in pathBytes.enumerated() { raw[i] = b }
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            close(fd)
            return -1
        }
        return fd
    }

    private func relayBidirectionalWithSCMRights(fdA: Int32, fdB: Int32) {
        var fds = [
            pollfd(fd: fdA, events: Int16(POLLIN), revents: 0),
            pollfd(fd: fdB, events: Int16(POLLIN), revents: 0),
        ]
        var buf = [UInt8](repeating: 0, count: 16_384)
        let maxSpace = Self.cmsgSpace(fdCount: Self.maxTransferredFDs)
        var ctrl = [UInt8](repeating: 0, count: maxSpace)

        while true {
            fds[0].revents = 0
            fds[1].revents = 0
            let pr = Darwin.poll(&fds, 2, 1000)
            if pr < 0 {
                if errno == EINTR { continue }
                break
            }
            if pr == 0 {
                if lock.withLockUnchecked({ isStopped }) { break }
                continue
            }
            for (srcIdx, dstFD) in [(0, fdB), (1, fdA)] {
                let rev = fds[srcIdx].revents
                if (rev & Int16(POLLIN)) != 0 {
                    if !forwardOneChunk(from: fds[srcIdx].fd, to: dstFD, buffer: &buf, ctrl: &ctrl) {
                        return
                    }
                } else if (rev & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    return
                }
            }
        }
    }

    private func forwardOneChunk(from srcFD: Int32, to dstFD: Int32, buffer: inout [UInt8], ctrl: inout [UInt8]) -> Bool {
        var extractedFDs: [Int32] = []
        let bytesRead: Int = buffer.withUnsafeMutableBytes { dataRaw in
            var iov = iovec(iov_base: dataRaw.baseAddress, iov_len: dataRaw.count)
            return withUnsafeMutablePointer(to: &iov) { iovPtr in
                ctrl.withUnsafeMutableBytes { ctrlRaw in
                    var msg = msghdr()
                    msg.msg_iov = iovPtr
                    msg.msg_iovlen = 1
                    msg.msg_control = ctrlRaw.baseAddress
                    msg.msg_controllen = socklen_t(ctrlRaw.count)
                    while true {
                        let n = Darwin.recvmsg(srcFD, &msg, 0)
                        if n < 0 && errno == EINTR { continue }
                        if n > 0 && msg.msg_controllen >= socklen_t(Self.cmsgLen(fdCount: 1)),
                           let cmsg = ctrlRaw.baseAddress?.assumingMemoryBound(to: cmsghdr.self),
                           cmsg.pointee.cmsg_level == SOL_SOCKET,
                           cmsg.pointee.cmsg_type == SCM_RIGHTS,
                           Int(cmsg.pointee.cmsg_len) >= Self.cmsgLen(fdCount: 1) {
                            let rawBytes = min(Int(cmsg.pointee.cmsg_len), Int(msg.msg_controllen)) - Self.cmsgHeaderLen
                            let count = max(0, min(Self.maxTransferredFDs, rawBytes / MemoryLayout<Int32>.size))
                            let dataPtr = UnsafeRawPointer(cmsg).advanced(by: Self.cmsgHeaderLen)
                            for i in 0..<count {
                                var f: Int32 = -1
                                memcpy(&f, dataPtr.advanced(by: i * MemoryLayout<Int32>.size), MemoryLayout<Int32>.size)
                                if f >= 0 {
                                    _ = fcntl(f, F_SETFD, FD_CLOEXEC)
                                    extractedFDs.append(f)
                                }
                            }
                        }
                        return n
                    }
                }
            }
        }
        defer {
            // Immediately close relayed FDs in the gateway process so stdio pipes never hang!
            for f in extractedFDs where f >= 0 { close(f) }
        }
        guard bytesRead > 0 else { return false }

        var sent = 0
        var fdsAttached = false
        while sent < bytesRead {
            let chunk = bytesRead - sent
            let writeRes: Int = buffer.withUnsafeMutableBytes { dataRaw in
                var iov = iovec(iov_base: dataRaw.baseAddress!.advanced(by: sent), iov_len: chunk)
                return withUnsafeMutablePointer(to: &iov) { iovPtr in
                    var msg = msghdr()
                    msg.msg_iov = iovPtr
                    msg.msg_iovlen = 1
                    if !fdsAttached && !extractedFDs.isEmpty {
                        let space = Self.cmsgSpace(fdCount: extractedFDs.count)
                        let len = Self.cmsgLen(fdCount: extractedFDs.count)
                        var outCtrl = [UInt8](repeating: 0, count: space)
                        return outCtrl.withUnsafeMutableBytes { outCtrlRaw in
                            msg.msg_control = outCtrlRaw.baseAddress
                            msg.msg_controllen = socklen_t(space)
                            if let cmsg = outCtrlRaw.baseAddress?.assumingMemoryBound(to: cmsghdr.self) {
                                cmsg.pointee.cmsg_len = socklen_t(len)
                                cmsg.pointee.cmsg_level = SOL_SOCKET
                                cmsg.pointee.cmsg_type = SCM_RIGHTS
                                let dataPtr = UnsafeMutableRawPointer(cmsg).advanced(by: Self.cmsgHeaderLen)
                                extractedFDs.withUnsafeBytes { fdRaw in
                                    if let base = fdRaw.baseAddress { memcpy(dataPtr, base, fdRaw.count) }
                                }
                            }
                            let n = Darwin.sendmsg(dstFD, &msg, 0)
                            return n
                        }
                    } else {
                        return Darwin.sendmsg(dstFD, &msg, 0)
                    }
                }
            }
            if writeRes < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                return false
            }
            if writeRes == 0 { return false }
            fdsAttached = true
            sent += writeRes
        }
        return true
    }

    // MARK: - Lifecycle & Teardown

    private func liveTunnel(forRouteKey routeKey: String) -> ActiveTunnelEntry? {
        let nowNs = Self.monotonicNowNs()
        lock.lock()
        defer { lock.unlock() }
        guard let id = tunnelIDByRouteKey[routeKey],
              let entry = tunnelsByID[id],
              nowNs < entry.monotonicExpirationNs,
              entry.isProcessAlive else {
            return nil
        }
        return entry
    }

    private func liveTunnel(id: UUID) -> ActiveTunnelEntry? {
        let nowNs = Self.monotonicNowNs()
        lock.lock()
        defer { lock.unlock() }
        guard let entry = tunnelsByID[id],
              nowNs < entry.monotonicExpirationNs,
              entry.isProcessAlive else {
            return nil
        }
        return entry
    }

    /// Must be called while holding `lock`. Returns `true` only on the first termination transition.
    private func markTerminatedAndShutdownBridgesLocked(_ entry: ActiveTunnelEntry) -> Bool {
        guard !entry.isTerminated else { return false }
        entry.isTerminated = true
        // Non-blocking shutdown inside `lock` guarantees every active relay FD is shut down
        // strictly BEFORE `handleMuxClient` can acquire `lock`, remove the FD, and `close()` it.
        for fd in entry.activeBridgeFDs {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        entry.activeBridgeFDs.removeAll()
        return true
    }

    private func closeEntryResourcesUnlocked(_ entry: ActiveTunnelEntry) {
        entry.exitSource?.cancel()
        entry.stderrSource?.cancel()
        entry.feedLock.withLockUnchecked {
            if entry.stderrSource == nil && entry.stderrReadFD >= 0 {
                close(entry.stderrReadFD)
                entry.stderrReadFD = -1
            }
            if entry.muxFeedFD >= 0 {
                close(entry.muxFeedFD)
                entry.muxFeedFD = -1
            }
            if let jfd = entry.jumpControlFD, jfd >= 0 {
                close(jfd)
                entry.jumpControlFD = nil
            }
        }
    }

    private func handleTunnelProcessExited(id: UUID) {
        lock.lock()
        guard let entry = tunnelsByID.removeValue(forKey: id) else {
            lock.unlock()
            return
        }
        if tunnelIDByRouteKey[entry.routeKey] == id {
            tunnelIDByRouteKey.removeValue(forKey: entry.routeKey)
        }
        let shouldCleanup = markTerminatedAndShutdownBridgesLocked(entry)
        publishLocked()
        lock.unlock()
        if shouldCleanup {
            closeEntryResourcesUnlocked(entry)
        }
    }

    /// Must be called WITHOUT holding `lock`.
    private func terminateTunnelEntry(_ entry: ActiveTunnelEntry) {
        lock.lock()
        let shouldCleanup = markTerminatedAndShutdownBridgesLocked(entry)
        lock.unlock()
        guard shouldCleanup else { return }

        closeEntryResourcesUnlocked(entry)
        let pid = entry.pid
        if pid > 0 && (kill(pid, 0) == 0 || errno == EPERM) {
            _ = kill(pid, SIGTERM)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(400)) {
                var status: Int32 = 0
                if waitpid(pid, &status, WNOHANG) == 0 {
                    _ = kill(pid, SIGKILL)
                    _ = waitpid(pid, &status, WNOHANG)
                }
            }
        }
    }

    func disconnectTunnel(id: UUID) {
        lock.lock()
        guard let entry = tunnelsByID.removeValue(forKey: id) else {
            lock.unlock()
            return
        }
        if tunnelIDByRouteKey[entry.routeKey] == id {
            tunnelIDByRouteKey.removeValue(forKey: entry.routeKey)
        }
        publishLocked()
        lock.unlock()
        terminateTunnelEntry(entry)
    }

    func disconnectTunnels(forKeyID keyID: UUID, reason: String) {
        _ = reason
        var victims: [ActiveTunnelEntry] = []
        lock.lock()
        for (id, entry) in tunnelsByID where entry.keyID == keyID {
            victims.append(entry)
            tunnelsByID.removeValue(forKey: id)
            if tunnelIDByRouteKey[entry.routeKey] == id {
                tunnelIDByRouteKey.removeValue(forKey: entry.routeKey)
            }
        }
        if !victims.isEmpty {
            publishLocked()
        }
        lock.unlock()
        for v in victims {
            terminateTunnelEntry(v)
        }
    }

    func disconnectTunnels(originBypassID: UUID, reason: String) {
        _ = reason
        var victims: [ActiveTunnelEntry] = []
        lock.lock()
        for (id, entry) in tunnelsByID where entry.originBypassID == originBypassID {
            victims.append(entry)
            tunnelsByID.removeValue(forKey: id)
            if tunnelIDByRouteKey[entry.routeKey] == id {
                tunnelIDByRouteKey.removeValue(forKey: entry.routeKey)
            }
        }
        if !victims.isEmpty {
            publishLocked()
        }
        lock.unlock()
        for v in victims {
            terminateTunnelEntry(v)
        }
    }

    func disconnectAll(reason: String) {
        _ = reason
        lock.lock()
        let victims = Array(tunnelsByID.values)
        tunnelsByID.removeAll()
        tunnelIDByRouteKey.removeAll()
        pendingRoutes.removeAll()
        deniedRoutes.removeAll()
        if !victims.isEmpty {
            publishLocked()
        }
        lock.unlock()
        for entry in victims {
            terminateTunnelEntry(entry)
        }
    }

    func tightenAll(maxRemaining: TimeInterval) {
        let nowNs = Self.monotonicNowNs()
        var victims: [ActiveTunnelEntry] = []
        var changed = false
        lock.lock()
        if maxRemaining <= 0 {
            victims = Array(tunnelsByID.values)
            tunnelsByID.removeAll()
            tunnelIDByRouteKey.removeAll()
            changed = !victims.isEmpty
        } else {
            let capNs = nowNs &+ Self.secondsToNs(maxRemaining)
            let capWall = Date().addingTimeInterval(maxRemaining)
            for (_, entry) in tunnelsByID where entry.monotonicExpirationNs > capNs {
                entry.monotonicExpirationNs = capNs
                entry.expiresAt = capWall
                changed = true
            }
        }
        if changed {
            publishLocked()
        }
        lock.unlock()
        for v in victims {
            terminateTunnelEntry(v)
        }
    }

    func sweepExpired() {
        let nowNs = Self.monotonicNowNs()
        var victims: [ActiveTunnelEntry] = []
        lock.lock()
        pendingRoutes = pendingRoutes.filter { $0.value.expiresAtNs > nowNs }
        deniedRoutes = deniedRoutes.filter { $0.value > nowNs }
        for (id, entry) in tunnelsByID where nowNs >= entry.monotonicExpirationNs || !entry.isProcessAlive {
            victims.append(entry)
            tunnelsByID.removeValue(forKey: id)
            if tunnelIDByRouteKey[entry.routeKey] == id {
                tunnelIDByRouteKey.removeValue(forKey: entry.routeKey)
            }
        }
        if !victims.isEmpty {
            publishLocked()
        }
        lock.unlock()
        for v in victims {
            terminateTunnelEntry(v)
        }
    }

    func currentSnapshots() -> [ActiveTunnelSnapshot] {
        sweepExpired()
        lock.lock()
        defer { lock.unlock() }
        return tunnelsByID.values
            .sorted { $0.createdAt > $1.createdAt }
            .map { $0.snapshot() }
    }

    private func publishLocked() {
        let snaps = tunnelsByID.values
            .sorted { $0.createdAt > $1.createdAt }
            .map { $0.snapshot() }
        if Thread.isMainThread {
            self.activeTunnels = snaps
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.activeTunnels = snaps
            }
        }
    }
}
