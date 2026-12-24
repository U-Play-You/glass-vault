import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import os

// MARK: - Daemon-Owned Zero-Plaintext CLI Vault & Seatbelt + `openpty()` + TLS SNI Sandbox Orchestrator

final class CLIVaultServer {
    private struct ActiveSandboxEntry {
        let sessionID: UUID
        let baseKey: String
        let lifecycleFD: Int32
        let timerSource: DispatchSourceTimer
        let revocationObserver: NSObjectProtocol
        let gateway: SNIDomainGatewaySession
    }

    struct VaultPeerContext: Sendable {
        let pid: pid_t
        let euid: uid_t
        let socketFD: Int32
    }

    private struct ServerState {
        var boundSocket: BoundSocket?
        var acceptSource: DispatchSourceRead?
        var globalRevocationObserver: NSObjectProtocol?
        var activeSandboxes: [UUID: ActiveSandboxEntry] = [:]
        var isStopped = false
    }

    private struct CommandError: Error {
        let message: String
    }

    let socketPath: String
    let secretsDir: String
    let identityPath: String
    let sealKeyPath: String
    let runtimeDir: String
    let shimBinDir: String?

    private let leaseManager: AuthLeaseManager
    let warmSandboxManager: WarmCLISandboxManager
    var tunnelManager: SSHTunnelManager?
    let auditLog: AuditLogStore
    let ramDiskManager: HiddenRAMDiskManager
    private let managesRAMDiskLifecycle: Bool
    private let identityRequiresAuth: Bool
    private let sealRequiresAuth: Bool
    private let callerTrustResolver: @Sendable (pid_t) -> CallerTrustPosture
    private let harnessResolver: @Sendable (pid_t) -> VerifiedHarnessIdentity
    private let customUpstreamDialer: (@Sendable (String, UInt16) throws -> Int32)?
    var onShowWindow: (() -> Void)?

    fileprivate let workQueue = DispatchQueue(label: "com.uplayyou.glassvault.cli.xpc.work", attributes: .concurrent)
    fileprivate let sandboxExecQueue = DispatchQueue(label: "com.uplayyou.glassvault.cli.sbx.exec", qos: .userInitiated, attributes: .concurrent)
    private let sessionMonitorQueue = DispatchQueue(label: "com.uplayyou.glassvault.cli.session.monitor")
    private let connSemaphore = DispatchSemaphore(value: VaultLimits.maxConcurrentConnections)
    fileprivate let sandboxRunSemaphore = DispatchSemaphore(value: 16)
    private let stateLock = OSAllocatedUnfairLock(initialState: ServerState())
    private let refreshLock = OSAllocatedUnfairLock()

    init(
        socketPath: String = VaultPaths.cliVaultSocketPath,
        secretsDir: String = VaultPaths.secretsDir,
        identityPath: String = VaultPaths.defaultVLTIdentityPath,
        sealKeyPath: String = VaultPaths.sealKeyPath,
        runtimeDir: String? = nil,
        shimBinDir: String? = VLTSymlinkShimManager.defaultBinDir,
        leaseManager: AuthLeaseManager,
        warmSandboxManager: WarmCLISandboxManager = WarmCLISandboxManager(),
        tunnelManager: SSHTunnelManager? = nil,
        auditLog: AuditLogStore = AuditLogStore(),
        ramDiskManager: HiddenRAMDiskManager = .shared,
        managesRAMDiskLifecycle: Bool? = nil,
        identityRequiresAuth: Bool = true,
        sealRequiresAuth: Bool = true,
        callerTrustResolver: @escaping @Sendable (pid_t) -> CallerTrustPosture = { ProcessInspector.classifyCallerTrust(fromStartPID: $0) },
        harnessResolver: (@Sendable (pid_t) -> VerifiedHarnessIdentity)? = nil,
        customUpstreamDialer: (@Sendable (String, UInt16) throws -> Int32)? = nil
    ) {
        self.socketPath = socketPath
        self.secretsDir = secretsDir
        self.identityPath = identityPath
        self.sealKeyPath = sealKeyPath
        self.runtimeDir = runtimeDir ?? (socketPath as NSString).deletingLastPathComponent
        self.shimBinDir = shimBinDir
        self.leaseManager = leaseManager
        self.warmSandboxManager = warmSandboxManager
        self.tunnelManager = tunnelManager
        self.auditLog = auditLog
        self.ramDiskManager = ramDiskManager
        self.managesRAMDiskLifecycle = managesRAMDiskLifecycle ?? (socketPath == VaultPaths.cliVaultSocketPath)
        self.identityRequiresAuth = identityRequiresAuth
        self.sealRequiresAuth = sealRequiresAuth
        self.callerTrustResolver = callerTrustResolver
        self.harnessResolver = harnessResolver ?? { ProcessInspector.resolveHarnessIdentity(fromStartPID: $0, trustResolver: callerTrustResolver) }
        self.customUpstreamDialer = customUpstreamDialer
    }

    func start() throws {
        Darwin.signal(SIGPIPE, SIG_IGN)
        try FileSecurity.ensurePrivateDirectory(secretsDir, mode: 0o700)
        try FileSecurity.ensurePrivateDirectory(runtimeDir, mode: 0o700)

        // Non-destructively prepend a `cwtch`-capable primary SE identity if `identityPath` predates Apple Watch support
        if identityRequiresAuth {
            var idStat = stat()
            if lstat(identityPath, &idStat) == 0 {
                _ = try? VLTIdentityData.ensureHardwarePQIdentity(at: identityPath, protection: .userPresence)
            }
        }

        if socketPath == VaultPaths.cliVaultSocketPath {
            _ = EphemeralSandboxWorkspace.sweepOrphanWorkspaces()
            SandboxLoginRecorder.sweepStaleLoginArtifacts(inRuntimeDir: runtimeDir)
            ManagedBrewStoreRunner.sweepStaleBrewOpArtifacts(inRuntimeDir: runtimeDir)
        }
        if managesRAMDiskLifecycle {
            // Zero persistent mount points at idle: clean up any orphaned 16 MB volume from a prior crash;
            // fallback Tier 2 sessions lazily mount and auto-detach the RAM disk on exit.
            _ = ramDiskManager.cleanupStaleOnStartup()
        }

        // Event-driven `DispatchSourceRead` private `0600` Unix domain channel (`LOCAL_PEERTOKEN` kernel `audit_token_t` CDHash check)
        let bound = try SocketIO.bindPrivateUnixSocket(path: socketPath, backlog: 32)
        let src = DispatchSource.makeReadSource(fileDescriptor: bound.fd, queue: workQueue)
        src.setEventHandler { [weak self] in
            self?.acceptPendingClients(listenFD: bound.fd)
        }
        src.setCancelHandler {
            _ = Darwin.shutdown(bound.fd, SHUT_RDWR)
            close(bound.fd)
            SocketIO.safeUnlinkBoundSocket(bound)
        }

        // Keep the 16 MB hidden RAM disk mounted alongside the main program, while zero-sweeping any transient session dirs on lock/sleep
        let revObs = NotificationCenter.default.addObserver(
            forName: AuthLeaseManager.sessionRevoked,
            object: leaseManager,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.sessionMonitorQueue.asyncAfter(deadline: .now() + .milliseconds(35)) { [weak self] in
                guard let self else { return }
                let hasRunning = self.stateLock.withLockUnchecked { !$0.activeSandboxes.isEmpty }
                if !hasRunning {
                    self.ramDiskManager.wipeIdleSessionEntries()
                }
            }
        }

        stateLock.withLockUnchecked { state in
            state.boundSocket = bound
            state.acceptSource = src
            state.globalRevocationObserver = revObs
            state.isStopped = false
        }
        src.resume()
    }

    func stop() {
        let (src, revObs, victims, didStopNow): (
            DispatchSourceRead?, NSObjectProtocol?, [ActiveSandboxEntry], Bool
        ) = stateLock.withLockUnchecked { state in
            if state.isStopped {
                return (nil, nil, [], false)
            }
            state.isStopped = true
            let s = state.acceptSource
            let obs = state.globalRevocationObserver
            state.acceptSource = nil
            state.boundSocket = nil
            state.globalRevocationObserver = nil
            let v = Array(state.activeSandboxes.values)
            state.activeSandboxes.removeAll()
            return (s, obs, v, true)
        }

        if let revObs {
            NotificationCenter.default.removeObserver(revObs)
        }
        src?.cancel()
        for entry in victims {
            abortActiveSandbox(entry)
        }
        if didStopNow && managesRAMDiskLifecycle {
            _ = ramDiskManager.stopWithDaemon(waitIfPinnedMs: 1200)
        }
    }

    deinit {
        stop()
    }

    // MARK: - Private Unix Socket Request Router

    private func routeCommand(_ command: String, peer: VaultPeerContext) -> Result<Data, CommandError> {
        executeCommandCore(
            command: command,
            peerPID: peer.pid,
            peerEUID: peer.euid,
            peerStartMicros: nil,
            peerSocketFD: peer.socketFD
        )
    }

    private func routeSandboxExecution(
        request: SandboxExecutionRequest,
        stdinFD: Int32,
        stdoutFD: Int32,
        stderrFD: Int32,
        lifecycleFD: Int32,
        peer: VaultPeerContext
    ) -> Result<Int32, CommandError> {
        executeInSandboxCore(
            request: request,
            stdinFD: stdinFD,
            stdoutFD: stdoutFD,
            stderrFD: stderrFD,
            lifecycleFD: lifecycleFD,
            peerPID: peer.pid,
            peerEUID: peer.euid,
            peerStartMicros: nil,
            peerSocketFD: peer.socketFD
        )
    }

    // MARK: - Active Sandbox Revocation (Zero `close()` FD-Reuse Race; Atomic `shutdown` Triggers Child `SIGKILL` & Zero-Wipe)

    private func revokeSandboxSession(id: UUID) {
        let victim: ActiveSandboxEntry? = stateLock.withLockUnchecked { state in
            state.activeSandboxes.removeValue(forKey: id)
        }
        if let victim {
            abortActiveSandbox(victim)
        }
    }

    private func wipeAllActiveSandboxes(matchingBaseKey baseKey: String? = nil) {
        let victims: [ActiveSandboxEntry] = stateLock.withLockUnchecked { state in
            if let baseKey {
                let matched = state.activeSandboxes.values.filter { $0.baseKey == baseKey }
                state.activeSandboxes = state.activeSandboxes.filter { $0.value.baseKey != baseKey }
                return matched
            } else {
                let all = Array(state.activeSandboxes.values)
                state.activeSandboxes.removeAll()
                return all
            }
        }
        for entry in victims {
            abortActiveSandbox(entry)
        }
    }

    private func abortActiveSandbox(_ entry: ActiveSandboxEntry) {
        NotificationCenter.default.removeObserver(entry.revocationObserver)
        entry.timerSource.cancel()
        entry.gateway.stop()
        // Deliver immediate EOF to `SeatbeltSandboxRunner.executeSandboxed`'s `controlFD` watcher without recycling `lifecycleFD`
        _ = Darwin.shutdown(entry.lifecycleFD, SHUT_RDWR)
    }

    // MARK: - Unified Peer Identity & Control Commands

    private func verifyPeerIsSelf(peerPID: pid_t, peerEUID: uid_t, peerStartMicros: UInt64?, peerSocketFD: Int32?) -> Bool {
        if let fd = peerSocketFD {
            return ProcessInspector.verifyPeerMatchesSelfBinary(fd: fd)
        }
        return ProcessInspector.verifyProcessMatchesSelfBinary(pid: peerPID, euid: peerEUID, expectedStartMicros: peerStartMicros)
    }

    private func resolvePeer(peerPID: pid_t, peerEUID: uid_t, peerStartMicros: UInt64?, peerSocketFD: Int32?) -> VerifiedPeerIdentity {
        if let fd = peerSocketFD {
            return ProcessInspector.resolvePeerIdentity(fd: fd, trustResolver: callerTrustResolver, harnessResolver: harnessResolver)
        }
        return ProcessInspector.resolvePeerIdentity(
            pid: peerPID,
            euid: peerEUID,
            expectedStartMicros: peerStartMicros,
            trustResolver: callerTrustResolver,
            harnessResolver: harnessResolver
        )
    }

    private func executeCommandCore(
        command line: String,
        peerPID: pid_t,
        peerEUID: uid_t,
        peerStartMicros: UInt64?,
        peerSocketFD: Int32?
    ) -> Result<Data, CommandError> {
        guard peerEUID == getuid() else {
            return .failure(CommandError(message: "unauthorized peer"))
        }
        guard SocketIO.isValidLineContent(line), line.utf8.count < VaultLimits.cliLineMaxBytes else {
            return .failure(CommandError(message: "malformed or unterminated request"))
        }

        switch line {
        case "PING":
            return .success(Data("PONG".utf8))

        case "LOCK":
            wipeAllActiveSandboxes()
            warmSandboxManager.closeAll(reason: "manual LOCK")
            tunnelManager?.disconnectAll(reason: "manual LOCK")
            leaseManager.lockAll(reason: "manual LOCK")
            ramDiskManager.wipeIdleSessionEntries()
            return .success(Data())

        case "STATUS":
            guard verifyPeerIsSelf(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD) else {
                return .failure(CommandError(message: "unauthorized status client"))
            }
            let tunnels = tunnelManager?.currentSnapshots() ?? []
            let warms = warmSandboxManager.currentSnapshots()
            let leaseText = leaseManager.statusReport()
            if tunnels.isEmpty && warms.isEmpty {
                return .success(Data(leaseText.utf8))
            }
            var lines: [String] = []
            for t in tunnels {
                lines.append("[TUNNEL] \(t.alias) -> \(t.targetDisplay) · \(t.kexMode.shortBadge) · \(AuthLeaseManager.formatRemaining(t.remainingSeconds)) remaining")
            }
            for w in warms {
                lines.append("[SANDBOX] \(w.displayName) (\(w.fileName)) · \(w.callCount) calls · \(AuthLeaseManager.formatRemaining(w.remainingSeconds)) remaining")
            }
            if !leaseText.hasPrefix("locked (") {
                lines.append(leaseText.trimmingCharacters(in: .newlines))
            }
            return .success(Data((lines.joined(separator: "\n") + "\n").utf8))

        case "SHOW_WINDOW":
            DispatchQueue.main.async { [weak self] in
                self?.onShowWindow?()
            }
            return .success(Data())

        case "CLEAR_HISTORY":
            guard verifyPeerIsSelf(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD) else {
                return .failure(CommandError(message: "unauthorized clear history client"))
            }
            return auditLog.clearHistory()
                ? .success(Data())
                : .failure(CommandError(message: "clear history failed"))

        default:
            break
        }

        if line.hasPrefix("HISTORY ") {
            guard verifyPeerIsSelf(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD) else {
                return .failure(CommandError(message: "unauthorized history client"))
            }
            guard !auditLog.loadFailed else {
                return .failure(CommandError(message: "audit log unavailable"))
            }
            let parts = String(line.dropFirst(8)).split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            let limit = min(2000, max(1, parts.first.flatMap(Int.init) ?? 30))
            let cat = (parts.count >= 2 && !parts[1].isEmpty) ? AuditCategory.fromCLI(parts[1]) : nil
            let cred = (parts.count >= 3 && !parts[2].isEmpty) ? parts[2] : nil
            let asJSON = (parts.count >= 4 && parts[3] == "1")
            let body = Data(auditLog.formatCLIHistory(limit: limit, category: cat, credential: cred, asJSON: asJSON).utf8)
            guard body.count <= VaultLimits.maxEncryptedCredentialBytes else {
                return .failure(CommandError(message: "history exceeds response limit, request fewer entries"))
            }
            return .success(body)
        }

        if line.hasPrefix("SSH_ENSURE ") {
            guard verifyPeerIsSelf(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD) else {
                return .failure(CommandError(message: "unauthorized ssh-ensure client"))
            }
            guard let tm = tunnelManager else {
                let fallback = SSHEnsureResponse(outcome: .fallbackDirect, message: nil)
                return .success((try? JSONEncoder().encode(fallback)) ?? Data())
            }
            let b64 = String(line.dropFirst(11))
            guard let reqData = Data(base64Encoded: b64),
                  let req = try? JSONDecoder().decode(SSHEnsureRequest.self, from: reqData) else {
                return .failure(CommandError(message: "malformed ssh-ensure request"))
            }
            guard let serverOuter = ProcessInspector.findOuterSSHProcess(fromStartPID: peerPID),
                  serverOuter.pid == pid_t(req.sshPID),
                  serverOuter.startMicros == req.sshStartMicros else {
                let fallback = SSHEnsureResponse(outcome: .fallbackDirect, message: nil)
                return .success((try? JSONEncoder().encode(fallback)) ?? Data())
            }
            let sshPID = serverOuter.pid
            let posture = callerTrustResolver(sshPID)
            let harness = harnessResolver(sshPID)
            let invocation = ProcessInspector.captureInvocationSnapshot(fromStartPID: sshPID, caller: harness.displayName)
            let resp = tm.handleSSHEnsure(request: req, harness: harness, trustPosture: posture, invocation: invocation)
            guard let outData = try? JSONEncoder().encode(resp) else {
                return .failure(CommandError(message: "failed to encode ssh-ensure response"))
            }
            return .success(outData)
        }

        if line.hasPrefix("LOCK_SECRET ") {
            let rawName = String(line.dropFirst(12))
            guard let baseKey = FileSecurity.canonicalSecretBaseKey(fileName: rawName, under: secretsDir) else {
                return .failure(CommandError(message: "invalid secret name"))
            }
            wipeAllActiveSandboxes(matchingBaseKey: baseKey)
            warmSandboxManager.closeSandbox(forBaseKey: baseKey)
            leaseManager.lockBaseResource(baseKey)
            if let shimBinDir {
                VLTSymlinkShimManager.syncShims(secretsDir: secretsDir, sealKeyPath: sealKeyPath, binDir: shimBinDir)
            }
            return .success(Data())
        }

        if line.hasPrefix("DELETE_SECRET ") {
            guard verifyPeerIsSelf(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD),
                  peerPID > 1, callerTrustResolver(peerPID) == .terminal else {
                return .failure(CommandError(message: "unauthorized delete client"))
            }
            let rawName = String(line.dropFirst(14))
            guard let baseKey = FileSecurity.canonicalSecretBaseKey(fileName: rawName, under: secretsDir) else {
                return .failure(CommandError(message: "invalid secret name"))
            }
            wipeAllActiveSandboxes(matchingBaseKey: baseKey)
            warmSandboxManager.closeSandbox(forBaseKey: baseKey)
            leaseManager.lockBaseResource(baseKey)
            do {
                let dirFD = try FileSecurity.openVerifiedPrivateDirectory(secretsDir, mode: 0o700)
                defer { close(dirFD) }
                guard unlinkat(dirFD, rawName, 0) == 0 else {
                    let code = errno
                    let msg = (code == ENOENT) ? "secret not found" : "unlink failed (errno \(code))"
                    return .failure(CommandError(message: msg))
                }
            } catch {
                let clean = error.localizedDescription.replacingOccurrences(of: "\n", with: " ")
                return .failure(CommandError(message: clean))
            }
            leaseManager.lockBaseResource(baseKey)
            if let shimBinDir {
                VLTSymlinkShimManager.syncShims(secretsDir: secretsDir, sealKeyPath: sealKeyPath, binDir: shimBinDir)
            }
            return .success(Data())
        }

        if line == "GET" || line.hasPrefix("GET ") {
            let peerIdentity = resolvePeer(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD)
            let invocation = ProcessInspector.captureInvocationSnapshot(fromStartPID: peerIdentity.pid, caller: peerIdentity.displayCaller)
            auditLog.record(
                category: .cli,
                credential: "GET",
                target: "明文导出已全局永久禁用",
                outcome: .policyBlocked,
                leaseSummary: "已拦截 · 禁止明文导出",
                verifiedPrincipal: peerIdentity.leasePrincipal ?? "unverified",
                invocation: invocation
            )
            return .failure(CommandError(
                message: "plaintext credential export is permanently disabled; execute authorized CLI tools via 'glassvault run <cli> ...'"
            ))
        }

        return .failure(CommandError(message: "unknown command"))
    }

    // MARK: - Full Daemon-Internal Closed Loop (`.vlt` Unwrap -> `openpty`/Pipe Seatbelt Exec -> Streaming Redact -> OAuth Refresh -> Zero-Wipe)

    private func executeInSandboxCore(
        request req: SandboxExecutionRequest,
        stdinFD: Int32,
        stdoutFD: Int32,
        stderrFD: Int32,
        lifecycleFD: Int32,
        peerPID: pid_t,
        peerEUID: uid_t,
        peerStartMicros: UInt64?,
        peerSocketFD: Int32?
    ) -> Result<Int32, CommandError> {
        defer {
            close(stdinFD)
            close(stdoutFD)
            close(stderrFD)
            close(lifecycleFD)
        }

        let peerIdentity = resolvePeer(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD)
        guard peerIdentity.isSelfBinary else {
            return .failure(CommandError(message: "unauthorized sandbox client"))
        }
        guard !req.cliName.isEmpty, req.args.count <= 512 else {
            return .failure(CommandError(message: "malformed sandbox execution request"))
        }
        guard SeatbeltSandboxRunner.allowsArguments(req.args) else {
            return .failure(CommandError(message: "沙盒拒绝覆盖网络、配置或调试选项"))
        }

        let rawCaptured = ProcessInspector.captureInvocationSnapshot(fromStartPID: peerIdentity.pid, caller: peerIdentity.displayCaller)
        let rawInvocation: ProcessInvocationSnapshot = {
            if rawCaptured.command == "GlassVaultTests" || rawCaptured.command.isEmpty {
                let (sanitizedArgs, redCount) = AuditSanitizer.sanitizeArgs([req.cliName] + req.args)
                return ProcessInvocationSnapshot(
                    caller: rawCaptured.caller,
                    command: AuditSanitizer.formatCommand(sanitizedArgs),
                    redactedCount: redCount,
                    processChain: rawCaptured.processChain,
                    cwd: rawCaptured.cwd.isEmpty ? req.callerCwd : rawCaptured.cwd
                )
            }
            return rawCaptured
        }()
        let callerVerified = (peerIdentity.leasePrincipal != nil)
        let principal = peerIdentity.leasePrincipal ?? "unverified"
        let profileHint = (req.profileHint?.isEmpty == true) ? nil : req.profileHint
        let explicitVLT = (req.explicitVLT?.isEmpty == true) ? nil : req.explicitVLT

        let resolved: VLTVaultResolver.ResolvedVLTAccount
        let executableSnapshot: VerifiedExecutableSnapshot
        do {
            resolved = try VLTVaultResolver.resolve(
                cliName: req.cliName,
                profileHint: profileHint,
                explicitVLT: explicitVLT,
                secretsDir: secretsDir,
                sealKeyPath: sealKeyPath
            )
            do {
                executableSnapshot = try resolved.policy.validateExecutableSnapshotOnDisk(enforceBoundIdentity: true)
            } catch let BrokerError.executableIdentityMismatch(_, _, expected, actual) {
                auditLog.record(
                    category: .cli,
                    credential: resolved.snapshot.fileName,
                    target: "绑定程序身份变更 · \(resolved.policy.cli)",
                    outcome: .tamperedBlocked,
                    leaseSummary: "原 \(expected.displaySummary) · 现 \(actual.displaySummary)",
                    verifiedPrincipal: peerIdentity.harness.canonicalID ?? principal,
                    invocation: rawInvocation
                )
                let managedHint = resolved.policy.executablePath.hasPrefix(ManagedBrewStore.defaultPrefix + "/")
                    ? "请在 Glass Vault 主窗口「托管 CLI 仓库」中同步程序签名后重试。"
                    : "请打开 Glass Vault 将该凭据切换至「托管 CLI 仓库」。"
                return .failure(CommandError(message: "受管 CLI 程序「\(resolved.policy.cli)」签名或哈希已变更，已拒绝执行。\(managedHint)"))
            }
        } catch let VLTContainerError.invalidHeader(msg) where msg.contains("seal verification failed") {
            let clean = msg.replacingOccurrences(of: "\n", with: " ")
            auditLog.record(
                category: .cli,
                credential: "VLT",
                target: "弹 Touch ID 前拦截 · 封条验证失败",
                outcome: .tamperedBlocked,
                leaseSummary: "已拦截 · 零弹窗",
                verifiedPrincipal: principal,
                invocation: rawInvocation
            )
            return .failure(CommandError(message: clean))
        } catch {
            let clean = error.localizedDescription.replacingOccurrences(of: "\n", with: " ")
            auditLog.record(
                category: .cli,
                credential: "VLT",
                target: "VLT 账号解析或策略校验失败",
                outcome: .policyBlocked,
                leaseSummary: "已阻止执行",
                verifiedPrincipal: principal,
                invocation: rawInvocation
            )
            return .failure(CommandError(message: clean))
        }

        let resolvedExecutablePath = executableSnapshot.resolvedPath
        var snapshot = resolved.snapshot
        let policy = resolved.policy
        let hudBadge = "VLTv2"
        let protection: KeyProtectionLevel = identityRequiresAuth ? policy.effectiveProtection : .unlockedDevice
        let effectiveSealProtection: KeyProtectionLevel = sealRequiresAuth ? protection : .unlockedDevice
        let targetIdentityPath = identityRequiresAuth
            ? VaultPaths.vltIdentityPath(for: protection, baseUserPresencePath: identityPath)
            : identityPath

        let identities: [VLTIdentityData]
        let identitySHA256: String
        do {
            (identities, identitySHA256) = try VLTIdentityData.parseFile(at: targetIdentityPath)
            _ = try VLTIdentityData.deriveVerifiedRecipients(from: identities)
        } catch {
            let clean = error.localizedDescription.replacingOccurrences(of: "\n", with: " ")
            return .failure(CommandError(message: clean))
        }

        let vltSupportsCompanion = (protection == .userPresence)

        let harness = peerIdentity.harness
        let accessRule = HarnessACLHelper.decision(in: resolved.harnessACL, for: harness)
        let verifiedPrincipalForAudit = harness.canonicalID ?? principal
        if accessRule == .deny {
            auditLog.record(
                category: .cli,
                credential: snapshot.fileName,
                target: "黑名单拦截 · \(policy.accountDisplayLabel)",
                outcome: .policyBlocked,
                leaseSummary: "已禁止此调用程序访问 · \(harness.secCodeDisplayBadge)",
                verifiedPrincipal: verifiedPrincipalForAudit,
                invocation: rawInvocation
            )
            return .failure(CommandError(message: "Glass Vault 已禁止「\(harness.displayName)」访问此凭据"))
        }

        let isHarnessVerified = harness.isCryptographicallyVerified
        let effectiveCallerVerified = callerVerified && isHarnessVerified
        let isWhitelisted = (accessRule == .allowAfterUnlock)
        let credRemark = policy.subtitleLabel
        let callerSlot = effectiveCallerVerified ? "whitelist" : "unverified"
        let resource = LeaseResource.cliSecret(
            canonicalPath: snapshot.canonicalPath,
            ciphertextSHA256: snapshot.ciphertextSHA256,
            identitySHA256: identitySHA256,
            callerCategory: callerSlot,
            displayNameOverride: credRemark
        )
        let compactHosts: String = {
            guard let first = policy.allowedHosts.first else { return policy.pinnedDomainsDisplay }
            return policy.allowedHosts.count > 1 ? "\(first) +\(policy.allowedHosts.count - 1)" : first
        }()
        let reason = "允许「\(harness.displayName)」在沙盒中使用「\(credRemark)」访问 \(policy.pinnedDomainsDisplay)"
        let hudPrimary = "\(credRemark) → \(compactHosts)"
        let hudSecondary = "\(harness.displayName) 请求使用 \(credRemark)"
        let hudFooter = ""
        let notifTitle = "已解锁 · \(credRemark) · \(harness.displayName)"
        let canBypass = effectiveCallerVerified
        let sDirForBlacklist = secretsDir
        let skpForBlacklist = sealKeyPath
        let lmForBlacklist = leaseManager
        let auditStoreRef = auditLog
        let credFileForBlacklist = snapshot.fileName
        let blacklistTarget = "黑名单拦截 · \(policy.accountDisplayLabel)"
        let blacklistAction: (() -> Void)? = isHarnessVerified ? {
            let writeBlacklist = { (ctx: LAContext?) throws in
                _ = try GVLTACLEngine.mutateACLInPlace(
                    fileName: credFileForBlacklist,
                    under: sDirForBlacklist,
                    sealKeyPath: skpForBlacklist,
                    laContext: ctx,
                    sealProtectionOverride: effectiveSealProtection,
                    leaseManager: lmForBlacklist
                ) { entries in
                    HarnessACLHelper.setRule(.deny, in: &entries, harness: harness)
                }
            }

            var wroteBlacklist = false
            if !effectiveSealProtection.requiresAuthentication {
                wroteBlacklist = ((try? writeBlacklist(nil)) != nil)
            } else {
                if let activeCtx = lmForBlacklist.activeCredentialLeaseContext(forBaseKey: resource.baseKey) {
                    do {
                        try writeBlacklist(activeCtx)
                        wroteBlacklist = true
                    } catch {
                        if !AuthLeaseManager.isRetryableStaleContextError(error) {
                            wroteBlacklist = false
                        }
                    }
                }
                if !wroteBlacklist {
                    if let authPrep = try? lmForBlacklist.prepareContext(
                        for: resource,
                        protection: effectiveSealProtection,
                        reason: "确认拉黑「\(harness.displayName)」并重新签发「\(credRemark)」硬件封条",
                        requestedTTL: 0,
                        callerVerified: false,
                        hudBadge: hudBadge,
                        hudPrimary: "拉黑 \(harness.displayName)",
                        hudSecondary: "确认将其写入「\(credRemark)」黑名单",
                        hudFooter: "",
                        callerDisplay: harness.displayName,
                        notificationTitle: nil,
                        forcePrompt: true,
                        allowLeaseCaching: false,
                        allowExistingLeaseReuse: false,
                        allowGlobalBypass: false,
                        allowCompanion: vltSupportsCompanion,
                        secCodeBadgeText: harness.secCodeDisplayBadge,
                        secCodeVerified: isHarnessVerified,
                        onDenyAndBlacklist: nil
                    ) {
                        defer { lmForBlacklist.abortPrepared(authPrep) }
                        do {
                            try writeBlacklist(authPrep.context)
                            wroteBlacklist = true
                        } catch {
                            wroteBlacklist = false
                        }
                    }
                }
            }
            auditStoreRef.record(
                category: .cli,
                credential: credFileForBlacklist,
                target: blacklistTarget,
                outcome: wroteBlacklist ? .policyBlocked : .denied,
                leaseSummary: wroteBlacklist
                    ? "用户在审批弹窗拉黑 · \(harness.secCodeDisplayBadge)"
                    : "拉黑未完成 · 硬件封条签发已取消或失败",
                verifiedPrincipal: verifiedPrincipalForAudit,
                invocation: rawInvocation
            )
        } : nil

        // Warm CLI Sandbox fast path: 0 Touch ID, 0 disk `.vlt` writes, uses `mlock`-protected 32B `fileKey`.
        if protection.requiresAuthentication && isWhitelisted {
            if let warmHit = warmSandboxManager.decryptUsingWarmSession(
                baseKey: resource.baseKey,
                ciphertext: snapshot.ciphertext,
                ciphertextSHA256: snapshot.ciphertextSHA256,
                identitySHA256: identitySHA256,
                sealKeyPath: sealKeyPath
            ) {
                var plaintext = warmHit.plaintext
                var snapshotPayload: VLTSnapshotPayload
                do {
                    snapshotPayload = try VLTSnapshotPayload.decode(from: plaintext)
                    zeroData(&plaintext)
                } catch {
                    zeroData(&plaintext)
                    return .failure(CommandError(message: error.localizedDescription))
                }
                defer { snapshotPayload.clearContents() }
                let hasSnapshotFiles = !snapshotPayload.files.isEmpty
                var redactSecrets = snapshotPayload.extractSensitiveValues()
                defer {
                    for idx in redactSecrets.indices { zeroData(&redactSecrets[idx]) }
                    redactSecrets.removeAll()
                }
                let scrubbedInvocation = rawInvocation.scrubbingKnownSecrets(redactSecrets)
                let injectionPlan: ProxyInjectionPlan.BuiltPlan?
                switch ProxyInjectionPlan.resolve(policy: policy, payload: snapshotPayload) {
                case .proxyInjected(let plan):
                    injectionPlan = plan
                case .explicitRAMDiskFallback:
                    injectionPlan = nil
                case .rejected(let reason):
                    auditLog.record(
                        category: .cli,
                        credential: snapshot.fileName,
                        target: "内层代理策略拦截 · \(policy.cli)",
                        outcome: .tamperedBlocked,
                        leaseSummary: reason,
                        verifiedPrincipal: verifiedPrincipalForAudit,
                        invocation: scrubbedInvocation
                    )
                    return .failure(CommandError(message: reason))
                }
                defer { injectionPlan?.session.wipe() }
                if injectionPlan?.protocolKind == .awsSigV4 && req.args.contains(where: { $0.lowercased() == "presign" }) {
                    return .failure(CommandError(message: "aws s3 presign 属于离线本地签名命令，不经过网络代理；如需运行请临时将该凭据的代理协议切换为关闭代理注入"))
                }
                var workspacePayload = injectionPlan?.sanitizedPayload ?? snapshotPayload
                defer {
                    if injectionPlan != nil { workspacePayload.clearContents() }
                }
                do {
                    let workspace = try EphemeralSandboxWorkspace(
                        snapshot: workspacePayload,
                        ramDiskManager: ramDiskManager,
                        preferRAMDisk: (injectionPlan == nil),
                        detachRAMDiskOnRelease: true
                    )
                    defer { workspace.secureWipeAndRemove() }
                    var caCertPath: String? = nil
                    if let inj = injectionPlan {
                        let p = workspace.tmpDir + "/gv-ca.pem"
                        try FileSecurity.atomicWritePrivateFile(inj.session.authority.caCertificatePEM, to: p, mode: 0o400, dirMode: 0o700)
                        caCertPath = p
                    }
                    let warmRef = self.warmSandboxManager
                    let warmID = warmHit.sessionID
                    let auditRef = self.auditLog
                    let credName = snapshot.fileName
                    let pinnedDomainsForAudit = policy.pinnedDomainsDisplay
                    let gateway = try SNIDomainGatewaySession(
                        vltFileName: snapshot.fileName,
                        allowedHosts: policy.allowedHosts,
                        isStillAuthorized: { [weak self] in
                            guard let self else { return false }
                            let running = self.stateLock.withLockUnchecked { !$0.isStopped }
                            return running && warmRef.isSessionActive(id: warmID)
                        },
                        onPolicyBlocked: { _ in
                            auditRef.record(
                                category: .cli,
                                credential: credName,
                                target: "域名网关拦截：拒绝未授权请求",
                                outcome: .policyBlocked,
                                leaseSummary: "已阻断越权外联 · 允许发往的域名：\(pinnedDomainsForAudit)",
                                verifiedPrincipal: verifiedPrincipalForAudit,
                                invocation: scrubbedInvocation
                            )
                        },
                        customUpstreamDialer: customUpstreamDialer,
                        proxyInjector: injectionPlan?.session,
                        requireChildPIDBinding: true
                    )
                    defer { gateway.stop() }
                    let sessionID = gateway.sessionID
                    let timerSource = DispatchSource.makeTimerSource(queue: sessionMonitorQueue)
                    timerSource.schedule(deadline: .now() + .seconds(300))
                    timerSource.setEventHandler { [weak self] in
                        self?.revokeSandboxSession(id: sessionID)
                    }
                    let observer = NotificationCenter.default.addObserver(
                        forName: AuthLeaseManager.sessionRevoked, object: nil, queue: nil
                    ) { [weak self] _ in
                        guard let self, !warmRef.isSessionActive(id: warmID) else { return }
                        self.revokeSandboxSession(id: sessionID)
                    }
                    let entry = ActiveSandboxEntry(
                        sessionID: sessionID,
                        baseKey: resource.baseKey,
                        lifecycleFD: lifecycleFD,
                        timerSource: timerSource,
                        revocationObserver: observer,
                        gateway: gateway
                    )
                    let accepted = stateLock.withLockUnchecked { state -> Bool in
                        if state.isStopped { return false }
                        state.activeSandboxes[sessionID] = entry
                        return true
                    }
                    timerSource.resume()
                    defer {
                        let removed = stateLock.withLockUnchecked { $0.activeSandboxes.removeValue(forKey: sessionID) }
                        if removed != nil {
                            NotificationCenter.default.removeObserver(observer)
                            timerSource.cancel()
                        }
                    }
                    guard accepted else {
                        abortActiveSandbox(entry)
                        return .failure(CommandError(message: "daemon stopping"))
                    }
                    let tierBadge = injectionPlan.map { "Tier 1 · \($0.protocolKind.shortAuditLabel)" } ?? "Tier 2 · 内存盘兜底"
                    auditLog.record(
                        category: .cli,
                        credential: snapshot.fileName,
                        target: "代理围栏 · \(policy.accountDisplayLabel) → \(policy.pinnedDomainsDisplay)",
                        outcome: .approvedLease,
                        leaseSummary: "复用 CLI 热沙盒授权 · \(tierBadge)",
                        verifiedPrincipal: verifiedPrincipalForAudit,
                        invocation: scrubbedInvocation
                    )
                    var finalChildArgs = req.args
                    if let prof = policy.profile, !prof.isEmpty {
                        finalChildArgs = VLTPolicy.stripMatchingAccountProfileArgs(finalChildArgs, accountTag: prof)
                    }
                    guard SeatbeltSandboxRunner.allowsArguments(finalChildArgs) else {
                        return .failure(CommandError(message: "沙盒拒绝覆盖网络、配置或调试选项"))
                    }
                    if injectionPlan?.protocolKind == .aliyunSignature,
                       policy.cli.lowercased() == "aliyun",
                       !finalChildArgs.contains("--skip-secure-verify"),
                       !finalChildArgs.contains("--help"),
                       !finalChildArgs.contains("-h"),
                       finalChildArgs.first != "help",
                       finalChildArgs.first != "configure" {
                        finalChildArgs.append("--skip-secure-verify")
                    }
                    let safeCallerEnv = SeatbeltSandboxRunner.extractSafeCallerEnvironment(req.callerEnv)
                    let refreshEnv = hasSnapshotFiles ? snapshotPayload.envVars : []
                    let effectiveCwd = req.callerCwd.isEmpty ? (rawCaptured.cwd.isEmpty ? workspace.homeDir : rawCaptured.cwd) : req.callerCwd
                    let useDisposablePTY = (peerIdentity.trustPosture == .terminal) && req.isInteractiveTTY && (isatty(stdinFD) != 0) && (isatty(stdoutFD) != 0)
                    let childEnvVars = workspacePayload.envVars
                    if !hasSnapshotFiles { snapshotPayload.clearContents() }
                    let exitCode = SeatbeltSandboxRunner.executeSandboxed(
                        resolvedExecutablePath: resolvedExecutablePath,
                        args: finalChildArgs,
                        ephemeralHomeDir: workspace.homeDir,
                        ephemeralTmpDir: workspace.tmpDir,
                        proxyPort: gateway.proxyPort,
                        envVars: childEnvVars,
                        redactSecrets: redactSecrets,
                        baseEnv: safeCallerEnv,
                        callerCwd: effectiveCwd,
                        passthroughInteractiveTTY: false,
                        useEphemeralPTY: useDisposablePTY,
                        initialWindowRows: req.windowRows,
                        initialWindowCols: req.windowCols,
                        allowedTTYOverride: .some(nil),
                        stdinFD: stdinFD,
                        stdoutFD: stdoutFD,
                        stderrFD: stderrFD,
                        controlFD: lifecycleFD,
                        isolateProcessGroup: true,
                        interceptProcessSignals: false,
                        ephemeralCACertPath: caCertPath,
                        expectedExecutableSnapshot: executableSnapshot,
                        allowProjectCwdWrite: (injectionPlan != nil),
                        isolatedReadOnlyPrefix: executableSnapshot.isolatedReadOnlyPrefix,
                        onChildSpawned: { pid in
                            gateway.setAllowedChildTreeRootPID(pid)
                        }
                    )
                    gateway.stop()
                    if exitCode == 0 && warmSandboxManager.isSessionActive(id: warmID) {
                        if var rotated = injectionPlan?.session.takeUpdatedRealPayloadIfRotated() {
                            defer { rotated.clearContents() }
                            if var encoded = try? rotated.encodeCanonical() {
                                defer { zeroData(&encoded) }
                                warmSandboxManager.storeRefreshedSnapshotInRAM(sessionID: warmID, canonicalEncodedPayload: encoded)
                            }
                        } else if hasSnapshotFiles && !(injectionPlan?.session.modifiedSnapshotFiles ?? false) {
                            if var refreshed = workspace.captureRefreshedSnapshotIfChanged(
                                envVars: refreshEnv,
                                preservingProxyPolicy: snapshotPayload.proxyPolicy,
                                preservingProxyRecipe: snapshotPayload.proxyRecipe
                            ) {
                                defer { refreshed.clearContents() }
                                if var encoded = try? refreshed.encodeCanonical() {
                                    defer { zeroData(&encoded) }
                                    warmSandboxManager.storeRefreshedSnapshotInRAM(sessionID: warmID, canonicalEncodedPayload: encoded)
                                }
                            }
                        }
                    }
                    return .success(exitCode)
                } catch {
                    return .failure(CommandError(message: error.localizedDescription))
                }
            }
        }

        do {
            var prepared = try leaseManager.prepareContext(
                for: resource,
                protection: protection,
                reason: reason,
                requestedTTL: nil,
                callerVerified: effectiveCallerVerified,
                hudBadge: hudBadge,
                hudPrimary: hudPrimary,
                hudSecondary: hudSecondary,
                hudFooter: hudFooter,
                callerDisplay: harness.displayName,
                notificationTitle: notifTitle,
                forcePrompt: false,
                allowLeaseCaching: effectiveCallerVerified,
                allowExistingLeaseReuse: false,
                allowGlobalBypass: canBypass,
                allowCompanion: vltSupportsCompanion,
                secCodeBadgeText: harness.secCodeDisplayBadge,
                secCodeVerified: isHarnessVerified,
                onDenyAndBlacklist: blacklistAction
            )
            var finalized = false
            defer {
                if !finalized {
                    leaseManager.abortPrepared(prepared)
                }
            }

            // Abort immediately before unwrapping `.vlt` if the thin foreground client already disconnected (`Ctrl+C` / tab closed)
            var preCheckPfd = pollfd(fd: lifecycleFD, events: Int16(POLLIN), revents: 0)
            if Darwin.poll(&preCheckPfd, 1, 0) > 0 && (preCheckPfd.revents & Int16(POLLHUP | POLLERR)) != 0 {
                throw AuthLeaseError.authenticationCancelled("client disconnected")
            }

            var plaintext: Data
            var unwrappedFileKey = Data()
            defer { zeroData(&unwrappedFileKey) }
            do {
                (plaintext, unwrappedFileKey) = try VLTContainerEngine.unwrapFileKeyAndDecrypt(
                    ageData: snapshot.ciphertext,
                    identities: identities,
                    laContext: prepared.context,
                    sealKeyPath: sealKeyPath
                )
            } catch {
                if !prepared.didEvaluatePolicy
                    && protection.requiresAuthentication
                    && AuthLeaseManager.isRetryableStaleContextError(error)
                    && leaseManager.isGenerationValid(for: prepared) {
                    let origG = prepared.capturedGlobalGeneration
                    let origB = prepared.capturedBaseGeneration
                    let origDeadline = prepared.requestDeadline
                    let staleBypassID = prepared.usedGlobalBypassID
                    leaseManager.abortPrepared(prepared)
                    if let staleBypassID {
                        if vltSupportsCompanion {
                            leaseManager.invalidateBypassIfMatching(staleBypassID)
                        }
                    } else {
                        leaseManager.invalidateLease(leaseID: prepared.leaseID)
                    }
                    prepared = try leaseManager.prepareContext(
                        for: resource,
                        protection: protection,
                        reason: reason,
                        requestedTTL: nil,
                        callerVerified: effectiveCallerVerified,
                        hudBadge: hudBadge,
                        hudPrimary: hudPrimary,
                        hudSecondary: hudSecondary,
                        hudFooter: hudFooter,
                        callerDisplay: harness.displayName,
                        notificationTitle: notifTitle,
                        forcePrompt: true,
                        allowLeaseCaching: effectiveCallerVerified,
                        allowExistingLeaseReuse: false,
                        allowGlobalBypass: false,
                        allowCompanion: vltSupportsCompanion,
                        secCodeBadgeText: harness.secCodeDisplayBadge,
                        secCodeVerified: isHarnessVerified,
                        onDenyAndBlacklist: blacklistAction,
                        inheritedGlobalGen: origG,
                        inheritedBaseGen: origB,
                        inheritedDeadline: origDeadline
                    )
                    (plaintext, unwrappedFileKey) = try VLTContainerEngine.unwrapFileKeyAndDecrypt(
                        ageData: snapshot.ciphertext,
                        identities: identities,
                        laContext: prepared.context,
                        sealKeyPath: sealKeyPath
                    )
                } else {
                    throw error
                }
            }

            var snapshotPayload: VLTSnapshotPayload
            do {
                snapshotPayload = try VLTSnapshotPayload.decode(from: plaintext)
                zeroData(&plaintext)
            } catch {
                zeroData(&plaintext)
                throw error
            }
            let hasSnapshotFiles = !snapshotPayload.files.isEmpty
            let credKind: VLTCredentialKind = hasSnapshotFiles ? .sandboxSnapshot : .envOverride

            defer { snapshotPayload.clearContents() }
            var redactSecrets = snapshotPayload.extractSensitiveValues()
            defer {
                for idx in redactSecrets.indices { zeroData(&redactSecrets[idx]) }
                redactSecrets.removeAll()
            }
            let scrubbedInvocation = rawInvocation.scrubbingKnownSecrets(redactSecrets)

            try FileSecurity.verifyCurrentSecret(snapshot, under: secretsDir)
            let committedLease = try leaseManager.commitAndExtractSessionLease(prepared)
            let chosenWarmTTL = committedLease.ttl
            finalized = true
            let committedPrepared = prepared
            defer {
                if committedPrepared.didEvaluatePolicy {
                    committedPrepared.context.invalidate()
                }
            }

            guard leaseManager.isGenerationValid(for: prepared),
                  verifyPeerIsSelf(peerPID: peerPID, peerEUID: peerEUID, peerStartMicros: peerStartMicros, peerSocketFD: peerSocketFD) else {
                throw AuthLeaseError.revokedDuringAuthentication
            }

            let injectionPlan: ProxyInjectionPlan.BuiltPlan?
            switch ProxyInjectionPlan.resolve(policy: policy, payload: snapshotPayload) {
            case .proxyInjected(let plan):
                injectionPlan = plan
            case .explicitRAMDiskFallback:
                injectionPlan = nil
            case .rejected(let reason):
                auditLog.record(
                    category: .cli,
                    credential: snapshot.fileName,
                    target: "内层代理策略拦截 · \(policy.cli)",
                    outcome: .tamperedBlocked,
                    leaseSummary: reason,
                    verifiedPrincipal: verifiedPrincipalForAudit,
                    invocation: scrubbedInvocation
                )
                return .failure(CommandError(message: reason))
            }
            defer { injectionPlan?.session.wipe() }

            // Passively record verified Apple / Developer-Team caller directly inside this `.vlt`'s `GVLTACL1` block.
            // NEVER auto-whitelist under Global Bypass or local ad-hoc CDHash!
            let canAutoRecordCaller = effectiveCallerVerified
                && harness.isEligibleForAutoWhitelist
                && prepared.usedGlobalBypassID == nil
                && (prepared.didEvaluatePolicy || !protection.requiresAuthentication)
            let needsCallerRecord = canAutoRecordCaller && (accessRule != .allowAfterUnlock)
            if needsCallerRecord {
                if let aclRes = try? GVLTACLEngine.mutateACLInPlace(
                    fileName: snapshot.fileName,
                    under: secretsDir,
                    sealKeyPath: sealKeyPath,
                    laContext: effectiveSealProtection.requiresAuthentication ? prepared.context : nil,
                    sealProtectionOverride: effectiveSealProtection,
                    leaseManager: leaseManager,
                    identitySHA256: identitySHA256,
                    mutate: { entries in
                        HarnessACLHelper.recordAllowedAccess(in: &entries, harness: harness)
                    }
                ), aclRes.changed {
                    snapshot = aclRes.snapshot
                }
            }

            // Register 32B `fileKey` inside `WarmCLISandboxManager` for independent keep-alive
            // (clamped to bypass remaining TTL and linked via `originBypassID` when unlocked via Global Bypass).
            let registeredWarmID: UUID?
            if protection.requiresAuthentication && effectiveCallerVerified && chosenWarmTTL > 0 && unwrappedFileKey.count == 32 {
                registeredWarmID = warmSandboxManager.registerSession(
                    baseKey: resource.baseKey,
                    canonicalPath: snapshot.canonicalPath,
                    fileName: snapshot.fileName,
                    displayName: credRemark,
                    credentialKind: credKind,
                    allowedHostsDisplay: policy.pinnedDomainsDisplay,
                    ciphertextSHA256: snapshot.ciphertextSHA256,
                    identitySHA256: identitySHA256,
                    fileKey: unwrappedFileKey,
                    ttl: chosenWarmTTL,
                    originBypassID: committedLease.originBypassID,
                    proxyProtocol: injectionPlan?.protocolKind
                )?.id
            } else {
                registeredWarmID = nil
            }
            zeroData(&unwrappedFileKey)

            if injectionPlan?.protocolKind == .awsSigV4 && req.args.contains(where: { $0.lowercased() == "presign" }) {
                return .failure(CommandError(message: "aws s3 presign 属于离线本地签名命令，不经过网络代理；如需运行请临时将该凭据的代理协议切换为关闭代理注入"))
            }
            var workspacePayload = injectionPlan?.sanitizedPayload ?? snapshotPayload
            defer {
                if injectionPlan != nil { workspacePayload.clearContents() }
            }

            let workspace = try EphemeralSandboxWorkspace(
                snapshot: workspacePayload,
                ramDiskManager: ramDiskManager,
                preferRAMDisk: (injectionPlan == nil),
                detachRAMDiskOnRelease: true
            )
            defer { workspace.secureWipeAndRemove() }
            var caCertPath: String? = nil
            if let inj = injectionPlan {
                let p = workspace.tmpDir + "/gv-ca.pem"
                try FileSecurity.atomicWritePrivateFile(inj.session.authority.caCertificatePEM, to: p, mode: 0o400, dirMode: 0o700)
                caCertPath = p
            }

            let capturedPrepared = prepared
            let lmRef = self.leaseManager
            let warmRef = self.warmSandboxManager
            let auditRef = self.auditLog
            let credName = snapshot.fileName
            let pinnedDomainsForAudit = policy.pinnedDomainsDisplay

            let gateway = try SNIDomainGatewaySession(
                vltFileName: snapshot.fileName,
                allowedHosts: policy.allowedHosts,
                isStillAuthorized: { [weak self] in
                    guard let self else { return false }
                    let running = self.stateLock.withLockUnchecked { !$0.isStopped }
                    if let wid = registeredWarmID {
                        return running && warmRef.isSessionActive(id: wid)
                    }
                    return running && lmRef.isGenerationValid(for: capturedPrepared)
                },
                onPolicyBlocked: { _ in
                    auditRef.record(
                        category: .cli,
                        credential: credName,
                        target: "域名网关拦截：拒绝未授权请求",
                        outcome: .policyBlocked,
                        leaseSummary: "已阻断越权外联 · 允许发往的域名：\(pinnedDomainsForAudit)",
                        verifiedPrincipal: verifiedPrincipalForAudit,
                        invocation: scrubbedInvocation
                    )
                },
                customUpstreamDialer: customUpstreamDialer,
                proxyInjector: injectionPlan?.session,
                requireChildPIDBinding: true
            )
            defer { gateway.stop() }

            let sessionID = gateway.sessionID
            let timerSource = DispatchSource.makeTimerSource(queue: sessionMonitorQueue)
            timerSource.schedule(deadline: .now() + .seconds(300))
            timerSource.setEventHandler { [weak self] in
                self?.revokeSandboxSession(id: sessionID)
            }

            let observer = NotificationCenter.default.addObserver(
                forName: AuthLeaseManager.sessionRevoked, object: nil, queue: nil
            ) { [weak self] _ in
                guard let self else { return }
                let ok: Bool = {
                    if let wid = registeredWarmID {
                        return warmRef.isSessionActive(id: wid)
                    }
                    return lmRef.isGenerationValid(for: capturedPrepared)
                }()
                if !ok {
                    self.revokeSandboxSession(id: sessionID)
                }
            }

            let entry = ActiveSandboxEntry(
                sessionID: sessionID,
                baseKey: resource.baseKey,
                lifecycleFD: lifecycleFD,
                timerSource: timerSource,
                revocationObserver: observer,
                gateway: gateway
            )
            let accepted = stateLock.withLockUnchecked { state -> Bool in
                if state.isStopped { return false }
                state.activeSandboxes[sessionID] = entry
                return true
            }
            timerSource.resume()
            defer {
                let removed = stateLock.withLockUnchecked {
                    $0.activeSandboxes.removeValue(forKey: sessionID)
                }
                if removed != nil {
                    NotificationCenter.default.removeObserver(observer)
                    timerSource.cancel()
                }
            }

            guard accepted else {
                abortActiveSandbox(entry)
                return .failure(CommandError(message: "daemon stopping"))
            }

            let tierTag = injectionPlan.map { "Tier 1 · \($0.protocolKind.shortAuditLabel)" } ?? "Tier 2 · 内存盘兜底"
            let auditOutcome: AuditOutcome
            let leaseDesc: String
            if prepared.usedGlobalBypassID != nil {
                auditOutcome = .approvedBypass
                leaseDesc = "红按钮全局免验证 · \(tierTag)"
            } else if prepared.didEvaluatePolicy {
                auditOutcome = .approvedBiometric
                leaseDesc = (registeredWarmID != nil && chosenWarmTTL > 0)
                    ? "新建热沙盒 · 保活 \(AuthLeaseManager.formatRemaining(Int(chosenWarmTTL))) · \(tierTag)"
                    : "单次执行 · \(tierTag)"
            } else {
                auditOutcome = .unlockedDevice
                leaseDesc = "设备已解锁 · \(tierTag)"
            }

            auditLog.record(
                category: .cli,
                credential: snapshot.fileName,
                target: "Seatbelt 沙盒 · \(policy.accountDisplayLabel) → \(policy.pinnedDomainsDisplay)",
                outcome: auditOutcome,
                leaseSummary: leaseDesc,
                verifiedPrincipal: verifiedPrincipalForAudit,
                invocation: scrubbedInvocation
            )

            var finalChildArgs = req.args
            if let prof = policy.profile, !prof.isEmpty {
                finalChildArgs = VLTPolicy.stripMatchingAccountProfileArgs(finalChildArgs, accountTag: prof)
            }
            guard SeatbeltSandboxRunner.allowsArguments(finalChildArgs) else {
                return .failure(CommandError(message: "沙盒拒绝覆盖网络、配置或调试选项"))
            }
            if injectionPlan?.protocolKind == .aliyunSignature,
               policy.cli.lowercased() == "aliyun",
               !finalChildArgs.contains("--skip-secure-verify"),
               !finalChildArgs.contains("--help"),
               !finalChildArgs.contains("-h"),
               finalChildArgs.first != "help",
               finalChildArgs.first != "configure" {
                finalChildArgs.append("--skip-secure-verify")
            }

            let safeCallerEnv = SeatbeltSandboxRunner.extractSafeCallerEnvironment(req.callerEnv)
            let refreshEnv = hasSnapshotFiles ? snapshotPayload.envVars : []
            let effectiveCwd = req.callerCwd.isEmpty
                ? (rawCaptured.cwd.isEmpty ? workspace.homeDir : rawCaptured.cwd)
                : req.callerCwd

            // Dual I/O Path:
            //   - Human Interactive Terminal (`常规终端` + TTY): disposable `Darwin.openpty()` (`slaveFD` inside Seatbelt,
            //     100% of host `/dev/ttys*` blocked, all interactive output scrubbed via `masterFD -> StreamingSecretRedactor`).
            //   - AI Agent / Non-TTY Pipe: anonymous `pipe`s -> `StreamingSecretRedactor`, 100% of `/dev/tty*` blocked.
            let useDisposablePTY = (peerIdentity.trustPosture == .terminal)
                && req.isInteractiveTTY
                && (isatty(stdinFD) != 0)
                && (isatty(stdoutFD) != 0)

            let childEnvVars = workspacePayload.envVars
            let preservedProxyPolicy = snapshotPayload.proxyPolicy
            let preservedProxyRecipe = snapshotPayload.proxyRecipe
            // Wipe snapshot file buffers in RAM before spawning child; `refreshEnv` is retained only if needed for OAuth rotation
            if !hasSnapshotFiles {
                snapshotPayload.clearContents()
            }

            let exitCode = SeatbeltSandboxRunner.executeSandboxed(
                resolvedExecutablePath: resolvedExecutablePath,
                args: finalChildArgs,
                ephemeralHomeDir: workspace.homeDir,
                ephemeralTmpDir: workspace.tmpDir,
                proxyPort: gateway.proxyPort,
                envVars: childEnvVars,
                redactSecrets: redactSecrets,
                baseEnv: safeCallerEnv,
                callerCwd: effectiveCwd,
                passthroughInteractiveTTY: false,
                useEphemeralPTY: useDisposablePTY,
                initialWindowRows: req.windowRows,
                initialWindowCols: req.windowCols,
                allowedTTYOverride: .some(nil),
                stdinFD: stdinFD,
                stdoutFD: stdoutFD,
                stderrFD: stderrFD,
                controlFD: lifecycleFD,
                isolateProcessGroup: true,
                interceptProcessSignals: false,
                ephemeralCACertPath: caCertPath,
                expectedExecutableSnapshot: executableSnapshot,
                allowProjectCwdWrite: (injectionPlan != nil),
                isolatedReadOnlyPrefix: executableSnapshot.isolatedReadOnlyPrefix,
                onChildSpawned: { pid in
                    gateway.setAllowedChildTreeRootPID(pid)
                }
            )

            gateway.stop()
            if exitCode == 0 {
                if let rotatedPayload = injectionPlan?.session.takeUpdatedRealPayloadIfRotated() {
                    if !effectiveSealProtection.requiresAuthentication || leaseManager.isGenerationValid(for: prepared) {
                        persistRefreshedOAuthSnapshotIfNeeded(
                            workspace: workspace,
                            prepared: prepared,
                            refreshEnv: refreshEnv,
                            originalSnapshot: snapshot,
                            policy: policy,
                            identities: identities,
                            identitySHA256: identitySHA256,
                            oldResource: resource,
                            effectiveSealProtection: effectiveSealProtection,
                            refreshedOverride: rotatedPayload,
                            preservingProxyPolicy: preservedProxyPolicy,
                            preservingProxyRecipe: preservedProxyRecipe
                        )
                    }
                } else if hasSnapshotFiles && !(injectionPlan?.session.modifiedSnapshotFiles ?? false) {
                    if !effectiveSealProtection.requiresAuthentication || leaseManager.isGenerationValid(for: prepared) {
                        persistRefreshedOAuthSnapshotIfNeeded(
                            workspace: workspace,
                            prepared: prepared,
                            refreshEnv: refreshEnv,
                            originalSnapshot: snapshot,
                            policy: policy,
                            identities: identities,
                            identitySHA256: identitySHA256,
                            oldResource: resource,
                            effectiveSealProtection: effectiveSealProtection,
                            preservingProxyPolicy: preservedProxyPolicy,
                            preservingProxyRecipe: preservedProxyRecipe
                        )
                    }
                }
            }
            return .success(exitCode)
        } catch {
            let clean = error.localizedDescription.replacingOccurrences(of: "\n", with: " ")
            let outcome: AuditOutcome = (error is AuthLeaseError) ? .denied : .error
            auditLog.record(
                category: .cli,
                credential: snapshot.fileName,
                target: "Seatbelt 沙盒 · \(policy.accountDisplayLabel)",
                outcome: outcome,
                leaseSummary: "授权或沙盒执行失败",
                verifiedPrincipal: principal,
                invocation: rawInvocation
            )
            return .failure(CommandError(message: clean))
        }
    }

    // MARK: - Private `0600` Unix Socket Accept Handler (`LOCAL_PEERTOKEN` + `SCM_RIGHTS`)

    private func acceptPendingClients(listenFD: Int32) {
        while true {
            let stopped = stateLock.withLockUnchecked { $0.isStopped }
            if stopped { return }
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                return
            }
            guard SocketIO.configureStream(clientFD), connSemaphore.wait(timeout: .now()) == .success else {
                close(clientFD)
                continue
            }
            workQueue.async { [self] in
                handleIPCClient(fd: clientFD)
            }
        }
    }

    private func handleIPCClient(fd: Int32) {
        var handoffSocketToSandboxQueue = false
        defer {
            if !handoffSocketToSandboxQueue {
                close(fd)
                connSemaphore.signal()
            }
        }

        let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 65_000_000_000
        guard SocketIO.verifySameUIDPeer(fd: fd),
              let peerPID = ProcessInspector.resolvePeerPID(fd: fd),
              let (reqData, attachedFDs) = UnixDescriptorTransfer.receiveFrame(
                  sockFD: fd,
                  maxBytes: VaultLimits.cliLineMaxBytes * 8,
                  deadlineNs: dl
              ) else {
            return
        }
        var unclaimedFDs = attachedFDs
        defer {
            for ufd in unclaimedFDs where ufd >= 0 { close(ufd) }
        }

        guard let req = try? JSONDecoder().decode(VaultIPCRequest.self, from: reqData) else {
            return
        }

        let peer = VaultPeerContext(pid: peerPID, euid: getuid(), socketFD: fd)

        switch req.kind {
        case .command:
            var resp = VaultIPCResponse(ok: false, payload: nil, exitCode: nil, errorMessage: nil)
            switch routeCommand(req.command ?? "", peer: peer) {
            case .success(let data):
                resp.ok = true
                resp.payload = data
            case .failure(let err):
                resp.ok = false
                resp.errorMessage = err.message
            }
            if let respBytes = try? JSONEncoder().encode(resp) {
                let sendDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 10_000_000_000
                _ = UnixDescriptorTransfer.sendFrame(sockFD: fd, payload: respBytes, deadlineNs: sendDL)
            }

        case .executeInSandbox:
            guard let sbxReq = req.sandboxRequest, unclaimedFDs.count == 4 else {
                let resp = VaultIPCResponse(ok: false, payload: nil, exitCode: 2, errorMessage: "malformed sandbox execution request")
                if let respBytes = try? JSONEncoder().encode(resp) {
                    let sendDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
                    _ = UnixDescriptorTransfer.sendFrame(sockFD: fd, payload: respBytes, deadlineNs: sendDL)
                }
                return
            }
            guard sandboxRunSemaphore.wait(timeout: .now()) == .success else {
                let resp = VaultIPCResponse(ok: false, payload: nil, exitCode: 1, errorMessage: "too many concurrent sandbox sessions")
                if let respBytes = try? JSONEncoder().encode(resp) {
                    let sendDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
                    _ = UnixDescriptorTransfer.sendFrame(sockFD: fd, payload: respBytes, deadlineNs: sendDL)
                }
                return
            }
            let inFD = unclaimedFDs[0]
            let outFD = unclaimedFDs[1]
            let errFD = unclaimedFDs[2]
            let lifeFD = unclaimedFDs[3]
            unclaimedFDs.removeAll()

            // Release `connSemaphore` immediately before moving onto `sandboxExecQueue` so control RPCs (`LOCK`, `STATUS`) are never starved
            handoffSocketToSandboxQueue = true
            connSemaphore.signal()

            sandboxExecQueue.async { [self] in
                defer {
                    close(fd)
                    sandboxRunSemaphore.signal()
                }
                var resp = VaultIPCResponse(ok: false, payload: nil, exitCode: nil, errorMessage: nil)
                switch routeSandboxExecution(
                    request: sbxReq,
                    stdinFD: inFD,
                    stdoutFD: outFD,
                    stderrFD: errFD,
                    lifecycleFD: lifeFD,
                    peer: peer
                ) {
                case .success(let code):
                    resp.ok = true
                    resp.exitCode = code
                case .failure(let err):
                    resp.ok = false
                    resp.errorMessage = err.message
                }
                if let respBytes = try? JSONEncoder().encode(resp) {
                    let sendDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 10_000_000_000
                    _ = UnixDescriptorTransfer.sendFrame(sockFD: fd, payload: respBytes, deadlineNs: sendDL)
                }
            }
        }
    }

    private func persistRefreshedOAuthSnapshotIfNeeded(
        workspace: EphemeralSandboxWorkspace,
        prepared: PreparedAuthContext,
        refreshEnv: [VLTSnapshotEnvVar],
        originalSnapshot: VerifiedSecretSnapshot,
        policy: VLTPolicy,
        identities: [VLTIdentityData],
        identitySHA256: String,
        oldResource: LeaseResource,
        effectiveSealProtection: KeyProtectionLevel,
        refreshedOverride: VLTSnapshotPayload? = nil,
        preservingProxyPolicy: VLTAuthoritativeProxyPolicy? = nil,
        preservingProxyRecipe: ProxyProtocolRecipe? = nil
    ) {
        guard var refreshed = refreshedOverride ?? workspace.captureRefreshedSnapshotIfChanged(
            envVars: refreshEnv,
            preservingProxyPolicy: preservingProxyPolicy,
            preservingProxyRecipe: preservingProxyRecipe
        ) else {
            return
        }
        defer { refreshed.clearContents() }
        do {
            let recipient = try VLTIdentityData.deriveVerifiedNativeL5Recipient(from: identities)
            var refreshedPlain = try refreshed.encodeCanonical()
            defer { zeroData(&refreshedPlain) }

            let existingACL = GVLTACLEngine.extractVerifiedACL(from: originalSnapshot.ciphertext, sealKeyPath: sealKeyPath)
            var (reEncrypted, newFileKey) = try VLTContainerEngine.encryptReturningFileKey(
                plaintext: refreshedPlain,
                recipientString: recipient,
                policy: .nativeGVLTv2,
                vltPolicy: policy,
                sealKeyPath: sealKeyPath,
                laContext: effectiveSealProtection.requiresAuthentication ? prepared.context : nil,
                sealProtectionOverride: effectiveSealProtection,
                harnessACL: existingACL
            )
            defer { zeroData(&newFileKey) }
            guard Int64(reEncrypted.count) <= VaultLimits.maxEncryptedCredentialBytes else {
                return
            }
            refreshLock.lock()
            defer { refreshLock.unlock() }
            try FileSecurity.verifyCurrentSecret(originalSnapshot, under: secretsDir)
            guard !effectiveSealProtection.requiresAuthentication || leaseManager.isGenerationValid(for: prepared) else { return }
            try FileSecurity.atomicWritePrivateFile(
                reEncrypted,
                to: originalSnapshot.canonicalPath,
                mode: 0o600,
                dirMode: 0o700,
                expectedFile: originalSnapshot.identity
            )
            let newCipherSHA256 = FileSecurity.ciphertextDigest(reEncrypted)
            warmSandboxManager.updateCiphertextDigest(
                baseKey: oldResource.baseKey,
                expectedPreviousCiphertextSHA256: originalSnapshot.ciphertextSHA256,
                newCiphertextSHA256: newCipherSHA256,
                identitySHA256: identitySHA256,
                newFileKey: newFileKey
            )
            leaseManager.updateAuthorizedCiphertext(
                forBaseKey: oldResource.baseKey,
                expectedPreviousCiphertextSHA256: originalSnapshot.ciphertextSHA256,
                newCiphertextSHA256: newCipherSHA256,
                identitySHA256: identitySHA256
            )
        } catch {
            SafeLog.warning(category: "vlt-refresh", "OAuth refresh persistence skipped", detail: error.localizedDescription)
        }
    }

    // MARK: - In-App Managed Brew Store Identity Sync (UI-only, zero external XPC endpoint)

    private struct RebindCandidate {
        let account: VLTVaultResolver.ResolvedVLTAccount
        let previousIdentity: String
        let newIdentity: String
        let actualIdentity: VLTExecutableIdentity

        var snapshot: VerifiedSecretSnapshot { account.snapshot }
        var policy: VLTPolicy { account.policy }
    }

    /// Synchronizes hardware-bound `executableIdentity` digests for `.vlt` credentials after a Managed Brew Store
    /// upgrade. Strictly UI-only (never exposed over XPC). When `managedPrefix` is non-nil (default in production),
    /// only credentials whose bound executable resides inside that kernel-read-only prefix are eligible.
    func syncManagedBrewIdentitiesFromUI(
        fileNames: [String]? = nil,
        dryRun: Bool = false,
        managedPrefix: String? = ManagedBrewStore.defaultPrefix
    ) -> VLTRebindResponse {
        let uiInvocation = ProcessInvocationSnapshot(
            caller: "Glass Vault UI",
            command: "Glass Vault UI · 同步托管 CLI 程序签名",
            redactedCount: 0,
            processChain: [],
            cwd: ""
        )
        let entries = VLTVaultResolver.enumerateAll(
            secretsDir: secretsDir,
            sealKeyPath: sealKeyPath,
            fileNames: fileNames
        )
        var execCache: [String: Result<VerifiedExecutableSnapshot, Error>] = [:]
        var candidates: [RebindCandidate] = []
        var items: [VLTRebindItemResult] = []
        var skippedCount = 0
        var reboundCount = 0
        var failedCount = 0

        let normalizedManagedPrefix: String? = managedPrefix.map { raw in
            raw.hasSuffix("/") && raw.count > 1 ? String(raw.dropLast()) : raw
        }

        for entry in entries {
            switch entry {
            case .tampered(let fileName, let reason):
                skippedCount += 1
                items.append(VLTRebindItemResult(
                    fileName: fileName,
                    displayName: (fileName as NSString).deletingPathExtension,
                    cli: "-",
                    executablePath: "",
                    status: .skipped,
                    previousIdentity: nil,
                    newIdentity: nil,
                    message: "硬件封条校验失败：\(reason)"
                ))
            case .verified(let acc):
                if let mp = normalizedManagedPrefix, !acc.policy.executablePath.hasPrefix(mp + "/") {
                    skippedCount += 1
                    items.append(VLTRebindItemResult(
                        fileName: acc.snapshot.fileName,
                        displayName: acc.policy.subtitleLabel,
                        cli: acc.policy.cli,
                        executablePath: acc.policy.executablePath,
                        status: .skipped,
                        previousIdentity: acc.policy.executableIdentity?.displaySummary,
                        newIdentity: nil,
                        message: "该凭据未绑定托管隔离仓库"
                    ))
                    continue
                }
                switch acc.policy.inspectExecutableDrift(cache: &execCache) {
                case .matched:
                    continue
                case .invalidExecutable(let reason):
                    skippedCount += 1
                    items.append(VLTRebindItemResult(
                        fileName: acc.snapshot.fileName,
                        displayName: acc.policy.subtitleLabel,
                        cli: acc.policy.cli,
                        executablePath: acc.policy.executablePath,
                        status: .skipped,
                        previousIdentity: acc.policy.executableIdentity?.displaySummary,
                        newIdentity: nil,
                        message: reason
                    ))
                case .changed(let expected, let actual):
                    candidates.append(RebindCandidate(
                        account: acc,
                        previousIdentity: expected.displaySummary,
                        newIdentity: actual.displaySummary,
                        actualIdentity: actual
                    ))
                }
            }
        }

        let changedCount = candidates.count
        if candidates.isEmpty {
            return VLTRebindResponse(
                items: items,
                scannedCount: entries.count,
                changedCount: 0,
                reboundCount: 0,
                failedCount: 0,
                skippedCount: skippedCount
            )
        }

        if dryRun {
            for cand in candidates {
                items.append(VLTRebindItemResult(
                    fileName: cand.snapshot.fileName,
                    displayName: cand.policy.subtitleLabel,
                    cli: cand.policy.cli,
                    executablePath: cand.policy.executablePath,
                    status: .needsRebind,
                    previousIdentity: cand.previousIdentity,
                    newIdentity: cand.newIdentity,
                    message: nil
                ))
            }
            return VLTRebindResponse(
                items: items,
                scannedCount: entries.count,
                changedCount: changedCount,
                reboundCount: 0,
                failedCount: 0,
                skippedCount: skippedCount
            )
        }

        let strictBatch = candidates.filter { identityRequiresAuth && $0.policy.effectiveProtection == .biometryCurrentSet }
        let standardBatch = candidates.filter { !(identityRequiresAuth && $0.policy.effectiveProtection == .biometryCurrentSet) }

        func processBatch(_ batch: [RebindCandidate], promptProtection: KeyProtectionLevel) {
            guard !batch.isEmpty else { return }

            var uniqueCLIs: [String] = []
            var seenCLIs = Set<String>()
            for cand in batch where seenCLIs.insert(cand.policy.cli).inserted {
                uniqueCLIs.append(cand.policy.cli)
            }
            let cliListText = uniqueCLIs.joined(separator: "、")

            let hudPrimary = batch.count == 1
                ? "同步托管 CLI 签名 · \(batch[0].policy.cli)"
                : "批量同步托管 CLI 签名（\(batch.count) 个凭据）"
            let hudSecondary = "\(cliListText) · 批准后将更新程序签名哈希"
            let hudFooter = "仅同步托管隔离仓库签名，保留原凭据、黑白名单与代理策略"
            let reason = "确认同步托管仓库中 \(cliListText)（共 \(batch.count) 个凭据）的新程序签名并重新封存"

            let batchAllowCompanion = (promptProtection == .userPresence)
            var batchIDSHA = "managed-sync-batch"
            if promptProtection == .userPresence {
                let upPath = VaultPaths.vltIdentityPath(for: .userPresence, baseUserPresencePath: identityPath)
                if let (_, idSHA) = try? VLTIdentityData.parseFile(at: upPath) {
                    batchIDSHA = idSHA
                }
            } else if promptProtection == .biometryCurrentSet {
                let bioPath = VaultPaths.vltIdentityPath(for: .biometryCurrentSet, baseUserPresencePath: identityPath)
                if let (_, idSHA) = try? VLTIdentityData.parseFile(at: bioPath) {
                    batchIDSHA = idSHA
                }
            }

            let resource = LeaseResource.cliSecret(
                canonicalPath: "\(secretsDir)/.managed-sync-batch-\(UUID().uuidString)",
                ciphertextSHA256: "batch-\(batch.count)",
                identitySHA256: batchIDSHA,
                callerCategory: "ui-managed-sync",
                displayNameOverride: hudPrimary
            )
            let prepared: PreparedAuthContext
            do {
                prepared = try leaseManager.prepareContext(
                    for: resource,
                    protection: promptProtection,
                    reason: reason,
                    requestedTTL: 0,
                    callerVerified: false,
                    hudBadge: "VLTv2",
                    hudPrimary: hudPrimary,
                    hudSecondary: hudSecondary,
                    hudFooter: hudFooter,
                    callerDisplay: "Glass Vault UI",
                    notificationTitle: nil,
                    forcePrompt: true,
                    allowLeaseCaching: false,
                    allowExistingLeaseReuse: false,
                    allowGlobalBypass: false,
                    allowCompanion: batchAllowCompanion,
                    secCodeBadgeText: nil,
                    secCodeVerified: true,
                    onDenyAndBlacklist: nil
                )
            } catch {
                let clean = error.localizedDescription.replacingOccurrences(of: "\n", with: " ")
                let outcome: AuditOutcome = (error is AuthLeaseError) ? .denied : .error
                for cand in batch {
                    failedCount += 1
                    auditLog.record(
                        category: .cli,
                        credential: cand.snapshot.fileName,
                        target: "同步托管 CLI 签名 · \(cand.policy.cli)",
                        outcome: outcome,
                        leaseSummary: clean,
                        verifiedPrincipal: "glassvault-ui",
                        invocation: uiInvocation
                    )
                    items.append(VLTRebindItemResult(
                        fileName: cand.snapshot.fileName,
                        displayName: cand.policy.subtitleLabel,
                        cli: cand.policy.cli,
                        executablePath: cand.policy.executablePath,
                        status: .failed,
                        previousIdentity: cand.previousIdentity,
                        newIdentity: cand.newIdentity,
                        message: clean
                    ))
                }
                return
            }
            defer { leaseManager.abortPrepared(prepared) }

            for (idx, cand) in batch.enumerated() {
                if promptProtection.requiresAuthentication && !leaseManager.isGenerationValid(for: prepared) {
                    let msg = "授权在重封期间已撤销"
                    for rem in batch[idx...] {
                        failedCount += 1
                        items.append(VLTRebindItemResult(
                            fileName: rem.snapshot.fileName,
                            displayName: rem.policy.subtitleLabel,
                            cli: rem.policy.cli,
                            executablePath: rem.policy.executablePath,
                            status: .failed,
                            previousIdentity: rem.previousIdentity,
                            newIdentity: rem.newIdentity,
                            message: msg
                        ))
                    }
                    break
                }

                let itemProt: KeyProtectionLevel = identityRequiresAuth ? cand.policy.effectiveProtection : .unlockedDevice
                let itemSealProt: KeyProtectionLevel = sealRequiresAuth ? itemProt : .unlockedDevice
                let targetIdPath = identityRequiresAuth
                    ? VaultPaths.vltIdentityPath(for: itemProt, baseUserPresencePath: identityPath)
                    : identityPath

                do {
                    let (ids, _) = try VLTIdentityData.parseFile(at: targetIdPath)
                    let primaryRecipient = try VLTIdentityData.deriveVerifiedNativeL5Recipient(from: ids)
                    let freshSnap = try cand.policy.validateExecutableSnapshotOnDisk(
                        enforceBoundIdentity: false,
                        requireManagedStore: normalizedManagedPrefix != nil,
                        allowedManagedPrefix: normalizedManagedPrefix ?? ManagedBrewStore.defaultPrefix
                    )

                    var (plain, fk) = try VLTContainerEngine.unwrapFileKeyAndDecrypt(
                        ageData: cand.snapshot.ciphertext,
                        identities: ids,
                        laContext: itemProt.requiresAuthentication ? prepared.context : nil,
                        sealKeyPath: sealKeyPath
                    )
                    defer {
                        zeroData(&plain)
                        zeroData(&fk)
                    }

                    var payload = try VLTSnapshotPayload.decode(from: plain)
                    defer { payload.clearContents() }
                    var canonicalPlain = try payload.encodeCanonical()
                    defer { zeroData(&canonicalPlain) }

                    let existingACL = GVLTACLEngine.extractVerifiedACL(from: cand.snapshot.ciphertext, sealKeyPath: sealKeyPath)
                    let updatedPolicy = cand.policy.withExecutableIdentity(freshSnap.identity)
                    var (reEncrypted, newFK) = try VLTContainerEngine.encryptReturningFileKey(
                        plaintext: canonicalPlain,
                        recipientString: primaryRecipient,
                        policy: .nativeGVLTv2,
                        vltPolicy: updatedPolicy,
                        sealKeyPath: sealKeyPath,
                        laContext: itemSealProt.requiresAuthentication ? prepared.context : nil,
                        sealProtectionOverride: itemSealProt,
                        harnessACL: existingACL
                    )
                    defer { zeroData(&newFK) }
                    guard Int64(reEncrypted.count) <= VaultLimits.maxEncryptedCredentialBytes else {
                        throw BrokerError.disallowedExecutable("重封后的 .vlt 文件超过大小上限")
                    }

                    try {
                        refreshLock.lock()
                        defer { refreshLock.unlock() }
                        try FileSecurity.verifyCurrentSecret(cand.snapshot, under: secretsDir)
                        if promptProtection.requiresAuthentication && !leaseManager.isGenerationValid(for: prepared) {
                            throw AuthLeaseError.revokedDuringAuthentication
                        }
                        try FileSecurity.atomicWritePrivateFile(
                            reEncrypted,
                            to: cand.snapshot.canonicalPath,
                            mode: 0o600,
                            dirMode: 0o700,
                            expectedFile: cand.snapshot.identity
                        )
                    }()

                    let baseKey = FileSecurity.canonicalSecretBaseKey(fileName: cand.snapshot.fileName, under: secretsDir)
                        ?? "cli:\(cand.snapshot.canonicalPath)"
                    warmSandboxManager.closeSandbox(forBaseKey: baseKey)
                    leaseManager.lockBaseResource(baseKey)
                    VLTACLChangeNotifier.shared.notifyChanged(canonicalPath: cand.snapshot.canonicalPath)

                    auditLog.record(
                        category: .cli,
                        credential: cand.snapshot.fileName,
                        target: "同步托管 CLI 签名 · \(cand.policy.cli)",
                        outcome: prepared.didEvaluatePolicy ? .approvedBiometric : .unlockedDevice,
                        leaseSummary: "原 \(cand.previousIdentity) → 现 \(freshSnap.identity.displaySummary)",
                        verifiedPrincipal: "glassvault-ui",
                        invocation: uiInvocation
                    )
                    reboundCount += 1
                    items.append(VLTRebindItemResult(
                        fileName: cand.snapshot.fileName,
                        displayName: cand.policy.subtitleLabel,
                        cli: cand.policy.cli,
                        executablePath: cand.policy.executablePath,
                        status: .rebound,
                        previousIdentity: cand.previousIdentity,
                        newIdentity: freshSnap.identity.displaySummary,
                        message: nil
                    ))
                } catch {
                    let clean = error.localizedDescription.replacingOccurrences(of: "\n", with: " ")
                    failedCount += 1
                    auditLog.record(
                        category: .cli,
                        credential: cand.snapshot.fileName,
                        target: "同步托管 CLI 签名 · \(cand.policy.cli)",
                        outcome: (error is AuthLeaseError) ? .denied : .error,
                        leaseSummary: clean,
                        verifiedPrincipal: "glassvault-ui",
                        invocation: uiInvocation
                    )
                    items.append(VLTRebindItemResult(
                        fileName: cand.snapshot.fileName,
                        displayName: cand.policy.subtitleLabel,
                        cli: cand.policy.cli,
                        executablePath: cand.policy.executablePath,
                        status: .failed,
                        previousIdentity: cand.previousIdentity,
                        newIdentity: cand.newIdentity,
                        message: clean
                    ))
                }
            }
        }

        processBatch(standardBatch, promptProtection: identityRequiresAuth ? .userPresence : .unlockedDevice)
        processBatch(strictBatch, promptProtection: .biometryCurrentSet)

        return VLTRebindResponse(
            items: items,
            scannedCount: entries.count,
            changedCount: changedCount,
            reboundCount: reboundCount,
            failedCount: failedCount,
            skippedCount: skippedCount
        )
    }
}

