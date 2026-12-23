import Darwin
import Foundation
import LocalAuthentication
import os

private enum SSHAgentMsg {
    static let failure: UInt8 = 5
    static let success: UInt8 = 6
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14
    static let extensionReq: UInt8 = 27
    static let extensionFailure: UInt8 = 28
}

/// Full per-connection OpenSSH `session-bind@openssh.com` binding state (H-04).
private struct SessionBinding {
    let sessionID: Data
    let hostKeyBlob: Data
    let isForwarding: Bool
    var usedForAuth: Bool
}

// MARK: - Unified Hardware Secure Enclave SSH Agent (H-01, H-04, H-08, M-04, M-06, M-13)

final class UnifiedSSHAgent {
    let socketPath: String
    private let keyStore: VaultKeyStore
    private let leaseManager: AuthLeaseManager
    let auditLog: AuditLogStore
    private let sshConfigPath: String
    private let knownHostsPath: String
    private let callerTrustResolver: @Sendable (pid_t) -> CallerTrustPosture
    private let harnessResolver: @Sendable (pid_t) -> VerifiedHarnessIdentity

    private struct ManagedTunnelHandshake {
        let gvSSHPID: pid_t
        let keyID: UUID
        let laContext: LAContext
        let expiresAtNs: UInt64
    }

    private struct State {
        var boundSocket: BoundSocket?
        var managedHandshakes: [pid_t: ManagedTunnelHandshake] = [:]
        var isStopped = false
    }

    private let acceptQueue = DispatchQueue(label: "com.uplayyou.glassvault.ssh.accept", attributes: .concurrent)
    private let connSemaphore = DispatchSemaphore(value: VaultLimits.maxConcurrentConnections)
    private let stateLock = OSAllocatedUnfairLock(initialState: State())

    init(
        socketPath: String = VaultPaths.sshAgentSocketPath,
        keyStore: VaultKeyStore,
        leaseManager: AuthLeaseManager,
        auditLog: AuditLogStore = AuditLogStore(),
        sshConfigPath: String = VaultPaths.sshConfigPath,
        knownHostsPath: String = VaultPaths.knownHostsPath,
        callerTrustResolver: @escaping @Sendable (pid_t) -> CallerTrustPosture = { ProcessInspector.classifyCallerTrust(fromStartPID: $0) },
        harnessResolver: (@Sendable (pid_t) -> VerifiedHarnessIdentity)? = nil
    ) {
        self.socketPath = socketPath
        self.keyStore = keyStore
        self.leaseManager = leaseManager
        self.auditLog = auditLog
        self.sshConfigPath = sshConfigPath
        self.knownHostsPath = knownHostsPath
        self.callerTrustResolver = callerTrustResolver
        self.harnessResolver = harnessResolver ?? { ProcessInspector.resolveHarnessIdentity(fromStartPID: $0, trustResolver: callerTrustResolver) }
    }

    func start() throws {
        let bound = try SocketIO.bindPrivateUnixSocket(path: socketPath, backlog: 32)
        stateLock.withLockUnchecked { state in
            state.boundSocket = bound
            state.isStopped = false
        }

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: bound.fd)
        }
    }

    /// Registers a one-time, PID-pinned signing authorization exclusively for a daemon-spawned `vault-ssh` master process.
    /// Automatically expires after `expiresIn` seconds and is consumed on the first successful hardware signature.
    func registerManagedTunnelHandshake(
        vaultSSHPID: pid_t,
        keyID: UUID,
        laContext: LAContext,
        expiresIn: TimeInterval = 30
    ) {
        let expNs = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ UInt64(max(1, expiresIn) * 1_000_000_000.0)
        stateLock.withLockUnchecked { state in
            state.managedHandshakes[vaultSSHPID] = ManagedTunnelHandshake(
                gvSSHPID: vaultSSHPID,
                keyID: keyID,
                laContext: laContext,
                expiresAtNs: expNs
            )
        }
    }

    func unregisterManagedTunnelHandshake(vaultSSHPID: pid_t) {
        stateLock.withLockUnchecked { state in
            _ = state.managedHandshakes.removeValue(forKey: vaultSSHPID)
        }
    }

    private func consumeManagedTunnelHandshake(pid: pid_t, keyID: UUID) -> LAContext? {
        let exePath = ProcessInspector.executablePath(pid)
        guard exePath.hasSuffix("/vault-ssh") else { return nil }
        let nowNs = clock_gettime_nsec_np(CLOCK_MONOTONIC)
        return stateLock.withLockUnchecked { state in
            state.managedHandshakes = state.managedHandshakes.filter { $0.value.expiresAtNs > nowNs }
            guard let hs = state.managedHandshakes[pid], hs.keyID == keyID else { return nil }
            state.managedHandshakes.removeValue(forKey: pid)
            return hs.laContext
        }
    }

    func stop() {
        let bound: BoundSocket? = stateLock.withLockUnchecked { state in
            state.isStopped = true
            let current = state.boundSocket
            state.boundSocket = nil
            state.managedHandshakes.removeAll()
            return current
        }
        if let bound {
            _ = Darwin.shutdown(bound.fd, SHUT_RDWR)
            close(bound.fd)
            SocketIO.safeUnlinkBoundSocket(bound)
        }
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            let stopped = stateLock.withLockUnchecked { $0.isStopped }
            if stopped { break }

            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                let nowStopped = stateLock.withLockUnchecked { $0.isStopped }
                if nowStopped { break }
                usleep(50_000)
                continue
            }

            guard SocketIO.configureStream(clientFD), connSemaphore.wait(timeout: .now()) == .success else {
                close(clientFD)
                continue
            }

            acceptQueue.async { [self] in
                defer { connSemaphore.signal() }
                handleConnection(fd: clientFD)
            }
        }
    }

    private func handleConnection(fd: Int32) {
        defer { close(fd) }

        guard SocketIO.verifySameUIDPeer(fd: fd) else {
            return
        }

        let connectedPeer = ProcessInspector.resolvePeerIdentity(fd: fd, trustResolver: callerTrustResolver, harnessResolver: harnessResolver)
        var sessionBinding: SessionBinding? = nil

        while true {
            let msgDeadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 30_000_000_000
            guard let lenData = SocketIO.readExact(fd: fd, count: 4, deadlineNs: msgDeadline) else {
                break
            }
            let pktLen = Int(
                (UInt32(lenData[0]) << 24) |
                (UInt32(lenData[1]) << 16) |
                (UInt32(lenData[2]) << 8) |
                UInt32(lenData[3])
            )
            guard pktLen >= 1, pktLen <= VaultLimits.maxSSHAgentPacketBytes else {
                break
            }
            guard let payload = SocketIO.readExact(fd: fd, count: pktLen, deadlineNs: msgDeadline) else {
                break
            }

            var peerIdentity = connectedPeer
            if payload.first == SSHAgentMsg.signRequest {
                peerIdentity = ProcessInspector.resolvePeerIdentity(fd: fd, trustResolver: callerTrustResolver, harnessResolver: harnessResolver)
                guard peerIdentity.pid == connectedPeer.pid,
                      peerIdentity.leasePrincipal == connectedPeer.leasePrincipal,
                      peerIdentity.harness.canonicalID == connectedPeer.harness.canonicalID else { break }
            }
            let (responsePayload, shouldClose) = handleMessage(
                payload: payload,
                peerIdentity: peerIdentity,
                sessionBinding: &sessionBinding
            )
            let framed = OpenSSHWriter.framePacket(responsePayload)
            guard SocketIO.sendAll(fd: fd, data: framed, deadlineNs: clock_gettime_nsec_np(CLOCK_MONOTONIC) + 30_000_000_000) else {
                break
            }
            if shouldClose {
                break
            }
        }
    }

    private func handleMessage(
        payload: Data,
        peerIdentity: VerifiedPeerIdentity,
        sessionBinding: inout SessionBinding?
    ) -> (response: Data, shouldClose: Bool) {
        guard let msgType = payload.first else {
            return (Data([SSHAgentMsg.failure]), false)
        }
        let body = Data(payload.dropFirst())

        switch msgType {
        case SSHAgentMsg.requestIdentities:
            return (handleRequestIdentities(), false)

        case SSHAgentMsg.signRequest:
            return (handleSignRequest(body: body, peerIdentity: peerIdentity, sessionBinding: &sessionBinding), false)

        case SSHAgentMsg.extensionReq:
            return handleExtension(body: body, sessionBinding: &sessionBinding)

        default:
            return (Data([SSHAgentMsg.failure]), false)
        }
    }

    private func handleRequestIdentities() -> Data {
        let keys = keyStore.sshExposedKeys()
        var w = OpenSSHWriter()
        w.writeUInt8(SSHAgentMsg.identitiesAnswer)
        w.writeUInt32(UInt32(keys.count))
        for rec in keys {
            w.writeData(rec.publicKeyBlob)
            w.writeString(SSHWireCodec.comment(for: rec))
        }
        return w.data
    }

    /// Strict OpenSSH `session-bind@openssh.com` enforcement (H-04).
    private func handleExtension(body: Data, sessionBinding: inout SessionBinding?) -> (Data, Bool) {
        do {
            let r = OpenSSHReader(data: body)
            let extName = try r.readString()
            guard extName == "session-bind@openssh.com" else {
                return (Data([SSHAgentMsg.extensionFailure]), false)
            }
            let hostKeyBlob = try r.readData()
            let sessionID = try r.readData()
            let sigBlob = try r.readData()
            let isForwarding = try r.readBool()
            guard r.remainingCount == 0, !sessionID.isEmpty, !hostKeyBlob.isEmpty else {
                return (Data([SSHAgentMsg.failure]), true)
            }

            // Local-only hardware agent refuses forwarded sessions (H-04)
            guard !isForwarding else {
                SafeLog.warning(category: "ssh-agent", "refused forwarded SSH session-bind")
                return (Data([SSHAgentMsg.failure]), true)
            }

            // R2-H03: Local-only hardware agent refuses ANY second session-bind on an already-bound connection
            guard sessionBinding == nil else {
                SafeLog.warning(category: "ssh-agent", "refused duplicate SSH session-bind")
                return (Data([SSHAgentMsg.failure]), true)
            }

            guard SSHTargetResolver.verifyHostKeySignature(
                hostKeyBlob: hostKeyBlob,
                sessionID: sessionID,
                signatureBlob: sigBlob
            ) else {
                return (Data([SSHAgentMsg.failure]), true)
            }

            sessionBinding = SessionBinding(
                sessionID: sessionID,
                hostKeyBlob: hostKeyBlob,
                isForwarding: false,
                usedForAuth: false
            )
            return (Data([SSHAgentMsg.success]), false)
        } catch {
            return (Data([SSHAgentMsg.failure]), true)
        }
    }

    private func handleSignRequest(
        body: Data,
        peerIdentity: VerifiedPeerIdentity,
        sessionBinding: inout SessionBinding?
    ) -> Data {
        do {
            let r = OpenSSHReader(data: body)
            let keyBlob = try r.readData()
            let dataToSign = try r.readData()
            let _ = try r.readUInt32() // flags
            guard r.remainingCount == 0 else {
                return Data([SSHAgentMsg.failure])
            }

            guard let record = keyStore.key(matchingPublicKeyBlob: keyBlob) else {
                return Data([SSHAgentMsg.failure])
            }

            // Fast path: daemon-managed `vault-ssh` master handshake carrying a pre-authenticated `LAContext`
            if let managedCtx = consumeManagedTunnelHandshake(pid: peerIdentity.pid, keyID: record.id) {
                let rawSig = try keyStore.sign(
                    data: dataToSign,
                    with: record,
                    laContext: record.protection.requiresAuthentication ? managedCtx : nil
                )
                let sigBlob = SSHWireCodec.signatureBlob(for: record, rawSignature: rawSig)
                var w = OpenSSHWriter()
                w.writeUInt8(SSHAgentMsg.signResponse)
                w.writeData(sigBlob)
                return w.data
            }

            let decodedPayload = SSHTargetResolver.decodeSignPayload(dataToSign)

            // H-04: If connection is session-bound, enforce full cryptographic binding
            if let binding = sessionBinding {
                guard case .sshConnection(let conn) = decodedPayload else {
                    SafeLog.warning(category: "ssh-agent", "refused non-userauth sign on session-bound connection")
                    return Data([SSHAgentMsg.failure])
                }
                guard constantTimeEqual(binding.sessionID, conn.sessionID),
                      constantTimeEqual(keyBlob, conn.userPublicKeyBlob),
                      conn.publicKeyAlgorithm == SSHWireCodec.effectiveIdentifier(for: record) else {
                    SafeLog.warning(category: "ssh-agent", "SSH session-bind sessionID/key/alg mismatch — refusing sign")
                    return Data([SSHAgentMsg.failure])
                }
                if let reqHK = conn.hostKeyBlob {
                    guard constantTimeEqual(binding.hostKeyBlob, reqHK) else {
                        SafeLog.warning(category: "ssh-agent", "SSH session-bind hostKey mismatch — refusing sign")
                        return Data([SSHAgentMsg.failure])
                    }
                }
            }

            let target = SSHTargetResolver.resolve(
                payload: decodedPayload,
                boundHostKeyBlob: sessionBinding?.hostKeyBlob,
                peerIdentity: peerIdentity,
                sshConfigPath: sshConfigPath,
                knownHostsPath: knownHostsPath
            )
            let invocation = ProcessInspector.captureInvocationSnapshot(fromStartPID: peerIdentity.pid, caller: peerIdentity.displayCaller)
            let auditCategory: AuditCategory = target.isGitSig ? .gitSig : .ssh
            let auditCred = SSHWireCodec.comment(for: record)
            let auditTarget = "\(target.primaryTitle) · \(target.secondaryDetail)"

            let harness = peerIdentity.harness
            let aclSealStatus = keyStore.verifyHarnessACLSeal(for: record)
            let isHarnessVerified = harness.isCryptographicallyVerified
            let verifiedPrincipalBase = harness.canonicalID ?? (peerIdentity.leasePrincipal ?? "unverified")
            let verifiedPrincipalDesc = target.isVerifiedTarget ? "\(verifiedPrincipalBase) · 已验证目标" : verifiedPrincipalBase
            if aclSealStatus == .invalid {
                auditLog.record(
                    category: auditCategory,
                    credential: auditCred,
                    target: auditTarget,
                    outcome: .tamperedBlocked,
                    leaseSummary: "访问名单硬件封条校验失败 · 已拦截",
                    verifiedPrincipal: verifiedPrincipalDesc,
                    invocation: invocation
                )
                return Data([SSHAgentMsg.failure])
            }
            let effectiveEntries = record.harnessACL ?? []
            let accessRule = HarnessACLHelper.decision(in: effectiveEntries, for: harness)
            if accessRule == .deny {
                auditLog.record(
                    category: auditCategory,
                    credential: auditCred,
                    target: auditTarget,
                    outcome: .policyBlocked,
                    leaseSummary: "黑名单拦截 · 已禁止 \(harness.displayName) 访问",
                    verifiedPrincipal: verifiedPrincipalDesc,
                    invocation: invocation
                )
                return Data([SSHAgentMsg.failure])
            }

            let peerVerified = (peerIdentity.leasePrincipal != nil) && peerIdentity.trustPosture.allowsGlobalBypass && isHarnessVerified
            let callerCategory = peerVerified ? "whitelist" : "unverified"
            let resource = LeaseResource.sshKey(
                id: record.id,
                name: record.name,
                callerCategory: callerCategory
            )

            let actionPhrase: String
            switch decodedPayload {
            case .sshSig where target.isGitSig:
                actionPhrase = "Git 签名"
            case .sshSig, .raw:
                actionPhrase = "SSH 签名"
            case .sshConnection:
                actionPhrase = "SSH 登录"
            }
            let reason = "\(harness.displayName) 希望使用 \(actionPhrase)认证「\(target.primaryTitle)」· 密钥 \(record.name)"
            let hudSecondary = "\(harness.displayName) 希望使用 \(actionPhrase) · 密钥 \(record.name)"
            let hudFooter = ""
            let notifTitle = "已解锁 · \(record.name) · \(harness.displayName)"
            let keyStoreRef = keyStore
            let leaseManagerRef = leaseManager
            let auditStoreRef = auditLog
            let blacklistAction: (() -> Void)? = isHarnessVerified ? {
                let writeSSHBlacklist = { (ctx: LAContext?) throws in
                    _ = try keyStoreRef.mutateHarnessACL(
                        keyID: record.id,
                        laContext: ctx
                    ) { entries in
                        HarnessACLHelper.setRule(.deny, in: &entries, harness: harness)
                    }
                }
                var wroteBlacklist = false
                if !record.protection.requiresAuthentication {
                    wroteBlacklist = ((try? writeSSHBlacklist(nil)) != nil)
                } else {
                    if let activeCtx = leaseManagerRef.activeCredentialLeaseContext(forBaseKey: resource.baseKey) {
                        do {
                            try writeSSHBlacklist(activeCtx)
                            wroteBlacklist = true
                        } catch {
                            if !AuthLeaseManager.isRetryableStaleContextError(error) {
                                wroteBlacklist = false
                            }
                        }
                    }
                    if !wroteBlacklist {
                        if let authPrep = try? leaseManagerRef.prepareContext(
                            for: resource,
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
                            allowCompanion: record.supportsCompanionUnlock,
                            secCodeBadgeText: harness.secCodeDisplayBadge,
                            secCodeVerified: isHarnessVerified,
                            onDenyAndBlacklist: nil
                        ) {
                            defer { leaseManagerRef.abortPrepared(authPrep) }
                            wroteBlacklist = ((try? writeSSHBlacklist(authPrep.context)) != nil)
                        }
                    }
                }
                auditStoreRef.record(
                    category: auditCategory,
                    credential: auditCred,
                    target: auditTarget,
                    outcome: wroteBlacklist ? .policyBlocked : .denied,
                    leaseSummary: wroteBlacklist
                        ? "用户在审批弹窗拉黑 · \(harness.secCodeDisplayBadge)"
                        : "拉黑未完成 · 名单硬件签发已取消或失败",
                    verifiedPrincipal: verifiedPrincipalDesc,
                    invocation: invocation
                )
            } : nil

            var prepared: PreparedAuthContext
            do {
                prepared = try leaseManager.prepareContext(
                    for: resource,
                    protection: record.protection,
                    reason: reason,
                    requestedTTL: 0,
                    callerVerified: peerVerified,
                    hudBadge: record.algorithm.shortBadge,
                    hudPrimary: target.primaryTitle,
                    hudSecondary: hudSecondary,
                    hudFooter: hudFooter,
                    callerDisplay: harness.displayName,
                    notificationTitle: notifTitle,
                    forcePrompt: false,
                    allowLeaseCaching: false,
                    allowExistingLeaseReuse: false,
                    allowGlobalBypass: peerVerified,
                    allowCompanion: record.supportsCompanionUnlock,
                    secCodeBadgeText: harness.secCodeDisplayBadge,
                    secCodeVerified: isHarnessVerified,
                    onDenyAndBlacklist: blacklistAction
                )
            } catch {
                let clean = error.localizedDescription.replacingOccurrences(of: "\n", with: " ")
                auditLog.record(
                    category: auditCategory,
                    credential: auditCred,
                    target: auditTarget,
                    outcome: (error is AuthLeaseError) ? .denied : .error,
                    leaseSummary: clean,
                    verifiedPrincipal: verifiedPrincipalDesc,
                    invocation: invocation
                )
                throw error
            }
            var finalized = false
            defer {
                if !finalized {
                    leaseManager.abortPrepared(prepared)
                }
            }

            func fetchVerifiedLiveRecord() -> VaultKeyRecord? {
                guard let live = keyStore.key(id: record.id),
                      live.exposedToSSHAgent,
                      live.algorithm == record.algorithm,
                      live.protection == record.protection,
                      constantTimeEqual(live.publicKeyBlob, keyBlob) else {
                    return nil
                }
                return live
            }

            // M-13 & R2-H05: Re-check key is still present, exposed, and unchanged after auth
            guard var liveRecord = fetchVerifiedLiveRecord() else {
                return Data([SSHAgentMsg.failure])
            }

            let rawSig: Data
            do {
                rawSig = try keyStore.sign(data: dataToSign, with: liveRecord, laContext: prepared.context)
            } catch {
                // M-04, R2-M07, R3-M01: Retry ONCE strictly on .invalidContext inheriting original generations & deadline
                if !prepared.didEvaluatePolicy
                    && liveRecord.protection.requiresAuthentication
                    && AuthLeaseManager.isRetryableStaleContextError(error)
                    && leaseManager.isGenerationValid(for: prepared) {
                    let origG = prepared.capturedGlobalGeneration
                    let origB = prepared.capturedBaseGeneration
                    let origDeadline = prepared.requestDeadline
                    let staleBypassID = prepared.usedGlobalBypassID
                    leaseManager.abortPrepared(prepared)
                    if let staleBypassID {
                        // Only retire Global Bypass if the key itself supports companion (`cwtch`); if a Watch-unlocked
                        // Global Bypass hit a pre-Watch legacy SSH key, keep Global Bypass alive for Watch-capable keys
                        // and prompt Touch ID / Password once for this legacy key.
                        if liveRecord.supportsCompanionUnlock {
                            leaseManager.invalidateBypassIfMatching(staleBypassID)
                        }
                    } else {
                        leaseManager.invalidateLease(leaseID: prepared.leaseID)
                    }
                    prepared = try leaseManager.prepareContext(
                        for: resource,
                        protection: liveRecord.protection,
                        reason: reason,
                        requestedTTL: 0,
                        callerVerified: peerVerified,
                        hudBadge: liveRecord.algorithm.shortBadge,
                        hudPrimary: target.primaryTitle,
                        hudSecondary: hudSecondary,
                        hudFooter: hudFooter,
                        callerDisplay: harness.displayName,
                        notificationTitle: notifTitle,
                        forcePrompt: true,
                        allowLeaseCaching: false,
                        allowExistingLeaseReuse: false,
                        allowGlobalBypass: false,
                        allowCompanion: liveRecord.supportsCompanionUnlock,
                        secCodeBadgeText: harness.secCodeDisplayBadge,
                        secCodeVerified: isHarnessVerified,
                        onDenyAndBlacklist: blacklistAction,
                        inheritedGlobalGen: origG,
                        inheritedBaseGen: origB,
                        inheritedDeadline: origDeadline
                    )
                    // R2-H05: Re-verify key record AFTER second authentication
                    guard let refreshed = fetchVerifiedLiveRecord() else {
                        return Data([SSHAgentMsg.failure])
                    }
                    liveRecord = refreshed
                    rawSig = try keyStore.sign(data: dataToSign, with: liveRecord, laContext: prepared.context)
                } else {
                    throw error
                }
            }

            // R2-H05: Final record check before authorizing delivery
            guard let finalRecord = fetchVerifiedLiveRecord() else {
                return Data([SSHAgentMsg.failure])
            }
            liveRecord = finalRecord

            // R2-H02: Unified final authorization check & commit BEFORE returning signature
            try leaseManager.finalizeAndCommit(prepared, deferOneShotInvalidation: true)
            finalized = true
            let committedPrepared = prepared
            defer { leaseManager.releaseDeferredOneShotContext(committedPrepared) }
            if sessionBinding != nil {
                sessionBinding?.usedForAuth = true
            }
            let shouldAutoWhitelist = peerVerified
                && harness.isEligibleForAutoWhitelist
                && prepared.usedGlobalBypassID == nil
                && (prepared.didEvaluatePolicy || !liveRecord.protection.requiresAuthentication)
            if shouldAutoWhitelist {
                _ = try? keyStore.mutateHarnessACL(
                    keyID: record.id,
                    laContext: liveRecord.protection.requiresAuthentication ? prepared.context : nil
                ) { entries in
                    HarnessACLHelper.recordAllowedAccess(in: &entries, harness: harness)
                }
            }

            let auditOutcome: AuditOutcome
            let leaseDesc: String
            if prepared.usedGlobalBypassID != nil {
                auditOutcome = .approvedBypass
                leaseDesc = "红按钮全局免验证"
            } else if prepared.didEvaluatePolicy {
                auditOutcome = .approvedBiometric
                leaseDesc = "单次硬件签名"
            } else {
                auditOutcome = .unlockedDevice
                leaseDesc = "设备已解锁时免验证"
            }
            auditLog.record(
                category: auditCategory,
                credential: auditCred,
                target: auditTarget,
                outcome: auditOutcome,
                leaseSummary: leaseDesc,
                verifiedPrincipal: verifiedPrincipalDesc,
                invocation: invocation
            )

            let sigBlob = SSHWireCodec.signatureBlob(for: liveRecord, rawSignature: rawSig)
            var w = OpenSSHWriter()
            w.writeUInt8(SSHAgentMsg.signResponse)
            w.writeData(sigBlob)
            return w.data
        } catch {
            SafeLog.warning(category: "ssh-agent", "SSH sign failed", detail: error.localizedDescription)
            return Data([SSHAgentMsg.failure])
        }
    }
}
