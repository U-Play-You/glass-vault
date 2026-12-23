import AppKit
import CoreGraphics
import Darwin
import Foundation
import LocalAuthentication
import QuartzCore
import SwiftUI
import os

// MARK: - On-Demand Isolated `GlassVaultAuthHelper.app` HUD Controller
// Zero main-window hiding/reordering: the approval card runs inside a separate `LSUIElement`
// helper app spawned strictly on-demand over an unnamed `socketpair` with mutual kernel
// `LOCAL_PEERTOKEN` CDHash pinning and ephemeral `X25519 + ChaCha20-Poly1305` AEAD encryption.

final class LiquidGlassHUDController: NSObject {
    private final class HelperSession {
        let pid: pid_t
        let channel: AuthHelperChannel
        var activeToken: UInt64 = 0
        var activeRequest: ApprovalPresentationRequest?
        var isClosing = false

        init(pid: pid_t, channel: AuthHelperChannel) {
            self.pid = pid
            self.channel = channel
        }
    }

    private struct State {
        var currentToken: UInt64 = 0
        var pendingResults: [UInt64: (ApprovalPresentationResult) -> Void] = [:]
        var activeSession: HelperSession?
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private let helperQueue = DispatchQueue(label: "com.uplayyou.glassvault.auth-helper.ipc")

    // Minimal in-process fallback used ONLY if the nested helper bundle cannot be located on disk
    private var fallbackPanel: ApprovalCardPanel?
    private var fallbackViewState: ApprovalViewState?
    private var fallbackVisibleToken: UInt64 = 0

    deinit {
        dismissAll()
    }

    private func completePendingResult(token: UInt64, result: ApprovalPresentationResult) {
        let cb: ((ApprovalPresentationResult) -> Void)? = stateLock.withLockUnchecked { state in
            state.pendingResults.removeValue(forKey: token)
        }
        cb?(result)
    }

    private func cancelAllPendingResults() {
        let all: [UInt64: (ApprovalPresentationResult) -> Void] = stateLock.withLockUnchecked { state in
            let snap = state.pendingResults
            state.pendingResults.removeAll()
            return snap
        }
        for (_, cb) in all {
            cb(.cancelled)
        }
    }

    func presentApproval(
        _ request: ApprovalPresentationRequest,
        onResult: @escaping (ApprovalPresentationResult) -> Void
    ) -> UInt64 {
        let token: UInt64 = stateLock.withLockUnchecked { state in
            state.currentToken &+= 1
            if state.currentToken == 0 { state.currentToken = 1 }
            let t = state.currentToken
            state.pendingResults[t] = onResult
            return t
        }

        // Prefer isolated on-demand `GlassVaultAuthHelper.app` (main window stays untouched!)
        if let helperBundle = AuthHelperCodeIdentity.locateHelperBundle(),
           let extData = LAContextExternalizer.extract(from: request.context) {
            helperQueue.async { [weak self] in
                self?.presentViaHelper(token: token, request: request, helperBundle: helperBundle, externalizedContext: extData)
            }
            return token
        }

        // Fallback (only if nested helper bundle is missing)
        DispatchQueue.main.async { [weak self] in
            self?.presentFallbackInProcess(token: token, request: request)
        }
        return token
    }

    func dismiss(token: UInt64, restoreFocus: Bool) {
        completePendingResult(token: token, result: .cancelled)

        let (isCurrent, sessionToClose): (Bool, HelperSession?) = stateLock.withLockUnchecked { state in
            guard state.currentToken == token else { return (false, nil) }
            state.currentToken &+= 1
            if let sess = state.activeSession, sess.activeToken == token {
                state.activeSession = nil
                sess.isClosing = true
                return (true, sess)
            }
            return (true, nil)
        }
        guard isCurrent else { return }

        if let sess = sessionToClose {
            helperQueue.async {
                Self.teardownHelperSession(sess, restoreFocus: restoreFocus)
            }
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.teardownFallbackOnMain(expectedToken: token)
            }
        }
    }

    func dismissAll() {
        cancelAllPendingResults()

        let sessionToClose: HelperSession? = stateLock.withLockUnchecked { state in
            state.currentToken &+= 1
            let sess = state.activeSession
            state.activeSession = nil
            sess?.isClosing = true
            return sess
        }

        if let sess = sessionToClose {
            helperQueue.async {
                Self.teardownHelperSession(sess, restoreFocus: true)
            }
        }
        DispatchQueue.main.async { [weak self] in
            self?.teardownFallbackOnMain(expectedToken: nil)
        }
    }

    /// Called after Path 2 system password fallback completes.
    /// Does NOT touch `mainWindow` order or opacity; only yields focus if Glass Vault has no active window.
    func finishApprovalSession() {
        DispatchQueue.main.async {
            let app = NSApplication.shared
            let hasVisibleMain = app.windows.contains { !($0 is NSPanel) && $0.isVisible && $0.isKeyWindow }
            if !hasVisibleMain && app.isActive {
                app.deactivate()
            }
        }
    }

    // MARK: - Helper Spawn, Encrypted Dispatch & Reaping

    private func presentViaHelper(
        token: UInt64,
        request: ApprovalPresentationRequest,
        helperBundle: (appBundlePath: String, executablePath: String, cdhash: Data, teamID: String?),
        externalizedContext: Data
    ) {
        var extCopy = externalizedContext
        defer { ahZeroData(&extCopy) }

        let stillCurrent: Bool = stateLock.withLockUnchecked { $0.currentToken == token }
        guard stillCurrent else {
            completePendingResult(token: token, result: .cancelled)
            return
        }

        var session: HelperSession? = stateLock.withLockUnchecked { state in
            if let existing = state.activeSession, !existing.isClosing {
                return existing
            }
            return nil
        }

        if session == nil {
            guard let spawned = spawnHelperSession(helperBundle: helperBundle) else {
                completePendingResult(token: token, result: .failed("failed to launch auth helper"))
                return
            }
            let installed: Bool = stateLock.withLockUnchecked { state in
                guard state.currentToken == token else { return false }
                state.activeSession = spawned
                return true
            }
            guard installed else {
                Self.teardownHelperSession(spawned, restoreFocus: false)
                completePendingResult(token: token, result: .cancelled)
                return
            }
            session = spawned
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                self?.helperReaderLoop(session: spawned)
            }
        }

        guard let liveSession = session else { return }
        stateLock.withLockUnchecked { _ in
            liveSession.activeToken = token
            liveSession.activeRequest = request
        }

        let payload = AuthHelperPromptPayload(
            token: token,
            kindRaw: (request.kind == .sshKey) ? "sshKey" : "cliSecret",
            badge: request.badge,
            primaryTitle: request.primaryTitle,
            secondaryDetail: request.secondaryDetail,
            footerText: request.footerText,
            externalizedContextB64: extCopy.base64EncodedString(),
            policyRawValue: request.policy.rawValue,
            localizedReason: request.localizedReason.isEmpty ? request.secondaryDetail : request.localizedReason,
            initialTTL: request.initialTTL,
            canCacheLease: request.canCacheLease,
            allowPasswordFallback: request.allowPasswordFallback,
            isCompanionOnly: request.isCompanionOnly,
            isCompanionAvailable: request.isCompanionAvailable,
            promptHintText: request.promptHintText,
            secCodeBadgeText: request.secCodeBadgeText,
            secCodeVerified: request.secCodeVerified,
            canBlacklist: request.onDenyAndBlacklist != nil
        )

        do {
            try liveSession.channel.send(AuthHelperParentMessage.present(payload), timeoutMs: 3_000)
        } catch {
            let shouldClose: Bool = stateLock.withLockUnchecked { state in
                if state.activeSession === liveSession {
                    state.activeSession = nil
                    liveSession.isClosing = true
                    return true
                }
                return false
            }
            if shouldClose {
                Self.teardownHelperSession(liveSession, restoreFocus: false)
            }
            completePendingResult(token: token, result: .failed("failed to send prompt to auth helper"))
        }
    }

    private func spawnHelperSession(
        helperBundle: (appBundlePath: String, executablePath: String, cdhash: Data, teamID: String?)
    ) -> HelperSession? {
        guard let selfInfo = AuthHelperCodeIdentity.inspectSelf() else { return nil }

        var sv: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &sv) == 0 else { return nil }
        let parentFD = sv[0]
        let childFD = sv[1]
        _ = fcntl(parentFD, F_SETFD, FD_CLOEXEC)

        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }

        if childFD == 3 {
            posix_spawn_file_actions_addinherit_np(&fa, 3)
        } else {
            posix_spawn_file_actions_adddup2(&fa, childFD, 3)
        }
        posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0)

        var attr: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))

        let argvStrings = [helperBundle.executablePath, "--glassvault-auth-helper"]
        let argv = argvStrings.map { strdup($0) } + [nil]
        defer { for p in argv where p != nil { free(p) } }

        let parentEnv = ProcessInfo.processInfo.environment
        var envPairs: [String] = []
        for k in ["HOME", "TMPDIR", "USER", "LOGNAME", "LANG", "LC_ALL"] {
            if let v = parentEnv[k], !v.isEmpty {
                envPairs.append("\(k)=\(v)")
            }
        }
        envPairs.append("PATH=/usr/bin:/bin:/usr/sbin:/sbin")
        let envp = envPairs.map { strdup($0) } + [nil]
        defer { for p in envp where p != nil { free(p) } }

        var childPID: pid_t = 0
        let spawnRC = argv.withUnsafeBufferPointer { argvBuf in
            envp.withUnsafeBufferPointer { envBuf in
                posix_spawn(&childPID, helperBundle.executablePath, &fa, &attr, argvBuf.baseAddress, envBuf.baseAddress)
            }
        }
        _ = Darwin.close(childFD)

        guard spawnRC == 0, childPID > 1 else {
            _ = Darwin.close(parentFD)
            return nil
        }

        do {
            let channel = try AuthHelperChannel.handshakeAsParent(
                fd: parentFD,
                childPID: childPID,
                expectedHelperCDHash: helperBundle.cdhash,
                expectedTeamID: selfInfo.teamID,
                selfCDHash: selfInfo.cdhash
            )
            return HelperSession(pid: childPID, channel: channel)
        } catch {
            _ = Darwin.close(parentFD)
            _ = Darwin.kill(childPID, SIGKILL)
            var status: Int32 = 0
            _ = Darwin.waitpid(childPID, &status, 0)
            return nil
        }
    }

    private func helperReaderLoop(session: HelperSession) {
        while true {
            let msg: AuthHelperChildMessage
            do {
                msg = try session.channel.receive(AuthHelperChildMessage.self)
            } catch {
                let (closing, activeTok): (Bool, UInt64) = stateLock.withLockUnchecked { state in
                    let wasClosing = session.isClosing
                    let tok = session.activeToken
                    if state.activeSession === session {
                        state.activeSession = nil
                    }
                    session.isClosing = true
                    return (wasClosing, tok)
                }
                if !closing && activeTok != 0 {
                    completePendingResult(token: activeTok, result: .failed("auth helper disconnected"))
                }
                Self.reapHelperPID(session.pid)
                return
            }

            switch msg {
            case .mounted:
                // Helper itself runs `helperCtx.evaluatePolicy(...)` and reports `.evaluateResult`.
                break

            case .ttlChanged(let token, let ttl):
                let req = stateLock.withLockUnchecked { _ in
                    (session.activeToken == token) ? session.activeRequest : nil
                }
                req?.onTTLChanged(ttl)

            case .cancelRequested(let token, _):
                let req = stateLock.withLockUnchecked { _ in
                    (session.activeToken == token) ? session.activeRequest : nil
                }
                req?.onCancel()

            case .blacklistRequested(let token):
                let req = stateLock.withLockUnchecked { _ in
                    (session.activeToken == token) ? session.activeRequest : nil
                }
                req?.onDenyAndBlacklist?()

            case .passwordFallbackRequested(let token):
                let req = stateLock.withLockUnchecked { _ in
                    (session.activeToken == token) ? session.activeRequest : nil
                }
                req?.onRequestPasswordFallback()

            case .evaluateResult(let token, let ok, let errCode, let errDomain, let errMsg):
                let matches = stateLock.withLockUnchecked { _ in session.activeToken == token }
                if matches {
                    completePendingResult(
                        token: token,
                        result: .evaluatedRemotely(ok: ok, errorCode: errCode, errorDomain: errDomain, errorMessage: errMsg)
                    )
                }

            case .mountFailed(let token, let message):
                let matches = stateLock.withLockUnchecked { _ in session.activeToken == token }
                if matches {
                    completePendingResult(token: token, result: .failed(message))
                }
            }
        }
    }

    private static func teardownHelperSession(_ session: HelperSession, restoreFocus: Bool) {
        try? session.channel.send(AuthHelperParentMessage.dismiss(restoreFocus: restoreFocus), timeoutMs: 1_000)
        session.channel.close()
        DispatchQueue.global(qos: .utility).async {
            reapHelperPID(session.pid)
        }
    }

    private static func reapHelperPID(_ pid: pid_t) {
        guard pid > 1 else { return }
        var status: Int32 = 0
        let deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 1_500_000_000
        while clock_gettime_nsec_np(CLOCK_MONOTONIC) < deadline {
            let r = Darwin.waitpid(pid, &status, WNOHANG)
            if r == pid || (r < 0 && errno == ECHILD) {
                return
            }
            usleep(25_000)
        }
        _ = Darwin.kill(pid, SIGKILL)
        _ = Darwin.waitpid(pid, &status, 0)
    }

    // MARK: - Minimal In-Process Fallback (Only If Helper Bundle Missing)

    @MainActor
    private func presentFallbackInProcess(token: UInt64, request: ApprovalPresentationRequest) {
        let stillCurrent: Bool = stateLock.withLockUnchecked { $0.currentToken == token }
        guard stillCurrent else {
            completePendingResult(token: token, result: .cancelled)
            return
        }
        if fallbackPanel == nil {
            let st = ApprovalViewState()
            fallbackViewState = st
            fallbackPanel = ApprovalPanelBuilder.buildPanel(viewState: st)
        }
        guard let panel = fallbackPanel, let st = fallbackViewState else {
            completePendingResult(token: token, result: .failed("approval panel unavailable"))
            return
        }
        fallbackVisibleToken = token
        panel.onEscape = { [weak st] in st?.onCancel?() }
        ApprovalPanelBuilder.positionOnActiveScreen(panel)
        panel.alphaValue = 1.0
        panel.orderFrontRegardless()
        AppActivationHelper.forceActivateApplication()
        panel.makeKeyAndOrderFront(nil)

        let cardKind: ApprovalCardKind = (request.kind == .sshKey) ? .sshKey : .cliSecret
        st.kind = cardKind
        st.headerTag = (cardKind == .sshKey) ? "SSH · GLASS VAULT" : "CLI · GLASS VAULT"
        st.badgeText = request.badge
        st.primaryTitle = request.primaryTitle
        st.secondaryDetail = request.secondaryDetail
        st.footerText = request.footerText
        st.selectedTTL = request.canCacheLease ? request.initialTTL : 0
        st.canCacheLease = request.canCacheLease
        st.allowPasswordFallback = request.allowPasswordFallback
        st.isCompanionOnly = request.isCompanionOnly
        st.isCompanionAvailable = request.isCompanionAvailable
        st.promptHintText = request.promptHintText
        st.secCodeBadgeText = request.secCodeBadgeText
        st.secCodeVerified = request.secCodeVerified
        st.onTTLChanged = request.onTTLChanged
        st.onCancel = request.onCancel
        st.onDenyAndBlacklist = request.onDenyAndBlacklist
        st.onRequestPasswordFallback = request.onRequestPasswordFallback
        st.onAuthViewMounted = { [weak self] in
            self?.completePendingResult(token: token, result: .mounted)
        }
        st.laContext = request.context
        st.presentationToken = token
    }

    @MainActor
    private func teardownFallbackOnMain(expectedToken: UInt64?) {
        if let expectedToken, fallbackVisibleToken != expectedToken { return }
        fallbackVisibleToken = 0
        fallbackPanel?.onEscape = nil
        fallbackViewState?.clearSensitiveState()
        fallbackPanel?.contentView?.layoutSubtreeIfNeeded()
        fallbackPanel?.orderOut(nil)
    }
}
