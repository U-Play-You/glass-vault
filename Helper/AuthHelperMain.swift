import AppKit
import CoreGraphics
import Darwin
import Foundation
import LocalAuthentication
import QuartzCore
import SwiftUI

@_silgen_name("ptrace")
private func gvHelperPtrace(_ request: CInt, _ pid: pid_t, _ addr: UnsafeMutableRawPointer?, _ data: CInt) -> CInt
private let gvHelperPTDenyAttach: CInt = 31

final class AuthHelperCoordinator: NSObject, NSApplicationDelegate {
    private let channel: AuthHelperChannel
    private var panel: ApprovalCardPanel?
    private var viewState: ApprovalViewState?
    private var currentToken: UInt64 = 0
    private var currentLAContext: LAContext? = nil
    private var isShuttingDown = false
    private var observingSpaceChanges = false

    init(channel: AuthHelperChannel) {
        self.channel = channel
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.setActivationPolicy(.accessory)
        if !observingSpaceChanges {
            observingSpaceChanges = true
            NSWorkspace.shared.notificationCenter.addObserver(
                self,
                selector: #selector(handleActiveSpaceDidChange(_:)),
                name: NSWorkspace.activeSpaceDidChangeNotification,
                object: nil
            )
        }
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            self?.readerLoop()
        }
    }

    private func readerLoop() {
        while true {
            let msg: AuthHelperParentMessage
            do {
                msg = try channel.receive(AuthHelperParentMessage.self)
            } catch {
                DispatchQueue.main.async { [weak self] in
                    self?.dismissAndExit(restoreFocus: false)
                }
                return
            }
            switch msg {
            case .present(let payload):
                DispatchQueue.main.async { [weak self] in
                    self?.presentOnMain(payload)
                }
            case .dismiss(let restoreFocus):
                DispatchQueue.main.async { [weak self] in
                    self?.dismissAndExit(restoreFocus: restoreFocus)
                }
                return
            }
        }
    }

    private func sendChild(_ msg: AuthHelperChildMessage) {
        try? channel.send(msg, timeoutMs: 3_000)
    }

    @MainActor
    private func presentOnMain(_ payload: AuthHelperPromptPayload) {
        guard !isShuttingDown else { return }
        guard var extData = Data(base64Encoded: payload.externalizedContextB64) else {
            sendChild(.mountFailed(token: payload.token, message: "invalid externalized context"))
            return
        }
        let helperCtx = LAContextExternalizer.reconstruct(from: extData)
        LAContextExternalizer.zeroDataIfNeeded(&extData)
        guard let helperCtx else {
            sendChild(.mountFailed(token: payload.token, message: "failed to reconstruct LAContext"))
            return
        }

        // H-02: never reuse prior Mac unlock biometry inside the helper context
        helperCtx.touchIDAuthenticationAllowableReuseDuration = 0
        helperCtx.localizedCancelTitle = "拒绝"
        helperCtx.localizedReason = payload.localizedReason

        currentToken = payload.token
        currentLAContext = helperCtx

        if viewState == nil {
            viewState = ApprovalViewState()
        }
        guard let viewState else {
            sendChild(.mountFailed(token: payload.token, message: "approval state unavailable"))
            return
        }
        if panel == nil {
            panel = ApprovalPanelBuilder.buildPanel(viewState: viewState)
        }
        guard let panel else {
            sendChild(.mountFailed(token: payload.token, message: "approval panel unavailable"))
            return
        }

        let token = payload.token
        panel.onEscape = { [weak self] in
            guard let self, self.currentToken == token else { return }
            self.sendChild(.cancelRequested(token: token, reason: "user cancelled"))
        }

        ApprovalPanelBuilder.positionOnActiveScreen(panel)
        panel.alphaValue = 1.0
        activatePanelOnMain(panel)

        let cardKind: ApprovalCardKind = (payload.kindRaw == "sshKey") ? .sshKey : .cliSecret
        let headerTag = (cardKind == .sshKey) ? "SSH · GLASS VAULT" : "CLI · GLASS VAULT"
        viewState.kind = cardKind
        viewState.headerTag = headerTag
        viewState.badgeText = payload.badge
        viewState.primaryTitle = payload.primaryTitle
        viewState.secondaryDetail = payload.secondaryDetail
        viewState.footerText = payload.footerText
        viewState.selectedTTL = payload.canCacheLease ? payload.initialTTL : 0
        viewState.canCacheLease = payload.canCacheLease
        viewState.allowPasswordFallback = payload.allowPasswordFallback
        viewState.isCompanionOnly = payload.isCompanionOnly
        viewState.isCompanionAvailable = payload.isCompanionAvailable
        viewState.promptHintText = payload.promptHintText
        viewState.secCodeBadgeText = payload.secCodeBadgeText
        viewState.secCodeVerified = payload.secCodeVerified

        viewState.onTTLChanged = { [weak self] newTTL in
            guard let self, self.currentToken == token else { return }
            self.sendChild(.ttlChanged(token: token, ttl: newTTL))
        }
        viewState.onCancel = { [weak self] in
            guard let self, self.currentToken == token else { return }
            self.sendChild(.cancelRequested(token: token, reason: "user cancelled"))
        }
        if payload.canBlacklist {
            viewState.onDenyAndBlacklist = { [weak self] in
                guard let self, self.currentToken == token else { return }
                self.sendChild(.blacklistRequested(token: token))
            }
        } else {
            viewState.onDenyAndBlacklist = nil
        }
        viewState.onRequestPasswordFallback = { [weak self] in
            guard let self, self.currentToken == token else { return }
            self.sendChild(.passwordFallbackRequested(token: token))
        }
        let policyRaw = payload.policyRawValue
        let reason = payload.localizedReason
        let ch = self.channel
        viewState.onAuthViewMounted = { [weak self, weak helperCtx] in
            guard let self, let helperCtx, self.currentToken == token, !self.isShuttingDown else { return }
            self.sendChild(.mounted(token: token))
            let laPolicy = LAPolicy(rawValue: policyRaw) ?? .deviceOwnerAuthenticationWithBiometrics
            helperCtx.evaluatePolicy(laPolicy, localizedReason: reason) { ok, err in
                let nsErr = err as NSError?
                // Direction-B: NEVER call `helperCtx.invalidate()` when `ok == true` —
                // the parent daemon owns and consumes the underlying coreauthd ACM context!
                try? ch.send(AuthHelperChildMessage.evaluateResult(
                    token: token,
                    ok: ok,
                    errorCode: nsErr?.code,
                    errorDomain: nsErr?.domain,
                    errorMessage: nsErr?.localizedDescription
                ), timeoutMs: 3_000)
            }
        }

        viewState.laContext = helperCtx
        viewState.presentationToken = token

        // Reinforce key-window focus on next RunLoop tick and after 45ms so LAAuthenticationView reliably lights up
        DispatchQueue.main.async { [weak self, weak panel] in
            guard let self, let panel, self.currentToken == token, !self.isShuttingDown else { return }
            if !NSApplication.shared.isActive || !panel.isKeyWindow {
                self.activatePanelOnMain(panel)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(45)) { [weak self, weak panel] in
            guard let self, let panel, self.currentToken == token, !self.isShuttingDown else { return }
            if !NSApplication.shared.isActive || !panel.isKeyWindow {
                self.activatePanelOnMain(panel)
            }
        }
        panel.layoutIfNeeded()
        panel.displayIfNeeded()
    }

    @MainActor
    private func activatePanelOnMain(_ panel: ApprovalCardPanel) {
        panel.orderFrontRegardless()
        AppActivationHelper.forceActivateApplication()
        panel.makeKeyAndOrderFront(nil)
    }

    @MainActor
    @objc private func handleActiveSpaceDidChange(_ notification: Notification) {
        guard !isShuttingDown, currentToken != 0, let panel else { return }
        ApprovalPanelBuilder.positionOnActiveScreen(panel)
        activatePanelOnMain(panel)
    }

    @MainActor
    private func findUnderlyingAppOnCurrentSpace(preferredScreen: NSScreen?) -> NSRunningApplication? {
        let myPID = getpid()
        guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] else {
            return nil
        }
        let maxNormalLayer = Int(CGWindowLevelForKey(.mainMenuWindow))
        var preferredRect: CGRect? = nil
        if let screen = preferredScreen {
            let primaryHeight = NSScreen.screens.first?.frame.height ?? screen.frame.height
            let sf = screen.frame
            preferredRect = CGRect(x: sf.minX, y: primaryHeight - sf.maxY, width: sf.width, height: sf.height)
        }
        func scan(matchScreen: Bool) -> NSRunningApplication? {
            for entry in list {
                guard let pid = entry[kCGWindowOwnerPID as String] as? pid_t,
                      pid != myPID,
                      let layer = entry[kCGWindowLayer as String] as? Int,
                      layer >= 0, layer < maxNormalLayer,
                      let alpha = entry[kCGWindowAlpha as String] as? Double,
                      alpha > 0.01,
                      let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary,
                      let rect = CGRect(dictionaryRepresentation: boundsDict),
                      rect.width >= 120, rect.height >= 80 else {
                    continue
                }
                if matchScreen, let sr = preferredRect {
                    let inter = rect.intersection(sr)
                    if inter.isNull || inter.width < 40 || inter.height < 40 { continue }
                }
                if let candidate = NSRunningApplication(processIdentifier: pid),
                   !candidate.isTerminated,
                   candidate.activationPolicy == .regular {
                    return candidate
                }
            }
            return nil
        }
        if preferredRect != nil, let hit = scan(matchScreen: true) {
            return hit
        }
        return scan(matchScreen: false)
    }

    @MainActor
    private func dismissAndExit(restoreFocus: Bool) {
        guard !isShuttingDown else { return }
        isShuttingDown = true
        currentToken = 0

        let screen = panel?.screen ?? ApprovalPanelBuilder.preferredScreen()
        panel?.onEscape = nil
        viewState?.clearSensitiveState()
        panel?.contentView?.layoutSubtreeIfNeeded()
        panel?.orderOut(nil)
        CATransaction.flush()
        currentLAContext = nil

        if restoreFocus, let targetApp = findUnderlyingAppOnCurrentSpace(preferredScreen: screen) {
            NSApplication.shared.yieldActivation(to: targetApp)
            targetApp.activate()
        } else {
            NSApplication.shared.deactivate()
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(30)) { [weak self] in
            self?.channel.close()
            Darwin._exit(0)
        }
    }
}

private extension LAContextExternalizer {
    static func zeroDataIfNeeded(_ data: inout Data) {
        ahZeroData(&data)
    }
}

@main
enum GlassVaultAuthHelperMain {
    static func main() {
        #if !DEBUG
        _ = gvHelperPtrace(gvHelperPTDenyAttach, 0, nil, 0)
        #endif

        var coreLimit = rlimit(rlim_cur: 0, rlim_max: 0)
        guard setrlimit(RLIMIT_CORE, &coreLimit) == 0 else {
            Darwin._exit(77)
        }
        signal(SIGPIPE, SIG_IGN)

        let args = CommandLine.arguments
        guard args.count == 2, args[1] == "--glassvault-auth-helper" else {
            Darwin._exit(77)
        }
        let ipcFD: Int32 = 3
        guard fcntl(ipcFD, F_GETFD) >= 0 else {
            Darwin._exit(77)
        }
        _ = fcntl(ipcFD, F_SETFD, FD_CLOEXEC)

        guard let selfInfo = AuthHelperCodeIdentity.inspectSelf(),
              selfInfo.identifier == AuthHelperCodeIdentity.helperBundleIdentifier else {
            Darwin._exit(77)
        }

        // Enclosing bundle: <MainApp>.app/Contents/Helpers/GlassVaultAuthHelper.app
        let parentAppURL = Bundle.main.bundleURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        guard let parentInfo = AuthHelperCodeIdentity.inspectStaticBundle(atPath: parentAppURL.path),
              parentInfo.identifier == AuthHelperCodeIdentity.mainBundleIdentifier else {
            Darwin._exit(77)
        }

        let channel: AuthHelperChannel
        do {
            channel = try AuthHelperChannel.handshakeAsHelper(
                fd: ipcFD,
                expectedParentPID: getppid(),
                expectedParentCDHash: parentInfo.cdhash,
                expectedTeamID: selfInfo.teamID,
                selfCDHash: selfInfo.cdhash
            )
        } catch {
            Darwin._exit(77)
        }

        let app = NSApplication.shared
        let delegate = AuthHelperCoordinator(channel: channel)
        app.delegate = delegate
        app.run()
    }
}
