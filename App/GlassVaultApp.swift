import AppKit
import Carbon
import Combine
import Darwin
import Foundation
import LocalAuthentication
import ServiceManagement
import SwiftUI

@discardableResult
func fputs(_ text: String, _ stream: UnsafeMutablePointer<FILE>!) -> Int32 {
    SafeLog.stderr(text)
    return 0
}

// MARK: - Native Login Item Management (`ServiceManagement` `SMAppService.mainApp`)

enum LaunchAtLoginManager {
    static var status: SMAppService.Status {
        SMAppService.mainApp.status
    }

    static var isEnabled: Bool {
        status == .enabled
    }

    static var requiresApproval: Bool {
        status == .requiresApproval
    }

    /// Uses `SMAppService.mainApp` (macOS Login Item) so toggling "开机自动启动" OFF at runtime
    /// only updates future login behavior and never terminates the running `Glass Vault.app` instance.
    static func setEnabled(_ enabled: Bool) throws {
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            if SMAppService.mainApp.status == .enabled || SMAppService.mainApp.status == .requiresApproval {
                try SMAppService.mainApp.unregister()
            }
        }
    }

    static func openSystemSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    /// Detects whether macOS launched the application automatically at login via `SMAppService.mainApp`
    /// (`kAEOpenApplication` with `keyAEPropData == keyAELaunchedAsLogInItem`) so it starts quietly in the menu bar.
    static func wasLaunchedAsLoginItem() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent,
              event.eventClass == AEEventClass(kCoreEventClass),
              event.eventID == AEEventID(kAEOpenApplication),
              let prop = event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData)) else {
            return false
        }
        return prop.enumCodeValue == DescType(keyAELaunchedAsLogInItem)
    }
}

// MARK: - App Coordinator (Single-Instance Daemon + Menu Bar + On-Demand Management Window)

final class GlassVaultCoordinator: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let instanceLock: SingleInstanceLock
    private let keyStore = VaultKeyStore()
    private let leaseManager = AuthLeaseManager(installSystemObservers: true)
    private let warmSandboxManager = WarmCLISandboxManager()
    private let auditLog = AuditLogStore()
    private let hud = LiquidGlassHUDController()
    private lazy var notifications = NativeNotificationManager(leaseManager: leaseManager)
    private lazy var feedbackBridge = AuthFeedbackBridge(hud: hud, notifications: notifications)
    private lazy var sshAgent = UnifiedSSHAgent(keyStore: keyStore, leaseManager: leaseManager, auditLog: auditLog)
    private lazy var tunnelManager = SSHTunnelManager(
        keyStore: keyStore,
        leaseManager: leaseManager,
        sshAgent: sshAgent,
        auditLog: auditLog
    )
    private lazy var cliServer = CLIVaultServer(
        leaseManager: leaseManager,
        warmSandboxManager: warmSandboxManager,
        tunnelManager: tunnelManager,
        auditLog: auditLog
    )
    private var floatingBypassPill: FloatingBypassPillController?
    private var bypassMenuCancellable: AnyCancellable?

    private var statusItem: NSStatusItem?
    private var mainWindow: NSWindow?
    private var sigTermSource: DispatchSourceSignal?
    private var sigIntSource: DispatchSourceSignal?
    private let openWindowOnLaunch: Bool

    init(instanceLock: SingleInstanceLock, openWindowOnLaunch: Bool) {
        self.instanceLock = instanceLock
        self.openWindowOnLaunch = openWindowOnLaunch
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)

        leaseManager.feedbackDelegate = feedbackBridge
        leaseManager.onLockAll = { [weak self] reason in
            self?.tunnelManager.disconnectAll(reason: reason)
            self?.warmSandboxManager.closeAll(reason: reason)
        }
        leaseManager.onBypassEnded = { [weak self] bypassID, reason in
            self?.tunnelManager.disconnectTunnels(originBypassID: bypassID, reason: reason)
            self?.warmSandboxManager.closeSandboxes(originBypassID: bypassID, reason: reason)
        }
        leaseManager.onTightenKeepAlive = { [weak self] kind, maxRemaining in
            switch kind {
            case .sshKey:
                self?.tunnelManager.tightenAll(maxRemaining: maxRemaining)
            case .cliSecret:
                self?.warmSandboxManager.tightenAll(maxRemaining: maxRemaining)
            }
        }
        notifications.setup()
        // R2-H05: Central post-commit revocation handler guarantees lease & tunnel invalidation even if .pub sync fails
        keyStore.onKeyMutated = { [weak self] id, kind in
            switch kind {
            case .exposureChanged(false), .wireIdentifierChanged, .deleted:
                self?.tunnelManager.disconnectTunnels(forKeyID: id, reason: "ssh key mutated")
                self?.leaseManager.lockBaseResource("ssh:\(id.uuidString)")
            case .created, .renamed, .exposureChanged(true), .harnessACLChanged:
                break
            }
        }
        cliServer.onShowWindow = { [weak self] in
            self?.showManagementWindow()
        }

        do {
            try sshAgent.start()
            try tunnelManager.start()
            try cliServer.start()
        } catch {
            SafeLog.error(category: "app", "fatal: failed to bind sockets", detail: error.localizedDescription)
            SafeLog.stderr("[GlassVault] fatal: failed to bind sockets: \(error.localizedDescription)")
            tunnelManager.stop()
            sshAgent.stop()
            cliServer.stop()
            instanceLock.release()
            NSApplication.shared.terminate(nil)
            return
        }

        VLTSymlinkShimManager.syncShims(secretsDir: cliServer.secretsDir, sealKeyPath: cliServer.sealKeyPath)

        setupMainMenu()
        setupStatusBarItem()
        setupSignalHandlers()

        Task { @MainActor [weak self] in
            guard let self else { return }
            self.floatingBypassPill = FloatingBypassPillController(leaseManager: self.leaseManager)
        }
        bypassMenuCancellable = leaseManager.$globalBypass
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                self?.rebuildStatusBarMenu()
            }

        if openWindowOnLaunch && !LaunchAtLoginManager.wasLaunchedAsLoginItem() {
            showManagementWindow()
        } else {
            NSApplication.shared.setActivationPolicy(.accessory)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showManagementWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        leaseManager.lockAll(reason: "terminate")
        tunnelManager.stop()
        sshAgent.stop()
        cliServer.stop()
        instanceLock.release()
    }

    func windowWillClose(_ notification: Notification) {
        if notification.object as? NSWindow === mainWindow {
            NSApplication.shared.setActivationPolicy(.accessory)
        }
    }

    @objc func showManagementWindow() {
        let app = NSApplication.shared
        // 1. Immediately promote activation policy from `.accessory` to `.regular` and unhide
        if app.activationPolicy() != .regular {
            app.setActivationPolicy(.regular)
        }
        app.unhide(nil)

        // 2. Defer window ordering & `activate()` to the next main RunLoop turn so any closing status-bar `NSMenu`
        //    has finished restoring previous-app focus and WindowServer has committed the `.regular` activation policy
        DispatchQueue.main.async { [weak self] in
            self?.presentManagementWindowOnActiveSpace()
        }
    }

    @MainActor
    private func presentManagementWindowOnActiveSpace() {
        let app = NSApplication.shared
        if app.activationPolicy() != .regular {
            app.setActivationPolicy(.regular)
        }
        app.unhide(nil)

        let minContentSize = NSSize(width: 960, height: 540)
        let win: NSWindow
        if let existing = mainWindow {
            existing.contentMinSize = minContentSize
            if existing.frame.width < minContentSize.width || existing.frame.height < minContentSize.height {
                let targetW = max(existing.contentLayoutRect.width, minContentSize.width)
                let targetH = max(existing.contentLayoutRect.height, minContentSize.height)
                existing.setContentSize(NSSize(width: targetW, height: targetH))
            }
            win = existing
        } else {
            let splitVC = GlassVaultMainSplitViewController(
                keyStore: keyStore,
                leaseManager: leaseManager,
                tunnelManager: tunnelManager,
                warmSandboxManager: warmSandboxManager,
                cliServer: cliServer,
                auditLog: auditLog,
                sshSocketPath: sshAgent.socketPath,
                cliSocketPath: cliServer.socketPath,
                secretsDir: cliServer.secretsDir,
                identityPath: cliServer.identityPath
            )
            let created = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 1220, height: 640),
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            created.title = "Glass Vault"
            created.toolbarStyle = .unified
            created.toolbar = splitVC.makeUnifiedToolbar()
            created.contentViewController = splitVC
            created.setContentSize(NSSize(width: 1220, height: 640))
            created.contentMinSize = minContentSize
            created.center()
            created.isReleasedWhenClosed = false
            created.delegate = self
            self.mainWindow = created
            win = created
        }

        // 3. Pull minimized or other-Space window onto the user's current active Space
        if win.isMiniaturized {
            win.deminiaturize(nil)
        }
        var addedMoveToActiveSpace = false
        if !win.isOnActiveSpace {
            if win.isVisible {
                win.orderOut(nil)
            }
            if !win.collectionBehavior.contains(.moveToActiveSpace) {
                win.collectionBehavior.insert(.moveToActiveSpace)
                addedMoveToActiveSpace = true
            }
        }

        // 4. Force visual top-of-z-order (`orderFrontRegardless`) + active application focus + key window
        win.alphaValue = 1.0
        win.orderFrontRegardless()
        AppActivationHelper.forceActivateApplication()
        win.makeKeyAndOrderFront(nil)

        // Second beat (~45ms) catches animated status-bar `NSMenu` fade-out completion & clears temporary `.moveToActiveSpace`
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(45)) { [weak win] in
            guard let win else { return }
            if addedMoveToActiveSpace {
                win.collectionBehavior.remove(.moveToActiveSpace)
            }
            if win.isVisible && (!app.isActive || !win.isKeyWindow) {
                win.orderFrontRegardless()
                AppActivationHelper.forceActivateApplication()
                win.makeKeyAndOrderFront(nil)
            }
        }
    }

    @objc private func lockAllAction() {
        leaseManager.lockAll(reason: "menu bar")
        hud.dismissAll()
    }

    @objc private func quitAction() {
        NSApplication.shared.terminate(nil)
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        // App menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "Glass Vault")
        appMenu.addItem(NSMenuItem(title: "隐藏 Glass Vault", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"))
        let hideOthers = NSMenuItem(title: "隐藏其他", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(hideOthers)
        appMenu.addItem(NSMenuItem(title: "全部显示", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: ""))
        appMenu.addItem(.separator())
        let quitItem = NSMenuItem(title: "退出 Glass Vault", action: #selector(quitAction), keyEquivalent: "q")
        quitItem.target = self
        appMenu.addItem(quitItem)
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // File menu (Cmd+W closes key window / sheets cleanly via First Responder)
        let fileMenuItem = NSMenuItem()
        let fileMenu = NSMenu(title: "文件")
        fileMenu.addItem(NSMenuItem(title: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"))
        fileMenuItem.submenu = fileMenu
        mainMenu.addItem(fileMenuItem)

        // Edit menu (standard Cmd+Z/X/C/V/A for sheets and selectable cards)
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(NSMenuItem(title: "撤销", action: #selector(UndoManager.undo), keyEquivalent: "z"))
        let redoItem = NSMenuItem(title: "重做", action: #selector(UndoManager.redo), keyEquivalent: "Z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redoItem)
        editMenu.addItem(.separator())
        editMenu.addItem(NSMenuItem(title: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x"))
        editMenu.addItem(NSMenuItem(title: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
        editMenu.addItem(NSMenuItem(title: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
        editMenu.addItem(NSMenuItem(title: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // Window menu
        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(NSMenuItem(title: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"))
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)

        NSApplication.shared.mainMenu = mainMenu
        NSApplication.shared.windowsMenu = windowMenu
    }

    private func setupStatusBarItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let btn = item.button {
            btn.image = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: "Glass Vault")
        }
        self.statusItem = item
        rebuildStatusBarMenu()
    }

    private func rebuildStatusBarMenu() {
        guard let item = statusItem else { return }
        let menu = NSMenu()
        if let bypass = leaseManager.globalBypass {
            let rem = FloatingBypassPillController.formatCountdown(seconds: bypass.remainingSeconds)
            let stopBypass = NSMenuItem(
                title: "立即结束免验证并上锁 · 剩余 \(rem) · 已放行 \(bypass.callCount) 次",
                action: #selector(stopBypassAction),
                keyEquivalent: ""
            )
            stopBypass.target = self
            menu.addItem(stopBypass)
            menu.addItem(.separator())
        } else {
            let sub = NSMenu()
            for (title, sel) in [
                ("5 分钟", #selector(startBypass5m)),
                ("10 分钟", #selector(startBypass10m)),
                ("15 分钟", #selector(startBypass15m)),
            ] {
                let m = NSMenuItem(title: title, action: sel, keyEquivalent: "")
                m.target = self
                sub.addItem(m)
            }
            let parent = NSMenuItem(title: "开启全局免验证…", action: nil, keyEquivalent: "")
            parent.submenu = sub
            menu.addItem(parent)
            menu.addItem(.separator())
        }

        let openItem = NSMenuItem(title: "打开 Glass Vault 密钥库", action: #selector(showManagementWindow), keyEquivalent: "o")
        openItem.target = self
        menu.addItem(openItem)

        let lockItem = NSMenuItem(title: "立即全部上锁", action: #selector(lockAllAction), keyEquivalent: "l")
        lockItem.target = self
        menu.addItem(lockItem)

        let loginItem = NSMenuItem(title: "开机自动启动", action: #selector(toggleLaunchAtLoginAction), keyEquivalent: "")
        loginItem.target = self
        loginItem.state = LaunchAtLoginManager.isEnabled ? .on : .off
        menu.addItem(loginItem)

        menu.addItem(.separator())
        let quitItem = NSMenuItem(title: "退出 Glass Vault", action: #selector(quitAction), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        item.menu = menu
    }

    @objc private func stopBypassAction() {
        leaseManager.stopGlobalBypass(reason: "menu bar")
    }

    @objc private func toggleLaunchAtLoginAction() {
        do {
            try LaunchAtLoginManager.setEnabled(!LaunchAtLoginManager.isEnabled)
        } catch {
            SafeLog.warning(category: "login-item", "SMAppService toggle failed", detail: error.localizedDescription)
            if LaunchAtLoginManager.requiresApproval {
                LaunchAtLoginManager.openSystemSettings()
            }
        }
        rebuildStatusBarMenu()
    }

    @objc private func startBypass5m() {
        DispatchQueue.main.async { [weak self] in
            self?.leaseManager.activateGlobalBypass(duration: 300) { _ in }
        }
    }

    @objc private func startBypass10m() {
        DispatchQueue.main.async { [weak self] in
            self?.leaseManager.activateGlobalBypass(duration: 600) { _ in }
        }
    }

    @objc private func startBypass15m() {
        DispatchQueue.main.async { [weak self] in
            self?.leaseManager.activateGlobalBypass(duration: 900) { _ in }
        }
    }

    private func setupSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let shutdown: () -> Void = { [weak self] in
            self?.leaseManager.lockAll(reason: "signal")
            self?.tunnelManager.stop()
            self?.sshAgent.stop()
            self?.cliServer.stop()
            self?.instanceLock.release()
            exit(0)
        }

        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        term.setEventHandler(handler: shutdown)
        term.resume()
        self.sigTermSource = term

        let intr = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        intr.setEventHandler(handler: shutdown)
        intr.resume()
        self.sigIntSource = intr
    }
}

private extension NSWindow {
    func contentMinSize(_ size: NSSize) {
        self.contentMinSize = size
    }
}


// MARK: - CLI & App Entry Point

@_silgen_name("ptrace")
private func gv_sys_ptrace(_ request: CInt, _ pid: pid_t, _ addr: UnsafeMutableRawPointer?, _ data: CInt) -> CInt
private let gv_PT_DENY_ATTACH: CInt = 31

@main
enum GlassVaultMain {
    static func main() {
        #if !DEBUG
        // Kernel-level anti-debugging (`PT_DENY_ATTACH`): blocks `lldb` / `ptrace` attachment even when macOS Developer Mode is enabled
        _ = gv_sys_ptrace(gv_PT_DENY_ATTACH, 0, nil, 0)
        #endif

        var coreLimit = rlimit(rlim_cur: 0, rlim_max: 0)
        guard setrlimit(RLIMIT_CORE, &coreLimit) == 0 else {
            fputs("glassvault: could not disable core dumps\n", stderr)
            exit(1)
        }
        signal(SIGPIPE, SIG_IGN)

        let args = CommandLine.arguments
        if args.count == 3 && args[1] == "_record-worker" {
            exit(SandboxLoginRecorder.runRecordWorkerMain(socketPath: args[2]))
        }

        let rawArgv0 = args.first ?? "glassvault"
        let invokedName = (rawArgv0 as NSString).lastPathComponent
        if !invokedName.isEmpty && invokedName.lowercased() != "glassvault" {
            let code = runManagedCLICommand(
                [invokedName] + Array(args.dropFirst()),
                allowLeadingVaultFlags: false
            )
            exit(code)
        }

        if args.count >= 2 && (args[1] == "help" || args[1] == "--help" || args[1] == "-h") {
            printUsage()
            exit(0)
        }

        if args.count >= 2 {
            let cmd = args[1]
            if cmd != "--daemon" && !cmd.hasPrefix("-psn_") {
                let code = dispatchCLI(cmd: cmd, subArgs: Array(args.dropFirst(2)))
                exit(code)
            }
        }

        let isDaemonFlag = args.contains("--daemon")

        let instanceLock = SingleInstanceLock()
        do {
            let acquired = try instanceLock.tryAcquire()
            if !acquired {
                if !isDaemonFlag {
                    let myPID = getpid()
                    if let bundleID = Bundle.main.bundleIdentifier,
                       let runningDaemon = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
                           .first(where: { $0.processIdentifier != myPID }) {
                        NSApplication.shared.yieldActivation(to: runningDaemon)
                    }
                    _ = CLIVaultClient.send("SHOW_WINDOW", readTimeoutSec: 2)
                }
                exit(0)
            }
        } catch {
            SafeLog.error(category: "app", "failed to acquire single-instance lock", detail: error.localizedDescription)
            SafeLog.stderr("[GlassVault] failed to acquire single-instance lock: \(error.localizedDescription)")
            exit(1)
        }

        let app = NSApplication.shared
        let coordinator = GlassVaultCoordinator(instanceLock: instanceLock, openWindowOnLaunch: !isDaemonFlag)
        app.delegate = coordinator
        withExtendedLifetime(coordinator) {
            app.run()
        }
    }

}
