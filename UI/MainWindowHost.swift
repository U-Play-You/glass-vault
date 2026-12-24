import AppKit
import Combine
import LocalAuthentication
import SwiftUI

// MARK: - Pure AppKit `NSSplitViewController` + Unified `NSToolbar` Host (System-Settings Architecture, Zero Divider Drag/Collapse)

enum MainWindowStyle {
    static let sidebarFixedWidth: CGFloat = 244
    static let detailMinWidth: CGFloat = 716
    static let bypassRed = Color(red: 1.0, green: 0.29, blue: 0.24)
}

private struct ActiveBypassToolbarPillView: View {
    @ObservedObject var leaseManager: AuthLeaseManager

    var body: some View {
        if let bypass = leaseManager.globalBypass {
            Button {
                leaseManager.stopGlobalBypass(reason: "toolbar red pill")
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "shield.fill")
                    TimelineView(.periodic(from: .now, by: 1)) { _ in
                        Text(FloatingBypassPillController.formatCountdown(seconds: bypass.remainingSeconds))
                            .monospacedDigit()
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Capsule(style: .continuous).fill(MainWindowStyle.bypassRed))
            }
            .buttonStyle(.plain)
            .help("全局免验证生效中 · 常规终端与 Agent 共享 · 点击立即上锁")
            .fixedSize()
        }
    }
}

private struct VaultSidebarPaneView: View {
    @ObservedObject var keyStore: VaultKeyStore
    @ObservedObject var leaseManager: AuthLeaseManager
    @ObservedObject var tunnelManager: SSHTunnelManager
    @ObservedObject var warmSandboxManager: WarmCLISandboxManager
    let auditLog: AuditLogStore
    @ObservedObject var vm: MainWindowViewModel

    var body: some View {
        List(selection: $vm.selection) {
            Section {
                AuditSidebarRow(
                    auditLog: auditLog,
                    leaseManager: leaseManager,
                    isAuditSelected: vm.selection == .auditHistory
                )
                .tag(VaultSidebarSelection.auditHistory)

                ActiveSessionsSidebarRow(
                    tunnelManager: tunnelManager,
                    warmSandboxManager: warmSandboxManager,
                    isSelected: vm.selection == .activeSessions
                )
                .tag(VaultSidebarSelection.activeSessions)

                let driftedManagedCount = vm.cliSecretFiles.filter { entry in
                    guard let pol = entry.summary.vltPolicy, entry.summary.isSealVerified else { return false }
                    return pol.executablePath.hasPrefix(ManagedBrewStore.defaultPrefix + "/") && entry.executableDrift.needsRebind
                }.count
                ManagedBrewSidebarRow(
                    status: vm.managedBrewStatus,
                    isSelected: vm.selection == .managedBrewStore,
                    driftedManagedCount: driftedManagedCount,
                    brewVM: vm.managedBrewVM
                )
                .tag(VaultSidebarSelection.managedBrewStore)
            }

            Section("Secure Enclave 密钥") {
                if keyStore.keys.isEmpty {
                    Text("暂无密钥，点击右上角 + 创建")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if vm.sidebarReady {
                    ForEach(keyStore.keys) { record in
                        let baseKey = "ssh:\(record.id.uuidString)"
                        let now = Date()
                        let tunnelExp = tunnelManager.activeTunnels
                            .filter { $0.keyID == record.id && $0.expiresAt > now }
                            .map(\.expiresAt)
                            .max()
                        let leaseExp = leaseManager.activeLeases(for: baseKey)
                            .filter { $0.expiresAt > now }
                            .map(\.expiresAt)
                            .max()
                        let displayExp = [tunnelExp, leaseExp].compactMap { $0 }.max()
                        CredentialSidebarRow(
                            name: record.name,
                            badge: record.algorithm.shortBadge,
                            icon: record.algorithm.isHybrid ? "shield.lefthalf.filled.badge.checkmark" : "key.fill",
                            protection: record.protection,
                            protectionHelpText: record.effectiveProtectionShortLabel,
                            isTampered: false,
                            isSelected: vm.selection == .sshKey(record.id),
                            expiresAt: displayExp
                        )
                        .equatable()
                        .tag(VaultSidebarSelection.sshKey(record.id))
                    }
                }
            }

            Section("自包含 .vlt 凭据库") {
                if vm.cliSecretFiles.isEmpty {
                    Text("未发现 .vlt 凭据文件")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(vm.cliSecretFiles) { entry in
                        let item = entry.summary
                        let now = Date()
                        let warmExp = warmSandboxManager.activeSandboxes
                            .filter { $0.baseKey == entry.baseKey && $0.expiresAt > now }
                            .map(\.expiresAt)
                            .max()
                        let leaseExp = leaseManager.activeLeases(for: entry.baseKey)
                            .filter { $0.expiresAt > now }
                            .map(\.expiresAt)
                            .max()
                        let displayExp = [warmExp, leaseExp].compactMap { $0 }.max()
                        let rowTitle: String = {
                            if let pol = item.vltPolicy, item.isSealVerified {
                                return pol.subtitleLabel
                            }
                            return (entry.fileName as NSString).deletingPathExtension
                        }()
                        let subBadge: String = {
                            if item.isTampered { return item.sidebarBadge }
                            if item.vltPolicy != nil, item.isSealVerified {
                                return item.credentialKindBadge
                            }
                            return item.sidebarBadge
                        }()
                        let vltProtection: KeyProtectionLevel = (item.isSealVerified ? item.vltPolicy?.effectiveProtection : nil) ?? .userPresence
                        CredentialSidebarRow(
                            name: rowTitle,
                            badge: subBadge,
                            icon: item.isTampered ? "exclamationmark.triangle.fill" : "lock.doc.fill",
                            protection: vltProtection,
                            isTampered: item.isTampered,
                            isSelected: vm.selection == .cliSecret(item.path),
                            expiresAt: displayExp
                        )
                        .equatable()
                        .tag(VaultSidebarSelection.cliSecret(item.path))
                    }
                }
            }
        }
        .listStyle(.sidebar)
    }
}

private struct VaultDetailPaneView: View {
    @ObservedObject var keyStore: VaultKeyStore
    @ObservedObject var leaseManager: AuthLeaseManager
    @ObservedObject var tunnelManager: SSHTunnelManager
    @ObservedObject var warmSandboxManager: WarmCLISandboxManager
    let cliServer: CLIVaultServer
    let auditLog: AuditLogStore
    let secretsDir: String
    let identityPath: String
    @ObservedObject var vm: MainWindowViewModel
    @ObservedObject var managedBrewVM: ManagedBrewStoreViewModel

    private var managedDriftItems: [ManagedBrewDriftItem] {
        vm.cliSecretFiles.compactMap { entry in
            guard entry.summary.isSealVerified, let pol = entry.summary.vltPolicy else { return nil }
            guard pol.executablePath.hasPrefix(ManagedBrewStore.defaultPrefix + "/"),
                  entry.executableDrift.needsRebind else { return nil }
            return ManagedBrewDriftItem(
                fileName: entry.fileName,
                displayName: pol.subtitleLabel,
                cli: pol.cli,
                summary: entry.summary.vltPolicy?.executableIdentity?.displaySummary ?? "未绑定"
            )
        }
    }

    private var boundCLICountsByPath: [String: Int] {
        var counts: [String: Int] = [:]
        for entry in vm.cliSecretFiles {
            guard entry.summary.isSealVerified, let pol = entry.summary.vltPolicy else { continue }
            counts[pol.executablePath, default: 0] += 1
        }
        return counts
    }

    var body: some View {
        VStack(spacing: 0) {
            if case .loadFailed(let msg) = keyStore.loadState {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.octagon.fill")
                    Text("密钥库 vault.json 加载失败 · 已锁定只读防止覆盖丢失：\(msg)")
                        .font(.caption)
                    Spacer()
                    Button("重试加载") { keyStore.loadFromDisk() }
                        .controlSize(.small)
                }
                .foregroundStyle(.white)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(Color.red)
            }

            detailContent
                .frame(minWidth: MainWindowStyle.detailMinWidth, maxWidth: .infinity, maxHeight: .infinity)
                .clipped()
        }
        .sheet(isPresented: $vm.showingCreateKey) {
            CreateKeySheet(keyStore: keyStore) { created in
                vm.selection = .sshKey(created.id)
            }
        }
        .sheet(isPresented: $vm.showingEncryptSecret) {
            EncryptSecretSheet(
                secretsDir: secretsDir,
                identityPath: identityPath,
                existingSummary: nil,
                leaseManager: leaseManager,
                warmSandboxManager: warmSandboxManager
            ) { savedPath in
                vm.reloadCLISecrets(secretsDir: secretsDir, selectingPath: savedPath)
            }
        }
        .sheet(
            isPresented: Binding(
                get: { vm.editingSecretSummary != nil },
                set: { if !$0 { vm.editingSecretSummary = nil } }
            )
        ) {
            if let target = vm.editingSecretSummary {
                EncryptSecretSheet(
                    secretsDir: secretsDir,
                    identityPath: identityPath,
                    existingSummary: target,
                    leaseManager: leaseManager,
                    warmSandboxManager: warmSandboxManager
                ) { savedPath in
                    vm.editingSecretSummary = nil
                    vm.reloadCLISecrets(secretsDir: secretsDir, selectingPath: savedPath)
                }
            }
        }
        .sheet(
            isPresented: Binding(
                get: { managedBrewVM.passwordPromptText != nil },
                set: { if !$0 && managedBrewVM.passwordPromptText != nil { managedBrewVM.cancelPasswordPrompt() } }
            )
        ) {
            SudoPasswordPromptSheet(
                promptText: managedBrewVM.passwordPromptText ?? "",
                onSubmit: { pw in managedBrewVM.submitPassword(pw) },
                onCancel: { managedBrewVM.cancelPasswordPrompt() }
            )
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        switch vm.selection {
        case .auditHistory:
            AuditHistoryView(
                auditLog: auditLog,
                keyStore: keyStore,
                leaseManager: leaseManager,
                cliSecretNames: vm.cliSecretFiles.map(\.fileName)
            )
        case .activeSessions:
            ActiveSessionsDetailView(
                tunnelManager: tunnelManager,
                warmSandboxManager: warmSandboxManager
            )
        case .managedBrewStore:
            ManagedBrewStoreView(
                cliServer: cliServer,
                secretsDir: secretsDir,
                boundCLICounts: boundCLICountsByPath,
                driftedManagedItems: managedDriftItems,
                vm: managedBrewVM,
                onVLTListChanged: {
                    vm.reloadCLISecrets(secretsDir: secretsDir)
                }
            )
        case .sshKey(let id):
            if let record = keyStore.keys.first(where: { $0.id == id }) {
                SSHKeyDetailView(
                    record: record,
                    keyStore: keyStore,
                    leaseManager: leaseManager,
                    tunnelManager: tunnelManager,
                    auditLog: auditLog,
                    onDeleted: { vm.selection = keyStore.keys.first.map { .sshKey($0.id) } }
                )
            } else {
                ContentUnavailableView("未选择密钥", systemImage: "key", description: Text("在左侧选择密钥或点击 + 创建新的硬件 Secure Enclave 密钥。"))
            }
        case .cliSecret(let path):
            if let entry = vm.cliSecretFiles.first(where: { $0.id == path }) {
                CLISecretDetailView(
                    summary: entry.summary,
                    baseLeaseKey: entry.baseKey,
                    executableDrift: entry.executableDrift,
                    executableTrustPosture: entry.executableTrustPosture,
                    secretsDir: secretsDir,
                    identityPath: identityPath,
                    leaseManager: leaseManager,
                    warmSandboxManager: warmSandboxManager,
                    auditLog: auditLog,
                    onOpenManagedBrewStore: {
                        vm.selection = .managedBrewStore
                    },
                    onACLChanged: {
                        vm.reloadCLISecrets(secretsDir: secretsDir)
                    },
                    onEditRequested: {
                        vm.editingSecretSummary = entry.summary
                    },
                    onDeleted: {
                        vm.reloadCLISecrets(secretsDir: secretsDir)
                        vm.selection = vm.cliSecretFiles.first(where: { $0.id != path }).map { .cliSecret($0.id) }
                            ?? keyStore.keys.first.map { .sshKey($0.id) }
                    }
                )
            } else {
                ContentUnavailableView("未找到凭据文件", systemImage: "lock.doc")
            }
        case nil:
            ContentUnavailableView(
                "Glass Vault 硬件密钥库",
                systemImage: "lock.shield",
                description: Text("统一托管 Apple Silicon Secure Enclave SSH 密钥、OpenSSH 后量子复合签名与零明文固定域名自包含 .vlt 凭据库。")
            )
        }
    }
}

@MainActor
final class GlassVaultMainSplitViewController: NSSplitViewController, NSToolbarDelegate, NSPopoverDelegate, NSMenuDelegate {
    private enum ToolbarID {
        static let toolbar = NSToolbar.Identifier("com.uplayyou.glassvault.main.toolbar")
        static let bypassIdle = NSToolbarItem.Identifier("com.uplayyou.glassvault.toolbar.bypassIdle")
        static let bypassActive = NSToolbarItem.Identifier("com.uplayyou.glassvault.toolbar.bypassActive")
        static let agentStatus = NSToolbarItem.Identifier("com.uplayyou.glassvault.toolbar.agentStatus")
        static let actionsGroup = NSToolbarItem.Identifier("com.uplayyou.glassvault.toolbar.actionsGroup")
        static let lockAll = NSToolbarItem.Identifier("com.uplayyou.glassvault.toolbar.lockAll")
        static let settings = NSToolbarItem.Identifier("com.uplayyou.glassvault.toolbar.settings")
        static let addItem = NSToolbarItem.Identifier("com.uplayyou.glassvault.toolbar.addItem")
    }

    private let keyStore: VaultKeyStore
    private let leaseManager: AuthLeaseManager
    private let tunnelManager: SSHTunnelManager
    private let warmSandboxManager: WarmCLISandboxManager
    private let cliServer: CLIVaultServer
    private let auditLog: AuditLogStore
    private let sshSocketPath: String
    private let cliSocketPath: String
    private let secretsDir: String
    private let identityPath: String
    private let vm = MainWindowViewModel()
    private var windowKeyObserver: NSObjectProtocol? = nil

    private weak var unifiedToolbar: NSToolbar?
    private weak var agentButton: NSButton?
    private weak var lockButton: NSButton?
    private weak var settingsButton: NSButton?
    private weak var addButton: NSButton?
    private var activePopover: NSPopover?
    private weak var activePopoverAnchor: NSView?
    private weak var lastClosedPopoverAnchor: NSView?
    private var lastPopoverCloseMonotonicNs: UInt64 = 0
    private var showingBypassActiveItem = false
    private var cancellables: Set<AnyCancellable> = []

    private static let greenStatusDotImage: NSImage = {
        let size = NSSize(width: 8, height: 8)
        let img = NSImage(size: size, flipped: false) { rect in
            NSColor.systemGreen.setFill()
            NSBezierPath(ovalIn: rect).fill()
            return true
        }
        img.isTemplate = false
        return img
    }()

    init(
        keyStore: VaultKeyStore,
        leaseManager: AuthLeaseManager,
        tunnelManager: SSHTunnelManager,
        warmSandboxManager: WarmCLISandboxManager,
        cliServer: CLIVaultServer,
        auditLog: AuditLogStore,
        sshSocketPath: String,
        cliSocketPath: String,
        secretsDir: String,
        identityPath: String
    ) {
        self.keyStore = keyStore
        self.leaseManager = leaseManager
        self.tunnelManager = tunnelManager
        self.warmSandboxManager = warmSandboxManager
        self.cliServer = cliServer
        self.auditLog = auditLog
        self.sshSocketPath = sshSocketPath
        self.cliSocketPath = cliSocketPath
        self.secretsDir = secretsDir
        self.identityPath = identityPath
        super.init(nibName: nil, bundle: nil)
    }

    deinit {
        if let obs = windowKeyObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        let sidebarHosting = NSHostingController(
            rootView: VaultSidebarPaneView(
                keyStore: keyStore,
                leaseManager: leaseManager,
                tunnelManager: tunnelManager,
                warmSandboxManager: warmSandboxManager,
                auditLog: auditLog,
                vm: vm
            )
        )
        sidebarHosting.sizingOptions = []

        let detailHosting = NSHostingController(
            rootView: VaultDetailPaneView(
                keyStore: keyStore,
                leaseManager: leaseManager,
                tunnelManager: tunnelManager,
                warmSandboxManager: warmSandboxManager,
                cliServer: cliServer,
                auditLog: auditLog,
                secretsDir: secretsDir,
                identityPath: identityPath,
                vm: vm,
                managedBrewVM: vm.managedBrewVM
            )
        )
        detailHosting.sizingOptions = []

        let sidebarItem = NSSplitViewItem(sidebarWithViewController: sidebarHosting)
        sidebarItem.canCollapse = false
        sidebarItem.canCollapseFromWindowResize = false
        sidebarItem.minimumThickness = MainWindowStyle.sidebarFixedWidth
        sidebarItem.maximumThickness = MainWindowStyle.sidebarFixedWidth
        sidebarItem.holdingPriority = NSLayoutConstraint.Priority(490)
        sidebarItem.allowsFullHeightLayout = true
        sidebarItem.titlebarSeparatorStyle = .none

        let detailItem = NSSplitViewItem(viewController: detailHosting)
        detailItem.canCollapse = false
        detailItem.canCollapseFromWindowResize = false
        detailItem.minimumThickness = MainWindowStyle.detailMinWidth
        detailItem.holdingPriority = NSLayoutConstraint.Priority(200)
        detailItem.titlebarSeparatorStyle = .line

        addSplitViewItem(sidebarItem)
        addSplitViewItem(detailItem)

        vm.reloadCLISecrets(
            secretsDir: secretsDir,
            selectFirstIfEmpty: true,
            fallbackFirstSSHKey: keyStore.keys.first?.id
        )

        leaseManager.$globalBypass
            .receive(on: DispatchQueue.main)
            .sink { [weak self] snap in
                self?.syncBypassToolbarItem(isActive: snap != nil)
            }
            .store(in: &cancellables)

        Publishers.CombineLatest3(
            leaseManager.$activeLeases,
            tunnelManager.$activeTunnels,
            warmSandboxManager.$activeSandboxes
        )
        .receive(on: DispatchQueue.main)
        .sink { [weak self] leases, tunnels, sandboxes in
            self?.syncLockButtonTitle(activeCount: leases.count + tunnels.count + sandboxes.count)
        }
        .store(in: &cancellables)

        VLTACLChangeNotifier.shared.$revision
            .dropFirst()
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self else { return }
                self.vm.reloadCLISecrets(secretsDir: self.secretsDir)
            }
            .store(in: &cancellables)
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        if windowKeyObserver == nil, let win = view.window {
            windowKeyObserver = NotificationCenter.default.addObserver(
                forName: NSWindow.didBecomeKeyNotification,
                object: win,
                queue: .main
            ) { [weak self] _ in
                guard let self else { return }
                MainActor.assumeIsolated {
                    self.vm.reloadCLISecrets(secretsDir: self.secretsDir)
                }
            }
        }
    }

    // Completely disable keyboard/menu sidebar collapsing (`⌃⌘S` / `toggleSidebar:`)
    @IBAction override func toggleSidebar(_ sender: Any?) {}

    override func validateUserInterfaceItem(_ item: any NSValidatedUserInterfaceItem) -> Bool {
        if item.action == #selector(toggleSidebar(_:)) {
            return false
        }
        return super.validateUserInterfaceItem(item)
    }

    // Zero mouse hit-test area on the split divider: no resize cursor and zero drag movement possible
    override func splitView(
        _ splitView: NSSplitView,
        effectiveRect proposedEffectiveRect: NSRect,
        forDrawnRect drawnRect: NSRect,
        ofDividerAt dividerIndex: Int
    ) -> NSRect {
        .zero
    }

    override func splitView(_ splitView: NSSplitView, canCollapseSubview subview: NSView) -> Bool {
        false
    }

    // MARK: Unified macOS 26 `NSToolbar`

    func makeUnifiedToolbar() -> NSToolbar {
        let tb = NSToolbar(identifier: ToolbarID.toolbar)
        tb.delegate = self
        tb.displayMode = .iconOnly
        tb.allowsUserCustomization = false
        tb.autosavesConfiguration = false
        self.showingBypassActiveItem = (leaseManager.globalBypass != nil)
        self.unifiedToolbar = tb
        return tb
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [
            .flexibleSpace,
            (leaseManager.globalBypass != nil) ? ToolbarID.bypassActive : ToolbarID.bypassIdle,
            ToolbarID.agentStatus,
            ToolbarID.actionsGroup,
        ]
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [
            .flexibleSpace,
            ToolbarID.bypassIdle,
            ToolbarID.bypassActive,
            ToolbarID.agentStatus,
            ToolbarID.actionsGroup,
        ]
    }

    func toolbar(
        _ toolbar: NSToolbar,
        itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        switch itemIdentifier {
        case ToolbarID.bypassIdle:
            let item = NSMenuToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "免验证"
            item.toolTip = "开启临时全局免验证窗口 · 常规终端与 Agent 共享"
            item.image = NSImage(systemSymbolName: "bolt.shield", accessibilityDescription: "免验证")
            item.showsIndicator = false
            item.isBordered = true
            item.menu = makeBypassMenu()
            return item

        case ToolbarID.bypassActive:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "全局免验证"
            let host = NSHostingView(rootView: ActiveBypassToolbarPillView(leaseManager: leaseManager))
            host.sizingOptions = [.intrinsicContentSize]
            item.view = host
            return item

        case ToolbarID.agentStatus:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Agent 状态"
            item.toolTip = "查看 SSH 与 CLI 守护进程状态"
            let btn = NSButton(
                title: " Agent 运行中",
                image: Self.greenStatusDotImage,
                target: self,
                action: #selector(handleAgentStatusButton(_:))
            )
            btn.bezelStyle = .texturedRounded
            btn.imagePosition = .imageLeading
            btn.font = .systemFont(ofSize: 12.5, weight: .medium)
            item.view = btn
            item.isBordered = true
            self.agentButton = btn
            return item

        case ToolbarID.actionsGroup:
            let lockSub = NSToolbarItem(itemIdentifier: ToolbarID.lockAll)
            lockSub.label = "全部上锁"
            lockSub.toolTip = "立即吊销全部活跃租约"
            let lockBtn = makeToolbarButton(
                symbol: "lock.fill",
                title: nil,
                action: #selector(handleLockAllButton(_:))
            )
            lockSub.view = lockBtn
            lockSub.isBordered = true
            self.lockButton = lockBtn
            syncLockButtonTitle(activeCount: leaseManager.activeLeases.count)

            let settingsSub = NSToolbarItem(itemIdentifier: ToolbarID.settings)
            settingsSub.label = "设置"
            settingsSub.toolTip = "默认保持解锁时长与开机自启设置"
            let setBtn = makeToolbarButton(
                symbol: "gearshape",
                title: nil,
                action: #selector(handleSettingsButton(_:))
            )
            settingsSub.view = setBtn
            settingsSub.isBordered = true
            self.settingsButton = setBtn

            let addSub = NSToolbarItem(itemIdentifier: ToolbarID.addItem)
            addSub.label = "新建"
            addSub.toolTip = "新建硬件密钥或自包含 .vlt 凭据"
            let addBtn = makeToolbarButton(
                symbol: "plus",
                title: nil,
                action: #selector(handleAddButton(_:))
            )
            addBtn.sendAction(on: .leftMouseDown)
            addSub.view = addBtn
            addSub.isBordered = true
            self.addButton = addBtn

            let group = NSToolbarItemGroup(itemIdentifier: itemIdentifier)
            group.subitems = [lockSub, settingsSub, addSub]
            return group

        default:
            return nil
        }
    }

    private func makeToolbarButton(symbol: String, title: String?, action: Selector) -> NSButton {
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) ?? NSImage()
        let btn: NSButton
        if let title, !title.isEmpty {
            btn = NSButton(title: title, image: img, target: self, action: action)
            btn.imagePosition = .imageLeading
        } else {
            btn = NSButton(image: img, target: self, action: action)
            btn.imagePosition = .imageOnly
        }
        btn.bezelStyle = .texturedRounded
        return btn
    }

    private func syncBypassToolbarItem(isActive: Bool) {
        guard let tb = unifiedToolbar, isActive != showingBypassActiveItem else { return }
        showingBypassActiveItem = isActive
        let oldID = isActive ? ToolbarID.bypassIdle : ToolbarID.bypassActive
        let newID = isActive ? ToolbarID.bypassActive : ToolbarID.bypassIdle
        if let idx = tb.items.firstIndex(where: { $0.itemIdentifier == oldID }) {
            dismissActivePopover()
            tb.removeItem(at: idx)
            tb.insertItem(withItemIdentifier: newID, at: idx)
        }
    }

    private func syncLockButtonTitle(activeCount: Int) {
        guard let btn = lockButton else { return }
        if activeCount > 0 {
            btn.title = " \(activeCount)"
            btn.imagePosition = .imageLeading
        } else {
            btn.title = ""
            btn.imagePosition = .imageOnly
        }
    }

    private func makeBypassMenu() -> NSMenu {
        let menu = NSMenu(title: "免验证")
        menu.delegate = self
        let clockImage = NSImage(systemSymbolName: "clock", accessibilityDescription: nil)
        for (title, seconds) in [
            ("免验证 5 分钟", 300),
            ("免验证 10 分钟", 600),
            ("免验证 15 分钟", 900),
        ] {
            let mi = NSMenuItem(title: title, action: #selector(handleBypassMenuItem(_:)), keyEquivalent: "")
            mi.target = self
            mi.tag = seconds
            mi.image = clockImage
            menu.addItem(mi)
        }
        return menu
    }

    private func makeAddMenu() -> NSMenu {
        let writeBlocked: Bool = {
            if case .loadFailed = keyStore.loadState { return true }
            return false
        }()
        let menu = NSMenu(title: "新建")
        menu.autoenablesItems = false
        menu.delegate = self

        let createKeyItem = NSMenuItem(title: "新建 SSH 与后量子密钥", action: #selector(handleCreateKeyMenuItem), keyEquivalent: "")
        createKeyItem.target = self
        createKeyItem.image = NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil)
        createKeyItem.isEnabled = !writeBlocked
        menu.addItem(createKeyItem)

        let addVLTItem = NSMenuItem(title: "新增自包含 .vlt 账号", action: #selector(handleCreateVLTMenuItem), keyEquivalent: "")
        addVLTItem.target = self
        addVLTItem.image = NSImage(systemSymbolName: "lock.doc.fill", accessibilityDescription: nil)
        addVLTItem.isEnabled = true
        menu.addItem(addVLTItem)

        menu.addItem(.separator())

        let reloadItem = NSMenuItem(title: "刷新 .vlt 凭据列表", action: #selector(handleReloadVLTMenuItem), keyEquivalent: "")
        reloadItem.target = self
        reloadItem.image = NSImage(systemSymbolName: "arrow.clockwise", accessibilityDescription: nil)
        reloadItem.isEnabled = true
        menu.addItem(reloadItem)

        return menu
    }

    func menuWillOpen(_ menu: NSMenu) {
        dismissActivePopover()
    }

    func popoverWillClose(_ notification: Notification) {
        guard let closing = notification.object as? NSPopover, closing === activePopover else {
            return
        }
        lastClosedPopoverAnchor = activePopoverAnchor
        lastPopoverCloseMonotonicNs = clock_gettime_nsec_np(CLOCK_MONOTONIC)
    }

    func popoverDidClose(_ notification: Notification) {
        guard let closed = notification.object as? NSPopover, closed === activePopover else {
            return
        }
        activePopover = nil
        activePopoverAnchor = nil
    }

    private func togglePopover<Content: View>(anchor: NSView?, rootView: Content) {
        guard let anchor else { return }
        if let existing = activePopover, existing.isShown {
            let wasSameAnchor = (activePopoverAnchor === anchor)
            existing.performClose(nil)
            activePopover = nil
            activePopoverAnchor = nil
            if wasSameAnchor {
                return
            }
        } else {
            // Suppress mouseUp re-open when `.transient` NSPopover already closed on mouseDown of this exact button
            let nowNs = clock_gettime_nsec_np(CLOCK_MONOTONIC)
            if lastClosedPopoverAnchor === anchor,
               nowNs >= lastPopoverCloseMonotonicNs,
               (nowNs - lastPopoverCloseMonotonicNs) < 250_000_000 {
                lastClosedPopoverAnchor = nil
                return
            }
        }

        let hosting = NSHostingController(rootView: rootView)
        hosting.sizingOptions = [.preferredContentSize]
        _ = hosting.view
        hosting.view.layoutSubtreeIfNeeded()
        let fitting = hosting.view.fittingSize

        let pop = NSPopover()
        pop.behavior = .transient
        pop.animates = true
        pop.delegate = self
        if fitting.width > 0 && fitting.height > 0 {
            hosting.preferredContentSize = fitting
            pop.contentSize = fitting
        }
        pop.contentViewController = hosting
        activePopover = pop
        activePopoverAnchor = anchor
        // NSButton uses flipped coordinates (`isFlipped == true`), so `.maxY` is its bottom edge (opens downward)
        pop.show(relativeTo: anchor.bounds, of: anchor, preferredEdge: .maxY)
    }

    private func dismissActivePopover() {
        if let pop = activePopover, pop.isShown {
            pop.performClose(nil)
        }
        activePopover = nil
        activePopoverAnchor = nil
    }

    private func triggerGlobalBypass(seconds: TimeInterval) {
        vm.bypassError = nil
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.leaseManager.activateGlobalBypass(duration: seconds) { [weak self] result in
                if case .failure(let err) = result {
                    DispatchQueue.main.async {
                        self?.vm.bypassError = err.localizedDescription
                    }
                }
            }
        }
    }

    @objc private func handleBypassMenuItem(_ sender: NSMenuItem) {
        let seconds = TimeInterval(sender.tag)
        guard seconds > 0 else { return }
        triggerGlobalBypass(seconds: seconds)
    }

    @objc private func handleAgentStatusButton(_ sender: NSButton) {
        togglePopover(
            anchor: sender,
            rootView: AgentStatusPopoverView(
                sshSocketPath: sshSocketPath,
                cliSocketPath: cliSocketPath,
                activeTunnelCount: tunnelManager.activeTunnels.count,
                activeWarmSandboxCount: warmSandboxManager.activeSandboxes.count,
                activeLeaseCount: leaseManager.activeLeases.count
            )
        )
    }

    @objc private func handleLockAllButton(_ sender: NSButton) {
        dismissActivePopover()
        leaseManager.lockAll(reason: "toolbar lock all")
    }

    @objc private func handleSettingsButton(_ sender: NSButton) {
        togglePopover(
            anchor: sender,
            rootView: VaultSettingsPopoverView(leaseManager: leaseManager)
        )
    }

    @objc private func handleAddButton(_ sender: NSButton) {
        dismissActivePopover()
        let menu = makeAddMenu()
        menu.popUp(
            positioning: nil,
            at: NSPoint(x: 0, y: sender.bounds.maxY + 6),
            in: sender
        )
    }

    @objc private func handleCreateKeyMenuItem() {
        vm.showingCreateKey = true
    }

    @objc private func handleCreateVLTMenuItem() {
        vm.showingEncryptSecret = true
    }

    @objc private func handleReloadVLTMenuItem() {
        vm.reloadCLISecrets(secretsDir: secretsDir)
    }
}

