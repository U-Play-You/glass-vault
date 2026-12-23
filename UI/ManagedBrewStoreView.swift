import AppKit
import SwiftUI

// MARK: - Reusable Embedded PTY Log Console & In-App Sudo Password Sheet

struct EmbeddedBrewLogCard: View {
    let title: String
    let logText: String
    let isRunning: Bool
    let exitCode: Int32?
    let height: CGFloat
    var onCancel: (() -> Void)? = nil
    var onClose: (() -> Void)? = nil

    @StateObject private var copyState = CopyLogFeedbackModel()

    private static let vividGreen = Color(red: 0.18, green: 0.86, blue: 0.35)

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                if isRunning {
                    ProgressView()
                        .controlSize(.small)
                } else if exitCode == 0 {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(Self.vividGreen)
                } else {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Text(isRunning ? "正在执行 · \(title)" : title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                if !isRunning, let code = exitCode {
                    Text(code == 0 ? "完成" : "exit \(code)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(code == 0 ? Self.vividGreen : .orange)
                }
                Spacer()
                if isRunning, let onCancel {
                    Button("停止") {
                        onCancel()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .tint(.red)
                }
                Button(copyState.copied ? "已复制" : "复制日志") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(logText, forType: .string)
                    copyState.copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                        copyState.copied = false
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(logText.isEmpty)
                if !isRunning, let onClose {
                    Button("收起") {
                        onClose()
                    }
                    .buttonStyle(.borderless)
                    .controlSize(.mini)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(Color.black.opacity(0.28))

            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(logText.isEmpty ? "等待输出…" : logText)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(Color.white.opacity(logText.isEmpty ? 0.5 : 0.9))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                            .padding(10)
                        Color.clear
                            .frame(height: 1)
                            .id("gv-brew-log-bottom")
                    }
                }
                .frame(height: height)
                .onChange(of: logText) { _, _ in
                    proxy.scrollTo("gv-brew-log-bottom", anchor: .bottom)
                }
                .onAppear {
                    DispatchQueue.main.async {
                        proxy.scrollTo("gv-brew-log-bottom", anchor: .bottom)
                    }
                }
            }
        }
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color(red: 0.09, green: 0.10, blue: 0.12))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.white.opacity(0.10), lineWidth: 0.7)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

@MainActor
private final class CopyLogFeedbackModel: ObservableObject {
    @Published var copied: Bool = false
}

@MainActor
private final class SudoPasswordSheetModel: ObservableObject {
    @Published var password: String = ""
    let guardObj = SecureKeyboardGuard(activateImmediately: false)
}

struct SudoPasswordPromptSheet: View {
    let promptText: String
    var onSubmit: (String) -> Void
    var onCancel: () -> Void

    @StateObject private var vm = SudoPasswordSheetModel()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "lock.shield.fill")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("需要管理员授权")
                        .font(.headline)
                    Text("密码仅写入当前内嵌提权会话的伪终端 stdin，不落盘、不记录日志。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if !promptText.isEmpty {
                Text(promptText)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            SecureField("macOS 管理员密码", text: $vm.password)
                .textFieldStyle(.roundedBorder)
                .onSubmit {
                    guard !vm.password.isEmpty else { return }
                    let pw = vm.password
                    vm.password = ""
                    onSubmit(pw)
                }

            HStack {
                Button("取消", role: .cancel) {
                    vm.password = ""
                    onCancel()
                }
                .keyboardShortcut(.cancelAction)
                Spacer()
                Button("授权") {
                    let pw = vm.password
                    vm.password = ""
                    onSubmit(pw)
                }
                .keyboardShortcut(.return)
                .buttonStyle(.borderedProminent)
                .disabled(vm.password.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 400)
        .onAppear {
            vm.guardObj.enable()
        }
        .onDisappear {
            vm.password = ""
            vm.guardObj.disable()
        }
    }
}

// MARK: - Managed Isolated Brew Store View Model & Views

@MainActor
final class ManagedBrewStoreViewModel: ObservableObject {
    @Published var status: ManagedBrewStore.ManagedBrewStoreStatus = .notInstalled(prefix: ManagedBrewStore.defaultPrefix)
    @Published var isLoading: Bool = false
    @Published var isRunningOperation: Bool = false
    @Published var runningLabel: String = ""
    @Published var operationError: String? = nil
    @Published var operationInfo: String? = nil
    @Published var showingInstallSheet: Bool = false
    @Published var isSyncingIdentities: Bool = false
    @Published var showDependencies: Bool = false
    @Published var pendingUninstallPkg: ManagedBrewStore.ManagedBrewPackage? = nil

    @Published var logText: String = ""
    @Published var showLogPanel: Bool = false
    @Published var lastOperationTitle: String = ""
    @Published var lastExitCode: Int32? = nil
    @Published var passwordPromptText: String? = nil

    private var activeHandle: ManagedBrewStoreRunner.RunningOperationHandle? = nil
    private var passwordReply: (@Sendable (String?) -> Void)? = nil

    func cancelActiveOperation() {
        activeHandle?.cancel()
    }

    func submitPassword(_ password: String) {
        let reply = passwordReply
        passwordReply = nil
        passwordPromptText = nil
        reply?(password)
    }

    func cancelPasswordPrompt() {
        let reply = passwordReply
        passwordReply = nil
        passwordPromptText = nil
        reply?(nil)
    }

    func refresh() {
        guard !isRunningOperation else { return }
        isLoading = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let inspected = ManagedBrewStore.inspectStatus()
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.status = inspected
                self.isLoading = false
            }
        }
    }

    func syncManagedIdentities(
        cliServer: CLIVaultServer,
        secretsDir: String,
        onVLTListChanged: @escaping () -> Void
    ) {
        guard !isSyncingIdentities else { return }
        isSyncingIdentities = true
        operationError = nil
        nonisolated(unsafe) let server = cliServer
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let resp = server.syncManagedBrewIdentitiesFromUI(
                fileNames: nil,
                dryRun: false,
                managedPrefix: ManagedBrewStore.defaultPrefix
            )
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isSyncingIdentities = false
                if let failed = resp.items.first(where: { $0.status == .failed }) {
                    self.operationError = "同步程序签名失败（\(failed.fileName)）：\(failed.message ?? "已取消或失败")"
                } else if resp.reboundCount > 0 {
                    self.operationInfo = "已同步 \(resp.reboundCount) 个受管凭据的新程序签名"
                } else {
                    self.operationInfo = "所有托管 CLI 凭据的程序签名均为最新"
                }
                onVLTListChanged()
                self.refresh()
            }
        }
    }

    func runOperation(
        _ op: ManagedBrewStoreRunner.Operation,
        cliServer: CLIVaultServer,
        secretsDir: String,
        onVLTListChanged: @escaping () -> Void
    ) {
        guard !isRunningOperation else { return }
        isRunningOperation = true
        runningLabel = op.displayTitle
        lastOperationTitle = op.displayTitle
        lastExitCode = nil
        logText = ""
        showLogPanel = true
        operationError = nil
        operationInfo = nil

        nonisolated(unsafe) let server = cliServer
        let onHandleReady: @Sendable (ManagedBrewStoreRunner.RunningOperationHandle) -> Void = { [weak self] handle in
            guard let strongSelf = self else { return }
            Task { @MainActor in
                strongSelf.activeHandle = handle
            }
        }
        let onLogUpdated: @Sendable (String) -> Void = { [weak self] updated in
            guard let strongSelf = self else { return }
            Task { @MainActor in
                strongSelf.logText = updated
            }
        }
        let onPasswordPrompt: @Sendable (String, @escaping @Sendable (String?) -> Void) -> Void = { [weak self] prompt, reply in
            guard let strongSelf = self else {
                reply(nil)
                return
            }
            Task { @MainActor in
                strongSelf.passwordReply = reply
                strongSelf.passwordPromptText = prompt
            }
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                let res = try ManagedBrewStoreRunner.runEmbedded(
                    op,
                    onHandleReady: onHandleReady,
                    onLogUpdated: onLogUpdated,
                    onPasswordPrompt: onPasswordPrompt
                )
                let inspected = ManagedBrewStore.inspectStatus()
                var autoSyncResp: VLTRebindResponse? = nil
                if res.exitCode == 0 && !res.timedOut && !res.cancelled {
                    if case .upgrade = op {
                        let dry = server.syncManagedBrewIdentitiesFromUI(
                            fileNames: nil,
                            dryRun: true,
                            managedPrefix: ManagedBrewStore.defaultPrefix
                        )
                        if dry.changedCount > 0 {
                            autoSyncResp = server.syncManagedBrewIdentitiesFromUI(
                                fileNames: nil,
                                dryRun: false,
                                managedPrefix: ManagedBrewStore.defaultPrefix
                            )
                        }
                    }
                }
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.activeHandle = nil
                    self.passwordReply = nil
                    self.passwordPromptText = nil
                    self.isRunningOperation = false
                    self.runningLabel = ""
                    self.lastExitCode = res.exitCode
                    self.status = inspected
                    if res.cancelled {
                        self.operationError = "\(op.displayTitle) 已停止"
                    } else if res.timedOut {
                        self.operationError = "\(op.displayTitle) 执行超时，请查看上方日志"
                    } else if res.exitCode != 0 {
                        self.operationError = "\(op.displayTitle) 未完成（exit \(res.exitCode)），请查看日志详情"
                    } else if let syncResp = autoSyncResp {
                        if let failed = syncResp.items.first(where: { $0.status == .failed }) {
                            self.operationError = "更新完成，但部分凭据签名未同步（\(failed.fileName)）：\(failed.message ?? "已取消")"
                        } else if syncResp.reboundCount > 0 {
                            self.operationInfo = "\(op.displayTitle) 完成，并已自动同步 \(syncResp.reboundCount) 个凭据的新程序签名"
                        } else {
                            self.operationInfo = "\(op.displayTitle) 完成"
                        }
                    } else {
                        self.operationInfo = "\(op.displayTitle) 完成"
                    }
                    onVLTListChanged()
                }
            } catch {
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.activeHandle = nil
                    self.passwordReply = nil
                    self.passwordPromptText = nil
                    self.isRunningOperation = false
                    self.runningLabel = ""
                    self.lastExitCode = 1
                    self.operationError = error.localizedDescription
                }
            }
        }
    }
}

struct ManagedBrewDriftItem: Identifiable, Equatable {
    var id: String { fileName }
    let fileName: String
    let displayName: String
    let cli: String
    let summary: String
}

struct ManagedBrewStoreView: View {
    let cliServer: CLIVaultServer
    let secretsDir: String
    let boundCLICounts: [String: Int]
    let driftedManagedItems: [ManagedBrewDriftItem]
    @ObservedObject var vm: ManagedBrewStoreViewModel
    var onVLTListChanged: () -> Void

    private static let vividGreen = Color(red: 0.18, green: 0.86, blue: 0.35)
    private static let amber = Color(red: 1.0, green: 0.62, blue: 0.04)

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                headerCard

                if vm.showLogPanel {
                    EmbeddedBrewLogCard(
                        title: vm.lastOperationTitle.isEmpty ? "托管仓库日志" : vm.lastOperationTitle,
                        logText: vm.logText,
                        isRunning: vm.isRunningOperation,
                        exitCode: vm.lastExitCode,
                        height: 230,
                        onCancel: { vm.cancelActiveOperation() },
                        onClose: { vm.showLogPanel = false }
                    )
                }

                if let err = vm.operationError {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                        Spacer()
                        Button("关闭") { vm.operationError = nil }
                            .buttonStyle(.borderless)
                            .controlSize(.small)
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 11).fill(Color.red.opacity(0.10)))
                }

                if let info = vm.operationInfo {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(Self.vividGreen)
                        Text(info)
                            .font(.caption)
                            .foregroundStyle(Self.vividGreen)
                        Spacer()
                        Button("关闭") { vm.operationInfo = nil }
                            .buttonStyle(.borderless)
                            .controlSize(.small)
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 11).fill(Self.vividGreen.opacity(0.10)))
                }

                if !driftedManagedItems.isEmpty {
                    driftSyncBanner
                }

                if case .ready(let info) = vm.status {
                    installedPackagesCard(info)
                }
            }
            .padding(20)
        }
        .onAppear {
            vm.refresh()
        }
        .sheet(isPresented: $vm.showingInstallSheet) {
            InstallManagedCLISheet(
                existingPackages: {
                    if case .ready(let info) = vm.status {
                        return info.installedPackages
                    }
                    return []
                }(),
                onInstallSelected: { pkg, isCask in
                    vm.showingInstallSheet = false
                    vm.runOperation(
                        .install(package: pkg, isCask: isCask),
                        cliServer: cliServer,
                        secretsDir: secretsDir,
                        onVLTListChanged: onVLTListChanged
                    )
                }
            )
        }
        .alert(
            "卸载托管 CLI 包？",
            isPresented: Binding(
                get: { vm.pendingUninstallPkg != nil },
                set: { if !$0 { vm.pendingUninstallPkg = nil } }
            ),
            presenting: vm.pendingUninstallPkg
        ) { pkg in
            Button("取消", role: .cancel) { vm.pendingUninstallPkg = nil }
            Button("卸载 \(pkg.name)", role: .destructive) {
                let target = pkg
                vm.pendingUninstallPkg = nil
                vm.runOperation(
                    .uninstall(package: target.name, isCask: target.isCask),
                    cliServer: cliServer,
                    secretsDir: secretsDir,
                    onVLTListChanged: onVLTListChanged
                )
            }
        } message: { pkg in
            Text("将以独立非管理员账户从隔离仓库中卸载 \(pkg.name)（\(pkg.version)）。")
        }
    }

    private var headerCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: headerIcon)
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundStyle(headerColor)
                    .frame(width: 40, height: 40)
                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(headerColor.opacity(0.14)))

                VStack(alignment: .leading, spacing: 4) {
                    Text("托管隔离 CLI 仓库")
                        .font(.title3.weight(.semibold))
                    Text(headerSubtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                HStack(spacing: 8) {
                    if !vm.showLogPanel && !vm.logText.isEmpty {
                        Button {
                            vm.showLogPanel = true
                        } label: {
                            Image(systemName: "terminal")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help("显示上次执行日志")
                    }

                    Button {
                        vm.refresh()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(vm.isLoading || vm.isRunningOperation)
                    .help("刷新托管仓库状态")

                    switch vm.status {
                    case .notInstalled:
                        Button("初始化隔离 Brew 仓库") {
                            vm.runOperation(
                                .bootstrap,
                                cliServer: cliServer,
                                secretsDir: secretsDir,
                                onVLTListChanged: onVLTListChanged
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(vm.isRunningOperation)

                    case .insecureConfiguration:
                        Button("修复只读权限") {
                            vm.runOperation(
                                .repairPermissions,
                                cliServer: cliServer,
                                secretsDir: secretsDir,
                                onVLTListChanged: onVLTListChanged
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.small)
                        .disabled(vm.isRunningOperation)

                    case .ready:
                        Button("清理缓存") {
                            vm.runOperation(
                                .cleanupCache,
                                cliServer: cliServer,
                                secretsDir: secretsDir,
                                onVLTListChanged: onVLTListChanged
                            )
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(vm.isRunningOperation)
                        .help("清理隔离仓库下载缓存、构建缓存与不再使用的孤儿依赖")

                        Button("更新全部") {
                            vm.runOperation(
                                .upgrade(package: nil),
                                cliServer: cliServer,
                                secretsDir: secretsDir,
                                onVLTListChanged: onVLTListChanged
                            )
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(vm.isRunningOperation)

                        Button("安装新 CLI…") {
                            vm.showingInstallSheet = true
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(vm.isRunningOperation)
                    }
                }
            }

            if case .ready(let info) = vm.status {
                HStack(spacing: 12) {
                    Label("只读隔离 · \(info.ownerName):staff", systemImage: "checkmark.shield.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Self.vividGreen)
                    Text("路径 \(info.prefix)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(info.installedBinaries.count) 个可执行 CLI · \(info.topLevelPackages.count) 个主包")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .padding(.top, 2)
            } else if case .insecureConfiguration(_, let reason) = vm.status {
                Text("安全校验未通过：\(reason)")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.red)
                    .padding(.top, 2)
            } else if case .notInstalled(let prefix) = vm.status {
                Text("将在 \(prefix) 创建独立 Homebrew 实例（归隐藏非管理员账户 \(ManagedBrewStore.defaultOwnerUser) 只读拥有）。日常账户与 AI Agent 仅可执行、无法篡改二进制或 Python site-packages 依赖；运行 CLI 时仍沿用你的当前工作目录与用户身份。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
    }

    private var headerIcon: String {
        switch vm.status {
        case .ready: return "archivebox.fill"
        case .insecureConfiguration: return "exclamationmark.shield.fill"
        case .notInstalled: return "shippingbox.and.arrow.backward.fill"
        }
    }

    private var headerColor: Color {
        switch vm.status {
        case .ready: return Self.vividGreen
        case .insecureConfiguration: return .red
        case .notInstalled: return .accentColor
        }
    }

    private var headerSubtitle: String {
        switch vm.status {
        case .ready: return "所有受管沙盒 CLI 均严格从此内核只读隔离仓库选择，杜绝外部 /opt/homebrew 同用户篡改"
        case .insecureConfiguration: return "仓库权限或属主不满足只读隔离要求，已暂停新增绑定"
        case .notInstalled: return "将在应用内直接初始化官方 Homebrew 并实时输出日志（支持 Touch ID / 管理员密码授权）"
        }
    }

    private var driftSyncBanner: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                .foregroundStyle(Self.amber)
            VStack(alignment: .leading, spacing: 2) {
                Text("有 \(driftedManagedItems.count) 个托管凭据的程序签名待同步")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Self.amber)
                let names = driftedManagedItems.map(\.cli).joined(separator: "、")
                Text("变更项：\(names) · 同步后保留原凭据、黑白名单与出口代理策略")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer()
            Button(vm.isSyncingIdentities ? "正在同步…" : "同步 \(driftedManagedItems.count) 个凭据程序签名") {
                vm.syncManagedIdentities(
                    cliServer: cliServer,
                    secretsDir: secretsDir,
                    onVLTListChanged: onVLTListChanged
                )
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .controlSize(.small)
            .disabled(vm.isSyncingIdentities || vm.isRunningOperation)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 11).fill(Color.orange.opacity(0.12)))
    }

    private func installedPackagesCard(_ info: ManagedBrewStore.ManagedBrewStoreInfo) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("已安装 CLI 工具")
                    .font(.headline)
                Text(String(info.topLevelPackages.count))
                    .font(.caption2.monospacedDigit().bold())
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(Color.secondary.opacity(0.14)))
                Spacer()
            }

            if info.topLevelPackages.isEmpty {
                Text("仓库已就绪，尚未安装任何 CLI 工具。点击右上角「安装新 CLI…」添加 gh、aliyun-cli、azure-cli、cloudflare-cli4 或 awscli。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 12)
            } else {
                VStack(spacing: 8) {
                    ForEach(info.topLevelPackages) { pkg in
                        packageRow(pkg, prefix: info.prefix)
                    }
                }
            }

            if !info.dependencyPackages.isEmpty {
                DisclosureGroup("依赖组件（\(info.dependencyPackages.count)）", isExpanded: $vm.showDependencies) {
                    VStack(spacing: 6) {
                        ForEach(info.dependencyPackages) { dep in
                            HStack(spacing: 8) {
                                Text(dep.name)
                                    .font(.caption.monospaced())
                                Text(dep.version)
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                Spacer()
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                        }
                    }
                    .padding(.top, 4)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.top, 4)
            }
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
    }

    private func packageRow(_ pkg: ManagedBrewStore.ManagedBrewPackage, prefix: String) -> some View {
        let boundCount = pkg.binaries.reduce(0) { $0 + (boundCLICounts["\(prefix)/bin/\($1)"] ?? 0) }
        return HStack(spacing: 10) {
            Image(systemName: pkg.isCask ? "square.stack.3d.up.fill" : "terminal.fill")
                .font(.subheadline)
                .foregroundStyle(pkg.isCask ? Color.purple : Color.accentColor)
                .frame(width: 20)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(pkg.name)
                        .font(.subheadline.weight(.semibold))
                    Text(pkg.version)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Text(pkg.isCask ? "Cask" : "Formula")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(pkg.isCask ? Color.purple : Color.accentColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Capsule().fill((pkg.isCask ? Color.purple : Color.accentColor).opacity(0.14)))
                    if boundCount > 0 {
                        Text("已绑定 \(boundCount) 个凭据")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(Self.vividGreen)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(Self.vividGreen.opacity(0.14)))
                    }
                }
                if !pkg.binaries.isEmpty {
                    Text(pkg.binaries.map { "\(prefix)/bin/\($0)" }.joined(separator: " · "))
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer(minLength: 8)

            Button("更新") {
                vm.runOperation(
                    .upgrade(package: pkg.name),
                    cliServer: cliServer,
                    secretsDir: secretsDir,
                    onVLTListChanged: onVLTListChanged
                )
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(vm.isRunningOperation)

            Button("卸载") {
                vm.pendingUninstallPkg = pkg
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .tint(.red)
            .disabled(vm.isRunningOperation || boundCount > 0)
            .help(boundCount > 0 ? "仍有 \(boundCount) 个 .vlt 凭据绑定此工具，请先删除或切换对应凭据" : "卸载 \(pkg.name)")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color(nsColor: .underPageBackgroundColor))
        )
    }
}

@MainActor
private final class InstallManagedCLIViewModel: ObservableObject {
    @Published var customPackageName: String = ""
    @Published var customIsCask: Bool = false
}

struct InstallManagedCLISheet: View {
    let existingPackages: [ManagedBrewStore.ManagedBrewPackage]
    var onInstallSelected: (_ packageName: String, _ isCask: Bool) -> Void

    @Environment(\.dismiss) private var dismiss
    @StateObject private var vm = InstallManagedCLIViewModel()

    private var installedKeys: Set<String> {
        Set(existingPackages.map { "\($0.isCask ? "cask" : "formula"):\($0.name.lowercased())" })
    }

    private var isCustomValid: Bool {
        ManagedBrewStore.isValidPackageToken(vm.customPackageName.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text("安装 CLI 到托管隔离仓库")
                    .font(.headline)
                Text("所有包通过 brew as-brew-user 安装至 \(ManagedBrewStore.defaultPrefix)，只读属主 \(ManagedBrewStore.defaultOwnerUser)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 20)
            .padding(.top, 16)
            .padding(.bottom, 12)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("常用云 CLI 快速安装")
                        .font(.subheadline.weight(.semibold))

                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                        ForEach(ManagedBrewStore.curatedCatalog) { item in
                            let key = "\(item.isCask ? "cask" : "formula"):\(item.packageName.lowercased())"
                            let alreadyInstalled = installedKeys.contains(key)
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 5) {
                                        Text(item.displayName)
                                            .font(.caption.weight(.semibold))
                                        Text(item.cliName)
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(item.packageName)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if alreadyInstalled {
                                    Text("已安装")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(Color(red: 0.18, green: 0.86, blue: 0.35))
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(Capsule().fill(Color(red: 0.18, green: 0.86, blue: 0.35).opacity(0.14)))
                                } else {
                                    Button("安装") {
                                        onInstallSelected(item.packageName, item.isCask)
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.mini)
                                }
                            }
                            .padding(10)
                            .background(
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(Color(nsColor: .underPageBackgroundColor))
                            )
                        }
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 8) {
                        Text("安装自定义 Homebrew 包")
                            .font(.subheadline.weight(.semibold))
                        HStack(spacing: 8) {
                            TextField("输入 Formula 或 Cask 名称（如 jq、stripe/stripe-cli/stripe）", text: $vm.customPackageName)
                                .font(.system(.body, design: .monospaced))
                                .textFieldStyle(.roundedBorder)
                            Picker("类型", selection: $vm.customIsCask) {
                                Text("Formula").tag(false)
                                Text("Cask").tag(true)
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(width: 140)
                        }
                        if !vm.customPackageName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isCustomValid {
                            Text("包名格式无效：仅允许 ASCII 字母、数字、@ . _ + - /，禁止空格或 shell 元字符")
                                .font(.caption2)
                                .foregroundStyle(.red)
                        }
                        HStack {
                            Spacer()
                            Button("安装到托管仓库") {
                                let clean = vm.customPackageName.trimmingCharacters(in: .whitespacesAndNewlines)
                                onInstallSelected(clean, vm.customIsCask)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(!isCustomValid)
                        }
                    }
                }
                .padding(20)
            }

            Divider()

            HStack {
                Spacer()
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(14)
        }
        .frame(width: 560, height: 470)
    }
}
