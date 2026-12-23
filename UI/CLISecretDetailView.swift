import AppKit
import Combine
import LocalAuthentication
import SwiftUI

// MARK: - Self-Contained `.vlt` Account Detail View

@MainActor
private final class CLISecretDetailViewModel: ObservableObject {
    @Published var showingDeleteConfirm = false
    @Published var actionError: String?
    @Published var copiedCommand = false
}

struct CLISecretDetailView: View {
    let summary: VLTFileSummary
    let baseLeaseKey: String
    let executableDrift: VLTExecutableDriftStatus
    let executableTrustPosture: VLTExecutableTrustPosture?
    let secretsDir: String
    let identityPath: String
    @ObservedObject var leaseManager: AuthLeaseManager
    @ObservedObject var warmSandboxManager: WarmCLISandboxManager
    @ObservedObject var auditLog: AuditLogStore
    var onOpenManagedBrewStore: () -> Void
    var onACLChanged: () -> Void
    var onEditRequested: () -> Void
    var onDeleted: () -> Void

    @StateObject private var vm = CLISecretDetailViewModel()

    private var fileName: String { URL(fileURLWithPath: summary.path).lastPathComponent }
    private var matchingLeases: [LeaseSnapshot] {
        leaseManager.activeLeases(for: baseLeaseKey)
    }
    private var matchingSandboxes: [WarmSandboxSnapshot] {
        warmSandboxManager.activeSandboxes.filter { $0.baseKey == baseLeaseKey }
    }

    private func runCommandExample(for pol: VLTPolicy) -> String {
        if let prof = pol.profile, !prof.isEmpty {
            return "glassvault run --account \(prof) \(pol.cli)"
        }
        return pol.cli
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Header Row + Visual Edit Button
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 10) {
                            let primaryTitle = summary.vltPolicy?.subtitleLabel ?? (fileName as NSString).deletingPathExtension
                            Text(primaryTitle)
                                .font(.title2.bold())
                            let badgeColor: Color = summary.isTampered
                                ? .red
                                : (summary.isSealVerified ? Color(red: 0.18, green: 0.86, blue: 0.35) : .orange)
                            Text(summary.detailBadge)
                                .font(.caption.monospaced().weight(.bold))
                                .padding(.horizontal, 9)
                                .padding(.vertical, 3)
                                .background(Capsule().fill(badgeColor.opacity(0.16)))
                                .foregroundStyle(badgeColor)
                            if summary.isSealVerified, let pol = summary.vltPolicy {
                                Text(summary.credentialKindBadge)
                                    .font(.caption)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Capsule().fill(Color.secondary.opacity(0.14)))
                                Text(pol.effectiveProtection.shortLabel)
                                    .font(.caption)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Capsule().fill(Color.secondary.opacity(0.14)))
                                if let engineBadge = pol.proxyEnginePresentation.headerBadge {
                                    let engineGreen = Color(red: 0.18, green: 0.86, blue: 0.35)
                                    Text(engineBadge)
                                        .font(.caption.weight(.medium))
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(Capsule().fill(engineGreen.opacity(0.16)))
                                        .foregroundStyle(engineGreen)
                                }
                            }
                        }
                        Text("\(fileName) · \(summary.fileSize) bytes")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Button {
                        onEditRequested()
                    } label: {
                        Label("编辑策略与密钥…", systemImage: "slider.horizontal.3")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(summary.isTampered)

                    Button(role: .destructive) {
                        vm.actionError = nil
                        vm.showingDeleteConfirm = true
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                    .buttonStyle(.bordered)
                }

                if let actionError = vm.actionError {
                    Text(actionError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                if summary.isTampered {
                    HStack(spacing: 8) {
                        Image(systemName: "xmark.octagon.fill")
                            .foregroundStyle(.red)
                        Text("安全熔断：硬件封条校验失败。在删除或恢复合法文件前，此 .vlt 禁止编辑、禁止弹 Touch ID、禁止代发任何请求。")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.red)
                        Spacer()
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 11).fill(Color.red.opacity(0.12)))
                }

                if executableDrift.needsRebind,
                   let pol = summary.vltPolicy,
                   pol.executablePath.hasPrefix(ManagedBrewStore.defaultPrefix + "/") {
                    HStack(spacing: 10) {
                        Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                            .foregroundStyle(.orange)
                        Text("托管 CLI 程序签名已变更，请前往「托管 CLI 仓库」同步签名后恢复执行")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("前往托管 CLI 仓库") {
                            onOpenManagedBrewStore()
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 11).fill(Color.orange.opacity(0.12)))
                } else if case .invalidExecutable(let reason) = executableDrift {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text("绑定程序不可用或不符合安全要求：\(reason)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.red)
                        Spacer()
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 11).fill(Color.red.opacity(0.10)))
                }

                ForEach(matchingSandboxes) { sb in
                    TimelineView(.periodic(from: .now, by: 1)) { tl in
                        if sb.expiresAt > tl.date {
                            let green = Color(red: 0.18, green: 0.86, blue: 0.35)
                            HStack(spacing: 8) {
                                let enginePart = sb.proxyProtocol.flatMap { $0.isProxyInjected ? " · \($0.shortAuditLabel)" : nil } ?? ""
                                Label("热沙盒保活中\(enginePart) · 已调用 \(sb.callCount) 次 · 剩余 \(AuthLeaseManager.formatRemaining(until: sb.expiresAt, now: tl.date))", systemImage: "shippingbox.fill")
                                    .font(.subheadline.weight(.medium).monospacedDigit())
                                    .foregroundStyle(green)
                                Spacer()
                                Button("关闭沙盒") { warmSandboxManager.closeSandbox(id: sb.id) }
                                    .tint(.red)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .padding(10)
                            .background(RoundedRectangle(cornerRadius: 10).fill(green.opacity(0.10)))
                        }
                    }
                }

                ForEach(matchingLeases.sorted { $0.callerCategoryTitle > $1.callerCategoryTitle }) { lease in
                    DetailLeaseRow(lease: lease, leaseManager: leaseManager)
                }

                // Card 1: Streamlined Policy Summary
                if let pol = summary.vltPolicy {
                    VStack(alignment: .leading, spacing: 12) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("允许发往的域名")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            FlowHostChipsView(hosts: pol.allowedHosts)
                        }

                        Divider()

                        Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 8) {
                            GridRow {
                                Text("验证级别").foregroundStyle(.secondary)
                                Text(pol.effectiveProtection.displayName).fontWeight(.medium)
                            }
                            GridRow {
                                Text("出口协议引擎").foregroundStyle(.secondary)
                                let engine = pol.proxyEnginePresentation
                                let engineIcon = engine.isZeroPlaintext ? "checkmark.shield.fill" : (engine.isPendingDetection ? "sparkles" : "externaldrive.fill")
                                let engineColor: Color = engine.isZeroPlaintext ? Color(red: 0.18, green: 0.86, blue: 0.35) : (engine.isPendingDetection ? .secondary : .orange)
                                HStack(spacing: 6) {
                                    Image(systemName: engineIcon)
                                        .foregroundStyle(engineColor)
                                    Text(engine.title)
                                        .fontWeight(engine.isZeroPlaintext ? .medium : .regular)
                                        .foregroundStyle(engine.isZeroPlaintext ? .primary : .secondary)
                                }
                            }
                            GridRow {
                                Text("绑定 CLI 程序").foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(pol.executablePath + ((pol.profile?.isEmpty == false) ? " · 账号分类 \(pol.profile!)" : ""))
                                        .font(.system(.caption, design: .monospaced))
                                    if let posture = executableTrustPosture {
                                        switch posture {
                                        case .managedBrewReadOnly(_, _, let ownerName):
                                            Label("托管隔离仓库（只读 · \(ownerName)）", systemImage: "checkmark.shield.fill")
                                                .font(.caption2.weight(.semibold))
                                                .foregroundStyle(Color(red: 0.18, green: 0.86, blue: 0.35))
                                        case .rootReadOnly:
                                            Label("系统只读（root）", systemImage: "checkmark.shield.fill")
                                                .font(.caption2.weight(.semibold))
                                                .foregroundStyle(Color(red: 0.18, green: 0.86, blue: 0.35))
                                        case .currentUserWritable:
                                            Label("非托管路径（当前用户可写）", systemImage: "exclamationmark.triangle.fill")
                                                .font(.caption2.weight(.medium))
                                                .foregroundStyle(.orange)
                                        }
                                    }
                                }
                            }
                            GridRow {
                                Text("程序身份校验").foregroundStyle(.secondary)
                                HStack(spacing: 6) {
                                    Text(pol.executableIdentity?.displaySummary ?? "未绑定")
                                        .font(.caption)
                                    if executableDrift.needsRebind {
                                        Text("（程序已更新）")
                                            .font(.caption.weight(.medium))
                                            .foregroundStyle(.orange)
                                    }
                                }
                            }
                            GridRow {
                                Text("自动软链入口").foregroundStyle(.secondary)
                                Text("~/.local/bin/\(pol.cli) → Glass Vault")
                                    .font(.system(.caption, design: .monospaced))
                            }
                            GridRow {
                                Text("直接调用命令").foregroundStyle(.secondary)
                                HStack(spacing: 8) {
                                    let cmd = runCommandExample(for: pol)
                                    Text(cmd)
                                        .font(.system(.caption, design: .monospaced))
                                        .textSelection(.enabled)
                                    Button {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(cmd, forType: .string)
                                        vm.copiedCommand = true
                                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                                            vm.copiedCommand = false
                                        }
                                    } label: {
                                        Text(vm.copiedCommand ? "已复制" : "复制")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                        }
                        .font(.caption)
                    }
                    .padding(14)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Color(nsColor: .controlBackgroundColor))
                            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.08)))
                    )
                }

                // Passive Per-Credential Harness Whitelist & Blacklist (Stored Directly Inside `.vlt`)
                HarnessAccessListsSection(
                    entries: summary.harnessACL,
                    auditLog: auditLog,
                    credentialMatchNames: [fileName],
                    onBlacklist: { cid in
                        mutateVLTACL(canonicalID: cid, action: .blacklist)
                    },
                    onAllow: { cid in
                        mutateVLTACL(canonicalID: cid, action: .allow)
                    },
                    onRemove: { cid in
                        mutateVLTACL(canonicalID: cid, action: .remove)
                    }
                )
            }
            .padding(20)
        }
        .confirmationDialog("确定删除凭据「\(fileName)」？", isPresented: $vm.showingDeleteConfirm, titleVisibility: .visible) {
            Button("删除凭据并吊销租约", role: .destructive) {
                deleteSecret()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将删除密文文件并立即吊销该凭据的全部活跃解锁租约。")
        }
    }

    private func mutateVLTACL(canonicalID: String, action: HarnessACLAction) {
        let currentSummary = summary
        let dir = secretsDir
        let baseKey = baseLeaseKey
        let lmRef = leaseManager
        let sbRef = warmSandboxManager
        let vmRef = vm
        let refresh = onACLChanged
        let idPath = identityPath
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try VaultAccountService.mutateACL(
                    summary: currentSummary,
                    baseLeaseKey: baseKey,
                    canonicalID: canonicalID,
                    action: action,
                    secretsDir: dir,
                    identityPath: idPath,
                    leaseManager: lmRef,
                    warmSandboxManager: sbRef
                )
                DispatchQueue.main.async {
                    vmRef.actionError = nil
                    refresh()
                }
            } catch {
                DispatchQueue.main.async {
                    vmRef.actionError = "更新 .vlt 名单失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private func deleteSecret() {
        do {
            try VaultAccountService.deleteAccount(
                fileName: fileName,
                baseLeaseKey: baseLeaseKey,
                secretsDir: secretsDir,
                leaseManager: leaseManager,
                warmSandboxManager: warmSandboxManager
            )
            onDeleted()
        } catch {
            vm.actionError = "删除失败：\(error.localizedDescription)"
        }
    }
}

// MARK: - Popovers

struct AgentStatusPopoverView: View {
    let sshSocketPath: String
    let cliSocketPath: String
    let activeTunnelCount: Int
    let activeWarmSandboxCount: Int
    let activeLeaseCount: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Glass Vault 双引擎 Agent 运行正常", systemImage: "checkmark.circle.fill")
                .font(.headline)
                .foregroundStyle(.green)

            Text("活跃隧道 \(activeTunnelCount) · 热沙盒 \(activeWarmSandboxCount) · 直连租约 \(activeLeaseCount) · 锁屏与休眠瞬间关闭")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            Text("SSH Agent Socket · 写入 ~/.ssh/config")
                .font(.caption.weight(.semibold))
            HStack {
                Text("IdentityAgent \(sshSocketPath)")
                    .font(.caption2.monospaced())
                    .textSelection(.enabled)
                Spacer()
                Button("复制") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString("IdentityAgent \(sshSocketPath)", forType: .string)
                }
                .controlSize(.mini)
            }

            Text("CLI Vault Socket")
                .font(.caption.weight(.semibold))
            Text(cliSocketPath)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)

            Text("独立数据与凭据目录")
                .font(.caption.weight(.semibold))
            Text(VaultPaths.dataDir)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .padding()
        .frame(width: 420)
    }
}

@MainActor
private final class VaultSettingsViewModel: ObservableObject {
    @Published var sshTTL: TimeInterval = 3600
    @Published var cliTTL: TimeInterval = 900
    @Published var launchAtLogin: Bool = false
    @Published var requiresSystemApproval: Bool = false
    @Published var loginItemError: String? = nil

    func refreshLoginItemState() {
        launchAtLogin = LaunchAtLoginManager.isEnabled
        requiresSystemApproval = LaunchAtLoginManager.requiresApproval
    }
}

struct VaultSettingsPopoverView: View {
    @ObservedObject var leaseManager: AuthLeaseManager
    @StateObject private var vm = VaultSettingsViewModel()

    private let options: [(String, TimeInterval)] = [
        ("单次 · 立即关闭", 0),
        ("15 分钟", 900),
        ("1 小时", 3600),
        ("6 小时", 21_600),
        ("24 小时", 86_400),
    ]

    var body: some View {
        Form {
            Toggle(
                "开机自动启动",
                isOn: Binding(
                    get: { vm.launchAtLogin },
                    set: { newValue in
                        vm.loginItemError = nil
                        do {
                            try LaunchAtLoginManager.setEnabled(newValue)
                            vm.refreshLoginItemState()
                        } catch {
                            vm.refreshLoginItemState()
                            vm.loginItemError = error.localizedDescription
                        }
                    }
                )
            )

            if vm.requiresSystemApproval {
                HStack {
                    Text("需在系统设置 · 登录项与扩展中允许")
                        .font(.caption)
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("打开系统设置") {
                        LaunchAtLoginManager.openSystemSettings()
                    }
                    .controlSize(.small)
                }
            } else if let err = vm.loginItemError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            Picker("SSH 隧道默认保活", selection: $vm.sshTTL) {
                ForEach(options, id: \.1) { label, sec in
                    Text(label).tag(sec)
                }
            }
            .onChange(of: vm.sshTTL) { _, v in leaseManager.defaultSSHTTLSeconds = v }

            Picker("CLI 沙盒默认保活", selection: $vm.cliTTL) {
                ForEach(options, id: \.1) { label, sec in
                    Text(label).tag(sec)
                }
            }
            .onChange(of: vm.cliTTL) { _, v in leaseManager.defaultCLITTLSeconds = v }

            Text("此处设置每次审批卡片的默认保活时长 · 卡片内临时切换仅对当次会话生效 · SSH 隧道由私有 vault-ssh 独立保活 · CLI 热沙盒仅在锁页内存中保留 32B 会话密钥 · 锁屏、休眠或调短默认时长会立即关闭或收紧现有会话")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .formStyle(.grouped)
        .scrollDisabled(true)
        .frame(width: 370)
        .fixedSize(horizontal: false, vertical: true)
        .onAppear {
            vm.sshTTL = leaseManager.defaultSSHTTLSeconds
            vm.cliTTL = leaseManager.defaultCLITTLSeconds
            vm.refreshLoginItemState()
        }
    }
}
