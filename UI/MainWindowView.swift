import AppKit
import Combine
import LocalAuthentication
import SwiftUI

// MARK: - Secretive-Style Copyable Info Card

@MainActor
private final class CopyFeedbackModel: ObservableObject {
    @Published var copied = false
}

struct CopyableInfoCard: View {
    let title: String
    let systemImage: String
    let value: String
    var revealPath: String? = nil

    @StateObject private var feedback = CopyFeedbackModel()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(title, systemImage: systemImage)
                    .font(.headline)
                Spacer()
                if let revealPath {
                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: revealPath)])
                    } label: {
                        Label("在访达中显示", systemImage: "folder")
                            .font(.caption)
                    }
                    .buttonStyle(.borderless)
                }
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(value, forType: .string)
                    feedback.copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                        feedback.copied = false
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: feedback.copied ? "checkmark" : "doc.on.doc")
                            .frame(width: 12, height: 12)
                        Text(feedback.copied ? "已复制" : "复制")
                    }
                    .font(.caption)
                    .frame(width: 58, height: 16)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .frame(minHeight: 24)

            Text(value)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(5)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color(nsColor: .underPageBackgroundColor))
                )
                .contextMenu {
                    Button("复制") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(value, forType: .string)
                    }
                }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
    }
}

// MARK: - Main Window View

struct SidebarLeaseCountdownView: View {
    let expiresAt: Date
    let color: Color

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { tl in
            if expiresAt > tl.date {
                Text(AuthLeaseManager.formatRemaining(until: expiresAt, now: tl.date))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(color)
                    .lineLimit(1)
                    .frame(width: 54, alignment: .trailing)
                    .padding(.trailing, 6)
            }
        }
    }
}

struct DetailLeaseRow: View {
    let lease: LeaseSnapshot
    let leaseManager: AuthLeaseManager

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            if lease.expiresAt > timeline.date {
                let green = Color(red: 0.18, green: 0.86, blue: 0.35)
                HStack {
                    Label("\(lease.callerCategoryTitle) · 已解锁 · 剩余 \(AuthLeaseManager.formatRemaining(until: lease.expiresAt, now: timeline.date))", systemImage: "lock.open.fill")
                        .font(.subheadline.weight(.medium).monospacedDigit())
                        .foregroundStyle(green)
                    Spacer()
                    Button("撤销租约") { leaseManager.invalidateLease(leaseID: lease.leaseID) }
                        .help("仅撤销这条租约。要同时结束全局免验证，请点击红锁或全部上锁。")
                        .tint(.red)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 10).fill(green.opacity(0.10)))
            }
        }
    }
}

struct CredentialSidebarRow: View, Equatable {
    let name: String
    let badge: String
    let icon: String
    let protection: KeyProtectionLevel
    var protectionHelpText: String? = nil
    let isTampered: Bool
    var needsAttention: Bool = false
    let isSelected: Bool
    let expiresAt: Date?

    private static let unlockedGreen = Color(red: 0.18, green: 0.86, blue: 0.35)
    private static let strictAmber = Color(red: 1.0, green: 0.62, blue: 0.04)
    private static let strictAmberSelected = Color(red: 1.0, green: 0.88, blue: 0.54)

    private var mainIconColor: Color {
        if isTampered { return .red }
        if expiresAt != nil { return Self.unlockedGreen }
        if protection.requiresAuthentication { return Color.white.opacity(0.92) }
        return isSelected ? Color.white.opacity(0.82) : Color.white.opacity(0.45)
    }

    private var touchIDBadgeColor: Color {
        if expiresAt != nil { return Self.unlockedGreen }
        if protection == .biometryCurrentSet {
            return isSelected ? Self.strictAmberSelected : Self.strictAmber
        }
        return isSelected ? .white : Color.white.opacity(0.90)
    }

    var body: some View {
        HStack(spacing: 8) {
            ZStack(alignment: .bottomTrailing) {
                Image(systemName: icon)
                    .font(.system(size: 13.5, weight: .regular))
                    .foregroundStyle(mainIconColor)
                    .frame(width: 18, height: 18)

                if !isTampered && protection.requiresAuthentication {
                    Circle()
                        .frame(width: 11, height: 11)
                        .blendMode(.destinationOut)
                        .offset(x: 2.5, y: 2)

                    Image(systemName: "touchid")
                        .font(.system(size: 8.5, weight: .bold))
                        .foregroundStyle(touchIDBadgeColor)
                        .frame(width: 10, height: 10)
                        .offset(x: 2.5, y: 2)
                }
            }
            .compositingGroup()
            .frame(width: 20, height: 20)
            .help(isTampered ? "签名校验失败" : (protectionHelpText ?? protection.shortLabel))

            VStack(alignment: .leading, spacing: 2) {
                Text(name)
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(badge)
                    .font(.caption2.monospaced())
                    .foregroundStyle(isTampered ? .red : (needsAttention ? (isSelected ? Self.strictAmberSelected : Self.strictAmber) : (isSelected ? .white.opacity(0.85) : .secondary)))
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if let expiresAt {
                SidebarLeaseCountdownView(expiresAt: expiresAt, color: Self.unlockedGreen)
            }
        }
        .padding(.vertical, 2)
    }
}

typealias CLISecretEntry = CLISecretAccountEntry

enum VaultSidebarSelection: Hashable {
    case auditHistory
    case activeSessions
    case managedBrewStore
    case sshKey(UUID)
    case cliSecret(String)
}

@MainActor
final class MainWindowViewModel: ObservableObject {
    @Published var selection: VaultSidebarSelection?
    @Published var sidebarReady = false
    @Published var cliSecretFiles: [CLISecretEntry] = []
    @Published var managedBrewStatus: ManagedBrewStore.ManagedBrewStoreStatus = .notInstalled(prefix: ManagedBrewStore.defaultPrefix)
    let managedBrewVM = ManagedBrewStoreViewModel()
    var reloadID = UUID()
    @Published var showingCreateKey = false
    @Published var showingEncryptSecret = false
    @Published var editingSecretSummary: VLTFileSummary? = nil
    @Published var bypassError: String? = nil

    func reloadCLISecrets(secretsDir: String, selectingPath: String? = nil, selectFirstIfEmpty: Bool = false, fallbackFirstSSHKey: UUID? = nil) {
        let dir = secretsDir
        let rid = UUID()
        self.reloadID = rid
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let entries = VaultAccountService.listAccounts(secretsDir: dir)
            let brewStatus = ManagedBrewStore.inspectStatus()
            DispatchQueue.main.async { [weak self] in
                guard let self, self.reloadID == rid else { return }
                if self.cliSecretFiles != entries {
                    self.cliSecretFiles = entries
                }
                if self.managedBrewStatus != brewStatus {
                    self.managedBrewStatus = brewStatus
                }
                if !self.managedBrewVM.isRunningOperation && self.managedBrewVM.status != brewStatus {
                    self.managedBrewVM.status = brewStatus
                }
                if !self.sidebarReady {
                    self.sidebarReady = true
                }
                if let selectingPath, entries.contains(where: { $0.id == selectingPath }) {
                    self.selection = .cliSecret(selectingPath)
                } else if selectFirstIfEmpty, self.selection == nil {
                    if let firstCLI = entries.first {
                        self.selection = .cliSecret(firstCLI.id)
                    } else if let firstSSH = fallbackFirstSSHKey {
                        self.selection = .sshKey(firstSSH)
                    }
                }
            }
        }
    }
}

struct ManagedBrewSidebarRow: View {
    let status: ManagedBrewStore.ManagedBrewStoreStatus
    let isSelected: Bool
    let driftedManagedCount: Int
    @ObservedObject var brewVM: ManagedBrewStoreViewModel

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "archivebox.fill")
                .foregroundStyle(iconColor)
                .frame(width: 20)
            Text("托管 CLI 仓库")
                .font(.body.weight(.medium))
                .lineLimit(1)
            Spacer(minLength: 4)
            if brewVM.isRunningOperation {
                ProgressView()
                    .controlSize(.mini)
                    .help(brewVM.runningLabel.isEmpty ? "正在执行操作…" : "正在执行：\(brewVM.runningLabel)")
            } else if driftedManagedCount > 0 {
                Text(String(driftedManagedCount))
                    .font(.caption2.monospacedDigit().bold())
                    .foregroundStyle(isSelected ? Color.accentColor : Color.white)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(isSelected ? Color.white : Color.orange))
            } else if case .insecureConfiguration = status {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption2)
                    .foregroundStyle(isSelected ? .white : .red)
            }
        }
        .padding(.vertical, 2)
    }

    private var iconColor: Color {
        if isSelected { return .white }
        switch status {
        case .ready: return Color(red: 0.18, green: 0.86, blue: 0.35)
        case .insecureConfiguration: return .red
        case .notInstalled: return .secondary
        }
    }
}

struct AuditSidebarRow: View {
    @ObservedObject var auditLog: AuditLogStore
    @ObservedObject var leaseManager: AuthLeaseManager
    let isAuditSelected: Bool

    var body: some View {
        let activeBypass = leaseManager.globalBypass
        HStack(spacing: 8) {
            Image(systemName: "clock.arrow.trianglehead.counterclockwise.rotate.90")
                .foregroundStyle(
                    isAuditSelected ? .white : (activeBypass != nil ? MainWindowStyle.bypassRed : .accentColor)
                )
                .frame(width: 20)
            Text("调用历史")
                .font(.body.weight(.medium))
                .lineLimit(1)
            Spacer(minLength: 4)
            if let activeBypass, activeBypass.callCount > 0 {
                Text("+\(String(activeBypass.callCount))")
                    .font(.caption2.monospacedDigit().bold())
                    .foregroundStyle(.white)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(MainWindowStyle.bypassRed))
            } else if !auditLog.events.isEmpty {
                Text(String(auditLog.events.count))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(isAuditSelected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
            }
        }
        .padding(.vertical, 2)
    }
}

struct ActiveSessionsSidebarRow: View {
    @ObservedObject var tunnelManager: SSHTunnelManager
    @ObservedObject var warmSandboxManager: WarmCLISandboxManager
    let isSelected: Bool

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { tl in
            let activeTunnelCount = tunnelManager.activeTunnels.filter { $0.expiresAt > tl.date }.count
            let activeSandboxCount = warmSandboxManager.activeSandboxes.filter { $0.expiresAt > tl.date }.count
            let total = activeTunnelCount + activeSandboxCount
            HStack(spacing: 8) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .foregroundStyle(isSelected ? Color.white : Color.accentColor)
                    .frame(width: 20)
                Text("现存隧道与沙盒")
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                Spacer(minLength: 4)
                if total > 0 {
                    Text(String(total))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(isSelected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
                }
            }
            .padding(.vertical, 2)
        }
    }
}

struct ActiveSessionsDetailView: View {
    @ObservedObject var tunnelManager: SSHTunnelManager
    @ObservedObject var warmSandboxManager: WarmCLISandboxManager

    private static let vividGreen = Color(red: 0.18, green: 0.86, blue: 0.35)
    private static let crispRed = Color(red: 1.0, green: 0.29, blue: 0.24)
    private static let leaseCyan = Color(red: 0.20, green: 0.78, blue: 0.88)
    private static let tamperOrange = Color(red: 1.0, green: 0.62, blue: 0.14)

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { tl in
            content(at: tl.date)
        }
    }

    private func content(at now: Date) -> some View {
        let tunnels = tunnelManager.activeTunnels.filter { $0.expiresAt > now }
        let sandboxes = warmSandboxManager.activeSandboxes.filter { $0.expiresAt > now }
        let total = tunnels.count + sandboxes.count

        return ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerRow(total: total)
                sshTunnelsCard(tunnels: tunnels, now: now)
                warmSandboxesCard(sandboxes: sandboxes, now: now)
            }
            .padding(24)
        }
    }

    private func headerRow(total: Int) -> some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("现存隧道与沙盒")
                        .font(.title2.bold())
                    Text(String(total))
                        .font(.caption.monospacedDigit().bold())
                        .foregroundStyle(total > 0 ? Self.vividGreen : Color.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Capsule().fill((total > 0 ? Self.vividGreen : Color.secondary).opacity(0.14)))
                }
                Text("由私有 vault-ssh 与内存热沙盒被动维护 · 仅在终端或调用程序触发后建立")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if total > 0 {
                Button("全部关闭") {
                    tunnelManager.disconnectAll(reason: "active sessions close all")
                    warmSandboxManager.closeAll(reason: "active sessions close all")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .tint(Self.crispRed)
            }
        }
    }

    private func sshTunnelsCard(tunnels: [ActiveTunnelSnapshot], now: Date) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "network")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.purple)
                Text("SSH 活跃隧道")
                    .font(.headline)
                Text(String(tunnels.count))
                    .font(.caption2.monospacedDigit().bold())
                    .foregroundStyle(tunnels.isEmpty ? Color.secondary : Color.purple)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill((tunnels.isEmpty ? Color.secondary : Color.purple).opacity(0.14)))
                Spacer()
            }

            if tunnels.isEmpty {
                Text("暂无活跃 SSH 隧道 · 使用 ssh 连接受管主机后自动出现")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 10)
            } else {
                VStack(spacing: 8) {
                    ForEach(tunnels) { t in
                        tunnelRow(t, now: now)
                    }
                }
            }
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
    }

    private func tunnelRow(_ t: ActiveTunnelSnapshot, now: Date) -> some View {
        let kexColor: Color = t.kexMode.isPostQuantum ? Self.vividGreen : Self.tamperOrange
        return HStack(spacing: 10) {
            Image(systemName: "network")
                .font(.subheadline)
                .foregroundStyle(.purple)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(t.alias)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                    Text(t.kexMode.shortBadge)
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(kexColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Capsule().fill(kexColor.opacity(0.15)))
                }
                Text("\(t.targetDisplay) · \(t.keyName)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 8)
            Text("复用 \(t.multiplexedCount) 次")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
            Text(AuthLeaseManager.formatRemaining(until: t.expiresAt, now: now))
                .font(.caption.monospacedDigit().weight(.medium))
                .foregroundStyle(Self.vividGreen)
                .frame(minWidth: 56, alignment: .trailing)
            Button("断开") {
                tunnelManager.disconnectTunnel(id: t.id)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .tint(Self.crispRed)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color(nsColor: .underPageBackgroundColor))
        )
    }

    private func warmSandboxesCard(sandboxes: [WarmSandboxSnapshot], now: Date) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "shippingbox.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Self.leaseCyan)
                Text("CLI 活跃热沙盒")
                    .font(.headline)
                Text(String(sandboxes.count))
                    .font(.caption2.monospacedDigit().bold())
                    .foregroundStyle(sandboxes.isEmpty ? Color.secondary : Self.leaseCyan)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill((sandboxes.isEmpty ? Color.secondary : Self.leaseCyan).opacity(0.14)))
                Spacer()
            }

            if sandboxes.isEmpty {
                Text("暂无活跃 CLI 热沙盒 · 调用受管 CLI 凭据后自动出现")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 10)
            } else {
                VStack(spacing: 8) {
                    ForEach(sandboxes) { s in
                        sandboxRow(s, now: now)
                    }
                }
            }
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
    }

    private func sandboxRow(_ s: WarmSandboxSnapshot, now: Date) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "shippingbox.fill")
                .font(.subheadline)
                .foregroundStyle(Self.leaseCyan)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(s.displayName)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                    Text(s.credentialKind.displayBadge)
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(Self.leaseCyan)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Capsule().fill(Self.leaseCyan.opacity(0.14)))
                    if let proto = s.proxyProtocol, proto.isProxyInjected {
                        Text(proto.shortAuditLabel)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(Self.vividGreen)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(Capsule().fill(Self.vividGreen.opacity(0.14)))
                    }
                }
                Text(s.allowedHostsDisplay)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 8)
            Text("调用 \(s.callCount) 次")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
            Text(AuthLeaseManager.formatRemaining(until: s.expiresAt, now: now))
                .font(.caption.monospacedDigit().weight(.medium))
                .foregroundStyle(Self.vividGreen)
                .frame(minWidth: 56, alignment: .trailing)
            Button("关闭") {
                warmSandboxManager.closeSandbox(id: s.id)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .tint(Self.crispRed)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color(nsColor: .underPageBackgroundColor))
        )
    }
}

