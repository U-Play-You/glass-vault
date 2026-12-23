import AppKit
import Combine
import LocalAuthentication
import SwiftUI

// MARK: - Passive Per-Credential Harness Whitelist & Blacklist Section

struct HarnessAccessListsSection: View {
    let entries: [HarnessAccessEntry]
    @ObservedObject var auditLog: AuditLogStore
    let credentialMatchNames: Set<String>
    let onBlacklist: (String) -> Void
    let onAllow: (String) -> Void
    let onRemove: (String) -> Void

    private static let allowGreen = Color(red: 0.18, green: 0.86, blue: 0.35)
    private static let denyRed = Color(red: 1.0, green: 0.29, blue: 0.24)
    private static let cyanTint = Color(red: 0.24, green: 0.78, blue: 0.98)

    private func tierColor(_ tier: HarnessTrustTier) -> Color {
        switch tier {
        case .applePlatform: return Self.allowGreen
        case .developerTeam: return Self.cyanTint
        case .pinnedCDHash:  return Color.purple
        case .unverified:    return Color.orange
        }
    }

    /// Aggregates approved invocation counts directly from `audit.jsonl` (30-day rolling log)
    /// so displayed counts always match real usage including warm-sandbox & tunnel reuses.
    private func auditCallCountsByPrincipal() -> [String: Int] {
        var counts: [String: Int] = [:]
        for ev in auditLog.events {
            guard credentialMatchNames.contains(ev.credential) else { continue }
            switch ev.outcome {
            case .approvedBiometric, .approvedLease, .unlockedDevice, .approvedBypass:
                let principalPrefix = ev.verifiedPrincipal.components(separatedBy: " · ").first ?? ev.verifiedPrincipal
                if !principalPrefix.isEmpty {
                    counts[principalPrefix, default: 0] += 1
                }
            case .tamperedBlocked, .policyBlocked, .denied, .error:
                break
            }
        }
        return counts
    }

    var body: some View {
        let allowed = HarnessACLHelper.allowedEntries(from: entries)
        let denied = HarnessACLHelper.deniedEntries(from: entries)
        let auditCounts = allowed.isEmpty ? [:] : auditCallCountsByPrincipal()

        VStack(alignment: .leading, spacing: 14) {
            // Card A: Post-unlock Whitelist
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("解锁后免再次许可白名单", systemImage: "checkmark.shield.fill")
                        .font(.headline)
                        .foregroundStyle(Self.allowGreen)
                    Spacer()
                    Text("\(allowed.count) 项")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Text("凭据解锁后 · 列表内经 SecCode 验真的调用程序可直接复用授权 · 无需再次许可")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if allowed.isEmpty {
                    HStack(spacing: 8) {
                        Image(systemName: "sparkles")
                            .foregroundStyle(.secondary)
                            .font(.caption)
                        Text("暂无记录 · 经 SecCode 验真的调用程序获准访问后会自动加入")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                    }
                    .padding(10)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(Color(nsColor: .underPageBackgroundColor))
                    )
                } else {
                    VStack(spacing: 8) {
                        ForEach(allowed) { entry in
                            HStack(spacing: 10) {
                                Image(systemName: "checkmark.seal.fill")
                                    .foregroundStyle(tierColor(entry.trustTier))
                                    .frame(width: 16)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(entry.displayName)
                                            .font(.subheadline.weight(.semibold))
                                        Text(entry.trustTier.shortBadge)
                                            .font(.caption2.weight(.semibold))
                                            .foregroundStyle(tierColor(entry.trustTier))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Capsule().fill(tierColor(entry.trustTier).opacity(0.15)))
                                    }
                                    Text("\(entry.secCodeSubtitle) · 30天调用 \(auditCounts[entry.canonicalID, default: 0]) 次")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                Spacer()
                                Button("拉黑") {
                                    onBlacklist(entry.canonicalID)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .tint(Self.denyRed)
                                Button("移除") {
                                    onRemove(entry.canonicalID)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            .padding(10)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(Color(nsColor: .underPageBackgroundColor))
                            )
                        }
                    }
                }
            }
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.08)))
            )

            // Card B: Hard-Block Blacklist
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("禁止访问黑名单", systemImage: "hand.raised.fill")
                        .font(.headline)
                        .foregroundStyle(Self.denyRed)
                    Spacer()
                    Text("\(denied.count) 项")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Text("列表内调用程序将被直接拦截 · 即使凭据已解锁或开启免验证也禁止访问")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if denied.isEmpty {
                    HStack(spacing: 8) {
                        Image(systemName: "shield")
                            .foregroundStyle(.secondary)
                            .font(.caption)
                        Text("暂无记录 · 可在审批弹窗或白名单中将指定调用程序移入黑名单")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                    }
                    .padding(10)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(Color(nsColor: .underPageBackgroundColor))
                    )
                } else {
                    VStack(spacing: 8) {
                        ForEach(denied) { entry in
                            HStack(spacing: 10) {
                                Image(systemName: "xmark.shield.fill")
                                    .foregroundStyle(Self.denyRed)
                                    .frame(width: 16)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(entry.displayName)
                                            .font(.subheadline.weight(.semibold))
                                        Text(entry.trustTier.shortBadge)
                                            .font(.caption2.weight(.semibold))
                                            .foregroundStyle(tierColor(entry.trustTier))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Capsule().fill(tierColor(entry.trustTier).opacity(0.15)))
                                    }
                                    Text("\(entry.secCodeSubtitle) · 已禁止访问")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                Spacer()
                                Button("移回白名单") {
                                    onAllow(entry.canonicalID)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .tint(Self.allowGreen)
                                Button("移除") {
                                    onRemove(entry.canonicalID)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            .padding(10)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(Color(nsColor: .underPageBackgroundColor))
                            )
                        }
                    }
                }
            }
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.08)))
            )
        }
    }
}

// MARK: - SSH Key Detail View

@MainActor
private final class SSHKeyDetailViewModel: ObservableObject {
    @Published var wireOverrideInput: String = ""
    @Published var renameInput: String = ""
    @Published var showingRename = false
    @Published var showingDeleteConfirm = false
    @Published var selfTestStatus: String?
    @Published var selfTestPassed: Bool?
    @Published var actionError: String?
}

struct SSHKeyDetailView: View {
    let record: VaultKeyRecord
    @ObservedObject var keyStore: VaultKeyStore
    @ObservedObject var leaseManager: AuthLeaseManager
    @ObservedObject var tunnelManager: SSHTunnelManager
    @ObservedObject var auditLog: AuditLogStore
    var onDeleted: () -> Void

    @StateObject private var vm = SSHKeyDetailViewModel()

    private var baseLeaseKey: String { "ssh:\(record.id.uuidString)" }
    private var matchingLeases: [LeaseSnapshot] {
        leaseManager.activeLeases(for: baseLeaseKey)
    }
    private var matchingTunnels: [ActiveTunnelSnapshot] {
        tunnelManager.activeTunnels.filter { $0.keyID == record.id }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Text(record.name)
                                .font(.title2.bold())
                            Text(record.algorithm.shortBadge)
                                .font(.caption.monospaced().weight(.semibold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Capsule().fill((record.algorithm.openSSHCompatibleToday ? Color.green : Color.orange).opacity(0.16)))
                                .foregroundStyle(record.algorithm.openSSHCompatibleToday ? .green : .orange)
                            Text(record.effectiveProtectionShortLabel)
                                .font(.caption)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Capsule().fill(Color.secondary.opacity(0.14)))
                        }
                    }
                    Spacer()
                    Button("重命名") {
                        vm.actionError = nil
                        vm.renameInput = record.name
                        vm.showingRename = true
                    }
                    Button("删除", role: .destructive) {
                        vm.actionError = nil
                        vm.showingDeleteConfirm = true
                    }
                }

                if let actionError = vm.actionError {
                    Text(actionError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                ForEach(matchingTunnels) { tunnel in
                    TimelineView(.periodic(from: .now, by: 1)) { tl in
                        if tunnel.expiresAt > tl.date {
                            let green = Color(red: 0.18, green: 0.86, blue: 0.35)
                            HStack(spacing: 8) {
                                Label("隧道 \(tunnel.alias) · \(tunnel.kexMode.shortBadge) · 剩余 \(AuthLeaseManager.formatRemaining(until: tunnel.expiresAt, now: tl.date))", systemImage: "network")
                                    .font(.subheadline.weight(.medium).monospacedDigit())
                                    .foregroundStyle(tunnel.kexMode.isPostQuantum ? green : .orange)
                                Spacer()
                                Button("断开隧道") { tunnelManager.disconnectTunnel(id: tunnel.id) }
                                    .tint(.red)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .padding(10)
                            .background(RoundedRectangle(cornerRadius: 10).fill((tunnel.kexMode.isPostQuantum ? green : .orange).opacity(0.10)))
                        }
                    }
                }

                ForEach(matchingLeases.sorted { $0.callerCategoryTitle > $1.callerCategoryTitle }) { lease in
                    DetailLeaseRow(lease: lease, leaseManager: leaseManager)
                }

                CopyableInfoCard(
                    title: "SHA-256 指纹",
                    systemImage: "touchid",
                    value: record.sha256Fingerprint
                )

                CopyableInfoCard(
                    title: "OpenSSH 公钥",
                    systemImage: "key",
                    value: record.openSSHPublicKeyLine
                )

                CopyableInfoCard(
                    title: "公钥文件路径 · IdentityFile",
                    systemImage: "lock.doc",
                    value: keyStore.publicKeyFilePath(for: record),
                    revealPath: keyStore.publicKeyFilePath(for: record)
                )

                VStack(alignment: .leading, spacing: 10) {
                    Text("协议与自检")
                        .font(.headline)

                    HStack {
                        Toggle("向 SSH Agent 暴露此密钥", isOn: Binding(
                            get: { record.exposedToSSHAgent },
                            set: { newVal in
                                do {
                                    try keyStore.setExposedToSSHAgent(id: record.id, exposed: newVal)
                                    if !newVal {
                                        leaseManager.lockBaseResource(baseLeaseKey)
                                    }
                                    vm.actionError = nil
                                } catch {
                                    vm.actionError = "更新暴露状态失败：\(error.localizedDescription)"
                                }
                            }
                        ))
                        Spacer()
                        Button {
                            runSignSelfTest()
                        } label: {
                            Label("硬件签名自检", systemImage: "checkmark.seal")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }

                    if let selfTestStatus = vm.selfTestStatus {
                        Text(selfTestStatus)
                            .font(.caption.monospaced())
                            .foregroundStyle(vm.selfTestPassed == true ? .green : .red)
                    }

                    HStack(spacing: 8) {
                        Text("OpenSSH 算法名：")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        TextField(record.algorithm.defaultSSHIdentifier, text: $vm.wireOverrideInput)
                            .font(.caption.monospaced())
                            .textFieldStyle(.roundedBorder)
                        Button("应用") {
                            do {
                                try keyStore.updateWireIdentifier(id: record.id, override: vm.wireOverrideInput)
                                vm.actionError = nil
                            } catch {
                                vm.actionError = error.localizedDescription
                            }
                        }
                        .controlSize(.small)
                    }

                    let pkSummary = record.publicKeySecondary.map {
                        "主公钥 \(record.publicKeyPrimary.count) B + 次公钥 \($0.count) B · Wire Blob \(record.publicKeyBlob.count) B"
                    } ?? "公钥 \(record.publicKeyPrimary.count) B · Wire Blob \(record.publicKeyBlob.count) B"
                    Text(pkSummary)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)

                    if record.protection == .userPresence && !record.supportsCompanionUnlock {
                        Text("此密钥创建于 Apple Watch 解锁支持前 · 仅限 Touch ID 或系统密码 · 新建密钥自动支持 Apple Watch")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(12)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.08)))
                )

                HarnessAccessListsSection(
                    entries: record.harnessACL ?? [],
                    auditLog: auditLog,
                    credentialMatchNames: [SSHWireCodec.comment(for: record), record.name],
                    onBlacklist: { cid in
                        mutateSSHACL(canonicalID: cid, action: .blacklist)
                    },
                    onAllow: { cid in
                        mutateSSHACL(canonicalID: cid, action: .allow)
                    },
                    onRemove: { cid in
                        mutateSSHACL(canonicalID: cid, action: .remove)
                    }
                )
            }
            .padding(20)
        }
        .onChange(of: record.id, initial: true) { _, _ in
            let identifier = record.wireIdentifierOverride ?? ""
            if vm.wireOverrideInput != identifier { vm.wireOverrideInput = identifier }
            if vm.selfTestStatus != nil { vm.selfTestStatus = nil }
            if vm.selfTestPassed != nil { vm.selfTestPassed = nil }
            if vm.actionError != nil { vm.actionError = nil }
        }
        .alert("重命名密钥", isPresented: $vm.showingRename) {
            TextField("新名称", text: $vm.renameInput)
            Button("取消", role: .cancel) {}
            Button("保存") {
                do {
                    try keyStore.renameKey(id: record.id, newName: vm.renameInput)
                    vm.actionError = nil
                } catch {
                    vm.actionError = "重命名失败：\(error.localizedDescription)"
                }
            }
        }
        .confirmationDialog("确定删除密钥「\(record.name)」？", isPresented: $vm.showingDeleteConfirm, titleVisibility: .visible) {
            Button("移除密钥与本地恢复材料", role: .destructive) {
                do {
                    try keyStore.deleteKey(id: record.id)
                    vm.actionError = nil
                    onDeleted()
                } catch {
                    vm.actionError = "删除失败：\(error.localizedDescription)"
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将移除此密钥记录、本地恢复句柄及备份中的副本，并立即吊销全部活跃租约。")
        }
    }

    private func mutateSSHACL(canonicalID: String, action: HarnessACLAction) {
        let rec = record
        let ks = keyStore
        let lmRef = leaseManager
        let tmRef = tunnelManager
        let baseKey = baseLeaseKey
        let vmRef = vm
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try SSHKeyService.mutateACL(
                    record: rec,
                    baseLeaseKey: baseKey,
                    canonicalID: canonicalID,
                    action: action,
                    keyStore: ks,
                    leaseManager: lmRef,
                    tunnelManager: tmRef
                )
                DispatchQueue.main.async {
                    vmRef.actionError = nil
                }
            } catch {
                DispatchQueue.main.async {
                    vmRef.actionError = "更新名单失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private func runSignSelfTest() {
        vm.selfTestStatus = "正在执行硬件签名与密码学验签…"
        vm.selfTestPassed = nil
        let rec = record
        let ks = keyStore
        let lmRef = leaseManager
        let vmRef = vm
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let res = try SSHKeyService.runSignSelfTest(
                    record: rec,
                    keyStore: ks,
                    leaseManager: lmRef
                )
                DispatchQueue.main.async {
                    vmRef.selfTestPassed = res.passed
                    vmRef.selfTestStatus = res.passed
                        ? "验签通过 · rawSig \(res.rawSignatureBytes) B · wireSig \(res.wireSignatureBytes) B · \(res.algorithmIdentifier)"
                        : "验签失败"
                }
            } catch {
                DispatchQueue.main.async {
                    vmRef.selfTestPassed = false
                    vmRef.selfTestStatus = "自检中止：\(error.localizedDescription)"
                }
            }
        }
    }
}

