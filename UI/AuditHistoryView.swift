import AppKit
import Foundation
import SwiftUI

// MARK: - Option A Audit History View (Zero @State macros, Self-Contained Right Pane)

private let auditVividGreen = Color(red: 0.18, green: 0.86, blue: 0.35)
private let auditCrispRed = Color(red: 1.0, green: 0.29, blue: 0.24)
private let auditLeaseCyan = Color(red: 0.20, green: 0.78, blue: 0.88)
private let auditTamperOrange = Color(red: 1.0, green: 0.62, blue: 0.14)
private let auditAgentViolet = Color(red: 0.64, green: 0.52, blue: 1.0)

enum AuditScopeFilter: Hashable, Sendable {
    case all
    case category(AuditCategory)
    case credential(String)

    var displayTitle: String {
        switch self {
        case .all: return "全部凭据"
        case .category(let cat): return "类型：\(cat.rawValue)"
        case .credential(let name): return name
        }
    }

    func matches(_ event: AuditEvent) -> Bool {
        switch self {
        case .all: return true
        case .category(let cat): return event.category == cat
        case .credential(let name): return event.credential == name
        }
    }
}

enum AuditOutcomeFilter: String, CaseIterable, Identifiable, Sendable {
    case all = "全部结果"
    case bypass = "免验证放行"
    case biometric = "Touch ID"
    case lease = "租约复用"
    case unlockedDevice = "设备已解锁"
    case blocked = "拒绝/拦截"

    var id: String { rawValue }

    func matches(_ outcome: AuditOutcome) -> Bool {
        switch self {
        case .all: return true
        case .bypass: return outcome == .approvedBypass
        case .biometric: return outcome == .approvedBiometric
        case .lease: return outcome == .approvedLease
        case .unlockedDevice: return outcome == .unlockedDevice
        case .blocked: return outcome == .tamperedBlocked || outcome == .policyBlocked || outcome == .denied || outcome == .error
        }
    }
}

private struct AuditQuery: Equatable, Sendable {
    let revision: UInt64
    let clearGeneration: UInt64
    let scope: AuditScopeFilter
    let outcome: AuditOutcomeFilter
    let caller: String?
    let text: String

    var isEmpty: Bool { text.isEmpty && scope == .all && outcome == .all && caller == nil }

    private func matches(_ event: AuditEvent) -> Bool {
        scope.matches(event) && outcome.matches(event.outcome)
            && (caller == nil || caller == event.resolvedCallerDisplay)
            && event.matchesSearch(text)
    }

    func filterSync(_ events: [AuditEvent]) -> [AuditEvent] {
        events.filter(matches)
    }

    // Run away from the main actor, checking cancellation during long searches over huge logs.
    func filter(_ events: [AuditEvent]) async throws -> [AuditEvent] {
        var rows: [AuditEvent] = []
        for event in events {
            try Task.checkCancellation()
            if matches(event) { rows.append(event) }
        }
        return rows
    }
}

enum AuditSortField: String, Equatable, Sendable {
    case seq
    case status
    case category
    case caller
    case credential
    case command
}

struct AuditTableSort: Equatable, Sendable {
    var field: AuditSortField = .seq
    var ascending: Bool = false
}

@MainActor
final class AuditHistoryViewModel: ObservableObject {
    @Published fileprivate var result: (query: AuditQuery, rows: [AuditEvent])?
    @Published var scopeFilter: AuditScopeFilter = .all
    @Published var outcomeFilter: AuditOutcomeFilter = .all
    @Published var callerFilter: String? = nil
    @Published var searchText: String = ""
    @Published var tableSort: AuditTableSort = AuditTableSort()
    @Published var selectedEventID: UUID? = nil
    @Published var expandProcessChain: Bool = false
    @Published var copiedToast: Bool = false
    @Published var confirmingClear: Bool = false
    @Published var clearFailed = false

    fileprivate var cachedCallersRevision: UInt64 = .max
    fileprivate var cachedCallers: [String] = []
    fileprivate var syncCache: (query: AuditQuery, rows: [AuditEvent])? = nil

    fileprivate func resolveVisibleEvents(query: AuditQuery, events: [AuditEvent]) -> [AuditEvent] {
        guard !events.isEmpty else {
            syncCache = nil
            return []
        }
        if query.isEmpty {
            return events
        }
        if let cached = syncCache, cached.query == query {
            return cached.rows
        }
        if let asyncRes = result, asyncRes.query == query {
            return asyncRes.rows
        }
        // Dropdown selections and normal log sizes filter synchronously in the same display frame (<0.1 ms),
        // completely eliminating any 2-frame empty/stale flash when switching menus.
        if query.text.isEmpty || events.count <= 3_000 {
            let filtered = query.filterSync(events)
            syncCache = (query, filtered)
            return filtered
        }
        // While an async full-text search over >3,000 events runs, hold previous rows instead of flashing empty.
        if let asyncRes = result, asyncRes.query.clearGeneration == query.clearGeneration {
            return asyncRes.rows
        }
        if let cached = syncCache, cached.query.clearGeneration == query.clearGeneration {
            return cached.rows
        }
        return events
    }

    func distinctCallers(from events: [AuditEvent], revision: UInt64) -> [String] {
        if cachedCallersRevision == revision {
            return cachedCallers
        }
        var seen = Set<String>()
        var ordered: [String] = []
        for ev in events {
            let label = ev.resolvedCallerDisplay
            if seen.insert(label).inserted {
                ordered.append(label)
            }
        }
        let sorted = ordered.sorted()
        cachedCallersRevision = revision
        cachedCallers = sorted
        return sorted
    }

    func copyCommand(_ cmd: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        copiedToast = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) { [weak self] in
            self?.copiedToast = false
        }
    }
}

private extension AuditCategory {
    var iconName: String {
        switch self {
        case .cli: return "terminal.fill"
        case .ssh: return "network"
        case .gitSig: return "signature"
        }
    }

    var badgeTint: Color {
        switch self {
        case .cli: return .blue
        case .ssh: return .purple
        case .gitSig: return .mint
        }
    }

    var nsBadgeColor: NSColor {
        switch self {
        case .cli: return .systemBlue
        case .ssh: return .systemPurple
        case .gitSig: return .systemMint
        }
    }
}

private extension AuditOutcome {
    var badgeColor: Color {
        switch self {
        case .approvedBiometric: return auditVividGreen
        case .approvedLease: return auditLeaseCyan
        case .unlockedDevice: return .secondary
        case .approvedBypass: return auditCrispRed
        case .tamperedBlocked, .policyBlocked: return auditTamperOrange
        case .denied, .error: return Color(red: 0.78, green: 0.36, blue: 0.36)
        }
    }

    var nsBadgeColor: NSColor {
        switch self {
        case .approvedBiometric: return NSColor(srgbRed: 0.18, green: 0.86, blue: 0.35, alpha: 1.0)
        case .approvedLease: return NSColor(srgbRed: 0.20, green: 0.78, blue: 0.88, alpha: 1.0)
        case .unlockedDevice: return .secondaryLabelColor
        case .approvedBypass: return NSColor(srgbRed: 1.0, green: 0.29, blue: 0.24, alpha: 1.0)
        case .tamperedBlocked, .policyBlocked: return NSColor(srgbRed: 1.0, green: 0.62, blue: 0.14, alpha: 1.0)
        case .denied, .error: return NSColor(srgbRed: 0.78, green: 0.36, blue: 0.36, alpha: 1.0)
        }
    }
}

private struct AuditBypassBannerView: View {
    @ObservedObject var leaseManager: AuthLeaseManager

    var body: some View {
        if let bypass = leaseManager.globalBypass {
            TimelineView(.periodic(from: .now, by: 1.0)) { _ in
                HStack(spacing: 10) {
                    Image(systemName: "shield.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(auditCrispRed)
                    Text("全局免验证生效中 · 常规终端与 Agent 共享 · 剩余 \(FloatingBypassPillController.formatCountdown(seconds: bypass.remainingSeconds)) · 本窗口期已静默放行 \(String(bypass.callCount)) 次调用")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(auditCrispRed)
                    Spacer()
                    Button {
                        leaseManager.stopGlobalBypass(reason: "audit banner lock")
                    } label: {
                        Label("立即上锁", systemImage: "lock.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.mini)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(auditCrispRed.opacity(0.11))
                        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(auditCrispRed.opacity(0.4)))
                )
                .padding(.horizontal, 14)
                .padding(.top, 12)
            }
        }
    }
}

struct AuditHistoryView: View {
    @ObservedObject var auditLog: AuditLogStore
    @ObservedObject var keyStore: VaultKeyStore
    let leaseManager: AuthLeaseManager
    let cliSecretNames: [String]

    @StateObject private var vm = AuditHistoryViewModel()

    private static let fallbackTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm:ss"
        return f
    }()

    fileprivate static func displayTime(for ev: AuditEvent) -> String {
        ev.formattedTimestamp.isEmpty ? fallbackTimeFormatter.string(from: ev.timestamp) : ev.formattedTimestamp
    }

    private var query: AuditQuery {
        AuditQuery(revision: auditLog.eventsRevision, clearGeneration: auditLog.displayedClearGeneration,
                   scope: vm.scopeFilter, outcome: vm.outcomeFilter, caller: vm.callerFilter,
                   text: vm.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }

    private var distinctCallers: [String] {
        vm.distinctCallers(from: auditLog.events, revision: auditLog.eventsRevision)
    }

    private var visibleEvents: [AuditEvent] {
        vm.resolveVisibleEvents(query: query, events: auditLog.events)
    }

    private var sortedVisibleEvents: [AuditEvent] {
        let base = visibleEvents
        let sort = vm.tableSort
        if sort.field == .seq {
            // `base` is already strictly reverse-chronological by `seq`
            return sort.ascending ? Array(base.reversed()) : base
        }
        return base.sorted { a, b in
            let cmp: ComparisonResult
            switch sort.field {
            case .seq:
                cmp = a.seq < b.seq ? .orderedAscending : (a.seq > b.seq ? .orderedDescending : .orderedSame)
            case .status:
                cmp = a.outcome.rawValue.localizedStandardCompare(b.outcome.rawValue)
            case .category:
                cmp = a.category.rawValue.localizedStandardCompare(b.category.rawValue)
            case .caller:
                cmp = a.resolvedCallerDisplay.localizedStandardCompare(b.resolvedCallerDisplay)
            case .credential:
                cmp = a.credential.localizedStandardCompare(b.credential)
            case .command:
                cmp = a.command.localizedStandardCompare(b.command)
            }
            if cmp == .orderedSame {
                return a.seq > b.seq
            }
            return sort.ascending ? (cmp == .orderedAscending) : (cmp == .orderedDescending)
        }
    }

    var body: some View {
        let rows = sortedVisibleEvents
        let selectedEvent = vm.selectedEventID.flatMap { id in rows.first { $0.id == id } }

        HStack(spacing: 0) {
            listColumn(rows: rows, selectedID: selectedEvent?.id)
                .frame(minWidth: 404, maxWidth: .infinity, maxHeight: .infinity)
                .clipped()

            Divider()

            detailPane(selectedEvent: selectedEvent)
                .frame(width: 310)
                .frame(maxHeight: .infinity)
                .background(Color(nsColor: .windowBackgroundColor))
                .clipped()
        }
        .task(id: query) { [query] in
            guard !query.isEmpty, !query.text.isEmpty, auditLog.events.count > 3_000 else {
                if vm.result != nil { vm.result = nil }
                return
            }
            guard vm.result?.query != query,
                  let matches = try? await query.filter(auditLog.events),
                  !Task.isCancelled, self.query == query else { return }
            vm.result = (query, matches)
        }
        .alert("清空调用历史失败，请检查日志文件及目录权限", isPresented: $vm.clearFailed) {
            Button("确定", role: .cancel) {}
        }
        .confirmationDialog("清空所有调用历史？", isPresented: $vm.confirmingClear) {
            Button("清空历史", role: .destructive) {
                if auditLog.clearHistory() {
                    vm.selectedEventID = nil
                } else {
                    vm.clearFailed = true
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将删除本地加密审计数据库（audit.sqlite）记录，此操作不可撤销。")
        }
    }

    private func listColumn(rows: [AuditEvent], selectedID: UUID?) -> some View {
        VStack(spacing: 0) {
            AuditBypassBannerView(leaseManager: leaseManager)

            if let tamperReason = auditLog.displayedTamperReason {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.shield.fill")
                        .foregroundStyle(.red)
                    Text("安全告警：\(tamperReason)。为保留现场已暂停写入原文件，核查完毕后可点击右侧删除按钮重建加密日志链。")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.red)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Color.red.opacity(0.10))
            } else if auditLog.displayedLoadFailed {
                Text("本地日志读写异常，新增记录仅保留在内存中。请检查文件、权限和磁盘空间后重启。")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .padding(.horizontal, 14)
            }

            // Clean Dropdown Filter Bar
            filterBar(count: rows.count)
                .padding(.horizontal, 14)
                .padding(.top, 12)
                .padding(.bottom, 10)

            Divider()

            // Pure AppKit NSTableView (zero NSHostingView per cell, locked 120 Hz scrolling)
            NativeAuditTableView(
                rows: rows,
                selectedEventID: $vm.selectedEventID,
                tableSort: $vm.tableSort
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: Filter Bar (Constant-Width Dropdown Pills + Zero-Animation In-Place Filter Switch)

    private func applyFilterImmediately(_ update: () -> Void) {
        var tx = Transaction()
        tx.disablesAnimations = true
        withTransaction(tx) {
            update()
        }
    }

    private var scopeFilterMenu: some View {
        Menu {
            Section("按类型") {
                menuCheckItem("全部凭据", selected: vm.scopeFilter == .all) {
                    applyFilterImmediately { vm.scopeFilter = .all }
                }
                ForEach(AuditCategory.allCases) { cat in
                    menuCheckItem("类型：\(cat.rawValue)", selected: vm.scopeFilter == .category(cat)) {
                        applyFilterImmediately { vm.scopeFilter = .category(cat) }
                    }
                }
            }
            if !keyStore.keys.isEmpty {
                Section("SSH 密钥") {
                    ForEach(keyStore.keys) { rec in
                        let comment = SSHWireCodec.comment(for: rec)
                        menuCheckItem(comment, selected: vm.scopeFilter == .credential(comment)) {
                            applyFilterImmediately { vm.scopeFilter = .credential(comment) }
                        }
                    }
                }
            }
            if !cliSecretNames.isEmpty {
                Section("CLI 凭据 · .vlt") {
                    ForEach(cliSecretNames, id: \.self) { name in
                        menuCheckItem(name, selected: vm.scopeFilter == .credential(name)) {
                            applyFilterImmediately { vm.scopeFilter = .credential(name) }
                        }
                    }
                }
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "key.viewfinder")
                    .font(.caption)
                Text(vm.scopeFilter.displayTitle)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 2)
            }
            .frame(width: 96, alignment: .leading)
        }
        .controlSize(.small)
    }

    private var outcomeFilterMenu: some View {
        Menu {
            ForEach(AuditOutcomeFilter.allCases) { outcome in
                menuCheckItem(outcome.rawValue, selected: vm.outcomeFilter == outcome) {
                    applyFilterImmediately { vm.outcomeFilter = outcome }
                }
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "line.3.horizontal.decrease.circle")
                    .font(.caption)
                Text(vm.outcomeFilter.rawValue)
                    .lineLimit(1)
                Spacer(minLength: 2)
            }
            .frame(width: 68, alignment: .leading)
        }
        .controlSize(.small)
    }

    private var callerFilterMenu: some View {
        Menu {
            menuCheckItem("全部调用者", selected: vm.callerFilter == nil) {
                applyFilterImmediately { vm.callerFilter = nil }
            }
            let callers = distinctCallers
            if !callers.isEmpty {
                Divider()
                ForEach(callers, id: \.self) { caller in
                    menuCheckItem(caller, selected: vm.callerFilter == caller) {
                        applyFilterImmediately { vm.callerFilter = caller }
                    }
                }
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "person.crop.circle")
                    .font(.caption)
                Text(vm.callerFilter ?? "全部调用者")
                    .lineLimit(1)
                    .truncationMode(.tail)
                Spacer(minLength: 2)
            }
            .frame(width: 78, alignment: .leading)
        }
        .controlSize(.small)
    }

    @ViewBuilder
    private func countAndClearControls(count: Int) -> some View {
        Text("\(String(count)) 条 · 30天")
            .font(.caption2.monospacedDigit())
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .frame(width: 72, alignment: .trailing)

        Button {
            vm.confirmingClear = true
        } label: {
            Image(systemName: "trash")
        }
        .buttonStyle(.borderless)
        .disabled(auditLog.events.isEmpty)
        .help("清空调用历史")
    }

    private func filterBar(count: Int) -> some View {
        // Keep a single stable TextField identity rather than `ViewThatFits` across two TextFields:
        // when `searchText` changes from empty (wide placeholder) to short text (e.g. "scp"),
        // `ViewThatFits` would swap branches mid-typing, jumping rows and dropping keyboard focus.
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                scopeFilterMenu
                outcomeFilterMenu
                callerFilterMenu
                Spacer(minLength: 0)
            }
            HStack(spacing: 6) {
                TextField("搜索调用者、指令、凭据或目标…", text: $vm.searchText)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .frame(minWidth: 120, maxWidth: .infinity)
                countAndClearControls(count: count)
            }
        }
    }

    private func menuCheckItem(_ title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            if selected {
                Label(title, systemImage: "checkmark")
            } else {
                Text(title)
            }
        }
    }

    // MARK: Pure Native AppKit NSTableView (Zero NSHostingView Per Cell · Locked 120 Hz ProMotion)

    // (Implemented below via `NativeAuditTableView`)

    // MARK: Permanent Right Detail Pane (Hardware Tile-Accelerated ScrollView)

    @ViewBuilder
    private func detailPane(selectedEvent: AuditEvent?) -> some View {
        if let ev = selectedEvent {
            inspectorView(for: ev)
        } else {
            VStack(spacing: 8) {
                Image(systemName: "sidebar.right")
                    .font(.system(size: 26))
                    .foregroundStyle(.tertiary)
                Text("选择一条历史记录查看详情")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func inspectorView(for ev: AuditEvent) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 8) {
                        Image(systemName: ev.category.iconName)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(ev.category.badgeTint)
                        Text("#\(String(ev.seq)) · \(ev.credential)")
                            .font(.headline)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        HStack(spacing: 4) {
                            Circle()
                                .fill(ev.outcome.badgeColor)
                                .frame(width: 7, height: 7)
                            Text(ev.outcome.rawValue)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(ev.outcome.badgeColor)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(ev.outcome.badgeColor.opacity(0.15)))

                        Text(ev.leaseSummary)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                }

                Divider()

                // Full Sanitized Command Section
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("完整脱敏指令")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        if ev.redactedCount > 0 {
                            Text("已脱敏 \(String(ev.redactedCount)) 处")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(auditTamperOrange)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(auditTamperOrange.opacity(0.16)))
                        }
                        Spacer()
                        Button {
                            vm.copyCommand(ev.command)
                        } label: {
                            Label(vm.copiedToast ? "已复制" : "复制", systemImage: vm.copiedToast ? "checkmark" : "doc.on.doc")
                                .frame(minWidth: 56)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }

                    Text(ev.command)
                        .font(.system(size: 12, weight: .regular, design: .monospaced))
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(9)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(Color(nsColor: .underPageBackgroundColor))
                        )
                        .contextMenu {
                            Button("复制指令") { vm.copyCommand(ev.command) }
                        }
                }

                Divider()

                // Core Metadata Section
                VStack(alignment: .leading, spacing: 8) {
                    Text("调用信息")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    stackedMeta("调用者", ev.resolvedCallerDisplay)
                    Divider()
                    stackedMeta("目标 / 范围", ev.target)
                    Divider()
                    stackedMeta("工作目录 · cwd", ev.cwd.isEmpty ? "未捕获" : ev.cwd)
                    Divider()
                    stackedMeta("验签主体 · 可信", ev.verifiedPrincipal)
                    Divider()
                    stackedMeta("记录时间", Self.displayTime(for: ev))
                }

                Divider()

                // Collapsible Process Chain Section
                VStack(alignment: .leading, spacing: 7) {
                    Button {
                        vm.expandProcessChain.toggle()
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: vm.expandProcessChain ? "chevron.down" : "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .frame(width: 12)
                            Text("进程调用链 · \(String(ev.processChain.count)) 层")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                        }
                        .padding(.vertical, 2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    if vm.expandProcessChain {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("KERN_PROCARGS2 · 仅作审计线索，不参与鉴权")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)

                            if ev.processChain.isEmpty {
                                Text("无进程链记录")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(Array(ev.processChain.enumerated()), id: \.offset) { idx, step in
                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 6) {
                                            Text(idx == 0 ? "▸" : "↳")
                                                .font(.caption.monospaced())
                                                .foregroundStyle(.secondary)
                                            Text(step.exe)
                                                .font(.caption.monospaced().bold())
                                            Text("pid \(String(step.pid))")
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(.secondary)
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1)
                                                .background(Capsule().fill(Color.primary.opacity(0.08)))
                                        }
                                        Text(step.argv.joined(separator: " "))
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(3)
                                            .truncationMode(.middle)
                                            .padding(.leading, 14)
                                    }
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(
                                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                                            .fill(Color(nsColor: .underPageBackgroundColor))
                                    )
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func stackedMeta(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(.primary)
                .lineLimit(2)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

// MARK: - Pure Native AppKit NSTableView Implementation (Activity-Monitor Architecture)

private enum AuditTableStyleTokens {
    static let monoTimeFont = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
    static let mediumCellFont = NSFont.systemFont(ofSize: 12.0, weight: .medium)
    static let monoCategoryFont = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .semibold)
    static let monoCommandFont = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
    static let pillFont = NSFont.systemFont(ofSize: 10.0, weight: .medium)

    static let agentViolet = NSColor(srgbRed: 0.64, green: 0.52, blue: 1.0, alpha: 1.0)
    static let tamperOrange = NSColor(srgbRed: 1.0, green: 0.62, blue: 0.14, alpha: 1.0)
    static let tamperOrangeBg = NSColor(srgbRed: 1.0, green: 0.62, blue: 0.14, alpha: 0.16)
    static let selectedPillBg = NSColor.white.withAlphaComponent(0.22)
    static let white92 = NSColor.white.withAlphaComponent(0.92)
    static let white95 = NSColor.white.withAlphaComponent(0.95)

    static let labelHeight: CGFloat = ceil(mediumCellFont.ascender - mediumCellFont.descender + mediumCellFont.leading) + 2
    static let pillLabelHeight: CGFloat = ceil(pillFont.ascender - pillFont.descender + pillFont.leading) + 1

    @MainActor private static let pillMeasureLabel: NSTextField = makeLabel(
        font: pillFont,
        lineBreak: .byClipping,
        alignment: .center
    )
    @MainActor private static var pillWidthCache: [Int: (text: String, labelWidth: CGFloat, containerWidth: CGFloat)] = [:]

    @MainActor
    static func pillBadgeMetrics(for redactedCount: Int) -> (text: String, labelWidth: CGFloat, containerWidth: CGFloat) {
        if let cached = pillWidthCache[redactedCount] {
            return cached
        }
        let text = "脱敏 \(String(redactedCount))"
        pillMeasureLabel.stringValue = text
        let measured = ceil(pillMeasureLabel.sizeThatFits(NSSize(width: 400, height: 24)).width) + 2
        let containerWidth = measured + 10
        if pillWidthCache.count >= 128 {
            pillWidthCache.removeAll(keepingCapacity: true)
        }
        let entry = (text: text, labelWidth: measured, containerWidth: containerWidth)
        pillWidthCache[redactedCount] = entry
        return entry
    }

    static let sparklesIcon: NSImage? = {
        let cfg = NSImage.SymbolConfiguration(pointSize: 10.5, weight: .semibold)
        let img = NSImage(systemSymbolName: "sparkles", accessibilityDescription: nil)?.withSymbolConfiguration(cfg)
        img?.isTemplate = true
        return img
    }()

    static let terminalIcon: NSImage? = {
        let cfg = NSImage.SymbolConfiguration(pointSize: 10.5, weight: .semibold)
        let img = NSImage(systemSymbolName: "terminal", accessibilityDescription: nil)?.withSymbolConfiguration(cfg)
        img?.isTemplate = true
        return img
    }()

    /// Manual-frame single-line label (`translatesAutoresizingMaskIntoConstraints = true`):
    /// skips Auto Layout `NSISEngine` and skips full-string CoreText `intrinsicContentSize` measurement on long commands.
    static func makeLabel(font: NSFont, lineBreak: NSLineBreakMode = .byTruncatingTail, alignment: NSTextAlignment = .left) -> NSTextField {
        let tf = NSTextField(labelWithString: "")
        tf.font = font
        tf.alignment = alignment
        tf.lineBreakMode = lineBreak
        tf.maximumNumberOfLines = 1
        tf.usesSingleLineMode = true
        tf.cell?.truncatesLastVisibleLine = true
        return tf
    }
}

private final class AuditSimpleTextCellView: NSTableCellView {
    private let label: NSTextField
    private let emphasizedColor: NSColor
    private var normalColor: NSColor = .labelColor
    private var appliedColor: NSColor? = nil

    init(
        identifier: NSUserInterfaceItemIdentifier,
        font: NSFont,
        lineBreak: NSLineBreakMode,
        emphasizedColor: NSColor = .white
    ) {
        self.label = AuditTableStyleTokens.makeLabel(font: font, lineBreak: lineBreak)
        self.emphasizedColor = emphasizedColor
        super.init(frame: .zero)
        self.identifier = identifier
        addSubview(label)
        self.textField = label
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let b = bounds
        let h = AuditTableStyleTokens.labelHeight
        label.frame = NSRect(
            x: 2,
            y: floor((b.height - h) * 0.5),
            width: max(0, b.width - 4),
            height: h
        )
    }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            if backgroundStyle != oldValue {
                applyColors()
            }
        }
    }

    func configure(text: String, color: NSColor) {
        if label.stringValue != text {
            label.stringValue = text
        }
        normalColor = color
        applyColors()
    }

    private func applyColors() {
        let target = (backgroundStyle == .emphasized) ? emphasizedColor : normalColor
        if appliedColor !== target && appliedColor != target {
            appliedColor = target
            label.textColor = target
        }
    }
}

private final class AuditStatusCellView: NSTableCellView {
    private let dotView = NSView()
    private let label = AuditTableStyleTokens.makeLabel(font: AuditTableStyleTokens.mediumCellFont)
    private var currentOutcome: AuditOutcome? = nil
    private var appliedOutcome: AuditOutcome? = nil
    private var appliedEmphasized: Bool? = nil

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier
        dotView.wantsLayer = true
        dotView.layer?.cornerRadius = 3.25

        addSubview(dotView)
        addSubview(label)
        self.textField = label
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let b = bounds
        let dotSize: CGFloat = 6.5
        dotView.frame = NSRect(
            x: 2,
            y: floor((b.height - dotSize) * 0.5),
            width: dotSize,
            height: dotSize
        )
        let lx: CGFloat = 2 + dotSize + 5
        let h = AuditTableStyleTokens.labelHeight
        label.frame = NSRect(
            x: lx,
            y: floor((b.height - h) * 0.5),
            width: max(0, b.width - lx - 2),
            height: h
        )
    }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            if backgroundStyle != oldValue {
                applyColors(force: false)
            }
        }
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyColors(force: true)
    }

    func configure(outcome: AuditOutcome) {
        let text = outcome.rawValue
        if label.stringValue != text {
            label.stringValue = text
        }
        currentOutcome = outcome
        applyColors(force: false)
    }

    private func applyColors(force: Bool) {
        guard let outcome = currentOutcome else { return }
        let isEmp = (backgroundStyle == .emphasized)
        if !force && appliedOutcome == outcome && appliedEmphasized == isEmp {
            return
        }
        appliedOutcome = outcome
        appliedEmphasized = isEmp
        let activeColor = isEmp ? NSColor.white : outcome.nsBadgeColor
        label.textColor = activeColor
        effectiveAppearance.performAsCurrentDrawingAppearance {
            dotView.layer?.backgroundColor = activeColor.cgColor
        }
    }
}

private final class AuditCallerCellView: NSTableCellView {
    private let iconView = NSImageView()
    private let label = AuditTableStyleTokens.makeLabel(font: AuditTableStyleTokens.mediumCellFont)
    private var isAgentCaller = false
    private var appliedIsAgent: Bool? = nil
    private var appliedEmphasized: Bool? = nil

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier
        iconView.imageScaling = .scaleProportionallyDown

        addSubview(iconView)
        addSubview(label)
        self.textField = label
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let b = bounds
        let iconSize: CGFloat = 13
        iconView.frame = NSRect(
            x: 2,
            y: floor((b.height - iconSize) * 0.5),
            width: iconSize,
            height: iconSize
        )
        let lx: CGFloat = 2 + iconSize + 4
        let h = AuditTableStyleTokens.labelHeight
        label.frame = NSRect(
            x: lx,
            y: floor((b.height - h) * 0.5),
            width: max(0, b.width - lx - 2),
            height: h
        )
    }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            if backgroundStyle != oldValue {
                applyColors()
            }
        }
    }

    func configure(caller: String, isAgent: Bool) {
        if label.stringValue != caller {
            label.stringValue = caller
        }
        let targetIcon = isAgent ? AuditTableStyleTokens.sparklesIcon : AuditTableStyleTokens.terminalIcon
        if iconView.image !== targetIcon {
            iconView.image = targetIcon
        }
        isAgentCaller = isAgent
        applyColors()
    }

    private func applyColors() {
        let isEmp = (backgroundStyle == .emphasized)
        if appliedIsAgent == isAgentCaller && appliedEmphasized == isEmp {
            return
        }
        appliedIsAgent = isAgentCaller
        appliedEmphasized = isEmp
        let color: NSColor = isEmp ? .white : (isAgentCaller ? AuditTableStyleTokens.agentViolet : .labelColor)
        label.textColor = color
        iconView.contentTintColor = color
    }
}

private final class AuditCommandCellView: NSTableCellView {
    private let commandLabel = AuditTableStyleTokens.makeLabel(font: AuditTableStyleTokens.monoCommandFont)
    private let pillContainer = NSView()
    private let pillLabel: NSTextField = {
        let tf = AuditTableStyleTokens.makeLabel(
            font: AuditTableStyleTokens.pillFont,
            lineBreak: .byClipping,
            alignment: .center
        )
        tf.cell?.truncatesLastVisibleLine = false
        return tf
    }()
    private var hasBadge = false
    private var pillContainerWidth: CGFloat = 0
    private var appliedEmphasized: Bool? = nil
    private var appliedPillEmphasized: Bool? = nil

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        pillContainer.wantsLayer = true
        pillContainer.layer?.cornerRadius = 7.5
        pillContainer.isHidden = true
        pillContainer.addSubview(pillLabel)

        addSubview(commandLabel)
        addSubview(pillContainer)
        self.textField = commandLabel
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let b = bounds
        let cmdH = AuditTableStyleTokens.labelHeight
        let cmdY = floor((b.height - cmdH) * 0.5)
        if hasBadge && pillContainerWidth > 0 {
            let pillH: CGFloat = 15
            let pillW = min(pillContainerWidth, max(0, b.width - 4))
            let pillX = max(2, b.width - 2 - pillW)
            pillContainer.frame = NSRect(
                x: pillX,
                y: floor((b.height - pillH) * 0.5),
                width: pillW,
                height: pillH
            )
            let plH = AuditTableStyleTokens.pillLabelHeight
            pillLabel.frame = NSRect(
                x: 0,
                y: floor((pillH - plH) * 0.5),
                width: pillW,
                height: plH
            )
            commandLabel.frame = NSRect(
                x: 2,
                y: cmdY,
                width: max(0, pillX - 8),
                height: cmdH
            )
        } else {
            commandLabel.frame = NSRect(
                x: 2,
                y: cmdY,
                width: max(0, b.width - 4),
                height: cmdH
            )
        }
    }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            if backgroundStyle != oldValue {
                applyColors(force: false)
            }
        }
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyColors(force: true)
    }

    @MainActor
    func configure(preview: String, redactedCount: Int) {
        if commandLabel.stringValue != preview {
            commandLabel.stringValue = preview
        }
        let showPill = redactedCount > 0
        var layoutDirty = false
        if showPill {
            let metrics = AuditTableStyleTokens.pillBadgeMetrics(for: redactedCount)
            if pillLabel.stringValue != metrics.text {
                pillLabel.stringValue = metrics.text
            }
            if pillContainerWidth != metrics.containerWidth {
                pillContainerWidth = metrics.containerWidth
                layoutDirty = true
            }
        } else if pillContainerWidth != 0 {
            pillContainerWidth = 0
            layoutDirty = true
        }
        if showPill != hasBadge {
            hasBadge = showPill
            pillContainer.isHidden = !showPill
            layoutDirty = true
        }
        if layoutDirty {
            needsLayout = true
        }
        applyColors(force: false)
    }

    private func applyColors(force: Bool) {
        let isSel = (backgroundStyle == .emphasized)
        if force || appliedEmphasized != isSel {
            appliedEmphasized = isSel
            commandLabel.textColor = isSel ? AuditTableStyleTokens.white95 : .secondaryLabelColor
        }
        if hasBadge && (force || appliedPillEmphasized != isSel) {
            appliedPillEmphasized = isSel
            pillLabel.textColor = isSel ? .white : AuditTableStyleTokens.tamperOrange
            let bg = isSel ? AuditTableStyleTokens.selectedPillBg : AuditTableStyleTokens.tamperOrangeBg
            effectiveAppearance.performAsCurrentDrawingAppearance {
                pillContainer.layer?.backgroundColor = bg.cgColor
            }
        }
    }
}

private struct NativeAuditTableView: NSViewRepresentable {
    let rows: [AuditEvent]
    @Binding var selectedEventID: UUID?
    @Binding var tableSort: AuditTableSort

    fileprivate enum ColID {
        static let time = NSUserInterfaceItemIdentifier("time")
        static let status = NSUserInterfaceItemIdentifier("status")
        static let category = NSUserInterfaceItemIdentifier("category")
        static let caller = NSUserInterfaceItemIdentifier("caller")
        static let credential = NSUserInterfaceItemIdentifier("credential")
        static let command = NSUserInterfaceItemIdentifier("command")
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = NSScrollView()
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = true
        scrollView.autohidesScrollers = true
        scrollView.drawsBackground = true
        scrollView.backgroundColor = .windowBackgroundColor
        scrollView.borderType = .noBorder

        let tableView = NSTableView()
        tableView.style = .inset
        tableView.usesAlternatingRowBackgroundColors = true
        tableView.usesAutomaticRowHeights = false
        tableView.rowHeight = 25
        tableView.intercellSpacing = NSSize(width: 10, height: 2)
        tableView.allowsMultipleSelection = false
        tableView.allowsEmptySelection = true
        tableView.allowsColumnReordering = false
        tableView.allowsColumnResizing = true
        tableView.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        tableView.backgroundColor = .windowBackgroundColor
        tableView.focusRingType = .none

        func addColumn(
            id: NSUserInterfaceItemIdentifier,
            title: String,
            sortField: AuditSortField,
            defaultAscending: Bool,
            minWidth: CGFloat,
            idealWidth: CGFloat,
            maxWidth: CGFloat
        ) {
            let col = NSTableColumn(identifier: id)
            col.title = title
            col.minWidth = minWidth
            col.width = idealWidth
            col.maxWidth = maxWidth
            col.resizingMask = (id == ColID.command) ? [.autoresizingMask, .userResizingMask] : [.userResizingMask]
            col.sortDescriptorPrototype = NSSortDescriptor(key: sortField.rawValue, ascending: defaultAscending)
            tableView.addTableColumn(col)
        }

        addColumn(id: ColID.time, title: "时间", sortField: .seq, defaultAscending: false, minWidth: 108, idealWidth: 118, maxWidth: 148)
        addColumn(id: ColID.status, title: "状态", sortField: .status, defaultAscending: true, minWidth: 78, idealWidth: 88, maxWidth: 118)
        addColumn(id: ColID.category, title: "类型", sortField: .category, defaultAscending: true, minWidth: 44, idealWidth: 50, maxWidth: 68)
        addColumn(id: ColID.caller, title: "调用者", sortField: .caller, defaultAscending: true, minWidth: 76, idealWidth: 100, maxWidth: 156)
        addColumn(id: ColID.credential, title: "凭据", sortField: .credential, defaultAscending: true, minWidth: 92, idealWidth: 132, maxWidth: 220)
        addColumn(id: ColID.command, title: "指令", sortField: .command, defaultAscending: true, minWidth: 130, idealWidth: 240, maxWidth: 2400)

        let coord = context.coordinator
        coord.tableView = tableView
        coord.rows = rows
        coord.appliedSort = tableSort

        tableView.sortDescriptors = [NSSortDescriptor(key: tableSort.field.rawValue, ascending: tableSort.ascending)]
        tableView.delegate = coord
        tableView.dataSource = coord

        scrollView.documentView = tableView
        coord.syncSelectionFromSwiftUI(selectedID: selectedEventID)
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        let coord = context.coordinator
        coord.parent = self
        guard let tableView = coord.tableView else { return }

        if coord.appliedSort != tableSort {
            coord.appliedSort = tableSort
            coord.isProgrammaticUpdate = true
            tableView.sortDescriptors = [NSSortDescriptor(key: tableSort.field.rawValue, ascending: tableSort.ascending)]
            coord.isProgrammaticUpdate = false
        }

        if Self.rowsDidChange(old: coord.rows, new: rows) {
            coord.rows = rows
            coord.isProgrammaticUpdate = true
            tableView.reloadData()
            coord.isProgrammaticUpdate = false
        }

        coord.syncSelectionFromSwiftUI(selectedID: selectedEventID)
    }

    private static func rowsDidChange(old: [AuditEvent], new: [AuditEvent]) -> Bool {
        guard old.count == new.count else { return true }
        for idx in old.indices where old[idx].id != new[idx].id {
            return true
        }
        return false
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        var parent: NativeAuditTableView
        weak var tableView: NSTableView?
        var rows: [AuditEvent] = []
        var appliedSort: AuditTableSort = AuditTableSort()
        var isProgrammaticUpdate = false

        init(parent: NativeAuditTableView) {
            self.parent = parent
        }

        func numberOfRows(in tableView: NSTableView) -> Int {
            rows.count
        }

        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            guard row >= 0, row < rows.count, let colID = tableColumn?.identifier else { return nil }
            let ev = rows[row]

            switch colID {
            case ColID.time:
                let cell = (tableView.makeView(withIdentifier: colID, owner: nil) as? AuditSimpleTextCellView)
                    ?? AuditSimpleTextCellView(
                        identifier: colID,
                        font: AuditTableStyleTokens.monoTimeFont,
                        lineBreak: .byTruncatingTail,
                        emphasizedColor: AuditTableStyleTokens.white92
                    )
                cell.configure(text: AuditHistoryView.displayTime(for: ev), color: .secondaryLabelColor)
                return cell

            case ColID.status:
                let cell = (tableView.makeView(withIdentifier: colID, owner: nil) as? AuditStatusCellView)
                    ?? AuditStatusCellView(identifier: colID)
                cell.configure(outcome: ev.outcome)
                return cell

            case ColID.category:
                let cell = (tableView.makeView(withIdentifier: colID, owner: nil) as? AuditSimpleTextCellView)
                    ?? AuditSimpleTextCellView(
                        identifier: colID,
                        font: AuditTableStyleTokens.monoCategoryFont,
                        lineBreak: .byTruncatingTail
                    )
                cell.configure(text: ev.category.rawValue, color: ev.category.nsBadgeColor)
                return cell

            case ColID.caller:
                let cell = (tableView.makeView(withIdentifier: colID, owner: nil) as? AuditCallerCellView)
                    ?? AuditCallerCellView(identifier: colID)
                cell.configure(caller: ev.resolvedCallerDisplay, isAgent: ev.isAIAgentCaller)
                return cell

            case ColID.credential:
                let cell = (tableView.makeView(withIdentifier: colID, owner: nil) as? AuditSimpleTextCellView)
                    ?? AuditSimpleTextCellView(
                        identifier: colID,
                        font: AuditTableStyleTokens.mediumCellFont,
                        lineBreak: .byTruncatingMiddle
                    )
                cell.configure(text: ev.credential, color: .labelColor)
                return cell

            case ColID.command:
                let cell = (tableView.makeView(withIdentifier: colID, owner: nil) as? AuditCommandCellView)
                    ?? AuditCommandCellView(identifier: colID)
                let preview = ev.tableCommandPreview.isEmpty ? ev.command : ev.tableCommandPreview
                cell.configure(preview: preview, redactedCount: ev.redactedCount)
                return cell

            default:
                return nil
            }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !isProgrammaticUpdate, let tv = tableView else { return }
            let idx = tv.selectedRow
            let nextID: UUID? = (idx >= 0 && idx < rows.count) ? rows[idx].id : nil
            if parent.selectedEventID != nextID {
                var tx = Transaction()
                tx.disablesAnimations = true
                withTransaction(tx) {
                    parent.selectedEventID = nextID
                }
            }
        }

        func tableView(_ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
            guard !isProgrammaticUpdate,
                  let top = tableView.sortDescriptors.first,
                  let key = top.key,
                  let field = AuditSortField(rawValue: key) else {
                return
            }
            let nextSort = AuditTableSort(field: field, ascending: top.ascending)
            if appliedSort != nextSort {
                appliedSort = nextSort
                var tx = Transaction()
                tx.disablesAnimations = true
                withTransaction(tx) {
                    parent.tableSort = nextSort
                }
            }
        }

        func syncSelectionFromSwiftUI(selectedID: UUID?) {
            guard let tv = tableView else { return }
            let targetIndex: Int = {
                guard let id = selectedID else { return -1 }
                return rows.firstIndex(where: { $0.id == id }) ?? -1
            }()
            guard tv.selectedRow != targetIndex else { return }
            isProgrammaticUpdate = true
            if targetIndex >= 0 {
                tv.selectRowIndexes(IndexSet(integer: targetIndex), byExtendingSelection: false)
            } else {
                tv.deselectAll(nil)
            }
            isProgrammaticUpdate = false
        }
    }
}
