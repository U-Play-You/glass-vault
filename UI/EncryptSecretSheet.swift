import AppKit
import LocalAuthentication
import SwiftUI

enum SecretInputMode: String, CaseIterable, Identifiable {
    case sandboxRecord = "沙盒录制"
    case credentialOverride = "凭证覆写"
    var id: String { rawValue }
}

struct EnvVarDraftRow: Identifiable, Equatable {
    let id = UUID()
    var name: String
    var value: String
}

struct FlowHostChipsView: View {
    let hosts: [String]
    var onRemove: ((String) -> Void)? = nil

    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 6)], alignment: .leading, spacing: 6) {
            ForEach(hosts, id: \.self) { host in
                HStack(spacing: 5) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 9))
                        .foregroundStyle(.green)
                    Text(host)
                        .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                    if let onRemove {
                        Spacer(minLength: 2)
                        Button {
                            onRemove(host)
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(
                    Capsule()
                        .fill(Color.green.opacity(0.14))
                        .overlay(Capsule().strokeBorder(Color.green.opacity(0.38), lineWidth: 0.7))
                )
            }
        }
    }
}

@MainActor
final class EncryptSecretViewModel: ObservableObject {
    let existingSummary: VLTFileSummary?

    @Published var inputMode: SecretInputMode = .sandboxRecord
    @Published var protection: KeyProtectionLevel = .userPresence
    @Published var proxyInjectionMode: VLTProxyInjectionMode = .auto
    @Published var selectedProtocolKind: ProxyProtocolKind = .auto
    @Published var recipeRoleOverrides: [String: ProxyFieldMapping.Role] = [:]
    @Published var customOAuthRefreshHosts: Set<String> = []
    @Published var showProtocolAdvanced: Bool = false
    @Published var fileName: String
    @Published var profileName: String
    @Published var accountLabel: String
    @Published var cliName: String
    @Published var executablePath: String
    @Published var allowedHosts: [String]
    @Published var newHostDraft: String = ""
    @Published var storeStatus: ManagedBrewStore.ManagedBrewStoreStatus = .notInstalled(prefix: ManagedBrewStore.defaultPrefix)
    @Published var showingInstallCLISheet: Bool = false
    @Published var isRunningStoreSetup: Bool = false
    @Published var storeOpLog: String = ""
    @Published var storeOpTitle: String = ""
    @Published var storeOpExitCode: Int32? = nil
    @Published var showStoreOpLog: Bool = false
    @Published var storePasswordPrompt: String? = nil

    @Published var envRows: [EnvVarDraftRow]
    @Published var loginSubcommand: String
    @Published var isRecordingLogin: Bool = false
    @Published var recordedFilePaths: [String] = []
    @Published var recordedTotalBytes: Int = 0
    @Published var errorMessage: String? = nil
    @Published var isAuthenticating: Bool = false

    var recordedFiles: [VLTSnapshotFile] = []
    private var cancelRecordingFlag = false
    private var lastAutoSuggestedFileName: String = ""
    private let secureKeyboard = SecureKeyboardGuard(activateImmediately: false)
    private var activeStoreHandle: ManagedBrewStoreRunner.RunningOperationHandle? = nil
    private var storePasswordReply: (@Sendable (String?) -> Void)? = nil

    var isEditingExisting: Bool { existingSummary != nil }

    init(existingSummary: VLTFileSummary?) {
        self.existingSummary = existingSummary
        if let existing = existingSummary, let pol = existing.vltPolicy {
            self.inputMode = (existing.effectiveCredentialKind == .envOverride) ? .credentialOverride : .sandboxRecord
            self.protection = pol.effectiveProtection
            self.proxyInjectionMode = pol.effectiveProxyInjectionMode
            self.selectedProtocolKind = pol.proxyProtocolHint ?? ((pol.effectiveProxyInjectionMode == .disabled) ? .disabled : .auto)
            self.fileName = (existing.path as NSString).lastPathComponent
            self.profileName = pol.profile ?? ""
            self.accountLabel = pol.accountLabel ?? ""
            self.cliName = pol.cli
            self.executablePath = pol.executablePath
            self.allowedHosts = pol.allowedHosts
            self.envRows = [EnvVarDraftRow(name: "", value: "")]
            self.loginSubcommand = ""
        } else {
            self.fileName = ""
            self.profileName = ""
            self.accountLabel = ""
            self.cliName = ""
            self.executablePath = ""
            self.allowedHosts = []
            self.envRows = [EnvVarDraftRow(name: "", value: "")]
            self.loginSubcommand = ""
        }
    }

    var isBoundExecutableValidOnDisk: Bool {
        let cleanCLI = cliName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanExe = executablePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanCLI.isEmpty, !cleanExe.isEmpty else { return false }
        return (try? VLTPolicy.validateManagedExecutableBindingOnDisk(cli: cleanCLI, executablePath: cleanExe)) != nil
    }

    var installedManagedBinaries: [ManagedBrewStore.ManagedCLIEntry] {
        if case .ready(let info) = storeStatus {
            return info.installedBinaries
        }
        return []
    }

    func reloadManagedStore(preferredCLI: String? = nil) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let inspected = ManagedBrewStore.inspectStatus()
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.storeStatus = inspected
                guard case .ready(let info) = inspected else { return }
                if let pref = preferredCLI,
                   let match = info.installedBinaries.first(where: { $0.cliName == pref || $0.packageName == pref }) {
                    self.selectManagedBinary(match)
                    return
                }
                let currentExe = self.executablePath.trimmingCharacters(in: .whitespacesAndNewlines)
                if !currentExe.hasPrefix(info.prefix + "/") {
                    let targetCLI = self.cliName.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !targetCLI.isEmpty,
                       let match = info.installedBinaries.first(where: { $0.cliName == targetCLI }) {
                        self.selectManagedBinary(match)
                    } else if !self.isEditingExisting, currentExe.isEmpty, let first = info.installedBinaries.first {
                        self.selectManagedBinary(first)
                    }
                }
            }
        }
    }

    func selectManagedBinary(_ entry: ManagedBrewStore.ManagedCLIEntry) {
        cliName = entry.cliName
        executablePath = entry.executablePath
        errorMessage = nil
        syncSuggestedFileNameIfAuto()
    }

    func cancelStoreOperation() {
        activeStoreHandle?.cancel()
    }

    func submitStorePassword(_ password: String) {
        let reply = storePasswordReply
        storePasswordReply = nil
        storePasswordPrompt = nil
        reply?(password)
    }

    func cancelStorePassword() {
        let reply = storePasswordReply
        storePasswordReply = nil
        storePasswordPrompt = nil
        reply?(nil)
    }

    func runStoreOperationFromSheet(_ op: ManagedBrewStoreRunner.Operation, preferredCLI: String? = nil) {
        guard !isRunningStoreSetup else { return }
        isRunningStoreSetup = true
        storeOpTitle = op.displayTitle
        storeOpLog = ""
        storeOpExitCode = nil
        showStoreOpLog = true
        errorMessage = nil
        let onHandleReady: @Sendable (ManagedBrewStoreRunner.RunningOperationHandle) -> Void = { [weak self] handle in
            guard let strongSelf = self else { return }
            Task { @MainActor in
                strongSelf.activeStoreHandle = handle
            }
        }
        let onLogUpdated: @Sendable (String) -> Void = { [weak self] updated in
            guard let strongSelf = self else { return }
            Task { @MainActor in
                strongSelf.storeOpLog = updated
            }
        }
        let onPasswordPrompt: @Sendable (String, @escaping @Sendable (String?) -> Void) -> Void = { [weak self] prompt, reply in
            guard let strongSelf = self else {
                reply(nil)
                return
            }
            Task { @MainActor in
                strongSelf.storePasswordReply = reply
                strongSelf.storePasswordPrompt = prompt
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
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.activeStoreHandle = nil
                    self.storePasswordReply = nil
                    self.storePasswordPrompt = nil
                    self.isRunningStoreSetup = false
                    self.storeOpExitCode = res.exitCode
                    if res.cancelled {
                        self.errorMessage = "\(op.displayTitle) 已停止"
                    } else if res.timedOut {
                        self.errorMessage = "\(op.displayTitle) 执行超时"
                    } else if res.exitCode != 0 {
                        self.errorMessage = "\(op.displayTitle) 未完成（exit \(res.exitCode)）"
                    }
                    self.reloadManagedStore(preferredCLI: preferredCLI)
                }
            } catch {
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.activeStoreHandle = nil
                    self.storePasswordReply = nil
                    self.storePasswordPrompt = nil
                    self.isRunningStoreSetup = false
                    self.storeOpExitCode = 1
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func syncSuggestedDefaultsForCLIChange() {
        syncSuggestedFileNameIfAuto()
    }

    func syncSuggestedFileNameIfAuto() {
        guard !isEditingExisting else { return }
        let currentFile = fileName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard currentFile.isEmpty || fileName == lastAutoSuggestedFileName else { return }

        let trimmedCLI = cliName.trimmingCharacters(in: .whitespacesAndNewlines)
        let isValidCLI = !trimmedCLI.isEmpty
            && trimmedCLI.count <= 48
            && !VLTPolicy.forbiddenConsumerBinaries.contains(trimmedCLI.lowercased())
            && trimmedCLI.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        guard isValidCLI else {
            fileName = ""
            lastAutoSuggestedFileName = ""
            return
        }

        let trimmedProf = profileName.trimmingCharacters(in: .whitespacesAndNewlines)
        let isValidProf = !trimmedProf.isEmpty
            && trimmedProf.count <= 64
            && trimmedProf.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        let suggested = isValidProf
            ? "\(trimmedCLI)-\(trimmedProf)\(VaultPaths.secretFileExtension)"
            : "\(trimmedCLI)\(VaultPaths.secretFileExtension)"
        fileName = suggested
        lastAutoSuggestedFileName = suggested
    }

    func addEnvRow() {
        envRows.append(EnvVarDraftRow(name: "", value: ""))
    }

    func removeEnvRow(id: UUID) {
        guard envRows.count > 1 else {
            envRows[0].value = ""
            return
        }
        envRows.removeAll { $0.id == id }
    }

    func addHostChip() {
        let candidate = newHostDraft.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !candidate.isEmpty else { return }
        guard HostPatternMatcher.isValidHostPattern(candidate) else {
            errorMessage = "域名格式无效：\(candidate)。请使用精确域名如 api.example.com 或泛子域如 *.example.com，禁止全网通配符 *"
            return
        }
        if !allowedHosts.contains(candidate) {
            allowedHosts.append(candidate)
        }
        newHostDraft = ""
        errorMessage = nil
    }

    func removeHostChip(_ host: String) {
        allowedHosts.removeAll { $0 == host }
    }

    func clearRecordedSnapshotOnly() {
        for idx in recordedFiles.indices {
            zeroData(&recordedFiles[idx].data)
        }
        recordedFiles.removeAll(keepingCapacity: false)
        recordedFilePaths.removeAll()
        recordedTotalBytes = 0
    }

    func enableSheetSecureKeyboard() {
        secureKeyboard.enable()
    }

    func clearSensitiveInput(endingSession: Bool = true) {
        cancelRecordingFlag = true
        if endingSession { secureKeyboard.disable() }
        for idx in envRows.indices {
            envRows[idx].value = ""
        }
        clearRecordedSnapshotOnly()
    }

    func cancelActiveRecording() {
        cancelRecordingFlag = true
        isRecordingLogin = false
    }

    func startSandboxRecording() {
        errorMessage = nil
        if !newHostDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            addHostChip()
            if errorMessage != nil { return }
        }
        let cleanCLI = cliName.trimmingCharacters(in: .whitespacesAndNewlines)
        var cleanExe = executablePath.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanExe.isEmpty, !cleanCLI.isEmpty, let managedPath = VLTPolicy.resolveManagedExecutablePath(forCLI: cleanCLI) {
            executablePath = managedPath
            cleanExe = managedPath
        }
        let cleanProf = profileName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanCLI.isEmpty, !cleanExe.isEmpty else {
            errorMessage = "请先从托管隔离仓库选择已安装的 CLI 程序"
            return
        }
        do {
            _ = try VLTPolicy.validateManagedExecutableBindingOnDisk(cli: cleanCLI, executablePath: cleanExe)
        } catch {
            errorMessage = error.localizedDescription
            return
        }

        var parsedArgs = SandboxLoginRecorder.parseLoginSubcommandArgs(loginSubcommand)
        if parsedArgs.count >= 2, parsedArgs.first == cleanCLI {
            parsedArgs.removeFirst()
        }
        clearRecordedSnapshotOnly()
        cancelRecordingFlag = false
        isRecordingLogin = true

        let vmRef = self
        let profArg: String? = cleanProf.isEmpty ? nil : cleanProf
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let res = try SandboxLoginRecorder.recordViaTerminalWindow(
                    cli: cleanCLI,
                    executablePath: cleanExe,
                    profile: profArg,
                    loginArgs: parsedArgs,
                    requireManagedStore: true,
                    isCancelled: {
                        var cancelled = false
                        DispatchQueue.main.sync {
                            cancelled = vmRef.cancelRecordingFlag
                        }
                        return cancelled
                    }
                )
                let paths = res.files.map(\.relativePath)
                let total = res.files.reduce(0) { $0 + $1.data.count }
                DispatchQueue.main.async {
                    guard !vmRef.cancelRecordingFlag else { return }
                    for host in res.observedDomains where HostPatternMatcher.isValidHostPattern(host) {
                        if HostPatternMatcher.matchesAllowedHosts(host, allowedPatterns: vmRef.allowedHosts) == nil {
                            vmRef.allowedHosts.append(host)
                        }
                    }
                    vmRef.isRecordingLogin = false
                    if res.files.isEmpty {
                        vmRef.errorMessage = "沙盒录制结束，退出码 \(res.exitCode)，未检测到新增配置文件。若该工具仅使用环境变量，可切换至凭证覆写。"
                    } else {
                        vmRef.recordedFiles = res.files
                        vmRef.recordedFilePaths = paths
                        vmRef.recordedTotalBytes = total
                        vmRef.errorMessage = nil
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    vmRef.isRecordingLogin = false
                    if !vmRef.cancelRecordingFlag {
                        vmRef.errorMessage = error.localizedDescription
                    }
                }
            }
        }
    }

    var hasNewCredentialInput: Bool {
        switch inputMode {
        case .sandboxRecord:
            return !recordedFiles.isEmpty
        case .credentialOverride:
            return envRows.contains { !$0.value.isEmpty }
        }
    }

    var isCredentialOverrideInputComplete: Bool {
        let activeRows = envRows.filter { !$0.value.isEmpty }
        guard !activeRows.isEmpty else { return false }
        return activeRows.allSatisfy { !$0.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    var canSave: Bool {
        guard !isAuthenticating, !isRecordingLogin, !isRunningStoreSetup else { return false }
        let nameOK = !fileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hostOK = !allowedHosts.isEmpty || !newHostDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard nameOK && isBoundExecutableValidOnDisk && hostOK else { return false }

        if isEditingExisting && !hasNewCredentialInput {
            // Editing policy/domains only while keeping existing encrypted snapshot
            return true
        }
        switch inputMode {
        case .sandboxRecord:
            return !recordedFiles.isEmpty
        case .credentialOverride:
            return isCredentialOverrideInputComplete
        }
    }

    enum EnvPreset: String, CaseIterable, Identifiable {
        case aws = "AWS AK/SK"
        case aliyun = "阿里云 AK/SK"
        case cloudflare = "Cloudflare Token"
        case genericToken = "通用 API Token"
        var id: String { rawValue }
    }

    func applyEnvPreset(_ preset: EnvPreset) {
        switch preset {
        case .aws:
            envRows = [
                EnvVarDraftRow(name: "AWS_ACCESS_KEY_ID", value: ""),
                EnvVarDraftRow(name: "AWS_SECRET_ACCESS_KEY", value: ""),
                EnvVarDraftRow(name: "AWS_DEFAULT_REGION", value: "us-east-1"),
            ]
            if cliName.isEmpty, let match = installedManagedBinaries.first(where: { $0.cliName == "aws" }) {
                selectManagedBinary(match)
            }
            if allowedHosts.isEmpty { allowedHosts = ["*.amazonaws.com"] }
            selectedProtocolKind = .awsSigV4
            proxyInjectionMode = .auto
        case .aliyun:
            envRows = [
                EnvVarDraftRow(name: "ALIBABA_CLOUD_ACCESS_KEY_ID", value: ""),
                EnvVarDraftRow(name: "ALIBABA_CLOUD_ACCESS_KEY_SECRET", value: ""),
                EnvVarDraftRow(name: "ALIBABA_CLOUD_REGION_ID", value: "cn-hangzhou"),
            ]
            if cliName.isEmpty, let match = installedManagedBinaries.first(where: { $0.cliName == "aliyun" }) {
                selectManagedBinary(match)
            }
            if allowedHosts.isEmpty { allowedHosts = ["*.aliyuncs.com"] }
            selectedProtocolKind = .aliyunSignature
            proxyInjectionMode = .auto
        case .cloudflare:
            envRows = [
                EnvVarDraftRow(name: "CLOUDFLARE_API_TOKEN", value: ""),
            ]
            if cliName.isEmpty, let match = installedManagedBinaries.first(where: { $0.cliName == "cli4" }) {
                selectManagedBinary(match)
            }
            if allowedHosts.isEmpty { allowedHosts = ["api.cloudflare.com"] }
            selectedProtocolKind = .headerSubstitution
            proxyInjectionMode = .auto
        case .genericToken:
            envRows = [
                EnvVarDraftRow(name: "API_TOKEN", value: ""),
            ]
            selectedProtocolKind = .headerSubstitution
            proxyInjectionMode = .auto
        }
    }

    private func draftPayloadForPreview() -> VLTSnapshotPayload? {
        switch inputMode {
        case .sandboxRecord:
            guard !recordedFiles.isEmpty else { return nil }
            return VLTSnapshotPayload(envVars: [], files: recordedFiles)
        case .credentialOverride:
            let vars = envRows
                .filter { !$0.value.isEmpty && !$0.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
                .map { VLTSnapshotEnvVar(name: $0.name.trimmingCharacters(in: .whitespacesAndNewlines), value: $0.value) }
            guard !vars.isEmpty else { return nil }
            return VLTSnapshotPayload(envVars: vars, files: [])
        }
    }

    var currentMaskedNodes: [MaskedCredentialNode] {
        guard let draft = draftPayloadForPreview() else { return [] }
        return ProxyCredentialExtractor.inspectMaskedKeyTree(payload: draft)
    }

    func buildCustomRecipeIfNeeded() -> ProxyProtocolRecipe? {
        let overrides = recipeRoleOverrides
        let hasOverrides = !overrides.isEmpty
        let hasCustomHosts = !customOAuthRefreshHosts.isEmpty
        guard hasOverrides || hasCustomHosts || (selectedProtocolKind != .auto && selectedProtocolKind != .disabled) else {
            return nil
        }
        guard hasOverrides || hasCustomHosts else { return nil }
        let nodes = currentMaskedNodes
        let mappings: [ProxyFieldMapping] = nodes.compactMap { node in
            let role = overrides[node.id] ?? node.suggestedRole ?? .ignore
            guard role != .ignore else { return nil }
            return ProxyFieldMapping(
                sourceKind: node.sourceKind,
                sourcePath: node.sourcePath,
                keyPath: node.keyPath,
                role: role
            )
        }
        return ProxyProtocolRecipe(
            protocolKind: selectedProtocolKind,
            fieldMappings: mappings,
            oauthRefreshHosts: Array(customOAuthRefreshHosts).sorted()
        )
    }

    var currentDryRunPreview: ProxyDryRunPreview? {
        guard let draft = draftPayloadForPreview() else { return nil }
        let effMode: VLTProxyInjectionMode = (selectedProtocolKind == .disabled) ? .disabled : .auto
        let mockPol = VLTPolicy(
            cli: cliName.isEmpty ? "cli" : cliName,
            executablePath: executablePath.isEmpty ? "/usr/bin/true" : executablePath,
            allowedHosts: allowedHosts.isEmpty ? ["example.com"] : allowedHosts,
            protection: protection,
            proxyInjectionMode: effMode,
            proxyProtocolHint: (selectedProtocolKind == .auto) ? nil : selectedProtocolKind
        )
        return ProxyCredentialExtractor.dryRunPreview(
            policy: mockPol,
            payload: draft,
            customRecipe: buildCustomRecipeIfNeeded()
        )
    }

    func buildVLTPolicy() throws -> VLTPolicy {
        let cleanCLI = cliName.trimmingCharacters(in: .whitespacesAndNewlines)
        var cleanExe = executablePath.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanExe.isEmpty, !cleanCLI.isEmpty, let managedPath = VLTPolicy.resolveManagedExecutablePath(forCLI: cleanCLI) {
            executablePath = managedPath
            cleanExe = managedPath
        }
        let cleanProf = profileName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanLbl = accountLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let selectedKind: VLTCredentialKind = (inputMode == .credentialOverride) ? .envOverride : .sandboxSnapshot
        let effMode: VLTProxyInjectionMode = (selectedProtocolKind == .disabled) ? .disabled : .auto
        let effHint: ProxyProtocolKind? = (selectedProtocolKind == .auto) ? nil : selectedProtocolKind
        let policy = VLTPolicy(
            cli: cleanCLI,
            executablePath: cleanExe,
            profile: cleanProf.isEmpty ? nil : cleanProf,
            accountLabel: cleanLbl.isEmpty ? nil : cleanLbl,
            allowedHosts: allowedHosts,
            credentialKind: selectedKind,
            protection: protection,
            executableIdentity: nil,
            proxyInjectionMode: effMode,
            proxyProtocolHint: effHint
        )
        let exeSnap = try policy.validateExecutableSnapshotOnDisk(
            enforceBoundIdentity: false,
            requireManagedStore: true
        )
        return policy.withExecutableIdentity(exeSnap.identity)
    }

    func buildNewSnapshotPayload() throws -> VLTSnapshotPayload {
        let customRecipe = buildCustomRecipeIfNeeded()
        switch inputMode {
        case .sandboxRecord:
            guard !recordedFiles.isEmpty else {
                throw BrokerError.malformedCredential("请先完成沙盒录制以捕获凭证配置快照")
            }
            let payload = VLTSnapshotPayload(envVars: [], files: recordedFiles, proxyRecipe: customRecipe)
            try payload.validate()
            return payload

        case .credentialOverride:
            let vars = envRows
                .filter { !$0.value.isEmpty }
                .map {
                    VLTSnapshotEnvVar(
                        name: $0.name.trimmingCharacters(in: .whitespacesAndNewlines),
                        value: $0.value
                    )
                }
            let payload = VLTSnapshotPayload(envVars: vars, files: [], proxyRecipe: customRecipe)
            try payload.validate()
            return payload
        }
    }
}

struct EncryptSecretSheet: View {
    let secretsDir: String
    let identityPath: String
    let existingSummary: VLTFileSummary?
    var leaseManager: AuthLeaseManager? = nil
    var warmSandboxManager: WarmCLISandboxManager? = nil
    var onSaved: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    @StateObject private var vm: EncryptSecretViewModel

    init(
        secretsDir: String,
        identityPath: String,
        existingSummary: VLTFileSummary? = nil,
        leaseManager: AuthLeaseManager? = nil,
        warmSandboxManager: WarmCLISandboxManager? = nil,
        onSaved: @escaping (String) -> Void
    ) {
        self.secretsDir = secretsDir
        self.identityPath = identityPath
        self.existingSummary = existingSummary
        self.leaseManager = leaseManager
        self.warmSandboxManager = warmSandboxManager
        self.onSaved = onSaved
        _vm = StateObject(wrappedValue: EncryptSecretViewModel(existingSummary: existingSummary))
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(vm.isEditingExisting ? "编辑 .vlt 账号与固定策略" : "新建自包含 .vlt 账号凭据")
                        .font(.headline)
                    Text("1 个 .vlt 对应 1 个独立账号 · Seatbelt 沙盒隔离执行 · 域名白名单与加密快照由硬件封条锁死")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Picker("模式", selection: Binding(
                    get: { vm.inputMode },
                    set: { newMode in
                        guard newMode != vm.inputMode else { return }
                        vm.clearSensitiveInput(endingSession: false)
                        vm.errorMessage = nil
                        vm.inputMode = newMode
                    }
                )) {
                    ForEach(SecretInputMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            .padding(.horizontal, 20)
            .padding(.top, 16)
            .padding(.bottom, 12)

            Divider()

            Form {
                Section("程序绑定（托管隔离仓库）") {
                    switch vm.storeStatus {
                    case .notInstalled(let prefix):
                        VStack(alignment: .leading, spacing: 8) {
                            Label("尚未初始化托管隔离 CLI 仓库（\(prefix)）", systemImage: "shippingbox.and.arrow.backward.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.orange)
                            Text("为防外部 /opt/homebrew 同用户篡改，沙盒 CLI 仅从 Glass Vault 托管的内核只读隔离仓库选择。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Button(vm.isRunningStoreSetup ? "正在初始化…" : "初始化隔离 Brew 仓库") {
                                vm.runStoreOperationFromSheet(.bootstrap)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(vm.isRunningStoreSetup)
                        }
                        .padding(.vertical, 4)

                    case .insecureConfiguration(_, let reason):
                        VStack(alignment: .leading, spacing: 8) {
                            Label("托管隔离仓库权限异常：\(reason)", systemImage: "exclamationmark.shield.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.red)
                            Button(vm.isRunningStoreSetup ? "正在修复…" : "修复只读权限") {
                                vm.runStoreOperationFromSheet(.repairPermissions)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .controlSize(.small)
                            .disabled(vm.isRunningStoreSetup)
                        }
                        .padding(.vertical, 4)

                    case .ready(let info):
                        HStack(spacing: 8) {
                            Picker("选择托管 CLI", selection: Binding(
                                get: { vm.executablePath },
                                set: { newPath in
                                    if let entry = info.installedBinaries.first(where: { $0.executablePath == newPath }) {
                                        vm.selectManagedBinary(entry)
                                    }
                                }
                            )) {
                                if !info.installedBinaries.contains(where: { $0.executablePath == vm.executablePath }) {
                                    Text("请选择已安装的托管 CLI…").tag(vm.executablePath)
                                }
                                ForEach(info.installedBinaries) { entry in
                                    let verText = entry.packageVersion.map { " · \($0)" } ?? ""
                                    let pkgText = entry.packageName.map { " (\($0)\(verText))" } ?? ""
                                    Text("\(entry.cliName)\(pkgText)").tag(entry.executablePath)
                                }
                            }
                            .disabled(vm.isRunningStoreSetup)

                            Button("安装新 CLI…") {
                                vm.showingInstallCLISheet = true
                            }
                            .controlSize(.small)
                            .fixedSize()
                            .disabled(vm.isRunningStoreSetup)
                        }

                        if vm.isBoundExecutableValidOnDisk {
                            Label("内核只读隔离 · \(vm.executablePath) (\(info.ownerName))", systemImage: "checkmark.shield.fill")
                                .font(.caption)
                                .foregroundStyle(.green)
                        } else if vm.isEditingExisting, !vm.executablePath.isEmpty {
                            HStack(spacing: 8) {
                                Label("请从托管隔离仓库重新选择 CLI 程序（原 \(vm.executablePath)）", systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption2)
                                    .foregroundStyle(.orange)
                                Spacer()
                            }
                        } else if info.installedBinaries.isEmpty {
                            Text("托管仓库尚未安装任何 CLI 工具，请点击右侧「安装新 CLI…」。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if vm.showStoreOpLog {
                        EmbeddedBrewLogCard(
                            title: vm.storeOpTitle.isEmpty ? "托管仓库日志" : vm.storeOpTitle,
                            logText: vm.storeOpLog,
                            isRunning: vm.isRunningStoreSetup,
                            exitCode: vm.storeOpExitCode,
                            height: 130,
                            onCancel: { vm.cancelStoreOperation() },
                            onClose: { vm.showStoreOpLog = false }
                        )
                        .padding(.top, 4)
                    }
                }

                Section("账号标识") {
                    TextField("文件名", text: $vm.fileName, prompt: Text("随 CLI 命令自动生成，也可自定义"))
                        .font(.system(.body, design: .monospaced))
                    TextField("账号分类", text: $vm.profileName, prompt: Text("仅在软件内区分多账号，单账号留空"))
                        .font(.system(.body, design: .monospaced))
                        .onChange(of: vm.profileName) { _, _ in
                            vm.syncSuggestedFileNameIfAuto()
                        }
                    TextField("备注名称", text: $vm.accountLabel, prompt: Text("可选备注"))
                }

                Section("生物识别保护策略") {
                    Picker("验证级别", selection: $vm.protection) {
                        ForEach(KeyProtectionLevel.allCases) { level in
                            Text(level.displayName).tag(level)
                        }
                    }
                    if vm.protection == .biometryCurrentSet {
                        Text("注意：重新录入或删改 Touch ID 指纹后，使用「仅限当前录入指纹」保护的凭据将永久失效。")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    if let preview = vm.currentDryRunPreview {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: preview.isZeroPlaintextProxy ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(preview.isZeroPlaintextProxy ? Color.green : Color.orange)
                                .padding(.top, 1)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(preview.isZeroPlaintextProxy ? "Tier 1 · 零明文代理注入" : "Tier 2 · 按需内存盘兜底")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(preview.isZeroPlaintextProxy ? Color.green : Color.orange)
                                Text(preview.summaryText)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 3)
                    } else if vm.isEditingExisting, let existingPol = vm.existingSummary?.vltPolicy {
                        let previewInfo: (icon: String, color: Color, heading: String, detail: String) = {
                            if vm.selectedProtocolKind == .disabled {
                                return ("externaldrive.fill", .orange, "Tier 2 · 按需内存盘兜底", "已关闭代理注入")
                            }
                            if vm.selectedProtocolKind != .auto {
                                return ("checkmark.shield.fill", .green, "Tier 1 · 零明文代理注入", "\(vm.selectedProtocolKind.displayName) · 手动指定")
                            }
                            let pres = existingPol.proxyEnginePresentation
                            if pres.isZeroPlaintext {
                                return ("checkmark.shield.fill", .green, "Tier 1 · 零明文代理注入", pres.title)
                            }
                            if pres.isPendingDetection {
                                return ("sparkles", .secondary, "自动识别", pres.title)
                            }
                            return ("externaldrive.fill", .orange, "Tier 2 · 按需内存盘兜底", pres.title)
                        }()
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: previewInfo.icon)
                                .foregroundStyle(previewInfo.color)
                                .padding(.top, 1)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(previewInfo.heading)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(previewInfo.color)
                                Text(previewInfo.detail)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 3)
                    }
                    DisclosureGroup("协议引擎与密文字段映射", isExpanded: $vm.showProtocolAdvanced) {
                        Picker("出口协议引擎", selection: $vm.selectedProtocolKind) {
                            ForEach(ProxyProtocolKind.allCases) { kind in
                                Text(kind.displayName).tag(kind)
                            }
                        }
                        .onChange(of: vm.selectedProtocolKind) { _, newKind in
                            vm.proxyInjectionMode = (newKind == .disabled) ? .disabled : .auto
                        }
                        let nodes = vm.currentMaskedNodes
                        if !nodes.isEmpty && vm.selectedProtocolKind != .disabled {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("脱敏键树 · 不显示明文")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                ForEach(nodes) { node in
                                    HStack(spacing: 8) {
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text("\(node.sourcePath) · \(node.keyPath)")
                                                .font(.system(size: 11, design: .monospaced))
                                                .lineLimit(1)
                                            Text(node.maskedPreview)
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Picker("", selection: Binding(
                                            get: { vm.recipeRoleOverrides[node.id] ?? node.suggestedRole ?? .ignore },
                                            set: { vm.recipeRoleOverrides[node.id] = $0 }
                                        )) {
                                            ForEach(ProxyFieldMapping.Role.allCases) { role in
                                                Text(role.displayName).tag(role)
                                            }
                                        }
                                        .labelsHidden()
                                        .frame(width: 150)
                                    }
                                }
                            }
                            .padding(.top, 4)
                        }
                        if vm.selectedProtocolKind == .oauth2Refresh && !vm.allowedHosts.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("OAuth2 刷新端点域名")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                ForEach(vm.allowedHosts, id: \.self) { host in
                                    Toggle(host, isOn: Binding(
                                        get: { vm.customOAuthRefreshHosts.contains(host) },
                                        set: { on in
                                            if on { vm.customOAuthRefreshHosts.insert(host) }
                                            else { vm.customOAuthRefreshHosts.remove(host) }
                                        }
                                    ))
                                    .font(.system(.caption, design: .monospaced))
                                }
                            }
                            .padding(.top, 4)
                        }
                        Text("命中协议时子进程与临时目录仅持有随机占位符，真实凭据锁在后台代理内存中")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("允许发往的域名") {
                    if vm.allowedHosts.isEmpty {
                        Text(
                            vm.inputMode == .sandboxRecord
                                ? "尚未添加域名 · 开始沙盒录制时将自动放行并记录访问的域名"
                                : "尚未添加域名 · 至少需要添加 1 个域名"
                        )
                        .font(.caption)
                        .foregroundStyle(vm.inputMode == .sandboxRecord ? Color.secondary : Color.orange)
                    } else {
                        FlowHostChipsView(hosts: vm.allowedHosts) { removed in
                            vm.removeHostChip(removed)
                        }
                    }

                    HStack(spacing: 8) {
                        Text("新增域名")
                            .frame(width: 72, alignment: .leading)
                        TextField("", text: $vm.newHostDraft, prompt: Text("api.example.com 或 *.example.com"))
                            .labelsHidden()
                            .multilineTextAlignment(.leading)
                            .font(.system(.body, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: .infinity)
                            .onSubmit { vm.addHostChip() }
                        Button("添加域名") {
                            vm.addHostChip()
                        }
                        .controlSize(.small)
                        .fixedSize()
                    }
                }

                Section("账号密钥内容") {
                    switch vm.inputMode {
                    case .sandboxRecord:
                        HStack(spacing: 8) {
                            Text("登录子命令")
                                .frame(width: 72, alignment: .leading)
                            TextField("", text: $vm.loginSubcommand, prompt: Text("例如 login 或 configure，按默认账号登录即可"))
                                .labelsHidden()
                                .multilineTextAlignment(.leading)
                                .font(.system(.body, design: .monospaced))
                                .textFieldStyle(.roundedBorder)
                                .frame(maxWidth: .infinity)
                                .disabled(vm.isRecordingLogin)
                            if vm.isRecordingLogin {
                                Button("取消录制", role: .destructive) {
                                    vm.cancelActiveRecording()
                                }
                                .controlSize(.small)
                                .fixedSize()
                            } else {
                                Button("开始沙盒录制…") {
                                    vm.startSandboxRecording()
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .fixedSize()
                            }
                        }

                        if vm.isRecordingLogin {
                            HStack(spacing: 8) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("已在终端拉起隔离 Seatbelt 沙盒 · 自动放行并记录访问的 HTTPS 域名，完成后自动回填并提取快照…")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        } else if !vm.recordedFilePaths.isEmpty {
                            VStack(alignment: .leading, spacing: 5) {
                                Label(
                                    "已捕获沙盒快照 · \(vm.recordedFilePaths.count) 个配置文件 · \(vm.recordedTotalBytes) B · 访问域名已同步至上方",
                                    systemImage: "checkmark.seal.fill"
                                )
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.green)

                                Text(vm.recordedFilePaths.joined(separator: "  ·  "))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                        } else if vm.isEditingExisting {
                            Text("未重新录制时保存将保留原加密快照不变；点击开始沙盒录制将自动捕获新访问的域名与配置快照覆写此 .vlt。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("所有快照在各自隔离沙盒内均作为默认账号运行，账号分类仅用于软件内区分；录制期间自动放行并同步访问的 HTTPS 域名。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }

                    case .credentialOverride:
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 6) {
                                Text("快速预设")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                ForEach(EncryptSecretViewModel.EnvPreset.allCases) { preset in
                                    Button(preset.rawValue) {
                                        vm.applyEnvPreset(preset)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                            ForEach($vm.envRows) { $row in
                                HStack(spacing: 8) {
                                    TextField("", text: $row.name, prompt: Text("变量名 如 API_TOKEN"))
                                        .labelsHidden()
                                        .font(.system(.caption, design: .monospaced))
                                        .textFieldStyle(.roundedBorder)
                                        .frame(width: 210)
                                    SecureField("", text: $row.value, prompt: Text("输入要覆写的密钥内容"))
                                        .labelsHidden()
                                        .font(.system(.caption, design: .monospaced))
                                        .textFieldStyle(.roundedBorder)
                                        .frame(maxWidth: .infinity)
                                    if vm.envRows.count > 1 {
                                        Button {
                                            vm.removeEnvRow(id: row.id)
                                        } label: {
                                            Image(systemName: "minus.circle.fill")
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        .help("移除此项")
                                    }
                                    Button {
                                        vm.addEnvRow()
                                    } label: {
                                        Image(systemName: "plus.circle.fill")
                                            .foregroundStyle(Color.accentColor)
                                    }
                                    .buttonStyle(.plain)
                                    .help("添加一组凭证变量")
                                }
                            }
                            if vm.isEditingExisting && !vm.hasNewCredentialInput {
                                Text("密钥留空直接保存将保留原加密凭证不变；填写新密钥保存即直接覆写此 .vlt。")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text("执行时在隔离沙盒内覆写注入上述凭证变量，自动清洗宿主机同名变量并对输出流实时打码。")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if let errorMessage = vm.errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Button("取消", role: .cancel) {
                    vm.clearSensitiveInput()
                    dismiss()
                }
                Spacer()
                let oldRequiresAuth = vm.isEditingExisting
                    && !vm.hasNewCredentialInput
                    && (vm.existingSummary?.vltPolicy?.effectiveProtection.requiresAuthentication ?? true)
                let saveNeedsAuth = oldRequiresAuth || vm.protection.requiresAuthentication
                Button {
                    saveWithTouchID()
                } label: {
                    if saveNeedsAuth {
                        Label(
                            vm.isEditingExisting ? "Touch ID 确认并重封存 .vlt" : "Touch ID 封签并创建 .vlt",
                            systemImage: "touchid"
                        )
                    } else {
                        Label(
                            vm.isEditingExisting ? "硬件封签并保存 .vlt" : "硬件封签并创建 .vlt",
                            systemImage: "checkmark.shield.fill"
                        )
                    }
                }
                .keyboardShortcut(.return)
                .buttonStyle(.borderedProminent)
                .disabled(!vm.canSave)
            }
            .padding(16)
        }
        .frame(width: 600, height: 650)
        .onAppear {
            vm.enableSheetSecureKeyboard()
            vm.reloadManagedStore()
        }
        .onDisappear {
            vm.clearSensitiveInput()
        }
        .sheet(
            isPresented: Binding(
                get: { vm.storePasswordPrompt != nil },
                set: { if !$0 && vm.storePasswordPrompt != nil { vm.cancelStorePassword() } }
            )
        ) {
            SudoPasswordPromptSheet(
                promptText: vm.storePasswordPrompt ?? "",
                onSubmit: { pw in vm.submitStorePassword(pw) },
                onCancel: { vm.cancelStorePassword() }
            )
        }
        .sheet(isPresented: $vm.showingInstallCLISheet) {
            InstallManagedCLISheet(
                existingPackages: {
                    if case .ready(let info) = vm.storeStatus {
                        return info.installedPackages
                    }
                    return []
                }(),
                onInstallSelected: { pkg, isCask in
                    vm.showingInstallCLISheet = false
                    vm.runStoreOperationFromSheet(.install(package: pkg, isCask: isCask), preferredCLI: pkg)
                }
            )
        }
    }

    private func saveWithTouchID() {
        vm.errorMessage = nil
        if !vm.newHostDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            vm.addHostChip()
            if vm.errorMessage != nil { return }
        }
        guard !vm.allowedHosts.isEmpty else {
            vm.errorMessage = "至少需要添加 1 个允许发往的域名"
            return
        }

        let finalName: String
        do {
            finalName = try VaultAccountService.validateSecretName(vm.fileName)
        } catch {
            vm.errorMessage = error.localizedDescription
            return
        }

        let policy: VLTPolicy
        do {
            policy = try vm.buildVLTPolicy()
        } catch {
            vm.errorMessage = error.localizedDescription
            return
        }

        let keepOldSecret = (vm.isEditingExisting && !vm.hasNewCredentialInput)
        let editedRecipe = vm.buildCustomRecipeIfNeeded()
        let newPayload: VLTSnapshotPayload?
        if !keepOldSecret {
            do {
                newPayload = try vm.buildNewSnapshotPayload()
            } catch {
                vm.errorMessage = error.localizedDescription
                return
            }
        } else {
            newPayload = nil
        }

        let hostList = policy.allowedHosts.joined(separator: ", ")
        let authReason = vm.isEditingExisting
            ? "重封存 \(finalName) 并锁定允许发往的域名 \(hostList)"
            : "封签并创建 \(finalName) · 锁定允许发往的域名 \(hostList)"

        let saveRequest = VaultAccountService.SaveRequest(
            finalName: finalName,
            policy: policy,
            newPayload: newPayload,
            editedRecipe: editedRecipe,
            existingSummary: vm.existingSummary,
            secretsDir: secretsDir,
            identityPath: identityPath,
            authReason: authReason
        )

        vm.isAuthenticating = true
        let lmRef = leaseManager
        let sbRef = warmSandboxManager

        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let result = try VaultAccountService.saveAccount(
                    saveRequest,
                    leaseManager: lmRef,
                    warmSandboxManager: sbRef
                )
                DispatchQueue.main.async {
                    vm.isAuthenticating = false
                    vm.clearSensitiveInput()
                    onSaved(result.destPath)
                    dismiss()
                }
            } catch {
                DispatchQueue.main.async {
                    vm.isAuthenticating = false
                    vm.errorMessage = error.localizedDescription
                }
            }
        }
    }
}
