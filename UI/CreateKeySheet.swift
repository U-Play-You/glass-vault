import SwiftUI

@MainActor
private final class CreateKeyViewModel: ObservableObject {
    @Published var name: String = ""
    @Published var algorithm: KeyAlgorithm = .ecdsaP384
    @Published var protection: KeyProtectionLevel = .userPresence
    @Published var comment: String = ""
    @Published var exposeToSSHAgent: Bool = true
    @Published var customWireID: String = ""
    @Published var showAdvanced: Bool = false
    @Published var errorMessage: String?
}

struct CreateKeySheet: View {
    @ObservedObject var keyStore: VaultKeyStore
    @Environment(\.dismiss) private var dismiss
    var onCreated: (VaultKeyRecord) -> Void

    @StateObject private var vm = CreateKeyViewModel()

    private var isSelectedAlgorithmSupportedOnOS: Bool {
        switch vm.algorithm {
        case .ecdsaP384, .ecdsaP256: return true
        case .mldsa87P384, .mldsa87, .mldsa65:
            if #available(macOS 26.0, *) { return true }
            return false
        }
    }

    var body: some View {
        VStack(alignment: .trailing, spacing: 0) {
            Form {
                Section("基本信息") {
                    TextField("密钥名称", text: $vm.name, prompt: Text("例如 work-ssh 或 signing-key"))

                    Picker("密码算法", selection: $vm.algorithm) {
                        ForEach(AlgorithmCategory.allCases, id: \.self) { category in
                            Section(category.rawValue) {
                                ForEach(KeyAlgorithm.allCases.filter { $0.category == category }) { alg in
                                    Text(alg.displayName).tag(alg)
                                }
                            }
                        }
                    }
                    .onChange(of: vm.algorithm) { _, newValue in
                        vm.exposeToSSHAgent = newValue.openSSHCompatibleToday
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        if !isSelectedAlgorithmSupportedOnOS {
                            Label(
                                "当前系统版本低于 macOS 26，硬件 Secure Enclave 暂不支持 ML-DSA 算法，请选择 ECDSA P-384 或 P-256。",
                                systemImage: "exclamationmark.octagon.fill"
                            )
                            .font(.caption)
                            .foregroundStyle(.red)
                        } else if !vm.algorithm.openSSHCompatibleToday {
                            Label(
                                "后量子 / 混合草案算法：已使用硬件 Secure Enclave 就绪，支持应用内签名自检与自定义协议名；待远端 OpenSSH 支持后可直接启用。",
                                systemImage: "sparkles"
                            )
                            .font(.caption)
                            .foregroundStyle(.orange)
                        } else if vm.algorithm.isLegacy {
                            Label(
                                "P-256 为兼容旧设备的回退曲线，新部署优先选择 ECDSA P-384 或 ML-DSA-87 + P-384。",
                                systemImage: "exclamationmark.triangle.fill"
                            )
                            .font(.caption)
                            .foregroundStyle(.orange)
                        }
                    }
                }

                Section("生物识别保护策略") {
                    Picker("验证级别", selection: $vm.protection) {
                        ForEach(KeyProtectionLevel.allCases) { level in
                            Text(level.displayName).tag(level)
                        }
                    }
                    if vm.protection == .biometryCurrentSet {
                        Text("注意：重新录入或删改 Touch ID 指纹后，使用「仅当前指纹」创建的硬件密钥将永久失效。")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }

                if vm.showAdvanced {
                    Section("高级选项") {
                        TextField("公钥注释，可选", text: $vm.comment, prompt: Text("例如：alice@glassvault"))
                        Toggle("向 SSH Agent 暴露此密钥", isOn: $vm.exposeToSSHAgent)
                        TextField(
                            "自定义 OpenSSH 算法标识符，可选",
                            text: $vm.customWireID,
                            prompt: Text(vm.algorithm.defaultSSHIdentifier)
                        )
                        Text("默认使用 \(vm.algorithm.defaultSSHIdentifier)；未来 OpenSSH 正式定稿后可随时修改标识符而无需重新生成硬件密钥。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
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
                Toggle("高级选项", isOn: $vm.showAdvanced)
                    .toggleStyle(.button)
                Spacer()
                Button("取消", role: .cancel) {
                    dismiss()
                }
                Button("创建密钥") {
                    create()
                }
                .keyboardShortcut(.return)
                .buttonStyle(.borderedProminent)
                .disabled(vm.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !isSelectedAlgorithmSupportedOnOS)
            }
            .padding()
        }
        .frame(width: 520, height: vm.showAdvanced ? 520 : 390)
    }

    private func create() {
        vm.errorMessage = nil
        do {
            let rec = try keyStore.createKey(
                name: vm.name,
                algorithm: vm.algorithm,
                protection: vm.protection,
                comment: vm.comment.isEmpty ? nil : vm.comment,
                exposedToSSHAgent: vm.exposeToSSHAgent,
                wireIdentifierOverride: vm.customWireID.isEmpty ? nil : vm.customWireID
            )
            onCreated(rec)
            dismiss()
        } catch {
            vm.errorMessage = error.localizedDescription
        }
    }
}
