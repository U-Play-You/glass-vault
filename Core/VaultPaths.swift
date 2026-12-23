import Foundation

// MARK: - Paths

enum VaultPaths {
    static let homeDir = FileManager.default.homeDirectoryForCurrentUser.path
    static let dataDir = homeDir + "/.local/share/glassvault"
    static let secretsDir = dataDir + "/secrets"
    static let defaultVLTIdentityPath = dataDir + "/se-pq-identity.txt"
    static let sealKeyPath = dataDir + "/se-seal-key.json"
    static let vaultFilePath = dataDir + "/vault.json"
    static let auditLogPath = dataDir + "/audit.sqlite"
    static let auditKeyPath = dataDir + "/audit-key.json"
    static let publicKeysDir = dataDir + "/public-keys"
    static let secretFileExtension = ".vlt"
    static let runtimeDir = homeDir + "/.local/run/glassvault"
    static let lockFilePath = runtimeDir + "/glassvault.lock"
    static let sshAgentSocketPath = runtimeDir + "/ssh-agent.sock"
    static let cliVaultSocketPath = runtimeDir + "/vault.sock"
    static let sshMuxGatewaySocketPath = runtimeDir + "/mux"
    static let sshConfigPath = homeDir + "/.ssh/config"
    static let knownHostsPath = homeDir + "/.ssh/known_hosts"

    static var bundledVaultSSHPath: String {
        let bundleHelper = Bundle.main.bundlePath + "/Contents/Helpers/vault-ssh"
        if FileManager.default.isExecutableFile(atPath: bundleHelper) {
            return bundleHelper
        }
        let installedHelper = "/Applications/Glass Vault.app/Contents/Helpers/vault-ssh"
        if FileManager.default.isExecutableFile(atPath: installedHelper) {
            return installedHelper
        }
        let devHelper = FileManager.default.currentDirectoryPath + "/build/vault-ssh"
        if FileManager.default.isExecutableFile(atPath: devHelper) {
            return devHelper
        }
        return installedHelper
    }

    /// Resolves the hardware Secure Enclave `ML-KEM-1024 + P-384` identity file for a specific `KeyProtectionLevel`,
    /// preserving `se-pq-identity.txt` for `.userPresence` so all existing `.vlt` files remain 100% compatible.
    static func vltIdentityPath(
        for protection: KeyProtectionLevel,
        baseUserPresencePath: String = defaultVLTIdentityPath
    ) -> String {
        switch protection {
        case .userPresence:
            return baseUserPresencePath
        case .biometryCurrentSet:
            if baseUserPresencePath.hasSuffix(".txt") {
                return String(baseUserPresencePath.dropLast(4)) + "-biometry.txt"
            }
            return baseUserPresencePath + ".biometry"
        case .unlockedDevice:
            if baseUserPresencePath.hasSuffix(".txt") {
                return String(baseUserPresencePath.dropLast(4)) + "-unlocked.txt"
            }
            return baseUserPresencePath + ".unlocked"
        }
    }

    /// Resolves the hardware Secure Enclave `ML-DSA-87 + P-384` outer `.vlt` seal key path for a specific `KeyProtectionLevel`,
    /// preserving `se-seal-key.json` for `.unlockedDevice` so existing unlocked-device `.vlt` files remain 100% compatible.
    static func sealKeyPath(
        for protection: KeyProtectionLevel,
        baseSealKeyPath: String = sealKeyPath
    ) -> String {
        switch protection {
        case .unlockedDevice:
            return baseSealKeyPath
        case .userPresence:
            if baseSealKeyPath.hasSuffix(".json") {
                return String(baseSealKeyPath.dropLast(5)) + "-presence.json"
            }
            return baseSealKeyPath + ".presence"
        case .biometryCurrentSet:
            if baseSealKeyPath.hasSuffix(".json") {
                return String(baseSealKeyPath.dropLast(5)) + "-biometry.json"
            }
            return baseSealKeyPath + ".biometry"
        }
    }
}

