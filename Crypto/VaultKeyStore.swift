import CryptoKit
import Foundation
import LocalAuthentication
import Security
import os

// MARK: - Key Protection & Vault Models (100% Hardware Secure Enclave Only)

enum KeyProtectionLevel: String, Codable, CaseIterable, Identifiable, Sendable {
    case userPresence = "user_presence"
    case biometryCurrentSet = "biometry_current_set"
    case unlockedDevice = "unlocked_device"

    static let legacyUserPresenceDisplayName = "需要 Touch ID 或系统密码"
    static let legacyUserPresenceShortLabel = "Touch ID / 密码"
    private static let companionACLMarker = Data("cwtch".utf8)

    /// Inspects a raw Secure Enclave key blob (`toid` or CryptoKit `dataRepresentation`) for the hardware `cwtch` (`companion`) ACL tag.
    static func seBlobSupportsCompanion(_ blob: Data) -> Bool {
        blob.range(of: companionACLMarker) != nil
    }

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .userPresence: return "需要 Touch ID / Watch 或系统密码 · 推荐"
        case .biometryCurrentSet: return "仅限当前录入指纹 · 严格"
        case .unlockedDevice: return "设备已解锁时免验证"
        }
    }

    var shortLabel: String {
        switch self {
        case .userPresence: return "Touch ID / Watch / 密码"
        case .biometryCurrentSet: return "仅当前指纹"
        case .unlockedDevice: return "免验证"
        }
    }

    var requiresAuthentication: Bool { self != .unlockedDevice }

    func makeSecAccessControl() throws -> SecAccessControl {
        let candidateFlags: [SecAccessControlCreateFlags]
        switch self {
        case .userPresence:
            // Hardware chip-level OR: Touch ID (`cbio`) OR Paired Apple Watch (`cwtch`) OR System Passcode (`cup`)
            candidateFlags = [
                [.biometryAny, .or, .devicePasscode, .or, .companion, .privateKeyUsage],
                [.devicePasscode, .or, .companion, .privateKeyUsage],
                [.userPresence, .privateKeyUsage],
            ]
        case .biometryCurrentSet:
            candidateFlags = [[.biometryCurrentSet, .privateKeyUsage]]
        case .unlockedDevice:
            candidateFlags = [[.privateKeyUsage]]
        }
        var lastErr: Error?
        for flags in candidateFlags {
            var err: Unmanaged<CFError>?
            if let ac = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                flags,
                &err
            ) {
                return ac
            }
            if let cfErr = err?.takeRetainedValue() {
                lastErr = cfErr
            }
        }
        throw lastErr ?? VaultStoreError.accessControlFailed
    }
}

struct VaultKeyRecord: Codable, Identifiable, Equatable, Hashable, Sendable {
    let id: UUID
    var name: String
    var comment: String?
    let algorithm: KeyAlgorithm
    var wireIdentifierOverride: String?
    let protection: KeyProtectionLevel
    var exposedToSSHAgent: Bool
    let createdAt: Date

    let publicKeyPrimary: Data
    let publicKeySecondary: Data?

    let seBlobPrimary: Data
    let seBlobSecondary: Data?
    var harnessACL: [HarnessAccessEntry]? = nil
    var harnessACLSeal: Data? = nil

    var publicKeyBlob: Data { SSHWireCodec.publicKeyBlob(for: self) }
    var sha256Fingerprint: String { SSHWireCodec.sha256Fingerprint(for: self) }
    var openSSHPublicKeyLine: String { SSHWireCodec.openSSHPublicKeyLine(for: self) }

    /// True iff this key's Secure Enclave hardware ACL embeds `cwtch` (`companion`), permitting Apple Watch unlock.
    var supportsCompanionUnlock: Bool {
        guard protection == .userPresence else { return false }
        guard KeyProtectionLevel.seBlobSupportsCompanion(seBlobPrimary) else { return false }
        if let secondary = seBlobSecondary {
            return KeyProtectionLevel.seBlobSupportsCompanion(secondary)
        }
        return true
    }

    var effectiveProtectionShortLabel: String {
        if protection == .userPresence && !supportsCompanionUnlock {
            return KeyProtectionLevel.legacyUserPresenceShortLabel
        }
        return protection.shortLabel
    }

    var effectiveProtectionDisplayName: String {
        if protection == .userPresence && !supportsCompanionUnlock {
            return KeyProtectionLevel.legacyUserPresenceDisplayName
        }
        return protection.displayName
    }

    /// Collision-free `.pub` filename stem: `<sanitized-name>-<full-uuid>.pub` (M-08, R2-L01).
    var uniquePublicKeyFileName: String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_"))
        let cleaned = name.lowercased().unicodeScalars.map { allowed.contains($0) ? Character($0) : "-" }
        let stem = String(cleaned).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        let suffix = id.uuidString.lowercased()
        return stem.isEmpty ? "key-\(suffix).pub" : "\(stem)-\(suffix).pub"
    }
}

enum VaultLoadState: Equatable, Sendable {
    case missing
    case loaded
    case loadFailed(String)
}

enum SSHACLSealStatus: Equatable, Sendable {
    case verified
    case emptyUnsealed
    case invalid
}

enum KeyMutationKind: Sendable {
    case created
    case renamed
    case exposureChanged(Bool)
    case wireIdentifierChanged
    case harnessACLChanged
    case deleted
}

// MARK: - Vault Disk Persistence Models (Self-Verifying Hardware SE Signature)

private struct VaultCanonicalPayload: Codable {
    let version: Int
    let revision: UInt64
    let keys: [VaultKeyRecord]
}

private struct VaultDiskDocumentV2: Codable {
    let version: Int
    let revision: UInt64
    let keys: [VaultKeyRecord]
    let integritySEKeyBlob: Data
    let integrityPublicKey: Data
    let signature: Data
}

enum VaultStoreError: LocalizedError {
    case secureEnclaveUnavailable
    case pqRequiresMacOS26
    case accessControlFailed
    case p384NotHardwareBacked
    case p384MissingTokenOID
    case p384RestoreFailed(String)
    case publicKeyMismatch(String)
    case p384SigningFailed(String)
    case missingKeyMaterial
    case keyNotFound
    case duplicateKeyName(String)
    case invalidInput(String)
    case vaultLockedDueToLoadFailure(String)
    case vaultTooLarge
    case integrityVerificationFailed(String)
    case backupCleanupFailed(String)
    case publicKeySyncFailed(String)

    var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable: return "Apple Silicon Secure Enclave is unavailable"
        case .pqRequiresMacOS26: return "macOS 26.0+ is required for ML-DSA hardware keys"
        case .accessControlFailed: return "Failed to create SecAccessControl"
        case .p384NotHardwareBacked: return "Refused non-Secure-Enclave P-384 key (tkid/type/size mismatch)"
        case .p384MissingTokenOID: return "Secure Enclave P-384 key did not return token object ID (toid)"
        case .p384RestoreFailed(let m): return "Failed to restore Secure Enclave P-384 key: \(m)"
        case .publicKeyMismatch(let m): return "Restored Secure Enclave public key mismatch: \(m)"
        case .p384SigningFailed(let m): return "Secure Enclave P-384 signing failed: \(m)"
        case .missingKeyMaterial: return "Vault key record is missing hardware SE blob"
        case .keyNotFound: return "Key not found in vault"
        case .duplicateKeyName(let n): return "A key named '\(n)' already exists"
        case .invalidInput(let m): return "Invalid input: \(m)"
        case .vaultLockedDueToLoadFailure(let m): return "Vault is read-only because loading vault.json failed: \(m)"
        case .vaultTooLarge: return "Vault exceeds maximum size (\(VaultLimits.maxVaultFileBytes) bytes)"
        case .integrityVerificationFailed(let m): return "Vault integrity verification failed: \(m)"
        case .backupCleanupFailed(let m): return "密钥已从主库删除并吊销租约，但清理 vault.json.bak 失败：\(m)"
        case .publicKeySyncFailed(let m): return "密钥库已保存并吊销旧租约，但同步 .pub 导出文件失败：\(m)"
        }
    }
}

// MARK: - Hardware SE P-384 Helper (Verified toid Pattern — M-02 hardened)

enum HardwareSEP384 {
    private static let tokenOIDKey = "toid" as CFString

    static func generate(accessControl: SecAccessControl) throws -> (toid: Data, x963PublicKey: Data) {
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 384,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: false,
                kSecAttrAccessControl: accessControl,
            ],
        ]
        var err: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            throw err?.takeRetainedValue() ?? VaultStoreError.p384RestoreFailed("SecKeyCreateRandomKey failed")
        }
        let keyAttrs = try verifyHardwareP384Attributes(secKey)
        guard let toid = keyAttrs[tokenOIDKey] as? Data, !toid.isEmpty else {
            throw VaultStoreError.p384MissingTokenOID
        }
        guard let pubRef = SecKeyCopyPublicKey(secKey),
              let pubData = SecKeyCopyExternalRepresentation(pubRef, &err) as Data? else {
            throw err?.takeRetainedValue() ?? VaultStoreError.p384RestoreFailed("SecKeyCopyPublicKey failed")
        }
        _ = try P384.Signing.PublicKey(x963Representation: pubData)
        return (toid, pubData)
    }

    static func restoreKey(
        toid: Data,
        expectedPublicKey: Data,
        laContext: LAContext?
    ) throws -> SecKey {
        var restoreAttrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 384,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            tokenOIDKey: toid,
        ]
        if let laContext {
            restoreAttrs[kSecUseAuthenticationContext] = laContext
            restoreAttrs[kSecUseAuthenticationUI] = kSecUseAuthenticationUISkip
        }
        var err: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(Data() as CFData, restoreAttrs as CFDictionary, &err) else {
            let cfErr = err?.takeRetainedValue()
            throw cfErr ?? VaultStoreError.p384RestoreFailed("SecKeyCreateWithData failed")
        }
        // M-02: re-verify tkid, key type, and bit size on restored key
        _ = try verifyHardwareP384Attributes(secKey)

        guard let pubRef = SecKeyCopyPublicKey(secKey),
              let restoredPub = SecKeyCopyExternalRepresentation(pubRef, &err) as Data?,
              constantTimeEqual(restoredPub, expectedPublicKey) else {
            throw VaultStoreError.publicKeyMismatch("SE P-384")
        }
        return secKey
    }

    static func sign(
        data: Data,
        toid: Data,
        expectedPublicKey: Data,
        algorithm: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA384,
        laContext: LAContext?
    ) throws -> Data {
        let secKey = try restoreKey(toid: toid, expectedPublicKey: expectedPublicKey, laContext: laContext)
        var err: Unmanaged<CFError>?
        guard let derSig = SecKeyCreateSignature(secKey, algorithm, data as CFData, &err) as Data? else {
            // Preserve underlying CFError (e.g. errSecAuthFailed / LAError) for M-04 error classification!
            if let cfErr = err?.takeRetainedValue() {
                throw cfErr as Error
            }
            throw VaultStoreError.p384SigningFailed("SecKeyCreateSignature failed")
        }
        let parsed = try P384.Signing.ECDSASignature(derRepresentation: derSig)
        return parsed.rawRepresentation
    }

    /// Performs hardware Secure Enclave P-384 ECDH (`SecKeyCopyKeyExchangeResult`) for ML-KEM-1024 + P-384 KEM (R4-M04).
    static func ecdh(
        ephemeralPublicKeyX963: Data,
        toid: Data,
        expectedPublicKey: Data,
        laContext: LAContext?
    ) throws -> Data {
        guard ephemeralPublicKeyX963.count == 97, ephemeralPublicKeyX963.first == 0x04 else {
            throw VaultStoreError.invalidInput("invalid P-384 ephemeral public key")
        }
        // R4-M04: Explicitly validate curve point, coordinate range, non-infinity, and canonical uncompressed x963 encoding via CryptoKit BEFORE SecKeyCreateWithData
        let parsedPeer: P384.KeyAgreement.PublicKey
        do {
            parsedPeer = try P384.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKeyX963)
        } catch {
            throw VaultStoreError.invalidInput("invalid P-384 curve point: \(error.localizedDescription)")
        }
        guard constantTimeEqual(parsedPeer.x963Representation, ephemeralPublicKeyX963) else {
            throw VaultStoreError.invalidInput("non-canonical P-384 ephemeral public key encoding")
        }

        let secKey = try restoreKey(toid: toid, expectedPublicKey: expectedPublicKey, laContext: laContext)
        let peerAttrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits: 384,
        ]
        var err: Unmanaged<CFError>?
        guard let peerKey = SecKeyCreateWithData(ephemeralPublicKeyX963 as CFData, peerAttrs as CFDictionary, &err) else {
            throw err?.takeRetainedValue() ?? VaultStoreError.invalidInput("invalid P-384 peer SecKey")
        }
        guard let shared = SecKeyCopyKeyExchangeResult(secKey, .ecdhKeyExchangeStandard, peerKey, [:] as CFDictionary, &err) as Data?,
              shared.count == 48,
              !shared.allSatisfy({ $0 == 0 }) else {
            if let cfErr = err?.takeRetainedValue() {
                throw cfErr as Error
            }
            throw VaultStoreError.p384SigningFailed("SE P-384 ECDH failed or produced degenerate shared secret")
        }
        return shared
    }

    @discardableResult
    private static func verifyHardwareP384Attributes(_ secKey: SecKey) throws -> [CFString: Any] {
        guard let keyAttrs = SecKeyCopyAttributes(secKey) as? [CFString: Any],
              let tkid = keyAttrs[kSecAttrTokenID] as? String,
              tkid == (kSecAttrTokenIDSecureEnclave as String),
              let keyType = keyAttrs[kSecAttrKeyType] as? String,
              keyType == (kSecAttrKeyTypeECSECPrimeRandom as String),
              let bits = keyAttrs[kSecAttrKeySizeInBits] as? Int,
              bits == 384 else {
            throw VaultStoreError.p384NotHardwareBacked
        }
        return keyAttrs
    }
}

// MARK: - Vault Key Store (100% Hardware SE — H-07, H-08, M-01, M-02, M-08, M-13)

final class VaultKeyStore: ObservableObject {
    @Published private(set) var keys: [VaultKeyRecord] = []
    @Published private(set) var loadState: VaultLoadState = .missing

    let vaultFilePath: String
    let publicKeysDir: String
    private let syncPublicKeyFilesOnLoad: Bool
    var onKeyMutated: ((UUID, KeyMutationKind) -> Void)?

    private struct ReadState {
        var keys: [VaultKeyRecord] = []
        var loadState: VaultLoadState = .missing
        var sealedSSHKeyIDs: Set<UUID> = []
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: ReadState())
    private let txLock = OSAllocatedUnfairLock() // H-08: serializes entire read-modify-write transactions
    private var integritySEKeyBlob: Data?
    private var integrityPublicKey: Data?
    private var vaultRevision: UInt64 = 0

    init(
        vaultFilePath: String = VaultPaths.vaultFilePath,
        publicKeysDir: String = VaultPaths.publicKeysDir,
        syncPublicKeyFilesOnLoad: Bool = true
    ) {
        self.vaultFilePath = vaultFilePath
        self.publicKeysDir = publicKeysDir
        self.syncPublicKeyFilesOnLoad = syncPublicKeyFilesOnLoad
        loadFromDisk()
    }

    func allKeys() -> [VaultKeyRecord] {
        stateLock.withLockUnchecked { $0.keys }
    }

    func sshExposedKeys() -> [VaultKeyRecord] {
        stateLock.withLockUnchecked { $0.keys.filter(\.exposedToSSHAgent) }
    }

    func key(matchingPublicKeyBlob blob: Data) -> VaultKeyRecord? {
        stateLock.withLockUnchecked { state in
            state.keys.first(where: { $0.exposedToSSHAgent && constantTimeEqual($0.publicKeyBlob, blob) })
        }
    }

    func key(id: UUID) -> VaultKeyRecord? {
        stateLock.withLockUnchecked { state in
            state.keys.first(where: { $0.id == id })
        }
    }

    func key(named name: String) -> VaultKeyRecord? {
        stateLock.withLockUnchecked { state in
            state.keys.first(where: { $0.name == name })
        }
    }

    func publicKeyFilePath(for record: VaultKeyRecord) -> String {
        publicKeysDir + "/\(record.uniquePublicKeyFileName)"
    }

    /// Validates every record's structure, sizes, names, wire identifiers, and RFC 10073 component non-reuse (R2-H04).
    static func validateVaultRecords(_ keys: [VaultKeyRecord]) throws {
        var seenIDs = Set<UUID>()
        var seenNames = Set<String>()
        var seenPubFiles = Set<String>()
        var seenComponentPubs = Set<Data>()
        var seenComponentBlobs = Set<Data>()

        for k in keys {
            guard seenIDs.insert(k.id).inserted else {
                throw VaultStoreError.integrityVerificationFailed("duplicate key UUID \(k.id)")
            }
            let cleanName = SSHWireCodec.sanitizeSingleLineText(k.name)
            guard !cleanName.isEmpty, cleanName == k.name else {
                throw VaultStoreError.integrityVerificationFailed("invalid key name for \(k.id)")
            }
            guard seenNames.insert(cleanName.lowercased()).inserted else {
                throw VaultStoreError.integrityVerificationFailed("duplicate key name \(k.name)")
            }
            guard seenPubFiles.insert(k.uniquePublicKeyFileName).inserted else {
                throw VaultStoreError.integrityVerificationFailed("duplicate .pub filename \(k.uniquePublicKeyFileName)")
            }
            if let override = k.wireIdentifierOverride, !override.isEmpty {
                guard SSHWireCodec.isValidSSHAlgorithmName(override) else {
                    throw VaultStoreError.integrityVerificationFailed("invalid wireIdentifierOverride \(override)")
                }
            }

            guard !k.seBlobPrimary.isEmpty else {
                throw VaultStoreError.integrityVerificationFailed("empty primary SE blob for \(k.name)")
            }
            switch k.algorithm {
            case .ecdsaP384:
                guard k.publicKeyPrimary.count == 97, k.publicKeyPrimary.first == 0x04,
                      k.publicKeySecondary == nil, k.seBlobSecondary == nil else {
                    throw VaultStoreError.integrityVerificationFailed("invalid P-384 record layout for \(k.name)")
                }
            case .ecdsaP256:
                guard k.publicKeyPrimary.count == 65, k.publicKeyPrimary.first == 0x04,
                      k.publicKeySecondary == nil, k.seBlobSecondary == nil else {
                    throw VaultStoreError.integrityVerificationFailed("invalid P-256 record layout for \(k.name)")
                }
            case .mldsa87:
                guard k.publicKeyPrimary.count == 2592,
                      k.publicKeySecondary == nil, k.seBlobSecondary == nil else {
                    throw VaultStoreError.integrityVerificationFailed("invalid ML-DSA-87 record layout for \(k.name)")
                }
            case .mldsa65:
                guard k.publicKeyPrimary.count == 1952,
                      k.publicKeySecondary == nil, k.seBlobSecondary == nil else {
                    throw VaultStoreError.integrityVerificationFailed("invalid ML-DSA-65 record layout for \(k.name)")
                }
            case .mldsa87P384:
                guard k.publicKeyPrimary.count == 2592,
                      let secPub = k.publicKeySecondary, secPub.count == 97, secPub.first == 0x04,
                      let secBlob = k.seBlobSecondary, !secBlob.isEmpty else {
                    throw VaultStoreError.integrityVerificationFailed("invalid ML-DSA-87+P-384 composite layout for \(k.name)")
                }
            }

            // RFC 10073 cross-record component non-reuse check
            guard seenComponentPubs.insert(k.publicKeyPrimary).inserted else {
                throw VaultStoreError.integrityVerificationFailed("reused primary public key component in \(k.name)")
            }
            guard seenComponentBlobs.insert(k.seBlobPrimary).inserted else {
                throw VaultStoreError.integrityVerificationFailed("reused primary SE blob in \(k.name)")
            }
            if let secPub = k.publicKeySecondary {
                guard seenComponentPubs.insert(secPub).inserted else {
                    throw VaultStoreError.integrityVerificationFailed("reused secondary public key component in \(k.name)")
                }
            }
            if let secBlob = k.seBlobSecondary {
                guard seenComponentBlobs.insert(secBlob).inserted else {
                    throw VaultStoreError.integrityVerificationFailed("reused secondary SE blob in \(k.name)")
                }
            }
        }
    }

    private static func canonicalPayloadBytes(version: Int, revision: UInt64, keys: [VaultKeyRecord]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(VaultCanonicalPayload(version: version, revision: revision, keys: keys))
    }

    /// Loads `vault.json` verifying hardware SE integrity key restoration, ECDSA signature,
    /// and full structural checks (H-07, R4-H03). Zero Keychain dependency.
    func loadFromDisk() {
        txLock.lock()
        defer { txLock.unlock() }

        var st = stat()
        if lstat(vaultFilePath, &st) != 0 && errno == ENOENT {
            publishState([], state: .missing)
            return
        }

        do {
            let (data, _) = try FileSecurity.readPrivateRegularFile(
                at: vaultFilePath,
                maxBytes: VaultLimits.maxVaultFileBytes,
                requirePrivatePermissions: true
            )
            let doc = try JSONDecoder().decode(VaultDiskDocumentV2.self, from: data)
            guard doc.version == 2, doc.revision >= 1 else {
                throw VaultStoreError.integrityVerificationFailed("unsupported vault version \(doc.version) or revision \(doc.revision)")
            }
            // R4-H03: Immediately verify hardware SE integrity key blob restores cleanly and matches doc.integrityPublicKey
            let seKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: doc.integritySEKeyBlob)
            guard constantTimeEqual(seKey.publicKey.x963Representation, doc.integrityPublicKey) else {
                throw VaultStoreError.integrityVerificationFailed("vault integrity SE key blob does not match public key")
            }
            let canonical = try Self.canonicalPayloadBytes(version: doc.version, revision: doc.revision, keys: doc.keys)
            let pubKey = try P256.Signing.PublicKey(x963Representation: doc.integrityPublicKey)
            let sig = try P256.Signing.ECDSASignature(rawRepresentation: doc.signature)
            guard pubKey.isValidSignature(sig, for: canonical) else {
                throw VaultStoreError.integrityVerificationFailed("vault.json signature verification failed")
            }

            try Self.validateVaultRecords(doc.keys)

            self.integritySEKeyBlob = doc.integritySEKeyBlob
            self.integrityPublicKey = doc.integrityPublicKey
            self.vaultRevision = doc.revision
            var verifiedSealed = Set<UUID>()
            for k in doc.keys {
                if let sealBlob = k.harnessACLSeal,
                   let msg = try? Self.sshACLSealMessage(keyID: k.id, entries: k.harnessACL ?? []),
                   SSHWireCodec.verify(signatureBlob: sealBlob, for: msg, record: k) {
                    verifiedSealed.insert(k.id)
                }
            }
            stateLock.withLockUnchecked { $0.sealedSSHKeyIDs.formUnion(verifiedSealed) }
            publishState(doc.keys, state: .loaded)
            if syncPublicKeyFilesOnLoad {
                try? syncPublicKeyStandinFiles(doc.keys)
            }
        } catch {
            SafeLog.error(category: "keystore", "failed to load vault.json (mutations blocked to prevent data loss)", detail: error.localizedDescription)
            publishState([], state: .loadFailed(error.localizedDescription))
        }
    }

    @discardableResult
    func createKey(
        name: String,
        algorithm: KeyAlgorithm,
        protection: KeyProtectionLevel,
        comment: String? = nil,
        exposedToSSHAgent: Bool? = nil,
        wireIdentifierOverride: String? = nil
    ) throws -> VaultKeyRecord {
        guard SecureEnclave.isAvailable else {
            throw VaultStoreError.secureEnclaveUnavailable
        }
        // R2-I02: Pre-check write state BEFORE generating hardware key material
        let preState = stateLock.withLockUnchecked { $0.loadState }
        if case .loadFailed(let reason) = preState {
            throw VaultStoreError.vaultLockedDueToLoadFailure(reason)
        }
        let cleanName = SSHWireCodec.sanitizeSingleLineText(name)
        guard !cleanName.isEmpty else {
            throw VaultStoreError.invalidInput("密钥名称不能为空")
        }
        let cleanComment = comment.map { SSHWireCodec.sanitizeSingleLineText($0) }
        let finalComment = (cleanComment?.isEmpty == true) ? nil : cleanComment

        let finalWireOverride: String?
        if let rawOverride = wireIdentifierOverride?.trimmingCharacters(in: .whitespacesAndNewlines), !rawOverride.isEmpty {
            guard SSHWireCodec.isValidSSHAlgorithmName(rawOverride) else {
                throw VaultStoreError.invalidInput("非法 OpenSSH 算法标识符：\(rawOverride)")
            }
            finalWireOverride = rawOverride
        } else {
            finalWireOverride = nil
        }

        let ac = try protection.makeSecAccessControl()
        let keyID = UUID()
        let expose = exposedToSSHAgent ?? algorithm.openSSHCompatibleToday

        let pubPrimary: Data
        let pubSecondary: Data?
        let seBlobPrimary: Data
        let seBlobSecondary: Data?

        switch algorithm {
        case .ecdsaP384:
            let (toid, pub) = try HardwareSEP384.generate(accessControl: ac)
            pubPrimary = pub
            pubSecondary = nil
            seBlobPrimary = toid
            seBlobSecondary = nil

        case .ecdsaP256:
            let sk = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
            pubPrimary = sk.publicKey.x963Representation
            pubSecondary = nil
            seBlobPrimary = sk.dataRepresentation
            seBlobSecondary = nil

        case .mldsa87:
            guard #available(macOS 26.0, *) else { throw VaultStoreError.pqRequiresMacOS26 }
            let sk = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac)
            pubPrimary = sk.publicKey.rawRepresentation
            pubSecondary = nil
            seBlobPrimary = sk.dataRepresentation
            seBlobSecondary = nil

        case .mldsa65:
            guard #available(macOS 26.0, *) else { throw VaultStoreError.pqRequiresMacOS26 }
            let sk = try SecureEnclave.MLDSA65.PrivateKey(accessControl: ac)
            pubPrimary = sk.publicKey.rawRepresentation
            pubSecondary = nil
            seBlobPrimary = sk.dataRepresentation
            seBlobSecondary = nil

        case .mldsa87P384:
            guard #available(macOS 26.0, *) else { throw VaultStoreError.pqRequiresMacOS26 }
            let pqSK = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac)
            let (p384Toid, p384Pub) = try HardwareSEP384.generate(accessControl: ac)
            pubPrimary = pqSK.publicKey.rawRepresentation
            pubSecondary = p384Pub
            seBlobPrimary = pqSK.dataRepresentation
            seBlobSecondary = p384Toid
        }

        let record = VaultKeyRecord(
            id: keyID,
            name: cleanName,
            comment: finalComment,
            algorithm: algorithm,
            wireIdentifierOverride: finalWireOverride,
            protection: protection,
            exposedToSSHAgent: expose,
            createdAt: Date(),
            publicKeyPrimary: pubPrimary,
            publicKeySecondary: pubSecondary,
            seBlobPrimary: seBlobPrimary,
            seBlobSecondary: seBlobSecondary
        )

        try mutateAndPersist(affectedID: keyID, kind: .created) { list in
            if list.contains(where: { $0.name.lowercased() == cleanName.lowercased() }) {
                throw VaultStoreError.duplicateKeyName(cleanName)
            }
            list.append(record)
        }
        return record
    }

    func renameKey(id: UUID, newName: String) throws {
        let clean = SSHWireCodec.sanitizeSingleLineText(newName)
        guard !clean.isEmpty else {
            throw VaultStoreError.invalidInput("新名称不能为空")
        }
        var oldPubFileToRemove: String?
        try mutateAndPersist(affectedID: id, kind: .renamed) { list in
            guard let idx = list.firstIndex(where: { $0.id == id }) else {
                throw VaultStoreError.keyNotFound
            }
            if list.contains(where: { $0.id != id && $0.name.lowercased() == clean.lowercased() }) {
                throw VaultStoreError.duplicateKeyName(clean)
            }
            oldPubFileToRemove = publicKeyFilePath(for: list[idx])
            list[idx].name = clean
        }
        if let oldPath = oldPubFileToRemove, let updated = key(id: id), oldPath != publicKeyFilePath(for: updated) {
            _ = unlink(oldPath)
        }
    }

    func setExposedToSSHAgent(id: UUID, exposed: Bool) throws {
        try mutateAndPersist(affectedID: id, kind: .exposureChanged(exposed)) { list in
            guard let idx = list.firstIndex(where: { $0.id == id }) else {
                throw VaultStoreError.keyNotFound
            }
            list[idx].exposedToSSHAgent = exposed
        }
    }

    func updateWireIdentifier(id: UUID, override: String?) throws {
        let cleaned = override?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let cleaned, !cleaned.isEmpty {
            guard SSHWireCodec.isValidSSHAlgorithmName(cleaned) else {
                throw VaultStoreError.invalidInput("非法 OpenSSH 算法标识符：\(cleaned)")
            }
        }
        try mutateAndPersist(affectedID: id, kind: .wireIdentifierChanged) { list in
            guard let idx = list.firstIndex(where: { $0.id == id }) else {
                throw VaultStoreError.keyNotFound
            }
            list[idx].wireIdentifierOverride = (cleaned?.isEmpty == true) ? nil : cleaned
        }
    }

    static func sshACLSealMessage(keyID: UUID, entries: [HarnessAccessEntry]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let jsonBytes = try encoder.encode(entries)
        var msg = Data("glassvault.org/v1/ssh-acl-seal\0".utf8)
        msg.append(Data(keyID.uuidString.lowercased().utf8))
        msg.append(0)
        msg.append(jsonBytes)
        return msg
    }

    func verifyHarnessACLSeal(for record: VaultKeyRecord) -> SSHACLSealStatus {
        let entries = record.harnessACL ?? []
        if let sealBlob = record.harnessACLSeal {
            guard let msg = try? Self.sshACLSealMessage(keyID: record.id, entries: entries),
                  SSHWireCodec.verify(signatureBlob: sealBlob, for: msg, record: record) else {
                return .invalid
            }
            stateLock.withLockUnchecked { _ = $0.sealedSSHKeyIDs.insert(record.id) }
            return .verified
        }
        let wasPreviouslySealed = stateLock.withLockUnchecked { $0.sealedSSHKeyIDs.contains(record.id) }
        if wasPreviouslySealed {
            return .invalid
        }
        return entries.isEmpty ? .emptyUnsealed : .invalid
    }

    func harnessACL(forKeyID id: UUID) -> [HarnessAccessEntry] {
        stateLock.withLockUnchecked { state in
            state.keys.first(where: { $0.id == id })?.harnessACL ?? []
        }
    }

    @discardableResult
    func mutateHarnessACL(
        keyID: UUID,
        laContext: LAContext? = nil,
        mutate: (inout [HarnessAccessEntry]) -> Bool
    ) throws -> (changed: Bool, whitelistEmpty: Bool) {
        guard let existingRecord = key(id: keyID) else {
            throw VaultStoreError.keyNotFound
        }
        let sealStatus = verifyHarnessACLSeal(for: existingRecord)
        if sealStatus == .invalid {
            throw VaultStoreError.integrityVerificationFailed("SSH ACL hardware seal verification failed")
        }

        var probeEntries = existingRecord.harnessACL ?? []
        let probeChanged = mutate(&probeEntries)
        let isWhitelistEmpty = !probeEntries.contains(where: { $0.rule == .allowAfterUnlock })
        guard probeChanged else {
            return (false, isWhitelistEmpty)
        }

        if existingRecord.protection.requiresAuthentication && laContext == nil {
            throw VaultStoreError.invalidInput("更新访问名单需要通过该密钥对应级别的硬件认证")
        }

        var didChange = false
        var finalWhitelistEmpty = true
        try mutateAndPersist(affectedID: keyID, kind: .harnessACLChanged) { list in
            guard let idx = list.firstIndex(where: { $0.id == keyID }) else {
                throw VaultStoreError.keyNotFound
            }
            let liveRecord = list[idx]
            let liveStatus = verifyHarnessACLSeal(for: liveRecord)
            if liveStatus == .invalid {
                throw VaultStoreError.integrityVerificationFailed("SSH ACL hardware seal verification failed")
            }
            var entries = liveRecord.harnessACL ?? []
            didChange = mutate(&entries)
            finalWhitelistEmpty = !entries.contains(where: { $0.rule == .allowAfterUnlock })
            guard didChange else { return }

            let msg = try Self.sshACLSealMessage(keyID: liveRecord.id, entries: entries)
            let rawSig = try self.sign(
                data: msg,
                with: liveRecord,
                laContext: liveRecord.protection.requiresAuthentication ? laContext : nil
            )
            let sealBlob = SSHWireCodec.signatureBlob(for: liveRecord, rawSignature: rawSig)
            list[idx].harnessACL = entries.isEmpty ? nil : entries
            list[idx].harnessACLSeal = sealBlob
            stateLock.withLockUnchecked { _ = $0.sealedSSHKeyIDs.insert(liveRecord.id) }
        }
        return (didChange, finalWhitelistEmpty)
    }

    func deleteKey(id: UUID) throws {
        var pubPathToDelete: String?
        try mutateAndPersist(affectedID: id, kind: .deleted) { list in
            guard let idx = list.firstIndex(where: { $0.id == id }) else {
                throw VaultStoreError.keyNotFound
            }
            pubPathToDelete = publicKeyFilePath(for: list[idx])
            list.remove(at: idx)
        }
        if let pubPathToDelete {
            _ = unlink(pubPathToDelete)
        }
    }

    /// Signs `data` strictly inside Apple Silicon Secure Enclave hardware using `laContext`.
    /// Re-verifies restored hardware public key consistency on EVERY algorithm (M-02).
    func sign(data: Data, with record: VaultKeyRecord, laContext: LAContext?) throws -> Data {
        guard SecureEnclave.isAvailable else {
            throw VaultStoreError.secureEnclaveUnavailable
        }
        // R2-I02: Pre-check write state BEFORE generating hardware key material
        let preState = stateLock.withLockUnchecked { $0.loadState }
        if case .loadFailed(let reason) = preState {
            throw VaultStoreError.vaultLockedDueToLoadFailure(reason)
        }

        switch record.algorithm {
        case .ecdsaP384:
            return try HardwareSEP384.sign(
                data: data,
                toid: record.seBlobPrimary,
                expectedPublicKey: record.publicKeyPrimary,
                algorithm: .ecdsaSignatureMessageX962SHA384,
                laContext: laContext
            )

        case .ecdsaP256:
            let sk = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: record.seBlobPrimary,
                authenticationContext: laContext
            )
            guard constantTimeEqual(sk.publicKey.x963Representation, record.publicKeyPrimary) else {
                throw VaultStoreError.publicKeyMismatch("SE P-256")
            }
            return try sk.signature(for: data).rawRepresentation

        case .mldsa87:
            guard #available(macOS 26.0, *) else { throw VaultStoreError.pqRequiresMacOS26 }
            let sk = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: record.seBlobPrimary,
                authenticationContext: laContext
            )
            guard constantTimeEqual(sk.publicKey.rawRepresentation, record.publicKeyPrimary) else {
                throw VaultStoreError.publicKeyMismatch("SE ML-DSA-87")
            }
            return try sk.signature(for: data)

        case .mldsa65:
            guard #available(macOS 26.0, *) else { throw VaultStoreError.pqRequiresMacOS26 }
            let sk = try SecureEnclave.MLDSA65.PrivateKey(
                dataRepresentation: record.seBlobPrimary,
                authenticationContext: laContext
            )
            guard constantTimeEqual(sk.publicKey.rawRepresentation, record.publicKeyPrimary) else {
                throw VaultStoreError.publicKeyMismatch("SE ML-DSA-65")
            }
            return try sk.signature(for: data)

        case .mldsa87P384:
            // draft-ietf-sshm-composite-sigs-01 / RFC 10073 (M-01 fix):
            // Both hardware SE halves sign domain-separated M' (SHA-512 pre-hash):
            // - ML-DSA-87 with context = COMPSIG-MLDSA87-ECDSA-P384-SHA512
            // - ECDSA P-384 with SHA-384 (ecdsa-with-SHA384)
            guard #available(macOS 26.0, *) else { throw VaultStoreError.pqRequiresMacOS26 }
            guard let p384Toid = record.seBlobSecondary,
                  let p384Pub = record.publicKeySecondary else {
                throw VaultStoreError.missingKeyMaterial
            }
            let mPrime = CompositeSSH.mldsa87P384.messageRepresentative(for: data)
            let label = CompositeSSH.mldsa87P384.label
            let pqSK = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: record.seBlobPrimary,
                authenticationContext: laContext
            )
            guard constantTimeEqual(pqSK.publicKey.rawRepresentation, record.publicKeyPrimary) else {
                throw VaultStoreError.publicKeyMismatch("SE ML-DSA-87 (composite)")
            }
            let pqSig = try pqSK.signature(for: mPrime, context: label)
            let p384Sig = try HardwareSEP384.sign(
                data: mPrime,
                toid: p384Toid,
                expectedPublicKey: p384Pub,
                algorithm: .ecdsaSignatureMessageX962SHA384,
                laContext: laContext
            )
            return pqSig + p384Sig
        }
    }

    // MARK: Transactional Persistence & Public Key Stand-ins (H-07, H-08, R2-H04, R2-H05, R2-M13)

    private func ensureIntegritySigningKeyLocked() throws -> (seKey: SecureEnclave.P256.Signing.PrivateKey, pubData: Data) {
        if let blob = integritySEKeyBlob, let pub = integrityPublicKey {
            let sk = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
            guard constantTimeEqual(sk.publicKey.x963Representation, pub) else {
                throw VaultStoreError.integrityVerificationFailed("integrity signing key mismatch")
            }
            return (sk, pub)
        }
        let ac = try KeyProtectionLevel.unlockedDevice.makeSecAccessControl()
        let sk = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
        let pub = sk.publicKey.x963Representation
        self.integritySEKeyBlob = sk.dataRepresentation
        self.integrityPublicKey = pub
        return (sk, pub)
    }

    private func mutateAndPersist(
        affectedID: UUID,
        kind: KeyMutationKind,
        _ mutate: (inout [VaultKeyRecord]) throws -> Void
    ) throws {
        txLock.lock()
        var committedList: [VaultKeyRecord]?
        var backupCleanupError: Error?
        var postCommitError: Error?

        do {
            let (curState, currentKeys) = stateLock.withLockUnchecked { ($0.loadState, $0.keys) }
            var copy = currentKeys

            if case .loadFailed(let reason) = curState {
                throw VaultStoreError.vaultLockedDueToLoadFailure(reason)
            }

            try mutate(&copy)
            try Self.validateVaultRecords(copy)

            let (seKey, pubData) = try ensureIntegritySigningKeyLocked()
            guard vaultRevision < UInt64.max else {
                throw VaultStoreError.integrityVerificationFailed("vault revision overflow")
            }
            let nextRevision = max(1, vaultRevision + 1)
            let canonical = try Self.canonicalPayloadBytes(version: 2, revision: nextRevision, keys: copy)
            let sig = try seKey.signature(for: canonical).rawRepresentation

            let doc = VaultDiskDocumentV2(
                version: 2,
                revision: nextRevision,
                keys: copy,
                integritySEKeyBlob: seKey.dataRepresentation,
                integrityPublicKey: pubData,
                signature: sig
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let encoded = try encoder.encode(doc)
            guard Int64(encoded.count) <= VaultLimits.maxVaultFileBytes else {
                throw VaultStoreError.vaultTooLarge
            }

            let bakPath = vaultFilePath + ".bak"
            let isDelete: Bool
            if case .deleted = kind { isDelete = true } else { isDelete = false }

            // Non-delete mutations preserve previous valid vault in .bak; deletes purge deleted key from .bak (R2-M13)
            if !isDelete,
               FileManager.default.fileExists(atPath: vaultFilePath),
               let (prevData, _) = try? FileSecurity.readPrivateRegularFile(at: vaultFilePath, maxBytes: VaultLimits.maxVaultFileBytes, requirePrivatePermissions: true) {
                _ = try? FileSecurity.atomicWritePrivateFile(prevData, to: bakPath, mode: 0o600, dirMode: 0o700)
            }

            try FileSecurity.atomicWritePrivateFile(encoded, to: vaultFilePath, mode: 0o600, dirMode: 0o700)
            self.vaultRevision = nextRevision

            publishState(copy, state: .loaded)
            // R3-M04: Trigger lease revocation BEFORE releasing txLock so no concurrent mutation interleaves
            onKeyMutated?(affectedID, kind)

            if isDelete {
                // R3-H04: Explicitly verify .bak cleanup on delete instead of silently swallowing errors
                if copy.isEmpty {
                    if unlink(bakPath) != 0 && errno != ENOENT {
                        backupCleanupError = VaultStoreError.backupCleanupFailed("unlink errno \(errno)")
                    }
                } else {
                    do {
                        try FileSecurity.atomicWritePrivateFile(encoded, to: bakPath, mode: 0o600, dirMode: 0o700)
                    } catch {
                        backupCleanupError = VaultStoreError.backupCleanupFailed(error.localizedDescription)
                    }
                }
            }

            committedList = copy
        } catch {
            txLock.unlock()
            throw error
        }
        txLock.unlock()

        if let list = committedList {
            do {
                try syncPublicKeyStandinFiles(list)
            } catch {
                postCommitError = VaultStoreError.publicKeySyncFailed(error.localizedDescription)
            }
        }
        if let backupCleanupError {
            throw backupCleanupError
        }
        if let postCommitError {
            throw postCommitError
        }
    }

    private func publishState(_ updated: [VaultKeyRecord], state: VaultLoadState) {
        stateLock.withLockUnchecked { readState in
            readState.keys = updated
            readState.loadState = state
        }
        if Thread.isMainThread {
            self.keys = updated
            self.loadState = state
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.keys = updated
                self?.loadState = state
            }
        }
    }

    private func syncPublicKeyStandinFiles(_ list: [VaultKeyRecord]) throws {
        try FileSecurity.ensurePrivateDirectory(publicKeysDir, mode: 0o700)
        for rec in list {
            let path = publicKeyFilePath(for: rec)
            let content = Data((rec.openSSHPublicKeyLine + "\n").utf8)
            // Keep publicKeysDir strictly 0700 while .pub file is 0600 (owner-only readable by ssh)
            try FileSecurity.atomicWritePrivateFile(content, to: path, mode: 0o600, dirMode: 0o700)
        }
    }
}
