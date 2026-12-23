import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Secure Enclave `.unlockedDevice` Row-Level Encrypted & Per-Day Hash-Chained Audit Cipher (`GVA1`)

struct AuditKeyDocument: Codable, Sendable {
    let version: Int
    let algorithm: String
    let seKeyBlob: Data
    let sePublicKey: Data
    let peerPublicKey: Data
    let salt: Data
}

enum AuditLogKeyProvider: Sendable {
    case hardwareSE(keyPath: String)
    case ephemeralForTesting(Data)

    static func defaultKeyPath(forLogPath logPath: String) -> String {
        if logPath == VaultPaths.auditLogPath {
            return VaultPaths.auditKeyPath
        }
        return (logPath as NSString).deletingLastPathComponent + "/audit-key.json"
    }
}

enum AuditCipherError: LocalizedError {
    case secureEnclaveUnavailable
    case missingAuditKey
    case corruptAuditKey(String)
    case invalidEnvelopeFormat
    case chainBroken
    case integrityCheckFailed
    case sequenceMismatch
    case dayBucketMismatch

    var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable:
            return "安全隔区不可用，无法解锁加密审计数据库"
        case .missingAuditKey:
            return "缺少审计日志硬件密钥文件（audit-key.json）"
        case .corruptAuditKey(let detail):
            return "审计日志硬件密钥校验失败：\(detail)"
        case .invalidEnvelopeFormat:
            return "审计记录密文格式异常"
        case .chainBroken:
            return "审计数据库哈希链断裂（疑似被删行、截断或重排）"
        case .integrityCheckFailed:
            return "审计记录密文完整性校验失败（疑似被篡改）"
        case .sequenceMismatch:
            return "审计记录序号与密文载荷不一致（疑似被篡改）"
        case .dayBucketMismatch:
            return "审计记录日期桶与密文时间戳不一致（疑似被篡改）"
        }
    }
}

final class AuditLogCipher: @unchecked Sendable {
    static let magicBytes = Data("GVA1".utf8)
    static let zeroHash = Data(repeating: 0, count: 32)
    private static let encInfo = Data("glassvault.org/audit/v1/aes256gcm".utf8)
    private static let chainInfo = Data("glassvault.org/audit/v1/hmac-sha256-chain".utf8)

    private let encKey: SymmetricKey
    private let chainKey: SymmetricKey

    private init(encKey: SymmetricKey, chainKey: SymmetricKey) {
        self.encKey = encKey
        self.chainKey = chainKey
    }

    /// Deterministic UTC `YYYYMMDD` bucket (timezone-invariant so traveling never splits a day's chain).
    static func utcDayKey(forEpochMs epochMs: Int64) -> Int {
        var sec = time_t(epochMs >= 0 ? epochMs / 1000 : (epochMs - 999) / 1000)
        var tmVal = tm()
        gmtime_r(&sec, &tmVal)
        let year = Int(tmVal.tm_year) + 1900
        let month = Int(tmVal.tm_mon) + 1
        let day = Int(tmVal.tm_mday)
        return year * 10_000 + month * 100 + day
    }

    static func deriveKeys(sharedSecretData: Data, salt: Data) -> (encKey: SymmetricKey, chainKey: SymmetricKey) {
        let ikm = SymmetricKey(data: sharedSecretData)
        let enc = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: encInfo,
            outputByteCount: 32
        )
        let chain = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: chainInfo,
            outputByteCount: 32
        )
        return (enc, chain)
    }

    /// Loads or creates the `.unlockedDevice` Secure Enclave P-256 key-agreement material.
    /// When `createIfMissing` is `false` (loading an existing database with rows), a missing key file fails closed.
    static func open(provider: AuditLogKeyProvider, createIfMissing: Bool) throws -> AuditLogCipher {
        switch provider {
        case .ephemeralForTesting(let seed):
            guard seed.count >= 32 else {
                throw AuditCipherError.corruptAuditKey("test seed too short")
            }
            let salt = Data(SHA256.hash(data: Data("glassvault.org/audit/v1/test-salt".utf8) + seed))
            let (enc, chain) = deriveKeys(sharedSecretData: seed, salt: salt)
            return AuditLogCipher(encKey: enc, chainKey: chain)

        case .hardwareSE(let keyPath):
            guard SecureEnclave.isAvailable else {
                throw AuditCipherError.secureEnclaveUnavailable
            }
            let doc = try loadOrCreateHardwareKeyDocument(at: keyPath, createIfMissing: createIfMissing)
            let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: doc.seKeyBlob)
            guard constantTimeEqual(seKey.publicKey.x963Representation, doc.sePublicKey) else {
                throw AuditCipherError.corruptAuditKey("SE public key mismatch")
            }
            let peerPub = try P256.KeyAgreement.PublicKey(x963Representation: doc.peerPublicKey)
            let shared = try seKey.sharedSecretFromKeyAgreement(with: peerPub)
            var sharedData = shared.withUnsafeBytes { Data($0) }
            defer { zeroData(&sharedData) }
            let (enc, chain) = deriveKeys(sharedSecretData: sharedData, salt: doc.salt)
            return AuditLogCipher(encKey: enc, chainKey: chain)
        }
    }

    private static func loadOrCreateHardwareKeyDocument(at keyPath: String, createIfMissing: Bool) throws -> AuditKeyDocument {
        var st = stat()
        if lstat(keyPath, &st) == 0 {
            let (raw, _) = try FileSecurity.readPrivateRegularFile(
                at: keyPath,
                maxBytes: VaultLimits.maxIdentityFileBytes,
                requirePrivatePermissions: true
            )
            let doc = try JSONDecoder().decode(AuditKeyDocument.self, from: raw)
            guard doc.version == 1,
                  doc.algorithm == "se-p256-ecdh-hkdf-sha256",
                  doc.sePublicKey.count == 65,
                  doc.peerPublicKey.count == 65,
                  doc.salt.count == 32 else {
                throw AuditCipherError.corruptAuditKey("malformed key document")
            }
            return doc
        }
        guard errno == ENOENT else {
            throw AuditCipherError.corruptAuditKey("lstat errno \(errno)")
        }
        guard createIfMissing else {
            throw AuditCipherError.missingAuditKey
        }

        let ac = try KeyProtectionLevel.unlockedDevice.makeSecAccessControl()
        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl: ac)
        let sePub = seKey.publicKey.x963Representation
        // Ephemeral peer private scalar is discarded immediately; only its public point is persisted.
        let ephemeralPeer = P256.KeyAgreement.PrivateKey()
        let peerPub = ephemeralPeer.publicKey.x963Representation
        let salt = VLTContainerEngine.randomBytes(count: 32)

        let doc = AuditKeyDocument(
            version: 1,
            algorithm: "se-p256-ecdh-hkdf-sha256",
            seKeyBlob: seKey.dataRepresentation,
            sePublicKey: sePub,
            peerPublicKey: peerPub,
            salt: salt
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let encoded = try encoder.encode(doc)

        do {
            try FileSecurity.atomicWritePrivateFile(
                encoded,
                to: keyPath,
                mode: 0o600,
                dirMode: 0o700,
                exclusiveCreate: true
            )
            return doc
        } catch FileSecurityError.fileAlreadyExists {
            return try loadOrCreateHardwareKeyDocument(at: keyPath, createIfMissing: false)
        }
    }

    private static func makeRowAAD(seq: UInt64, dayKey: UInt32, prevHash: Data) -> Data {
        var aad = Data(capacity: 4 + 8 + 4 + 32)
        aad.append(magicBytes)
        var seqBE = seq.bigEndian
        withUnsafeBytes(of: &seqBE) { aad.append(contentsOf: $0) }
        var dayBE = dayKey.bigEndian
        withUnsafeBytes(of: &dayBE) { aad.append(contentsOf: $0) }
        aad.append(prevHash)
        return aad
    }

    private func computeEntryHash(aad: Data, gcmCombined: Data) -> Data {
        var macInput = Data(capacity: aad.count + gcmCombined.count)
        macInput.append(aad)
        macInput.append(gcmCombined)
        return Data(HMAC<SHA256>.authenticationCode(for: macInput, using: chainKey))
    }

    func sealRow(plaintextJSON: Data, seq: Int, dayKey: Int, prevHash: Data) throws -> (payload: Data, entryHash: Data) {
        guard seq > 0, dayKey > 0, prevHash.count == 32 else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
        let aad = Self.makeRowAAD(seq: UInt64(seq), dayKey: UInt32(dayKey), prevHash: prevHash)
        let box = try AES.GCM.seal(plaintextJSON, using: encKey, authenticating: aad)
        guard let combined = box.combined else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
        let entryHash = computeEntryHash(aad: aad, gcmCombined: combined)
        return (combined, entryHash)
    }

    func openRow(
        seq: Int,
        dayKey: Int,
        prevHash: Data,
        entryHash: Data,
        payload: Data,
        expectedPrevHash: Data
    ) throws -> Data {
        guard seq > 0, dayKey > 0,
              prevHash.count == 32,
              entryHash.count == 32,
              expectedPrevHash.count == 32,
              payload.count >= 28 else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
        guard constantTimeEqual(prevHash, expectedPrevHash) else {
            throw AuditCipherError.chainBroken
        }
        let aad = Self.makeRowAAD(seq: UInt64(seq), dayKey: UInt32(dayKey), prevHash: prevHash)
        let expectedEntryHash = computeEntryHash(aad: aad, gcmCombined: payload)
        guard constantTimeEqual(entryHash, expectedEntryHash) else {
            throw AuditCipherError.integrityCheckFailed
        }
        do {
            let box = try AES.GCM.SealedBox(combined: payload)
            return try AES.GCM.open(box, using: encKey, authenticating: aad)
        } catch {
            throw AuditCipherError.integrityCheckFailed
        }
    }
}
