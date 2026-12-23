import CryptoKit
import Foundation
import LocalAuthentication
import Security

// MARK: - Errors & Models

enum VLTContainerError: LocalizedError {
    case secureEnclaveUnavailable
    case pqUnavailable
    case invalidIdentity(String)
    case invalidRecipient(String)
    case invalidHeader(String)
    case invalidStanza(String)
    case noMatchingIdentity
    case headerMACMismatch
    case payloadAuthenticationFailed(String)

    var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable: return "Secure Enclave is not available on this device"
        case .pqUnavailable: return "macOS 26.0+ and a post-quantum Secure Enclave identity are required"
        case .invalidIdentity(let m): return "Invalid SE identity: \(m)"
        case .invalidRecipient(let m): return "Invalid SE recipient: \(m)"
        case .invalidHeader(let m): return "Invalid GVLT v2 header: \(m)"
        case .invalidStanza(let m): return "Invalid GVLT stanza: \(m)"
        case .noMatchingIdentity: return "No identity matched any recipient stanza"
        case .headerMACMismatch: return "GVLT header MAC verification failed"
        case .payloadAuthenticationFailed(let m): return "GVLT payload decryption failed: \(m)"
        }
    }
}

enum ContainerVersion: Equatable, Sendable {
    case glassVaultV2

    var fileKeySize: Int { 32 }
    var macSize: Int { 48 }
    var payloadSaltSize: Int { 32 }
}

enum EncryptionPolicy: Sendable {
    /// Native GVLT v2 (`glassvault.org/v2`): ML-KEM-1024 + P-384 + 256-bit file key + SHA-384.
    case nativeGVLTv2
}

enum VLTStanzaType: String, Sendable {
    case mlkem1024p384v2 = "mlkem1024p384v2"

    var shareSize: Int { 1568 + 97 }
    var isPostQuantum: Bool { true }
    var isLevel5PostQuantum: Bool { true }
    var badgeText: String { "VLTv2 · ML-KEM-1024+P384 · 256-bit" }
}

/// Unverified header classification shown in UI before Header MAC verification (M-11, R2-M14).
enum VLTHeaderSecurityClass: String, Sendable, Equatable {
    case unverifiedGVLTv2 = "VLT v2 · ML-KEM-1024+P384 · 256-bit · 未验证"
    case unverifiedUnsupported = "未知格式"

    var shortBadge: String {
        switch self {
        case .unverifiedGVLTv2: return "VLTv2 · 256-bit · 未验证"
        case .unverifiedUnsupported: return "未知格式"
        }
    }
}

struct VLTStanza: Equatable, Sendable {
    let type: String
    let args: [String]
    let body: Data
}

struct VLTHeader: Sendable {
    let version: ContainerVersion
    let stanzas: [VLTStanza]
    let mac: Data
    let headerWithoutMAC: Data
    let vltPolicy: VLTPolicy?
}

enum GVLTSealStatus: Equatable, Sendable {
    case verified
    case unsigned
    case invalid(String)
}

struct GVLTSealKeyDocument: Codable, Sendable {
    let version: Int
    let algorithm: String
    let protection: KeyProtectionLevel?
    let mldsa87SEBlob: Data
    let mldsa87PublicKey: Data
    let p384Toid: Data
    let p384PublicKey: Data

    var effectiveProtection: KeyProtectionLevel {
        protection ?? .unlockedDevice
    }
}

/// Hardware Secure Enclave ML-DSA-87 + P-384 integrity seal engine for `.vlt` files,
/// matched 1:1 with each credential's `KeyProtectionLevel` (`.unlockedDevice` / `.userPresence` / `.biometryCurrentSet`).
/// Signs the full GVLT v2 container + optional `GVLTACL1` trailer so UI, CLI list, and pre-Touch-ID HUD can
/// cryptographically verify authenticity & integrity via public keys BEFORE invoking decryption keys, while
/// preventing any same-user process from silently re-signing ACLs on protected `.vlt` files.
enum GVLTSealEngine {
    static let magic = Data("GVLTSIG1".utf8)
    static let keyIDSize = 32
    static let pqSigSize = 4627
    static let p384SigSize = 96
    static let sealBodySize = keyIDSize + pqSigSize + p384SigSize // 4755 bytes
    static let totalTrailerSize = sealBodySize + 4 + 8            // 4767 bytes

    typealias SealPublicKeys = (keyID: Data, mldsa87PK: Data, p384PK: Data)

    struct SealKeyRing: Sendable {
        let unlocked: SealPublicKeys?
        let userPresence: SealPublicKeys?
        let biometryCurrentSet: SealPublicKeys?

        func keys(for protection: KeyProtectionLevel) -> SealPublicKeys? {
            switch protection {
            case .unlockedDevice: return unlocked
            case .userPresence: return userPresence
            case .biometryCurrentSet: return biometryCurrentSet
            }
        }
    }

    static func keyID(mldsa87PK: Data, p384PK: Data) -> Data {
        Data(SHA256.hash(data: mldsa87PK + p384PK))
    }

    static func sealDigest(for coreBytes: Data) -> Data {
        Data("glassvault.org/v2/seal/mldsa87-p384".utf8) + Data(SHA384.hash(data: coreBytes))
    }

    static func hasTrailer(_ data: Data) -> Bool {
        data.count >= 12 && data.suffix(8) == magic
    }

    @discardableResult
    static func ensureSealKey(
        for protection: KeyProtectionLevel = .unlockedDevice,
        baseSealKeyPath: String = VaultPaths.sealKeyPath
    ) throws -> GVLTSealKeyDocument {
        guard SecureEnclave.isAvailable else {
            throw VLTContainerError.secureEnclaveUnavailable
        }
        guard #available(macOS 26.0, *) else {
            throw VLTContainerError.pqUnavailable
        }

        let path = VaultPaths.sealKeyPath(for: protection, baseSealKeyPath: baseSealKeyPath)
        var st = stat()
        if lstat(path, &st) == 0 {
            return try loadAndVerifySealKey(at: path, expectedProtection: protection)
        }

        let ac = try protection.makeSecAccessControl()
        let pqKey = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac)
        let pqPK = pqKey.publicKey.rawRepresentation
        guard pqPK.count == 2592 else {
            throw VLTContainerError.invalidIdentity("unexpected ML-DSA-87 public key size \(pqPK.count)")
        }
        let (p384Toid, p384PK) = try HardwareSEP384.generate(accessControl: ac)
        guard p384PK.count == 97 else {
            throw VLTContainerError.invalidIdentity("unexpected P-384 public key size \(p384PK.count)")
        }

        let doc = GVLTSealKeyDocument(
            version: 1,
            algorithm: "mldsa87-p384",
            protection: protection,
            mldsa87SEBlob: pqKey.dataRepresentation,
            mldsa87PublicKey: pqPK,
            p384Toid: p384Toid,
            p384PublicKey: p384PK
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let encoded = try encoder.encode(doc)

        do {
            try FileSecurity.atomicWritePrivateFile(
                encoded,
                to: path,
                mode: 0o600,
                dirMode: 0o700,
                exclusiveCreate: true
            )
            return doc
        } catch FileSecurityError.fileAlreadyExists {
            return try loadAndVerifySealKey(at: path, expectedProtection: protection)
        }
    }

    private static func loadAndVerifySealKey(at path: String, expectedProtection: KeyProtectionLevel) throws -> GVLTSealKeyDocument {
        guard #available(macOS 26.0, *) else {
            throw VLTContainerError.pqUnavailable
        }
        let (raw, _) = try FileSecurity.readPrivateRegularFile(
            at: path,
            maxBytes: VaultLimits.maxIdentityFileBytes,
            requirePrivatePermissions: true
        )
        let doc = try JSONDecoder().decode(GVLTSealKeyDocument.self, from: raw)
        guard doc.version == 1,
              doc.algorithm == "mldsa87-p384",
              doc.effectiveProtection == expectedProtection,
              doc.mldsa87PublicKey.count == 2592,
              doc.p384PublicKey.count == 97 else {
            throw VLTContainerError.invalidIdentity("malformed seal key for \(expectedProtection.rawValue)")
        }
        let pqKey = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: doc.mldsa87SEBlob)
        guard constantTimeEqual(pqKey.publicKey.rawRepresentation, doc.mldsa87PublicKey) else {
            throw VLTContainerError.invalidIdentity("seal ML-DSA-87 hardware key mismatch")
        }
        _ = try HardwareSEP384.restoreKey(toid: doc.p384Toid, expectedPublicKey: doc.p384PublicKey, laContext: nil)
        return doc
    }

    static func verifiedPublicKeys(
        for protection: KeyProtectionLevel = .unlockedDevice,
        baseSealKeyPath: String = VaultPaths.sealKeyPath
    ) throws -> SealPublicKeys {
        let path = VaultPaths.sealKeyPath(for: protection, baseSealKeyPath: baseSealKeyPath)
        let doc = try loadAndVerifySealKey(at: path, expectedProtection: protection)
        let id = keyID(mldsa87PK: doc.mldsa87PublicKey, p384PK: doc.p384PublicKey)
        return (id, doc.mldsa87PublicKey, doc.p384PublicKey)
    }

    static func verifiedKeyRing(baseSealKeyPath: String = VaultPaths.sealKeyPath) -> SealKeyRing {
        func loadIfExists(_ prot: KeyProtectionLevel) -> SealPublicKeys? {
            let p = VaultPaths.sealKeyPath(for: prot, baseSealKeyPath: baseSealKeyPath)
            var st = stat()
            guard lstat(p, &st) == 0 else { return nil }
            return try? verifiedPublicKeys(for: prot, baseSealKeyPath: baseSealKeyPath)
        }
        return SealKeyRing(
            unlocked: loadIfExists(.unlockedDevice),
            userPresence: loadIfExists(.userPresence),
            biometryCurrentSet: loadIfExists(.biometryCurrentSet)
        )
    }

    static func loadPublicKeys(
        for protection: KeyProtectionLevel = .unlockedDevice,
        baseSealKeyPath: String = VaultPaths.sealKeyPath
    ) -> SealPublicKeys? {
        let path = VaultPaths.sealKeyPath(for: protection, baseSealKeyPath: baseSealKeyPath)
        guard let (raw, _) = try? FileSecurity.readPrivateRegularFile(
            at: path,
            maxBytes: VaultLimits.maxIdentityFileBytes,
            requirePrivatePermissions: true
        ),
        let doc = try? JSONDecoder().decode(GVLTSealKeyDocument.self, from: raw),
        doc.version == 1,
        doc.algorithm == "mldsa87-p384",
        doc.effectiveProtection == protection,
        doc.mldsa87PublicKey.count == 2592,
        doc.p384PublicKey.count == 97 else {
            return nil
        }
        let kid = keyID(mldsa87PK: doc.mldsa87PublicKey, p384PK: doc.p384PublicKey)
        return (kid, doc.mldsa87PublicKey, doc.p384PublicKey)
    }

    static func loadKeyRing(baseSealKeyPath: String = VaultPaths.sealKeyPath) -> SealKeyRing {
        SealKeyRing(
            unlocked: loadPublicKeys(for: .unlockedDevice, baseSealKeyPath: baseSealKeyPath),
            userPresence: loadPublicKeys(for: .userPresence, baseSealKeyPath: baseSealKeyPath),
            biometryCurrentSet: loadPublicKeys(for: .biometryCurrentSet, baseSealKeyPath: baseSealKeyPath)
        )
    }

    private static func verifySignatures(coreBytes: Data, pqSig: Data, p384Sig: Data, pub: SealPublicKeys) -> GVLTSealStatus {
        guard #available(macOS 26.0, *) else {
            return .invalid("macOS 26+ required for ML-DSA-87 verification")
        }
        let digest = sealDigest(for: coreBytes)
        do {
            let pqPub = try MLDSA87.PublicKey(rawRepresentation: pub.mldsa87PK)
            let p384Pub = try P384.Signing.PublicKey(x963Representation: pub.p384PK)
            let p384ParsedSig = try P384.Signing.ECDSASignature(rawRepresentation: p384Sig)
            let pqOK = pqPub.isValidSignature(pqSig, for: digest)
            let p384OK = p384Pub.isValidSignature(p384ParsedSig, for: digest)
            if pqOK && p384OK {
                return .verified
            }
            return .invalid("hardware seal signature mismatch")
        } catch {
            return .invalid("seal verification error: \(error.localizedDescription)")
        }
    }

    static func stripAndInspectSeal(
        _ data: Data,
        sealKeyPath: String = VaultPaths.sealKeyPath
    ) -> (coreData: Data, status: GVLTSealStatus) {
        guard hasTrailer(data) else { return (data, .unsigned) }
        return stripAndInspectSeal(data, keyRing: loadKeyRing(baseSealKeyPath: sealKeyPath))
    }

    static func stripAndInspectSeal(
        _ data: Data,
        keyRing: SealKeyRing
    ) -> (coreData: Data, status: GVLTSealStatus) {
        guard hasTrailer(data) else {
            return (data, .unsigned)
        }
        let base = data.startIndex
        let count = data.count
        let lenOff = base + count - 12
        let sealLen = (UInt32(data[lenOff]) << 24)
            | (UInt32(data[lenOff + 1]) << 16)
            | (UInt32(data[lenOff + 2]) << 8)
            | UInt32(data[lenOff + 3])
        guard sealLen == UInt32(sealBodySize), count > totalTrailerSize else {
            return (data, .invalid("malformed seal trailer"))
        }

        let coreLen = count - totalTrailerSize
        let coreBytes = Data(data[base..<(base + coreLen)])
        let tStart = base + coreLen
        let kidBytes = Data(data[tStart..<(tStart + keyIDSize)])
        let pqSig = Data(data[(tStart + keyIDSize)..<(tStart + keyIDSize + pqSigSize)])
        let p384Sig = Data(data[(tStart + keyIDSize + pqSigSize)..<(tStart + sealBodySize)])

        let gvltCore = (try? GVLTACLEngine.stripAndParseTrailer(coreBytes).coreData) ?? coreBytes
        let expectedProtection: KeyProtectionLevel = {
            if let (hdr, _) = try? VLTContainerEngine.parseHeader(from: gvltCore) {
                return hdr.vltPolicy?.effectiveProtection ?? .unlockedDevice
            }
            return .unlockedDevice
        }()

        if let expectedPub = keyRing.keys(for: expectedProtection),
           constantTimeEqual(kidBytes, expectedPub.keyID) {
            return (coreBytes, verifySignatures(coreBytes: coreBytes, pqSig: pqSig, p384Sig: p384Sig, pub: expectedPub))
        }

        if keyRing.keys(for: expectedProtection) == nil {
            return (coreBytes, .invalid("missing local seal key"))
        }
        return (coreBytes, .invalid("seal key ID mismatch"))
    }

    static func seal(
        _ coreData: Data,
        protection: KeyProtectionLevel = .unlockedDevice,
        baseSealKeyPath: String = VaultPaths.sealKeyPath,
        laContext: LAContext? = nil
    ) throws -> Data {
        guard !hasTrailer(coreData) else {
            throw VLTContainerError.invalidHeader("data already carries a GVLT seal trailer")
        }
        guard #available(macOS 26.0, *) else {
            throw VLTContainerError.pqUnavailable
        }
        if protection.requiresAuthentication && laContext == nil {
            throw VLTContainerError.invalidHeader("hardware seal requires authenticated LAContext for \(protection.rawValue)")
        }
        let effectiveCtx: LAContext? = protection.requiresAuthentication ? laContext : nil
        let doc = try ensureSealKey(for: protection, baseSealKeyPath: baseSealKeyPath)
        let pqKey = try SecureEnclave.MLDSA87.PrivateKey(
            dataRepresentation: doc.mldsa87SEBlob,
            authenticationContext: effectiveCtx
        )
        guard constantTimeEqual(pqKey.publicKey.rawRepresentation, doc.mldsa87PublicKey) else {
            throw VLTContainerError.invalidIdentity("seal ML-DSA-87 hardware key mismatch")
        }

        let digest = sealDigest(for: coreData)
        let pqSig = try pqKey.signature(for: digest)
        guard pqSig.count == pqSigSize else {
            throw VLTContainerError.invalidHeader("unexpected ML-DSA-87 seal signature length \(pqSig.count)")
        }
        let p384Sig = try HardwareSEP384.sign(
            data: digest,
            toid: doc.p384Toid,
            expectedPublicKey: doc.p384PublicKey,
            algorithm: .ecdsaSignatureMessageX962SHA384,
            laContext: effectiveCtx
        )
        guard p384Sig.count == p384SigSize else {
            throw VLTContainerError.invalidHeader("unexpected P-384 seal signature length \(p384Sig.count)")
        }

        let kid = keyID(mldsa87PK: doc.mldsa87PublicKey, p384PK: doc.p384PublicKey)
        var out = Data(capacity: coreData.count + totalTrailerSize)
        out.append(coreData)
        out.append(kid)
        out.append(pqSig)
        out.append(p384Sig)
        let lenVal = UInt32(sealBodySize).bigEndian
        withUnsafeBytes(of: lenVal) { out.append(contentsOf: $0) }
        out.append(magic)
        return out
    }
}

struct VLTFileSummary: Sendable, Equatable {
    let path: String
    let fileSize: Int64
    let stanzaTypes: [String]
    let securityClass: VLTHeaderSecurityClass
    let sealStatus: GVLTSealStatus
    let vltPolicy: VLTPolicy?
    let headerPreview: String
    var ciphertextSHA256: String = ""
    var estimatedPlaintextBytes: Int = 0
    var harnessACL: [HarnessAccessEntry] = []

    var isTampered: Bool {
        if case .invalid = sealStatus { return true }
        return false
    }

    var isSealVerified: Bool {
        sealStatus == .verified
    }

    var effectiveCredentialKind: VLTCredentialKind {
        if let explicit = vltPolicy?.credentialKind {
            return explicit
        }
        if estimatedPlaintextBytes > 0 && estimatedPlaintextBytes < 768 {
            return .envOverride
        }
        return .sandboxSnapshot
    }

    var credentialKindBadge: String {
        effectiveCredentialKind.displayBadge
    }

    var sidebarBadge: String {
        if isTampered { return "校验失败 · 已篡改" }
        if securityClass == .unverifiedGVLTv2 && sealStatus == .verified {
            return "签名已验证"
        }
        if securityClass == .unverifiedGVLTv2 {
            return "VLTv2 · 未签名"
        }
        return securityClass.shortBadge
    }

    var detailBadge: String {
        if isTampered { return "签名校验失败 · 已篡改" }
        if securityClass == .unverifiedGVLTv2 && sealStatus == .verified {
            return "签名已验证"
        }
        if securityClass == .unverifiedGVLTv2 {
            return "VLTv2 · 未签名"
        }
        return securityClass.rawValue
    }
}

// MARK: - Native GVLT v2 Recipient & Identity (Hardware SE ML-KEM-1024 + P-384)

struct VLTRecipient: Sendable {
    let p384PublicKeyData: Data     // 97 bytes x963
    let mlkem1024PublicKeyData: Data // 1568 bytes

    init(ageRecipient: String) throws {
        let trimmed = ageRecipient.trimmingCharacters(in: .whitespacesAndNewlines)
        let decoded = try Bech32Codec.decode(trimmed)
        guard decoded.hrp == "age1mlkem1024p384" else {
            throw VLTContainerError.invalidRecipient("unsupported HRP: \(decoded.hrp)")
        }
        guard decoded.data.count == 1568 + 97 else {
            throw VLTContainerError.invalidRecipient("expected 1665 bytes for age1mlkem1024p384")
        }
        let pq = Data(decoded.data.prefix(1568))
        let p384 = Data(decoded.data.suffix(97))
        guard p384.first == 0x04 else {
            throw VLTContainerError.invalidRecipient("invalid P-384 x963 key in age1mlkem1024p384")
        }
        _ = try P384.KeyAgreement.PublicKey(x963Representation: p384)
        if #available(macOS 26.0, *) {
            _ = try MLKEM1024.PublicKey(rawRepresentation: pq)
        }
        self.p384PublicKeyData = p384
        self.mlkem1024PublicKeyData = pq
    }

    init(mlkem1024PublicKeyData: Data, p384PublicKeyData: Data) {
        self.p384PublicKeyData = p384PublicKeyData
        self.mlkem1024PublicKeyData = mlkem1024PublicKeyData
    }

    var isLevel5PostQuantum: Bool { true }
    var isPostQuantum: Bool { true }

    /// Context-bound unlinkable 4-byte tag for GVLT v2 (`mlkem1024p384v2`) — prevents cross-file recipient linkability (R4-L01).
    static func mlkem1024P384V2Tag(pqCT: Data, pkE: Data, mlkemPK: Data, p384PK: Data) -> Data {
        Data(SHA384.hash(data: Data("glassvault.org/v2/mlkem1024p384v2/tag".utf8) + pqCT + pkE + mlkemPK + p384PK).prefix(4))
    }

    var mlkem1024P384RecipientString: String {
        Bech32Codec.encode(hrp: "age1mlkem1024p384", data: mlkem1024PublicKeyData + p384PublicKeyData)
    }

    var ageTagPQRecipientString: String? {
        mlkem1024P384RecipientString
    }
}

enum VLTIdentityKind: Sendable {
    case mlkem1024P384(p384Toid: Data, p384PublicKeyX963: Data, mlkem1024DataRepresentation: Data)
}

struct VLTIdentityData: Sendable {
    let kind: VLTIdentityKind

    /// True iff all underlying Secure Enclave key blobs of this identity carry the `cwtch` (`companion`) hardware ACL constraint.
    var supportsCompanionUnlock: Bool {
        switch kind {
        case .mlkem1024P384(let p384Toid, _, let mlkem1024Rep):
            return KeyProtectionLevel.seBlobSupportsCompanion(p384Toid)
                && KeyProtectionLevel.seBlobSupportsCompanion(mlkem1024Rep)
        }
    }

    static func parseFile(at path: String) throws -> (identities: [VLTIdentityData], fileSHA256: String) {
        var raw = try FileSecurity.readPrivateRegularFile(
            at: path,
            maxBytes: VaultLimits.maxIdentityFileBytes,
            requirePrivatePermissions: true
        ).data
        defer { zeroData(&raw) }
        guard let text = String(data: raw, encoding: .utf8) else {
            throw VLTContainerError.invalidIdentity("identity file is not valid UTF-8")
        }
        let ids = try parseText(text)
        let digest = SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined()
        return (ids, digest)
    }

    static func parseText(_ text: String) throws -> [VLTIdentityData] {
        var out: [VLTIdentityData] = []
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let decoded = try Bech32Codec.decode(line)
            guard decoded.hrp == "GLASSVAULT-SE-KEM1024P384-" else {
                throw VLTContainerError.invalidIdentity("unexpected HRP \(decoded.hrp)")
            }
            guard let (toid, p384Pub, mlkem1024Rep) = splitMLKEM1024P384Data(decoded.data) else {
                throw VLTContainerError.invalidIdentity("malformed GLASSVAULT-SE-KEM1024P384- identity payload")
            }
            out.append(VLTIdentityData(kind: .mlkem1024P384(
                p384Toid: toid,
                p384PublicKeyX963: p384Pub,
                mlkem1024DataRepresentation: mlkem1024Rep
            )))
        }
        guard !out.isEmpty else {
            throw VLTContainerError.invalidIdentity("no hardware SE identity found")
        }
        return out
    }

    /// Derives authoritative hardware-backed recipients for ALL identities in a single already-parsed snapshot (R3-H02).
    static func deriveVerifiedRecipients(from identities: [VLTIdentityData]) throws -> [String] {
        guard SecureEnclave.isAvailable else {
            throw VLTContainerError.secureEnclaveUnavailable
        }
        var out: [String] = []
        for idData in identities {
            switch idData.kind {
            case .mlkem1024P384(let toid, let expectedP384Pub, let mlkem1024Rep):
                guard #available(macOS 26.0, *) else { throw VLTContainerError.pqUnavailable }
                _ = try HardwareSEP384.restoreKey(toid: toid, expectedPublicKey: expectedP384Pub, laContext: nil)
                let mlkemKey = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: mlkem1024Rep)
                let recipient = VLTRecipient(
                    mlkem1024PublicKeyData: mlkemKey.publicKey.rawRepresentation,
                    p384PublicKeyData: expectedP384Pub
                )
                out.append(recipient.mlkem1024P384RecipientString)
            }
        }
        guard !out.isEmpty else {
            throw VLTContainerError.invalidIdentity("no verifiable hardware SE identities found")
        }
        return out.sorted()
    }

    /// Derives a verified hardware SE ML-KEM-1024 + P-384 recipient (R4-H08).
    static func deriveVerifiedNativeL5Recipient(from identities: [VLTIdentityData]) throws -> String {
        guard SecureEnclave.isAvailable else {
            throw VLTContainerError.secureEnclaveUnavailable
        }
        for idData in identities {
            switch idData.kind {
            case .mlkem1024P384(let toid, let expectedP384Pub, let mlkem1024Rep):
                guard #available(macOS 26.0, *) else { throw VLTContainerError.pqUnavailable }
                _ = try HardwareSEP384.restoreKey(toid: toid, expectedPublicKey: expectedP384Pub, laContext: nil)
                let mlkemKey = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: mlkem1024Rep)
                let recipient = VLTRecipient(
                    mlkem1024PublicKeyData: mlkemKey.publicKey.rawRepresentation,
                    p384PublicKeyData: expectedP384Pub
                )
                return recipient.mlkem1024P384RecipientString
            }
        }
        throw VLTContainerError.pqUnavailable
    }

    static func deriveVerifiedNativeL5Recipient(fromIdentityFile path: String) throws -> String {
        let (ids, _) = try parseFile(at: path)
        return try deriveVerifiedNativeL5Recipient(from: ids)
    }

    static func deriveVerifiedPQRecipient(from identities: [VLTIdentityData]) throws -> String {
        try deriveVerifiedNativeL5Recipient(from: identities)
    }

    static func deriveVerifiedPQRecipient(fromIdentityFile path: String) throws -> String {
        let (ids, _) = try parseFile(at: path)
        return try deriveVerifiedNativeL5Recipient(from: ids)
    }

    /// Ensures a GlassVault-owned 100% hardware Secure Enclave **ML-KEM-1024 + P-384** (NIST Level 5) identity exists at `path`.
    @discardableResult
    static func ensureHardwarePQIdentity(
        at path: String,
        protection: KeyProtectionLevel = .userPresence
    ) throws -> String {
        var st = stat()
        if lstat(path, &st) == 0 {
            let (ids, _) = try parseFile(at: path)
            return try deriveVerifiedNativeL5Recipient(from: ids)
        }
        guard errno == ENOENT else {
            throw FileSecurityError.disallowedSecretPath(path)
        }
        let minted = try mintHardwarePQIdentityLine(protection: protection)
        let headerComment = (protection == .userPresence)
            ? "# created by GlassVault (Secure Enclave ML-KEM-1024 + P-384, NIST Level 5, Touch ID / Watch / Passcode)"
            : "# created by GlassVault (Secure Enclave ML-KEM-1024 + P-384, NIST Level 5)"
        let fileContent = "\(headerComment)\n\(minted.idLine)\n"
        try FileSecurity.atomicWritePrivateFile(
            Data(fileContent.utf8),
            to: path,
            mode: 0o600,
            dirMode: 0o700,
            exclusiveCreate: true
        )
        return minted.pqRecipient
    }

    private static func mintHardwarePQIdentityLine(
        protection: KeyProtectionLevel
    ) throws -> (idLine: String, pqRecipient: String) {
        guard SecureEnclave.isAvailable else {
            throw VLTContainerError.secureEnclaveUnavailable
        }
        guard #available(macOS 26.0, *) else {
            throw VLTContainerError.pqUnavailable
        }

        let ac = try protection.makeSecAccessControl()
        let (p384Toid, p384Pub) = try HardwareSEP384.generate(accessControl: ac)
        let mlkem1024Key = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: ac)

        let mlkemRep = mlkem1024Key.dataRepresentation
        guard p384Toid.count <= Int(UInt16.max),
              p384Pub.count == 97,
              mlkemRep.count <= Int(UInt16.max) else {
            throw VLTContainerError.invalidIdentity("hardware SE key representation bounds error")
        }

        var payload = Data()
        payload.append(UInt8((p384Toid.count >> 8) & 0xFF))
        payload.append(UInt8(p384Toid.count & 0xFF))
        payload.append(p384Toid)
        payload.append(UInt8((p384Pub.count >> 8) & 0xFF))
        payload.append(UInt8(p384Pub.count & 0xFF))
        payload.append(p384Pub)
        payload.append(UInt8((mlkemRep.count >> 8) & 0xFF))
        payload.append(UInt8(mlkemRep.count & 0xFF))
        payload.append(mlkemRep)

        let idLine = Bech32Codec.encode(hrp: "GLASSVAULT-SE-KEM1024P384-", data: payload)
        let recipient = VLTRecipient(
            mlkem1024PublicKeyData: mlkem1024Key.publicKey.rawRepresentation,
            p384PublicKeyData: p384Pub
        )
        return (idLine, recipient.mlkem1024P384RecipientString)
    }

    private static func splitMLKEM1024P384Data(_ data: Data) -> (Data, Data, Data)? {
        var offset = 0
        func readChunk() -> Data? {
            guard data.count >= offset + 2 else { return nil }
            let len = (Int(data[offset]) << 8) | Int(data[offset + 1])
            offset += 2
            guard len > 0, data.count >= offset + len else { return nil }
            let chunk = Data(data[offset..<(offset + len)])
            offset += len
            return chunk
        }
        guard let toid = readChunk(),
              let p384Pub = readChunk(), p384Pub.count == 97, p384Pub.first == 0x04,
              let mlkemRep = readChunk(),
              offset == data.count else {
            return nil
        }
        return (toid, p384Pub, mlkemRep)
    }
}

// MARK: - glassvault.org/v2 (256-bit File Key + SHA-384 + STREAM ChaCha20-Poly1305)

enum VLTContainerEngine {
    private static let v2IntroLine = Data("glassvault.org/v2\n".utf8)
    private static let maxHeaderBytes = 2 * 1024 * 1024
    private static let maxRecipientStanzas = 1024
    private static let maxStanzaArgs = 128
    private static let streamChunkSize = 64 * 1024
    private static let aeadOverhead = 16

    // MARK: Public API

    static func classifyHeader(_ header: VLTHeader) -> VLTHeaderSecurityClass {
        let recipientRawStanzas = header.stanzas.filter { $0.type != VLTPolicy.stanzaType }
        let parsed = recipientRawStanzas.map { VLTStanzaType(rawValue: $0.type) }
        if parsed.contains(where: { $0 == nil }) {
            return .unverifiedUnsupported
        }
        let nonNil = parsed.compactMap { $0 }
        return (!nonNil.isEmpty && nonNil.allSatisfy { $0 == .mlkem1024p384v2 })
            ? .unverifiedGVLTv2
            : .unverifiedUnsupported
    }

    private static func deriveMLKEM1024P384V2WrapKey(
        pqSS: Data,
        ecdhSS: Data,
        pqCT: Data,
        pkE: Data,
        mlkemPK: Data,
        p384PK: Data
    ) -> SymmetricKey {
        let kemContext = pqCT + pkE + mlkemPK + p384PK
        var combinedInput = Data("GLASSVAULT-V2-MLKEM1024-P384".utf8)
        combinedInput.reserveCapacity(combinedInput.count + pqSS.count + ecdhSS.count + kemContext.count)
        combinedInput.append(pqSS)
        combinedInput.append(ecdhSS)
        combinedInput.append(kemContext)
        defer { zeroData(&combinedInput) }

        var combinedSS = Data(SHA384.hash(data: combinedInput))
        defer { zeroData(&combinedSS) }

        return HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: combinedSS),
            salt: Data("glassvault.org/v2/mlkem1024p384v2/wrap".utf8),
            info: kemContext,
            outputByteCount: 32
        )
    }

    static func inspectFile(at path: String, sealKeyPath: String = VaultPaths.sealKeyPath) -> VLTFileSummary? {
        guard let (data, _) = try? FileSecurity.readPrivateRegularFile(
            at: path,
            maxBytes: VaultLimits.maxEncryptedCredentialBytes,
            requirePrivatePermissions: true
        ) else {
            return nil
        }
        let cipherSHA = FileSecurity.ciphertextDigest(data)
        let (sealedPayload, rawSealStatus) = GVLTSealEngine.stripAndInspectSeal(data, sealKeyPath: sealKeyPath)
        var sealStatus = rawSealStatus
        let coreData: Data
        let parsedACL: [HarnessAccessEntry]
        if sealStatus == .verified {
            do {
                let (strippedCore, rawEntries) = try GVLTACLEngine.stripAndParseTrailer(sealedPayload)
                coreData = strippedCore
                parsedACL = rawEntries
            } catch {
                coreData = sealedPayload
                parsedACL = []
                sealStatus = .invalid("malformed GVLTACL1 trailer")
            }
        } else {
            coreData = (try? GVLTACLEngine.stripAndParseTrailer(sealedPayload).coreData) ?? sealedPayload
            parsedACL = []
        }
        if let (header, payloadOffset) = try? parseHeader(from: coreData) {
            let previewBytes = coreData.prefix(min(payloadOffset, 4096))
            let previewText = String(decoding: previewBytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            let estPlainBytes = max(0, coreData.count - payloadOffset - header.version.payloadSaltSize - aeadOverhead)
            return VLTFileSummary(
                path: path,
                fileSize: Int64(data.count),
                stanzaTypes: header.stanzas.map(\.type),
                securityClass: classifyHeader(header),
                sealStatus: sealStatus,
                vltPolicy: (sealStatus == .verified) ? header.vltPolicy : nil,
                headerPreview: previewText,
                ciphertextSHA256: cipherSHA,
                estimatedPlaintextBytes: estPlainBytes,
                harnessACL: parsedACL
            )
        }
        if case .invalid = sealStatus {
            let fallbackText = String(decoding: coreData.prefix(400), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            return VLTFileSummary(
                path: path,
                fileSize: Int64(data.count),
                stanzaTypes: [],
                securityClass: .unverifiedUnsupported,
                sealStatus: sealStatus,
                vltPolicy: nil,
                headerPreview: fallbackText,
                ciphertextSHA256: cipherSHA,
                estimatedPlaintextBytes: 0
            )
        }
        return nil
    }

    static func decryptFile(
        at path: String,
        identityPath: String = VaultPaths.defaultVLTIdentityPath,
        sealKeyPath: String = VaultPaths.sealKeyPath,
        laContext: LAContext?
    ) throws -> Data {
        let (identities, _) = try VLTIdentityData.parseFile(at: identityPath)
        let (encrypted, _) = try FileSecurity.readPrivateRegularFile(
            at: path,
            maxBytes: VaultLimits.maxEncryptedCredentialBytes,
            requirePrivatePermissions: true
        )
        return try decrypt(ageData: encrypted, identities: identities, laContext: laContext, sealKeyPath: sealKeyPath)
    }

    static func decrypt(
        ageData: Data,
        identities: [VLTIdentityData],
        laContext: LAContext?,
        sealKeyPath: String = VaultPaths.sealKeyPath
    ) throws -> Data {
        var (plaintext, fileKey) = try unwrapFileKeyAndDecrypt(
            ageData: ageData,
            identities: identities,
            laContext: laContext,
            sealKeyPath: sealKeyPath
        )
        zeroData(&fileKey)
        return plaintext
    }

    /// Unwraps the container `fileKey` via Secure Enclave, verifies the outer hardware seal and inner Header HMAC,
    /// and returns `(plaintext, fileKey)` so warm CLI sandbox sessions can retain the 32B `fileKey` in `mlock` RAM
    /// without persisting an `LAContext` past the 10-minute ACM window.
    static func unwrapFileKeyAndDecrypt(
        ageData: Data,
        identities: [VLTIdentityData],
        laContext: LAContext?,
        sealKeyPath: String = VaultPaths.sealKeyPath
    ) throws -> (plaintext: Data, fileKey: Data) {
        guard SecureEnclave.isAvailable else {
            throw VLTContainerError.secureEnclaveUnavailable
        }
        let (sealedPayload, sealStatus) = GVLTSealEngine.stripAndInspectSeal(ageData, sealKeyPath: sealKeyPath)
        if case .invalid(let msg) = sealStatus {
            throw VLTContainerError.invalidHeader("GVLT hardware seal verification failed: \(msg)")
        }
        let (coreData, _) = try GVLTACLEngine.stripAndParseTrailer(sealedPayload)
        let (header, payloadOffset) = try parseHeader(from: coreData)

        var fileKey = Data()
        var succeeded = false
        defer {
            if !succeeded {
                zeroData(&fileKey)
            }
        }

        outer: for stanza in header.stanzas {
            guard let stanzaType = VLTStanzaType(rawValue: stanza.type) else { continue }

            // Native GVLT v2 (`glassvault.org/v2`): ML-KEM-1024 + P-384 + 256-bit file key + unlinkable tag
            if stanzaType == .mlkem1024p384v2 {
                guard header.version == .glassVaultV2 else {
                    throw VLTContainerError.invalidStanza("mlkem1024p384v2 is only valid in glassvault.org/v2")
                }
                guard stanza.args.count == 1,
                      let tagBytes = Data(canonicalBase64RawEncoded: stanza.args[0]),
                      tagBytes.count == 4 else {
                    throw VLTContainerError.invalidStanza("invalid args in mlkem1024p384v2")
                }
                guard stanza.body.count == 1568 + 97 + 48 else {
                    throw VLTContainerError.invalidStanza("invalid body length \(stanza.body.count) in mlkem1024p384v2")
                }
                let pqCT = Data(stanza.body.prefix(1568))
                let pkE = Data(stanza.body.dropFirst(1568).prefix(97))
                let wrappedKey = Data(stanza.body.suffix(48))

                for idData in identities {
                    guard case .mlkem1024P384(let p384Toid, let p384Pub, let mlkem1024Rep) = idData.kind else {
                        continue
                    }
                    guard #available(macOS 26.0, *) else {
                        throw VLTContainerError.pqUnavailable
                    }
                    // Check recipient tag using unauthenticated public-key derivation first so non-matching lines never touch `laContext`
                    let probeKey = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: mlkem1024Rep)
                    let mlkemPK = probeKey.publicKey.rawRepresentation
                    let expectedTag = VLTRecipient.mlkem1024P384V2Tag(
                        pqCT: pqCT,
                        pkE: pkE,
                        mlkemPK: mlkemPK,
                        p384PK: p384Pub
                    )
                    guard constantTimeEqual(expectedTag, tagBytes) else {
                        continue
                    }

                    let mlkemKey = try SecureEnclave.MLKEM1024.PrivateKey(
                        dataRepresentation: mlkem1024Rep,
                        authenticationContext: laContext
                    )
                    let pqShared = try mlkemKey.decapsulate(pqCT)
                    var pqSS = pqShared.withUnsafeBytes { Data($0) }
                    defer { zeroData(&pqSS) }

                    var ecdhSS = try HardwareSEP384.ecdh(
                        ephemeralPublicKeyX963: pkE,
                        toid: p384Toid,
                        expectedPublicKey: p384Pub,
                        laContext: laContext
                    )
                    defer { zeroData(&ecdhSS) }

                    let wrapKey = deriveMLKEM1024P384V2WrapKey(
                        pqSS: pqSS,
                        ecdhSS: ecdhSS,
                        pqCT: pqCT,
                        pkE: pkE,
                        mlkemPK: mlkemPK,
                        p384PK: p384Pub
                    )
                    let zeroNonce = try ChaChaPoly.Nonce(data: Data(count: 12))
                    let aad = Data("glassvault.org/v2|mlkem1024p384v2|".utf8) + tagBytes
                    let sealed = try ChaChaPoly.SealedBox(combined: Data(zeroNonce) + wrappedKey)
                    do {
                        var unwrapped = try ChaChaPoly.open(sealed, using: wrapKey, authenticating: aad)
                        defer { zeroData(&unwrapped) }
                        guard unwrapped.count == 32 else {
                            throw VLTContainerError.invalidStanza("unwrapped v2 file key must be 32 bytes")
                        }
                        swap(&fileKey, &unwrapped)
                        break outer
                    } catch CryptoKitError.authenticationFailure {
                        // In case of accidental 4-byte tag collision across multiple identities, continue trying
                        continue
                    }
                }
                continue
            }
        }

        guard fileKey.count == header.version.fileKeySize else {
            throw VLTContainerError.noMatchingIdentity
        }

        // Verify header MAC using CryptoKit constant-time HMAC check
        guard verifyHeaderMAC(fileKey: fileKey, headerWithoutMAC: header.headerWithoutMAC, expectedMAC: header.mac) else {
            throw VLTContainerError.headerMACMismatch
        }

        let plaintext = try decryptStreamPayload(coreData, payloadOffset: payloadOffset, fileKey: fileKey)
        succeeded = true
        return (plaintext, fileKey)
    }

    /// Re-decrypts a verified `.vlt` container using an in-memory `fileKey` from an active warm sandbox session.
    /// Still enforces outer `GVLTSIG1` hardware seal verification, `GVLTACL1` stripping, inner 48B Header HMAC, and STREAM AEAD.
    static func decryptWithFileKey(
        ageData: Data,
        fileKey: Data,
        sealKeyPath: String = VaultPaths.sealKeyPath
    ) throws -> Data {
        let (sealedPayload, sealStatus) = GVLTSealEngine.stripAndInspectSeal(ageData, sealKeyPath: sealKeyPath)
        guard sealStatus == .verified else {
            throw VLTContainerError.invalidHeader("GVLT hardware seal verification failed")
        }
        let (coreData, _) = try GVLTACLEngine.stripAndParseTrailer(sealedPayload)
        let (header, payloadOffset) = try parseHeader(from: coreData)
        guard fileKey.count == header.version.fileKeySize else {
            throw VLTContainerError.headerMACMismatch
        }
        guard verifyHeaderMAC(fileKey: fileKey, headerWithoutMAC: header.headerWithoutMAC, expectedMAC: header.mac) else {
            throw VLTContainerError.headerMACMismatch
        }
        return try decryptStreamPayload(coreData, payloadOffset: payloadOffset, fileKey: fileKey)
    }

    static func encrypt(
        plaintext: Data,
        recipientString: String,
        policy: EncryptionPolicy = .nativeGVLTv2,
        vltPolicy: VLTPolicy? = nil,
        sealKeyPath: String? = VaultPaths.sealKeyPath,
        laContext: LAContext? = nil,
        sealProtectionOverride: KeyProtectionLevel? = nil,
        harnessACL: [HarnessAccessEntry] = []
    ) throws -> Data {
        var (ciphertext, fileKey) = try encryptReturningFileKey(
            plaintext: plaintext,
            recipientString: recipientString,
            policy: policy,
            vltPolicy: vltPolicy,
            sealKeyPath: sealKeyPath,
            laContext: laContext,
            sealProtectionOverride: sealProtectionOverride,
            harnessACL: harnessACL
        )
        zeroData(&fileKey)
        return ciphertext
    }

    /// Encrypts a container and returns both `(ciphertext, fileKey)` so callers re-sealing an active warm sandbox
    /// `.vlt` (e.g., OAuth refresh) can atomically rotate the in-memory `mlock` key.
    static func encryptReturningFileKey(
        plaintext: Data,
        recipientString: String,
        policy: EncryptionPolicy = .nativeGVLTv2,
        vltPolicy: VLTPolicy? = nil,
        sealKeyPath: String? = VaultPaths.sealKeyPath,
        laContext: LAContext? = nil,
        sealProtectionOverride: KeyProtectionLevel? = nil,
        harnessACL: [HarnessAccessEntry] = []
    ) throws -> (ciphertext: Data, fileKey: Data) {
        let recipient = try VLTRecipient(ageRecipient: recipientString)

        guard #available(macOS 26.0, *) else {
            throw VLTContainerError.pqUnavailable
        }
        let mlkemPK = recipient.mlkem1024PublicKeyData
        let p384PK = recipient.p384PublicKeyData

        var fileKey = randomBytes(count: 32)
        var succeeded = false
        defer {
            if !succeeded {
                zeroData(&fileKey)
            }
        }

        let pqPub = try MLKEM1024.PublicKey(rawRepresentation: mlkemPK)
        let pqEnc = try pqPub.encapsulate()
        var pqSS = pqEnc.sharedSecret.withUnsafeBytes { Data($0) }
        defer { zeroData(&pqSS) }
        let pqCT = pqEnc.encapsulated

        let p384Pub = try P384.KeyAgreement.PublicKey(x963Representation: p384PK)
        let skE = P384.KeyAgreement.PrivateKey()
        let pkE = skE.publicKey.x963Representation
        let ecdhShared = try skE.sharedSecretFromKeyAgreement(with: p384Pub)
        var ecdhSS = ecdhShared.withUnsafeBytes { Data($0) }
        defer { zeroData(&ecdhSS) }

        let tag = VLTRecipient.mlkem1024P384V2Tag(
            pqCT: pqCT,
            pkE: pkE,
            mlkemPK: mlkemPK,
            p384PK: p384PK
        )
        let wrapKey = deriveMLKEM1024P384V2WrapKey(
            pqSS: pqSS,
            ecdhSS: ecdhSS,
            pqCT: pqCT,
            pkE: pkE,
            mlkemPK: mlkemPK,
            p384PK: p384PK
        )
        let zeroNonce = try ChaChaPoly.Nonce(data: Data(count: 12))
        let aad = Data("glassvault.org/v2|mlkem1024p384v2|".utf8) + tag
        let sealed = try ChaChaPoly.seal(fileKey, using: wrapKey, nonce: zeroNonce, authenticating: aad)
        let stanza = VLTStanza(
            type: VLTStanzaType.mlkem1024p384v2.rawValue,
            args: [tag.base64RawEncodedString()],
            body: pqCT + pkE + sealed.ciphertext + sealed.tag
        )

        var allStanzas: [VLTStanza] = [stanza]
        if let vltPolicy {
            allStanzas.append(try vltPolicy.encodeCanonicalStanza())
        }

        let headerWithoutMAC = try serializeHeaderWithoutMAC(stanzas: allStanzas)
        let mac = computeHeaderMAC(fileKey: fileKey, headerWithoutMAC: headerWithoutMAC)

        var out = headerWithoutMAC
        out.append(Data(" \(mac.base64RawEncodedString())\n".utf8))
        out.append(try encryptStreamPayload(plaintext, fileKey: fileKey))
        if let skp = sealKeyPath {
            let toSeal = try GVLTACLEngine.appendTrailer(to: out, entries: harnessACL)
            let targetSealProt = sealProtectionOverride ?? vltPolicy?.effectiveProtection ?? .unlockedDevice
            let sealedOut = try GVLTSealEngine.seal(toSeal, protection: targetSealProt, baseSealKeyPath: skp, laContext: laContext)
            succeeded = true
            return (sealedOut, fileKey)
        }
        succeeded = true
        return (out, fileKey)
    }

    // MARK: Header Parsing & Serialization

    private static func isValidHeaderToken(_ s: String) -> Bool {
        guard !s.isEmpty else { return false }
        for b in s.utf8 {
            if b < 33 || b > 126 { return false }
        }
        return true
    }

    private static func readLine(in data: Data, cursor: inout Int, maxEnd: Int) throws -> Data {
        guard cursor < maxEnd else {
            throw VLTContainerError.invalidHeader("unexpected EOF in header")
        }
        guard let nlIdx = data[cursor..<maxEnd].firstIndex(of: 0x0A) else {
            throw VLTContainerError.invalidHeader("header line missing newline or exceeds 2 MiB")
        }
        let line = Data(data[cursor..<nlIdx])
        cursor = nlIdx + 1
        return line
    }

    static func parseHeader(from data: Data) throws -> (header: VLTHeader, payloadOffset: Int) {
        let base = data.startIndex
        let maxEnd = min(data.endIndex, base + maxHeaderBytes)
        guard data.count >= v2IntroLine.count, data[base..<(base + v2IntroLine.count)] == v2IntroLine else {
            throw VLTContainerError.invalidHeader("missing glassvault.org/v2 intro")
        }
        let version: ContainerVersion = .glassVaultV2
        var cursor = base + v2IntroLine.count

        var stanzas: [VLTStanza] = []
        var macBytes: Data? = nil
        var headerWithoutMACEnd = base

        while true {
            let lineStart = cursor
            let lineData = try readLine(in: data, cursor: &cursor, maxEnd: maxEnd)
            guard let lineStr = String(data: lineData, encoding: .utf8) else {
                throw VLTContainerError.invalidHeader("non-UTF8 header line")
            }

            if lineStr.hasPrefix("---") {
                guard lineStr.hasPrefix("--- ") else {
                    throw VLTContainerError.invalidHeader("malformed closing MAC line")
                }
                let macStr = String(lineStr.dropFirst(4))
                guard !macStr.contains(" "),
                      let decodedMAC = Data(canonicalBase64RawEncoded: macStr),
                      decodedMAC.count == version.macSize else {
                    throw VLTContainerError.invalidHeader("invalid header MAC encoding")
                }
                headerWithoutMACEnd = lineStart + 3
                macBytes = decodedMAC
                break
            }

            guard stanzas.count < maxRecipientStanzas else {
                throw VLTContainerError.invalidHeader("too many recipient stanzas")
            }
            guard lineStr.hasPrefix("-> ") else {
                throw VLTContainerError.invalidHeader("malformed stanza opening line")
            }
            let parts = lineStr.dropFirst(3).split(separator: " ", omittingEmptySubsequences: false).map(String.init)
            guard !parts.isEmpty, parts.count - 1 <= maxStanzaArgs else {
                throw VLTContainerError.invalidHeader("invalid stanza header arguments")
            }
            for p in parts {
                guard isValidHeaderToken(p) else {
                    throw VLTContainerError.invalidHeader("invalid character in stanza token")
                }
            }

            var body = Data()
            while true {
                let bLineData = try readLine(in: data, cursor: &cursor, maxEnd: maxEnd)
                guard let bLineStr = String(data: bLineData, encoding: .utf8) else {
                    throw VLTContainerError.invalidHeader("non-UTF8 stanza body line")
                }
                guard bLineStr.count <= 64 else {
                    throw VLTContainerError.invalidHeader("stanza body line exceeds 64 chars")
                }
                guard let decoded = Data(canonicalBase64RawEncoded: bLineStr), decoded.count <= 48 else {
                    throw VLTContainerError.invalidHeader("malformed base64 in stanza body")
                }
                body.append(decoded)
                if decoded.count < 48 {
                    break
                }
            }
            stanzas.append(VLTStanza(type: parts[0], args: Array(parts.dropFirst()), body: body))
        }

        guard !stanzas.isEmpty, let mac = macBytes else {
            throw VLTContainerError.invalidHeader("header missing stanzas or MAC")
        }
        var decodedVLTPolicy: VLTPolicy? = nil
        var recipientCount = 0
        for s in stanzas {
            if s.type == VLTStanzaType.mlkem1024p384v2.rawValue {
                recipientCount += 1
            } else if s.type == VLTPolicy.stanzaType {
                guard decodedVLTPolicy == nil else {
                    throw VLTContainerError.invalidHeader("duplicate vlt-policy stanza in glassvault.org/v2 header")
                }
                do {
                    decodedVLTPolicy = try VLTPolicy.decodeFromStanza(s)
                } catch {
                    throw VLTContainerError.invalidHeader("invalid vlt-policy stanza: \(error.localizedDescription)")
                }
            } else {
                throw VLTContainerError.invalidHeader("glassvault.org/v2 header only allows mlkem1024p384v2 and vlt-policy stanzas")
            }
        }
        guard recipientCount >= 1 else {
            throw VLTContainerError.invalidHeader("glassvault.org/v2 header missing mlkem1024p384v2 recipient stanza")
        }

        let headerWithoutMAC = Data(data[base..<headerWithoutMACEnd])
        return (
            VLTHeader(
                version: version,
                stanzas: stanzas,
                mac: mac,
                headerWithoutMAC: headerWithoutMAC,
                vltPolicy: decodedVLTPolicy
            ),
            cursor - base
        )
    }

    private static func serializeHeaderWithoutMAC(stanzas: [VLTStanza]) throws -> Data {
        guard !stanzas.isEmpty, stanzas.count <= maxRecipientStanzas else {
            throw VLTContainerError.invalidHeader("invalid stanza count")
        }
        var out = v2IntroLine
        for s in stanzas {
            guard isValidHeaderToken(s.type) else { throw VLTContainerError.invalidStanza("invalid type") }
            var line = "-> \(s.type)"
            for arg in s.args {
                guard isValidHeaderToken(arg) else { throw VLTContainerError.invalidStanza("invalid arg") }
                line += " \(arg)"
            }
            line += "\n"
            out.append(Data(line.utf8))

            s.body.withUnsafeBytes { raw in
                let total = raw.count
                var offset = 0
                while offset < total {
                    let take = min(48, total - offset)
                    let slice = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: raw.baseAddress!.advanced(by: offset)), count: take, deallocator: .none)
                    out.append(slice.base64RawEncodedData(wrap: false))
                    out.append(0x0A)
                    offset += take
                }
            }
            if s.body.count % 48 == 0 {
                out.append(0x0A)
            }
        }
        out.append(Data("---".utf8))
        return out
    }

    private static func computeHeaderMAC(fileKey: Data, headerWithoutMAC: Data) -> Data {
        let hmacKey = HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: Data(),
            info: Data("glassvault.org/v2/header-mac".utf8),
            outputByteCount: 48
        )
        return Data(HMAC<SHA384>.authenticationCode(for: headerWithoutMAC, using: hmacKey))
    }

    private static func verifyHeaderMAC(fileKey: Data, headerWithoutMAC: Data, expectedMAC: Data) -> Bool {
        let hmacKey = HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: Data(),
            info: Data("glassvault.org/v2/header-mac".utf8),
            outputByteCount: 48
        )
        return HMAC<SHA384>.isValidAuthenticationCode(expectedMAC, authenticating: headerWithoutMAC, using: hmacKey)
    }

    // MARK: STREAM ChaCha20-Poly1305 (zero extra plaintext copies — M-05)

    private static func makeStreamNonce(counter: UInt64, isLast: Bool) throws -> ChaChaPoly.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        var c = counter
        for i in stride(from: 10, through: 3, by: -1) {
            bytes[i] = UInt8(c & 0xff)
            c >>= 8
        }
        bytes[11] = isLast ? 0x01 : 0x00
        return try ChaChaPoly.Nonce(data: bytes)
    }

    private static func deriveStreamKey(fileKey: Data, payloadSalt: Data) -> SymmetricKey {
        HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: payloadSalt,
            info: Data("glassvault.org/v2/payload".utf8),
            outputByteCount: 32
        )
    }

    private static func encryptStreamPayload(_ plaintext: Data, fileKey: Data) throws -> Data {
        let payloadSalt = randomBytes(count: ContainerVersion.glassVaultV2.payloadSaltSize)
        let streamKey = deriveStreamKey(fileKey: fileKey, payloadSalt: payloadSalt)

        var out = payloadSalt
        if plaintext.isEmpty {
            let nonce = try makeStreamNonce(counter: 0, isLast: true)
            let sealed = try ChaChaPoly.seal(Data(), using: streamKey, nonce: nonce)
            out.append(sealed.ciphertext)
            out.append(sealed.tag)
            return out
        }

        try plaintext.withUnsafeBytes { raw in
            let total = raw.count
            var offset = 0
            var chunkIndex: UInt64 = 0
            while offset < total {
                let take = min(streamChunkSize, total - offset)
                let isLast = (offset + take == total)
                let chunkView = UnsafeRawBufferPointer(start: raw.baseAddress!.advanced(by: offset), count: take)
                let nonce = try makeStreamNonce(counter: chunkIndex, isLast: isLast)
                let sealed = try ChaChaPoly.seal(chunkView, using: streamKey, nonce: nonce)
                out.append(sealed.ciphertext)
                out.append(sealed.tag)
                offset += take
                chunkIndex &+= 1
            }
        }
        return out
    }

    private static func decryptStreamPayload(_ fullData: Data, payloadOffset: Int, fileKey: Data) throws -> Data {
        let saltLen = ContainerVersion.glassVaultV2.payloadSaltSize
        let payloadLen = fullData.count - payloadOffset
        guard payloadLen >= saltLen + aeadOverhead else {
            throw VLTContainerError.payloadAuthenticationFailed("payload too short")
        }

        var plaintext = Data(capacity: max(0, payloadLen - saltLen - aeadOverhead))
        var succeeded = false
        defer {
            if !succeeded {
                zeroData(&plaintext)
            }
        }

        try fullData.withUnsafeBytes { raw in
            let payloadBase = raw.baseAddress!.advanced(by: payloadOffset)
            let payloadSalt = Data(bytes: payloadBase, count: saltLen)
            let streamKey = deriveStreamKey(fileKey: fileKey, payloadSalt: payloadSalt)

            let encChunkSize = streamChunkSize + aeadOverhead
            var cursor = saltLen
            var chunkIndex: UInt64 = 0

            while cursor < payloadLen {
                let remaining = payloadLen - cursor
                let isLast = remaining <= encChunkSize
                let take = isLast ? remaining : encChunkSize
                guard take >= aeadOverhead else {
                    throw VLTContainerError.payloadAuthenticationFailed("truncated final chunk")
                }
                if isLast && chunkIndex > 0 && take == aeadOverhead {
                    throw VLTContainerError.payloadAuthenticationFailed("unexpected empty final chunk")
                }

                let ctLen = take - aeadOverhead
                let ctView = UnsafeRawBufferPointer(start: payloadBase.advanced(by: cursor), count: ctLen)
                let tagView = UnsafeRawBufferPointer(start: payloadBase.advanced(by: cursor + ctLen), count: aeadOverhead)
                let nonce = try makeStreamNonce(counter: chunkIndex, isLast: isLast)

                do {
                    let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ctView, tag: tagView)
                    var dec = try ChaChaPoly.open(box, using: streamKey)
                    defer { zeroData(&dec) }
                    plaintext.append(dec)
                } catch {
                    throw VLTContainerError.payloadAuthenticationFailed("chunk \(chunkIndex) failed authentication")
                }

                cursor += take
                chunkIndex &+= 1
                if isLast { break }
            }

            guard cursor == payloadLen else {
                throw VLTContainerError.payloadAuthenticationFailed("trailing bytes after final chunk")
            }
        }

        succeeded = true
        return plaintext
    }

    static func randomBytes(count: Int) -> Data {
        var bytes = Data(count: count)
        let rc = bytes.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        precondition(rc == errSecSuccess, "SecRandomCopyBytes failed with status \(rc)")
        return bytes
    }
}
