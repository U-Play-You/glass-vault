import CryptoKit
import Foundation
import LocalAuthentication
import os

// MARK: - Self-Contained Harness Whitelist & Blacklist (`GVLTACL1` inside `.vlt` + `VaultKeyRecord.harnessACL` inside `vault.json`)

enum HarnessAccessRule: String, Codable, Equatable, Sendable {
    case allowAfterUnlock
    case deny
}

struct HarnessAccessEntry: Codable, Identifiable, Equatable, Hashable, Sendable {
    var id: String { canonicalID }
    let canonicalID: String
    var displayName: String
    var trustTier: HarnessTrustTier
    var identifier: String?
    var teamID: String?
    var cdhashPrefix: String?
    var rule: HarnessAccessRule
    var firstSeenEpochMs: Int64
    var lastSeenEpochMs: Int64

    var secCodeSubtitle: String {
        switch trustTier {
        case .applePlatform:
            if let identifier, !identifier.isEmpty { return identifier }
            return "Apple 平台签名"
        case .developerTeam:
            if let teamID, let identifier, !teamID.isEmpty, !identifier.isEmpty {
                return "\(teamID) · \(identifier)"
            }
            return identifier ?? "开发者签名"
        case .pinnedCDHash:
            if let cdhashPrefix, !cdhashPrefix.isEmpty {
                return "cdhash \(cdhashPrefix)"
            }
            return "固定 CDHash"
        case .unverified:
            return "未验签"
        }
    }
}

enum HarnessACLHelper {
    private static func nowEpochMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000.0)
    }

    static func decision(in entries: [HarnessAccessEntry], for harness: VerifiedHarnessIdentity) -> HarnessAccessRule? {
        guard let cid = harness.canonicalID, harness.isCryptographicallyVerified else {
            return nil
        }
        return entries.first(where: { $0.canonicalID == cid })?.rule
    }

    /// Passively records an authorized SecCode-verified Harness into the whitelist.
    /// Never overwrites an existing `.deny` blacklist entry.
    /// When `requireTrustedSignature` is true (default), only Apple platform / Developer Team ID signatures qualify.
    @discardableResult
    static func recordAllowedAccess(
        in entries: inout [HarnessAccessEntry],
        harness: VerifiedHarnessIdentity,
        requireTrustedSignature: Bool = true
    ) -> Bool {
        guard let cid = harness.canonicalID, harness.isCryptographicallyVerified else { return false }
        if requireTrustedSignature && !harness.isEligibleForAutoWhitelist {
            return false
        }
        let nowMs = nowEpochMs()
        if let idx = entries.firstIndex(where: { $0.canonicalID == cid }) {
            if entries[idx].rule == .deny {
                return false
            }
            entries[idx].displayName = harness.displayName
            entries[idx].trustTier = harness.trustTier
            entries[idx].identifier = harness.identifier
            entries[idx].teamID = harness.teamID
            entries[idx].cdhashPrefix = harness.cdhashPrefix
            entries[idx].lastSeenEpochMs = nowMs
        } else {
            entries.append(
                HarnessAccessEntry(
                    canonicalID: cid,
                    displayName: harness.displayName,
                    trustTier: harness.trustTier,
                    identifier: harness.identifier,
                    teamID: harness.teamID,
                    cdhashPrefix: harness.cdhashPrefix,
                    rule: .allowAfterUnlock,
                    firstSeenEpochMs: nowMs,
                    lastSeenEpochMs: nowMs
                )
            )
        }
        return true
    }

    @discardableResult
    static func recordDeniedHit(in entries: inout [HarnessAccessEntry], harness: VerifiedHarnessIdentity) -> Bool {
        guard let cid = harness.canonicalID, harness.isCryptographicallyVerified,
              let idx = entries.firstIndex(where: { $0.canonicalID == cid && $0.rule == .deny }) else {
            return false
        }
        entries[idx].lastSeenEpochMs = nowEpochMs()
        return true
    }

    @discardableResult
    static func setRule(_ rule: HarnessAccessRule, in entries: inout [HarnessAccessEntry], harness: VerifiedHarnessIdentity) -> Bool {
        guard let cid = harness.canonicalID, harness.isCryptographicallyVerified else { return false }
        let nowMs = nowEpochMs()
        if let idx = entries.firstIndex(where: { $0.canonicalID == cid }) {
            entries[idx].displayName = harness.displayName
            entries[idx].trustTier = harness.trustTier
            entries[idx].identifier = harness.identifier
            entries[idx].teamID = harness.teamID
            entries[idx].cdhashPrefix = harness.cdhashPrefix
            entries[idx].rule = rule
            entries[idx].lastSeenEpochMs = nowMs
        } else {
            entries.append(
                HarnessAccessEntry(
                    canonicalID: cid,
                    displayName: harness.displayName,
                    trustTier: harness.trustTier,
                    identifier: harness.identifier,
                    teamID: harness.teamID,
                    cdhashPrefix: harness.cdhashPrefix,
                    rule: rule,
                    firstSeenEpochMs: nowMs,
                    lastSeenEpochMs: nowMs
                )
            )
        }
        return true
    }

    static func updateRule(
        _ rule: HarnessAccessRule,
        in entries: inout [HarnessAccessEntry],
        canonicalID: String
    ) -> (changed: Bool, whitelistEmpty: Bool) {
        guard let idx = entries.firstIndex(where: { $0.canonicalID == canonicalID }) else {
            return (false, !entries.contains(where: { $0.rule == .allowAfterUnlock }))
        }
        entries[idx].rule = rule
        entries[idx].lastSeenEpochMs = nowEpochMs()
        let empty = !entries.contains(where: { $0.rule == .allowAfterUnlock })
        return (true, empty)
    }

    static func removeEntry(
        in entries: inout [HarnessAccessEntry],
        canonicalID: String
    ) -> (changed: Bool, whitelistEmpty: Bool) {
        let before = entries.count
        entries.removeAll { $0.canonicalID == canonicalID }
        let empty = !entries.contains(where: { $0.rule == .allowAfterUnlock })
        return (entries.count != before, empty)
    }

    static func allowedEntries(from entries: [HarnessAccessEntry]) -> [HarnessAccessEntry] {
        entries
            .filter { $0.rule == .allowAfterUnlock }
            .sorted { $0.lastSeenEpochMs > $1.lastSeenEpochMs }
    }

    static func deniedEntries(from entries: [HarnessAccessEntry]) -> [HarnessAccessEntry] {
        entries
            .filter { $0.rule == .deny }
            .sorted { $0.lastSeenEpochMs > $1.lastSeenEpochMs }
    }
}

// MARK: - In-Memory UI Refresh Signal (Zero External Files)

final class VLTACLChangeNotifier: ObservableObject {
    static let shared = VLTACLChangeNotifier()
    @Published private(set) var revision: UInt64 = 0

    private let lock = OSAllocatedUnfairLock(initialState: UInt64(0))

    func notifyChanged(canonicalPath: String) {
        _ = canonicalPath
        let next = lock.withLockUnchecked { state -> UInt64 in
            state &+= 1
            return state
        }
        if Thread.isMainThread {
            revision = next
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.revision = next
            }
        }
    }
}

// MARK: - `.vlt`-Embedded `GVLTACL1` Trailer Engine (Sealed Inside Outer `GVLTSIG1` `ML-DSA-87 + P-384`)

/// Binary layout inside `GVLTSIG1`:
///   `[ GVLT v2 core ] [ canonical JSON bytes ] [ UInt32 big-endian jsonLen ] [ "GVLTACL1" (8 bytes) ]`
/// Changing any ACL entry re-seals the outer `GVLTSIG1` hardware signature at the credential's matching
/// `KeyProtectionLevel` (reusing the active `LAContext` during approved calls / leases, or prompting once when locked)
/// with **zero changes** to the inner encrypted ciphertext or 48B HMAC-SHA384.
enum GVLTACLEngine {
    static let magic = Data("GVLTACL1".utf8)
    static let footerSize = 4 + 8 // UInt32 big-endian length + 8-byte magic
    static let maxACLBytes = 32_768
    static let writeLock = OSAllocatedUnfairLock()

    private struct GVLTACLDocument: Codable {
        let version: Int
        let entries: [HarnessAccessEntry]
    }

    struct ACLMutationResult: Sendable {
        let snapshot: VerifiedSecretSnapshot
        let entries: [HarnessAccessEntry]
        let oldCiphertextSHA256: String
        let newCiphertextSHA256: String
        let changed: Bool
        let whitelistEmpty: Bool
    }

    static func hasTrailer(_ data: Data) -> Bool {
        guard data.count >= footerSize else { return false }
        return data.suffix(magic.count) == magic
    }

    static func appendTrailer(to coreData: Data, entries: [HarnessAccessEntry]) throws -> Data {
        guard !hasTrailer(coreData) else {
            throw VLTContainerError.invalidHeader("data already carries a GVLTACL1 trailer")
        }
        guard !entries.isEmpty else {
            return coreData
        }
        let doc = GVLTACLDocument(version: 1, entries: entries)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let jsonBytes = try encoder.encode(doc)
        guard !jsonBytes.isEmpty, jsonBytes.count <= maxACLBytes else {
            throw VLTContainerError.invalidHeader("GVLTACL1 trailer exceeds \(maxACLBytes) bytes")
        }
        var out = Data(capacity: coreData.count + jsonBytes.count + footerSize)
        out.append(coreData)
        out.append(jsonBytes)
        let lenVal = UInt32(jsonBytes.count).bigEndian
        withUnsafeBytes(of: lenVal) { out.append(contentsOf: $0) }
        out.append(magic)
        return out
    }

    static func stripAndParseTrailer(_ data: Data) throws -> (coreData: Data, entries: [HarnessAccessEntry]) {
        guard hasTrailer(data) else {
            return (data, [])
        }
        guard data.count >= footerSize else {
            throw VLTContainerError.invalidHeader("malformed GVLTACL1 trailer")
        }
        let lenStart = data.endIndex - footerSize
        let lenEnd = lenStart + 4
        var rawLen: UInt32 = 0
        for b in data[lenStart..<lenEnd] {
            rawLen = (rawLen << 8) | UInt32(b)
        }
        let jsonLen = Int(rawLen)
        guard jsonLen > 0, jsonLen <= maxACLBytes, data.count >= footerSize + jsonLen else {
            throw VLTContainerError.invalidHeader("malformed GVLTACL1 trailer length")
        }
        let jsonStart = lenStart - jsonLen
        let jsonData = Data(data[jsonStart..<lenStart])
        let coreData = Data(data[data.startIndex..<jsonStart])
        guard !hasTrailer(coreData) else {
            throw VLTContainerError.invalidHeader("nested GVLTACL1 trailer rejected")
        }
        guard let doc = try? JSONDecoder().decode(GVLTACLDocument.self, from: jsonData),
              doc.version == 1,
              doc.entries.allSatisfy({ !$0.canonicalID.isEmpty }) else {
            throw VLTContainerError.invalidHeader("malformed GVLTACL1 trailer payload")
        }
        return (coreData, doc.entries)
    }

    /// Reads the verified embedded ACL from an encrypted `.vlt` file payload without modifying it.
    static func extractVerifiedACL(from ciphertext: Data, sealKeyPath: String = VaultPaths.sealKeyPath) -> [HarnessAccessEntry] {
        let (sealedPayload, status) = GVLTSealEngine.stripAndInspectSeal(ciphertext, sealKeyPath: sealKeyPath)
        guard status == .verified,
              let (_, entries) = try? stripAndParseTrailer(sealedPayload) else {
            return []
        }
        return entries
    }

    /// Atomically updates the `GVLTACL1` block inside a `.vlt` file and re-signs the outer `GVLTSIG1` seal
    /// using the credential's matching `KeyProtectionLevel` hardware seal key.
    @discardableResult
    static func mutateACLInPlace(
        fileName: String,
        under secretsDir: String,
        sealKeyPath: String = VaultPaths.sealKeyPath,
        laContext: LAContext? = nil,
        sealProtectionOverride: KeyProtectionLevel? = nil,
        leaseManager: AuthLeaseManager? = nil,
        identitySHA256: String? = nil,
        mutate: (inout [HarnessAccessEntry]) -> Bool
    ) throws -> ACLMutationResult {
        writeLock.lock()
        defer { writeLock.unlock() }

        let snap = try FileSecurity.loadVerifiedSecretSnapshot(
            rawPath: fileName,
            under: secretsDir,
            maxBytes: VaultLimits.maxEncryptedCredentialBytes
        )
        let (sealedPayload, sealStatus) = GVLTSealEngine.stripAndInspectSeal(snap.ciphertext, sealKeyPath: sealKeyPath)
        guard sealStatus == .verified else {
            throw VLTContainerError.invalidHeader("VLT hardware seal verification failed")
        }
        let (coreData, rawEntries) = try stripAndParseTrailer(sealedPayload)
        let (hdr, _) = try VLTContainerEngine.parseHeader(from: coreData)
        let targetSealProtection = sealProtectionOverride ?? hdr.vltPolicy?.effectiveProtection ?? .unlockedDevice
        var entries = rawEntries
        let changed = mutate(&entries)
        let whitelistEmpty = !entries.contains(where: { $0.rule == .allowAfterUnlock })
        guard changed else {
            return ACLMutationResult(
                snapshot: snap,
                entries: entries,
                oldCiphertextSHA256: snap.ciphertextSHA256,
                newCiphertextSHA256: snap.ciphertextSHA256,
                changed: false,
                whitelistEmpty: whitelistEmpty
            )
        }

        let withACL = try appendTrailer(to: coreData, entries: entries)
        let reSealed = try GVLTSealEngine.seal(
            withACL,
            protection: targetSealProtection,
            baseSealKeyPath: sealKeyPath,
            laContext: targetSealProtection.requiresAuthentication ? laContext : nil
        )
        guard Int64(reSealed.count) <= VaultLimits.maxEncryptedCredentialBytes else {
            throw FileSecurityError.fileTooLarge(snap.canonicalPath, VaultLimits.maxEncryptedCredentialBytes)
        }
        try FileSecurity.atomicWritePrivateFile(
            reSealed,
            to: snap.canonicalPath,
            mode: 0o600,
            dirMode: 0o700,
            expectedFile: snap.identity
        )
        let newSHA = FileSecurity.ciphertextDigest(reSealed)
        if let lm = leaseManager {
            let baseKey = "cli:\(snap.canonicalPath)"
            if let idSHA = identitySHA256 {
                lm.updateAuthorizedCiphertext(
                    forBaseKey: baseKey,
                    expectedPreviousCiphertextSHA256: snap.ciphertextSHA256,
                    newCiphertextSHA256: newSHA,
                    identitySHA256: idSHA
                )
            } else {
                lm.updateAuthorizedCiphertextPreservingIdentity(
                    forBaseKey: baseKey,
                    expectedPreviousCiphertextSHA256: snap.ciphertextSHA256,
                    newCiphertextSHA256: newSHA
                )
            }
        }
        let freshSnap = try FileSecurity.loadVerifiedSecretSnapshot(
            rawPath: fileName,
            under: secretsDir,
            maxBytes: VaultLimits.maxEncryptedCredentialBytes
        )
        VLTACLChangeNotifier.shared.notifyChanged(canonicalPath: freshSnap.canonicalPath)
        return ACLMutationResult(
            snapshot: freshSnap,
            entries: entries,
            oldCiphertextSHA256: snap.ciphertextSHA256,
            newCiphertextSHA256: newSHA,
            changed: changed,
            whitelistEmpty: whitelistEmpty
        )
    }
}
