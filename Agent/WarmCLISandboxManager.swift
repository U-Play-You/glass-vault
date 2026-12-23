import CryptoKit
import Foundation
import os

// MARK: - Warm CLI Sandbox Session Manager (32B `mlock` `fileKey` Keep-Alive, Encrypted RAM OAuth Snapshot, Zero Disk Plaintext)

struct WarmSandboxSnapshot: Identifiable, Equatable, Sendable {
    let id: UUID
    let baseKey: String
    let fileName: String
    let displayName: String
    let credentialKind: VLTCredentialKind
    let allowedHostsDisplay: String
    let proxyProtocol: ProxyProtocolKind?
    let createdAt: Date
    let expiresAt: Date
    let callCount: Int
    let lastUsedAt: Date?
    let originBypassID: UUID?

    var remainingSeconds: Int {
        max(0, Int(ceil(expiresAt.timeIntervalSinceNow)))
    }
}

final class WarmCLISandboxManager: ObservableObject {
    @Published private(set) var activeSandboxes: [WarmSandboxSnapshot] = []
    var forceMlockFailureForTesting: Bool = false

    private static let oauthSnapshotHKDFInfo = Data("glassvault.warm.oauth-snapshot.v1".utf8)

    private static func deriveSnapshotKey(from fileKey: Data, sessionID: UUID) -> SymmetricKey {
        var salt = Data()
        withUnsafeBytes(of: sessionID.uuid) { salt.append(contentsOf: $0) }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: salt,
            info: oauthSnapshotHKDFInfo,
            outputByteCount: 32
        )
    }

    private static func snapshotAAD(baseKey: String, ciphertextSHA256: String, identitySHA256: String) -> Data {
        Data("\(baseKey)|\(ciphertextSHA256)|\(identitySHA256)".utf8)
    }

    private final class WarmSessionEntry {
        let id: UUID
        let baseKey: String
        let canonicalPath: String
        let fileName: String
        let displayName: String
        let credentialKind: VLTCredentialKind
        let allowedHostsDisplay: String
        let proxyProtocol: ProxyProtocolKind?
        var ciphertextSHA256: String
        var identitySHA256: String
        var fileKeyBuffer: MlockedSecretBuffer
        var encryptedRefreshedSnapshot: Data?
        let originBypassID: UUID?
        let createdAt: Date
        var monotonicExpirationNs: UInt64
        var expiresAt: Date
        var callCount: Int
        var lastUsedAt: Date?

        init(
            id: UUID,
            baseKey: String,
            canonicalPath: String,
            fileName: String,
            displayName: String,
            credentialKind: VLTCredentialKind,
            allowedHostsDisplay: String,
            proxyProtocol: ProxyProtocolKind?,
            ciphertextSHA256: String,
            identitySHA256: String,
            fileKeyBuffer: MlockedSecretBuffer,
            originBypassID: UUID?,
            createdAt: Date,
            monotonicExpirationNs: UInt64,
            expiresAt: Date,
            callCount: Int
        ) {
            self.id = id
            self.baseKey = baseKey
            self.canonicalPath = canonicalPath
            self.fileName = fileName
            self.displayName = displayName
            self.credentialKind = credentialKind
            self.allowedHostsDisplay = allowedHostsDisplay
            self.proxyProtocol = proxyProtocol
            self.ciphertextSHA256 = ciphertextSHA256
            self.identitySHA256 = identitySHA256
            self.fileKeyBuffer = fileKeyBuffer
            self.encryptedRefreshedSnapshot = nil
            self.originBypassID = originBypassID
            self.createdAt = createdAt
            self.monotonicExpirationNs = monotonicExpirationNs
            self.expiresAt = expiresAt
            self.callCount = callCount
            self.lastUsedAt = createdAt
        }

        func wipe() {
            fileKeyBuffer.wipe()
            if var enc = encryptedRefreshedSnapshot {
                zeroData(&enc)
                encryptedRefreshedSnapshot = nil
            }
        }

        func snapshot() -> WarmSandboxSnapshot {
            WarmSandboxSnapshot(
                id: id,
                baseKey: baseKey,
                fileName: fileName,
                displayName: displayName,
                credentialKind: credentialKind,
                allowedHostsDisplay: allowedHostsDisplay,
                proxyProtocol: proxyProtocol,
                createdAt: createdAt,
                expiresAt: expiresAt,
                callCount: callCount,
                lastUsedAt: lastUsedAt,
                originBypassID: originBypassID
            )
        }

        deinit {
            wipe()
        }
    }

    private struct State {
        var sessionsByBaseKey: [String: WarmSessionEntry] = [:]
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private var sweepTimer: DispatchSourceTimer?

    init() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "com.uplayyou.glassvault.warm.sweep"))
        timer.schedule(deadline: .now() + .seconds(15), repeating: .seconds(15))
        timer.setEventHandler { [weak self] in
            self?.sweepExpired()
        }
        timer.resume()
        self.sweepTimer = timer
    }

    deinit {
        sweepTimer?.cancel()
        closeAll(reason: "deinit")
    }

    private static func monotonicNowNs() -> UInt64 {
        clock_gettime_nsec_np(CLOCK_MONOTONIC)
    }

    private static func secondsToNs(_ seconds: TimeInterval) -> UInt64 {
        let clamped = max(0, min(AuthLeaseManager.maxCumulativeLeaseDuration, seconds))
        return UInt64(clamped * 1_000_000_000.0)
    }

    @discardableResult
    func registerSession(
        baseKey: String,
        canonicalPath: String,
        fileName: String,
        displayName: String,
        credentialKind: VLTCredentialKind,
        allowedHostsDisplay: String,
        ciphertextSHA256: String,
        identitySHA256: String,
        fileKey: Data,
        ttl: TimeInterval,
        originBypassID: UUID? = nil,
        proxyProtocol: ProxyProtocolKind? = nil
    ) -> WarmSandboxSnapshot? {
        guard ttl > 0, fileKey.count == 32 else { return nil }
        let keyBuf = MlockedSecretBuffer(copying: fileKey, forceMlockFailure: forceMlockFailureForTesting)
        guard keyBuf.isPageLocked else {
            keyBuf.wipe()
            SafeLog.warning(category: "warm-sandbox", "mlock failed; degrading to single-shot execution", detail: fileName)
            return nil
        }
        let nowNs = Self.monotonicNowNs()
        let wallNow = Date()
        let expNs = nowNs &+ Self.secondsToNs(ttl)
        let expWall = wallNow.addingTimeInterval(min(ttl, AuthLeaseManager.maxCumulativeLeaseDuration))
        let entry = WarmSessionEntry(
            id: UUID(),
            baseKey: baseKey,
            canonicalPath: canonicalPath,
            fileName: fileName,
            displayName: displayName,
            credentialKind: credentialKind,
            allowedHostsDisplay: allowedHostsDisplay,
            proxyProtocol: proxyProtocol,
            ciphertextSHA256: ciphertextSHA256,
            identitySHA256: identitySHA256,
            fileKeyBuffer: keyBuf,
            originBypassID: originBypassID,
            createdAt: wallNow,
            monotonicExpirationNs: expNs,
            expiresAt: expWall,
            callCount: 1
        )
        let (snap, snaps) = stateLock.withLockUnchecked { state -> (WarmSandboxSnapshot, [WarmSandboxSnapshot]) in
            if let old = state.sessionsByBaseKey.removeValue(forKey: baseKey) {
                old.wipe()
            }
            state.sessionsByBaseKey[baseKey] = entry
            return (entry.snapshot(), Self.sortedSnapshots(from: state))
        }
        publish(snaps)
        return snap
    }

    /// Attempts to decrypt a verified `.vlt` snapshot using an active warm session's `mlock`-protected 32B `fileKey`.
    /// If a refreshed OAuth snapshot is cached in RAM, it is stored AES-256-GCM encrypted under an HKDF subkey of `fileKey`.
    /// Returns `nil` when no matching valid session exists.
    func decryptUsingWarmSession(
        baseKey: String,
        ciphertext: Data,
        ciphertextSHA256: String,
        identitySHA256: String,
        sealKeyPath: String
    ) -> (sessionID: UUID, plaintext: Data)? {
        let nowNs = Self.monotonicNowNs()
        enum LookupResult {
            case miss
            case invalidated([WarmSandboxSnapshot])
            case hit(sid: UUID, keyBuf: MlockedSecretBuffer, encCached: Data?, aad: Data)
        }
        let lookup = stateLock.withLockUnchecked { state -> LookupResult in
            guard let entry = state.sessionsByBaseKey[baseKey] else {
                return .miss
            }
            guard nowNs < entry.monotonicExpirationNs,
                  entry.ciphertextSHA256 == ciphertextSHA256,
                  entry.identitySHA256 == identitySHA256 else {
                entry.wipe()
                state.sessionsByBaseKey.removeValue(forKey: baseKey)
                return .invalidated(Self.sortedSnapshots(from: state))
            }
            return .hit(
                sid: entry.id,
                keyBuf: entry.fileKeyBuffer,
                encCached: entry.encryptedRefreshedSnapshot,
                aad: Self.snapshotAAD(baseKey: baseKey, ciphertextSHA256: ciphertextSHA256, identitySHA256: identitySHA256)
            )
        }
        guard case .hit(let sid, let keyBuf, let encCached, let aad) = lookup else {
            if case .invalidated(let snaps) = lookup {
                publish(snaps)
            }
            return nil
        }

        let decrypted: Data
        if let encCached, !encCached.isEmpty {
            // Still verify outer seal + inner 48B HMAC against the live disk file before reusing encrypted RAM snapshot.
            do {
                decrypted = try keyBuf.withReadCopy { fk in
                    var probe = try VLTContainerEngine.decryptWithFileKey(
                        ageData: ciphertext,
                        fileKey: fk,
                        sealKeyPath: sealKeyPath
                    )
                    zeroData(&probe)
                    let box = try AES.GCM.SealedBox(combined: encCached)
                    let subKey = Self.deriveSnapshotKey(from: fk, sessionID: sid)
                    return try AES.GCM.open(box, using: subKey, authenticating: aad)
                }
            } catch {
                closeSandbox(id: sid)
                return nil
            }
        } else {
            do {
                decrypted = try keyBuf.withReadCopy { fk in
                    try VLTContainerEngine.decryptWithFileKey(
                        ageData: ciphertext,
                        fileKey: fk,
                        sealKeyPath: sealKeyPath
                    )
                }
            } catch {
                closeSandbox(id: sid)
                return nil
            }
        }

        let updatedSnaps: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            guard let live = state.sessionsByBaseKey[baseKey], live.id == sid, Self.monotonicNowNs() < live.monotonicExpirationNs else {
                return nil
            }
            live.callCount += 1
            live.lastUsedAt = Date()
            return Self.sortedSnapshots(from: state)
        }
        if let updatedSnaps {
            publish(updatedSnaps)
        }
        return (sid, decrypted)
    }

    func storeRefreshedSnapshotInRAM(sessionID: UUID, canonicalEncodedPayload: Data) {
        var plainCopy = canonicalEncodedPayload
        defer { zeroData(&plainCopy) }

        let targetInfo: (keyBuf: MlockedSecretBuffer, aad: Data)? = stateLock.withLockUnchecked { state in
            guard let target = state.sessionsByBaseKey.values.first(where: { $0.id == sessionID }) else {
                return nil
            }
            return (
                target.fileKeyBuffer,
                Self.snapshotAAD(
                    baseKey: target.baseKey,
                    ciphertextSHA256: target.ciphertextSHA256,
                    identitySHA256: target.identitySHA256
                )
            )
        }
        guard let targetInfo else { return }

        let sealedCombined: Data?
        do {
            sealedCombined = try targetInfo.keyBuf.withReadCopy { fk in
                let subKey = Self.deriveSnapshotKey(from: fk, sessionID: sessionID)
                let box = try AES.GCM.seal(plainCopy, using: subKey, authenticating: targetInfo.aad)
                return box.combined
            }
        } catch {
            closeSandbox(id: sessionID)
            return
        }
        guard let sealedCombined else {
            closeSandbox(id: sessionID)
            return
        }

        stateLock.withLockUnchecked { state in
            if let live = state.sessionsByBaseKey.values.first(where: { $0.id == sessionID }) {
                if var old = live.encryptedRefreshedSnapshot {
                    zeroData(&old)
                }
                live.encryptedRefreshedSnapshot = sealedCombined
            }
        }
    }

    func encryptedRefreshedSnapshotBytesForTesting(sessionID: UUID) -> Data? {
        stateLock.withLockUnchecked { state in
            state.sessionsByBaseKey.values.first(where: { $0.id == sessionID })?.encryptedRefreshedSnapshot
        }
    }

    func tamperEncryptedSnapshotForTesting(sessionID: UUID) -> Bool {
        stateLock.withLockUnchecked { state in
            guard let entry = state.sessionsByBaseKey.values.first(where: { $0.id == sessionID }),
                  var enc = entry.encryptedRefreshedSnapshot, enc.count > 16 else {
                return false
            }
            enc[enc.count - 1] ^= 0xFF
            entry.encryptedRefreshedSnapshot = enc
            return true
        }
    }

    func updateCiphertextDigest(
        baseKey: String,
        expectedPreviousCiphertextSHA256: String,
        newCiphertextSHA256: String,
        identitySHA256: String? = nil,
        newFileKey: Data? = nil
    ) {
        let evictedSnaps: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            guard let entry = state.sessionsByBaseKey[baseKey],
                  entry.ciphertextSHA256 == expectedPreviousCiphertextSHA256 else {
                return nil
            }
            if let newFileKey, newFileKey.count == 32 {
                let replacement = MlockedSecretBuffer(copying: newFileKey, forceMlockFailure: forceMlockFailureForTesting)
                guard replacement.isPageLocked else {
                    replacement.wipe()
                    entry.wipe()
                    state.sessionsByBaseKey.removeValue(forKey: baseKey)
                    return Self.sortedSnapshots(from: state)
                }
                entry.fileKeyBuffer.wipe()
                entry.fileKeyBuffer = replacement
                if var enc = entry.encryptedRefreshedSnapshot {
                    zeroData(&enc)
                    entry.encryptedRefreshedSnapshot = nil
                }
            } else if var enc = entry.encryptedRefreshedSnapshot {
                zeroData(&enc)
                entry.encryptedRefreshedSnapshot = nil
            }
            entry.ciphertextSHA256 = newCiphertextSHA256
            if let identitySHA256 {
                entry.identitySHA256 = identitySHA256
            }
            return nil
        }
        if let evictedSnaps {
            publish(evictedSnaps)
            NotificationCenter.default.post(name: AuthLeaseManager.sessionRevoked, object: self)
        }
    }

    func isSessionActive(id: UUID) -> Bool {
        let nowNs = Self.monotonicNowNs()
        return stateLock.withLockUnchecked { state in
            state.sessionsByBaseKey.values.contains { $0.id == id && nowNs < $0.monotonicExpirationNs }
        }
    }

    func closeSandbox(id: UUID) {
        let updated: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            guard let key = state.sessionsByBaseKey.first(where: { $0.value.id == id })?.key,
                  let victim = state.sessionsByBaseKey.removeValue(forKey: key) else {
                return nil
            }
            victim.wipe()
            return Self.sortedSnapshots(from: state)
        }
        if let updated {
            publish(updated)
            NotificationCenter.default.post(name: AuthLeaseManager.sessionRevoked, object: self)
        }
    }

    func closeSandbox(forBaseKey baseKey: String) {
        let updated: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            guard let victim = state.sessionsByBaseKey.removeValue(forKey: baseKey) else {
                return nil
            }
            victim.wipe()
            return Self.sortedSnapshots(from: state)
        }
        if let updated {
            publish(updated)
            NotificationCenter.default.post(name: AuthLeaseManager.sessionRevoked, object: self)
        }
    }

    func closeSandboxes(originBypassID: UUID, reason: String) {
        _ = reason
        let updated: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            var keysToRemove: [String] = []
            for (k, entry) in state.sessionsByBaseKey where entry.originBypassID == originBypassID {
                entry.wipe()
                keysToRemove.append(k)
            }
            guard !keysToRemove.isEmpty else { return nil }
            for k in keysToRemove {
                state.sessionsByBaseKey.removeValue(forKey: k)
            }
            return Self.sortedSnapshots(from: state)
        }
        if let updated {
            publish(updated)
            NotificationCenter.default.post(name: AuthLeaseManager.sessionRevoked, object: self)
        }
    }

    func closeAll(reason: String) {
        _ = reason
        let updated: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            guard !state.sessionsByBaseKey.isEmpty else { return nil }
            for (_, victim) in state.sessionsByBaseKey {
                victim.wipe()
            }
            state.sessionsByBaseKey.removeAll(keepingCapacity: false)
            return []
        }
        if let updated {
            publish(updated)
            NotificationCenter.default.post(name: AuthLeaseManager.sessionRevoked, object: self)
        }
    }

    func tightenAll(maxRemaining: TimeInterval) {
        let nowNs = Self.monotonicNowNs()
        let updated: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            var changed = false
            if maxRemaining <= 0 {
                if !state.sessionsByBaseKey.isEmpty {
                    for (_, victim) in state.sessionsByBaseKey {
                        victim.wipe()
                    }
                    state.sessionsByBaseKey.removeAll(keepingCapacity: false)
                    changed = true
                }
            } else {
                let capNs = nowNs &+ Self.secondsToNs(maxRemaining)
                let capWall = Date().addingTimeInterval(maxRemaining)
                for (_, entry) in state.sessionsByBaseKey where entry.monotonicExpirationNs > capNs {
                    entry.monotonicExpirationNs = capNs
                    entry.expiresAt = capWall
                    changed = true
                }
            }
            return changed ? Self.sortedSnapshots(from: state) : nil
        }
        if let updated {
            publish(updated)
            NotificationCenter.default.post(name: AuthLeaseManager.sessionRevoked, object: self)
        }
    }

    func sweepExpired() {
        let nowNs = Self.monotonicNowNs()
        let updated: [WarmSandboxSnapshot]? = stateLock.withLockUnchecked { state in
            var expiredKeys: [String] = []
            for (k, entry) in state.sessionsByBaseKey where nowNs >= entry.monotonicExpirationNs {
                entry.wipe()
                expiredKeys.append(k)
            }
            guard !expiredKeys.isEmpty else { return nil }
            for k in expiredKeys {
                state.sessionsByBaseKey.removeValue(forKey: k)
            }
            return Self.sortedSnapshots(from: state)
        }
        if let updated {
            publish(updated)
            NotificationCenter.default.post(name: AuthLeaseManager.sessionRevoked, object: self)
        }
    }

    func currentSnapshots() -> [WarmSandboxSnapshot] {
        sweepExpired()
        return stateLock.withLockUnchecked { Self.sortedSnapshots(from: $0) }
    }

    private static func sortedSnapshots(from state: State) -> [WarmSandboxSnapshot] {
        state.sessionsByBaseKey.values
            .sorted { $0.createdAt > $1.createdAt }
            .map { $0.snapshot() }
    }

    private func publish(_ snaps: [WarmSandboxSnapshot]) {
        if Thread.isMainThread {
            self.activeSandboxes = snaps
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.activeSandboxes = snaps
            }
        }
    }
}
