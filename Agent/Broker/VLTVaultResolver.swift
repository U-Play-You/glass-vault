import Darwin
import Foundation
import os

// MARK: - Zero-Registry `.vlt` Directory Resolver (`secrets/*.vlt` = Single Source of Truth)

enum VLTVaultResolver {
    struct ResolvedVLTAccount: Sendable {
        let snapshot: VerifiedSecretSnapshot
        let header: VLTHeader
        let policy: VLTPolicy
        let harnessACL: [HarnessAccessEntry]
        let sealStatus: GVLTSealStatus
    }

    /// Resolves a unique hardware-seal-verified `.vlt` account from `secretsDir` either by explicit `.vlt` name
    /// or by `(cli, profile)` matching against each `.vlt` file's embedded `-> vlt-policy` stanza.
    private struct VerifiedHeader {
        let identity: FileIdentity
        let digest: String
        let unlockedKeyID: Data?
        let presenceKeyID: Data?
        let biometryKeyID: Data?
        let header: VLTHeader
        let harnessACL: [HarnessAccessEntry]
        let sealStatus: GVLTSealStatus
    }

    private static let cacheLock = OSAllocatedUnfairLock()
    private static var headers: [String: VerifiedHeader] = [:]

    private static func inspect(_ snapshot: VerifiedSecretSnapshot,
                                keyRing: GVLTSealEngine.SealKeyRing) throws -> (VLTHeader, [HarnessAccessEntry], GVLTSealStatus) {
        let path = snapshot.canonicalPath
        if let hit = cacheLock.withLockUnchecked({ headers[path] }),
           hit.identity == snapshot.identity,
           hit.digest == snapshot.ciphertextSHA256,
           hit.unlockedKeyID == keyRing.unlocked?.keyID,
           hit.presenceKeyID == keyRing.userPresence?.keyID,
           hit.biometryKeyID == keyRing.biometryCurrentSet?.keyID {
            return (hit.header, hit.harnessACL, hit.sealStatus)
        }
        let (sealedPayload, status) = GVLTSealEngine.stripAndInspectSeal(snapshot.ciphertext, keyRing: keyRing)
        guard status == .verified else {
            throw VLTContainerError.invalidHeader("VLT hardware seal verification failed")
        }
        let (core, acl) = try GVLTACLEngine.stripAndParseTrailer(sealedPayload)
        let (header, _) = try VLTContainerEngine.parseHeader(from: core)
        guard header.version == .glassVaultV2, let policy = header.vltPolicy else {
            throw BrokerError.invalidPolicy("Missing VLT v2 policy")
        }
        try policy.validateStructuralRules()
        cacheLock.withLock {
            if headers.count >= 256 { headers.removeAll(keepingCapacity: true) }
            headers[path] = VerifiedHeader(
                identity: snapshot.identity,
                digest: snapshot.ciphertextSHA256,
                unlockedKeyID: keyRing.unlocked?.keyID,
                presenceKeyID: keyRing.userPresence?.keyID,
                biometryKeyID: keyRing.biometryCurrentSet?.keyID,
                header: header,
                harnessACL: acl,
                sealStatus: status
            )
        }
        return (header, acl, status)
    }

    static func resolve(
        cliName: String,
        profileHint: String?,
        explicitVLT: String?,
        secretsDir: String,
        sealKeyPath: String
    ) throws -> ResolvedVLTAccount {
        let keyRing = GVLTSealEngine.verifiedKeyRing(baseSealKeyPath: sealKeyPath)
        guard keyRing.unlocked != nil || keyRing.userPresence != nil || keyRing.biometryCurrentSet != nil else {
            throw VLTContainerError.invalidHeader("VLT hardware seal verification failed: unavailable seal key")
        }
        if let exp = explicitVLT, !exp.isEmpty {
            let snap = try FileSecurity.loadVerifiedSecretSnapshot(rawPath: exp, under: secretsDir)
            let (hdr, acl, sealStatus) = try inspect(snap, keyRing: keyRing)
            guard let pol = hdr.vltPolicy, profileHint?.isEmpty != false || pol.profile == profileHint else {
                throw BrokerError.invalidPolicy("VLT account mismatch")
            }
            guard pol.cli == cliName else {
                throw BrokerError.invalidPolicy("'\(snap.fileName)' is bound to CLI '\(pol.cli)', refusing execution as '\(cliName)'")
            }
            return ResolvedVLTAccount(snapshot: snap, header: hdr, policy: pol, harnessACL: acl, sealStatus: sealStatus)
        }

        let items: [String]
        do {
            items = try FileManager.default.contentsOfDirectory(atPath: secretsDir)
        } catch {
            throw BrokerError.noMatchingVLTAccount("'\(cliName)'")
        }

        var candidates: [ResolvedVLTAccount] = []
        for fileName in items.sorted() where FileSecurity.isAllowedSecretFileName(fileName) {
            let snap = try FileSecurity.loadVerifiedSecretSnapshot(rawPath: fileName, under: secretsDir)
            let (hdr, acl, sealStatus) = try inspect(snap, keyRing: keyRing)
            guard let pol = hdr.vltPolicy, pol.cli == cliName,
                  profileHint?.isEmpty != false || pol.profile == profileHint else { continue }
            candidates.append(ResolvedVLTAccount(snapshot: snap, header: hdr, policy: pol, harnessACL: acl, sealStatus: sealStatus))
        }

        if candidates.isEmpty {
            let desc = (profileHint?.isEmpty == false) ? "'\(cliName)' · profile \(profileHint!)" : "'\(cliName)'"
            throw BrokerError.noMatchingVLTAccount(desc)
        }
        if candidates.count > 1 {
            let desc = (profileHint?.isEmpty == false) ? "'\(cliName)' · profile \(profileHint!)" : "'\(cliName)'"
            throw BrokerError.ambiguousVLTAccount(desc, candidates.map { $0.snapshot.fileName })
        }
        return candidates[0]
    }

    enum EnumeratedVLTEntry: Sendable {
        case verified(ResolvedVLTAccount)
        case tampered(fileName: String, reason: String)
    }

    static func enumerateAll(
        secretsDir: String,
        sealKeyPath: String,
        fileNames: [String]? = nil
    ) -> [EnumeratedVLTEntry] {
        let keyRing = GVLTSealEngine.verifiedKeyRing(baseSealKeyPath: sealKeyPath)
        guard keyRing.unlocked != nil || keyRing.userPresence != nil || keyRing.biometryCurrentSet != nil else {
            return []
        }

        let targetNames: [String]
        var invalidEntries: [EnumeratedVLTEntry] = []
        if let requested = fileNames, !requested.isEmpty {
            var uniqueValid = Set<String>()
            for raw in requested {
                let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                if FileSecurity.isAllowedSecretFileName(name) {
                    uniqueValid.insert(name)
                } else {
                    invalidEntries.append(.tampered(fileName: name, reason: "invalid secret filename"))
                }
            }
            targetNames = uniqueValid.sorted()
        } else {
            guard let items = try? FileManager.default.contentsOfDirectory(atPath: secretsDir) else {
                return []
            }
            targetNames = items.filter { FileSecurity.isAllowedSecretFileName($0) }.sorted()
        }

        var results = invalidEntries
        for fileName in targetNames {
            let snap: VerifiedSecretSnapshot
            do {
                snap = try FileSecurity.loadVerifiedSecretSnapshot(rawPath: fileName, under: secretsDir)
            } catch {
                results.append(.tampered(fileName: fileName, reason: error.localizedDescription))
                continue
            }
            let (sealedPayload, status) = GVLTSealEngine.stripAndInspectSeal(snap.ciphertext, keyRing: keyRing)
            switch status {
            case .verified:
                do {
                    let (core, rawACL) = try GVLTACLEngine.stripAndParseTrailer(sealedPayload)
                    let (header, _) = try VLTContainerEngine.parseHeader(from: core)
                    guard header.version == .glassVaultV2, let policy = header.vltPolicy else {
                        results.append(.tampered(fileName: fileName, reason: "missing vlt-policy v2 header"))
                        continue
                    }
                    try policy.validateStructuralRules()
                    results.append(.verified(ResolvedVLTAccount(
                        snapshot: snap,
                        header: header,
                        policy: policy,
                        harnessACL: rawACL,
                        sealStatus: .verified
                    )))
                } catch {
                    results.append(.tampered(fileName: fileName, reason: error.localizedDescription))
                }
            case .unsigned:
                results.append(.tampered(fileName: fileName, reason: "unsigned .vlt file"))
            case .invalid(let msg):
                results.append(.tampered(fileName: fileName, reason: msg))
            }
        }
        return results
    }
}

// MARK: - Automatic `argv[0]` Zero-Maintenance Symlink Shim Manager (`~/.local/bin/<cli> -> GlassVault`)

enum VLTSymlinkShimManager {
    static var defaultBinDir: String { VaultPaths.homeDir + "/.local/bin" }

    static func preferredTargetBinaryPath() -> String {
        let installedAppBinary = "/Applications/Glass Vault.app/Contents/MacOS/GlassVault"
        var st = stat()
        if lstat(installedAppBinary, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG {
            return installedAppBinary
        }
        if let bundleExe = Bundle.main.executablePath, !bundleExe.isEmpty {
            return bundleExe
        }
        return installedAppBinary
    }

    static func isManagedGlassVaultSymlinkTarget(_ linkTarget: String, customTarget: String? = nil) -> Bool {
        if let customTarget, linkTarget == customTarget {
            return true
        }
        return linkTarget == "/Applications/Glass Vault.app/Contents/MacOS/GlassVault"
            || linkTarget.hasSuffix("/Glass Vault.app/Contents/MacOS/GlassVault")
    }

    private static func readSymlinkTarget(at path: String) -> String? {
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        let len = Darwin.readlink(path, &buf, Int(PATH_MAX))
        guard len > 0 else { return nil }
        let bytes = buf.prefix(len).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    @discardableResult
    static func syncShims(
        secretsDir: String = VaultPaths.secretsDir,
        sealKeyPath: String = VaultPaths.sealKeyPath,
        binDir: String = defaultBinDir,
        targetBinaryOverride: String? = nil
    ) -> Set<String> {
        var desiredCLIs = Set<String>()
        if let items = try? FileManager.default.contentsOfDirectory(atPath: secretsDir) {
            for fileName in items where FileSecurity.isAllowedSecretFileName(fileName) {
                guard let snap = try? FileSecurity.loadVerifiedSecretSnapshot(rawPath: fileName, under: secretsDir) else {
                    continue
                }
                let (sealedPayload, sealStatus) = GVLTSealEngine.stripAndInspectSeal(snap.ciphertext, sealKeyPath: sealKeyPath)
                guard sealStatus == .verified,
                      let (core, _) = try? GVLTACLEngine.stripAndParseTrailer(sealedPayload),
                      let (hdr, _) = try? VLTContainerEngine.parseHeader(from: core),
                      hdr.version == .glassVaultV2,
                      let pol = hdr.vltPolicy,
                      (try? pol.validateStructuralRules()) != nil,
                      pol.cli.lowercased() != "glassvault" else {
                    continue
                }
                desiredCLIs.insert(pol.cli)
            }
        }

        var dirSt = stat()
        if lstat(binDir, &dirSt) != 0 {
            if errno == ENOENT {
                try? FileManager.default.createDirectory(
                    atPath: binDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o755]
                )
            }
        }
        guard lstat(binDir, &dirSt) == 0,
              (dirSt.st_mode & S_IFMT) == S_IFDIR,
              dirSt.st_uid == getuid() else {
            return desiredCLIs
        }

        let targetBin = targetBinaryOverride ?? preferredTargetBinaryPath()

        if let existingEntries = try? FileManager.default.contentsOfDirectory(atPath: binDir) {
            for entry in existingEntries {
                if entry.hasPrefix(".") || entry.lowercased() == "glassvault" {
                    continue
                }
                let entryPath = binDir + "/" + entry
                var st = stat()
                guard lstat(entryPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK else {
                    continue
                }
                guard let linkTarget = readSymlinkTarget(at: entryPath),
                      isManagedGlassVaultSymlinkTarget(linkTarget, customTarget: targetBinaryOverride) else {
                    continue
                }
                if !desiredCLIs.contains(entry) {
                    _ = Darwin.unlink(entryPath)
                }
            }
        }

        for cli in desiredCLIs.sorted() {
            let linkPath = binDir + "/" + cli
            var st = stat()
            if lstat(linkPath, &st) == 0 {
                guard (st.st_mode & S_IFMT) == S_IFLNK,
                      let currentTarget = readSymlinkTarget(at: linkPath) else {
                    continue
                }
                if currentTarget == targetBin {
                    continue
                }
                guard isManagedGlassVaultSymlinkTarget(currentTarget, customTarget: targetBinaryOverride) else {
                    continue
                }
            }
            let tmpLink = binDir + "/.gvshim-\(cli)-\(UUID().uuidString.prefix(8))"
            _ = Darwin.unlink(tmpLink)
            if Darwin.symlink(targetBin, tmpLink) == 0 {
                if Darwin.rename(tmpLink, linkPath) != 0 {
                    _ = Darwin.unlink(tmpLink)
                }
            }
        }
        return desiredCLIs
    }
}

