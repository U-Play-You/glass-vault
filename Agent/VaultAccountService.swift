import Darwin
import Foundation
import LocalAuthentication

// MARK: - `.vlt` Account Listing Model

struct CLISecretAccountEntry: Identifiable, Equatable, Sendable {
    var id: String { summary.path }
    let summary: VLTFileSummary
    let fileName: String
    let baseKey: String
    let executableDrift: VLTExecutableDriftStatus
    let executableTrustPosture: VLTExecutableTrustPosture?
}

// MARK: - Domain Service for `.vlt` Account Lifecycle & ACL Management

enum VaultAccountServiceError: LocalizedError {
    case invalidName(String)
    case deleteFailed(Int32)

    var errorDescription: String? {
        switch self {
        case .invalidName(let msg): return msg
        case .deleteFailed(let code): return "删除文件失败 · errno \(code)"
        }
    }
}

enum VaultAccountService {
    static func validateSecretName(_ rawName: String) throws -> String {
        let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard FileSecurity.isSecretNameComponent(trimmed) else {
            throw VaultAccountServiceError.invalidName("凭据名称不允许包含路径分隔符、..、控制字符或以点号开头")
        }
        if trimmed.hasSuffix(".age") || trimmed.hasSuffix(".gvlt") {
            throw VaultAccountServiceError.invalidName("凭据已统一采用自包含 .vlt 格式，请移除旧后缀")
        }
        return trimmed.hasSuffix(VaultPaths.secretFileExtension)
            ? trimmed
            : "\(trimmed)\(VaultPaths.secretFileExtension)"
    }

    static func listAccounts(secretsDir: String) -> [CLISecretAccountEntry] {
        let fm = FileManager.default
        let items = (try? fm.contentsOfDirectory(atPath: secretsDir)) ?? []
        var execCache: [String: Result<VerifiedExecutableSnapshot, Error>] = [:]
        return items
            .filter { FileSecurity.isAllowedSecretFileName($0) }
            .sorted()
            .compactMap { name in
                let full = secretsDir + "/" + name
                guard let summary = VLTContainerEngine.inspectFile(at: full) else { return nil }
                let baseKey = FileSecurity.canonicalSecretBaseKey(fileName: name, under: secretsDir) ?? "cli:\(full)"
                let drift: VLTExecutableDriftStatus = (summary.isSealVerified ? summary.vltPolicy?.inspectExecutableDrift(cache: &execCache) : nil) ?? .matched
                let trustPosture: VLTExecutableTrustPosture? = {
                    guard summary.isSealVerified, let pol = summary.vltPolicy,
                          case .success(let snap) = execCache[pol.executablePath] else {
                        return nil
                    }
                    return snap.trustPosture
                }()
                return CLISecretAccountEntry(
                    summary: summary,
                    fileName: name,
                    baseKey: baseKey,
                    executableDrift: drift,
                    executableTrustPosture: trustPosture
                )
            }
    }

    struct SaveRequest: Sendable {
        let finalName: String
        let policy: VLTPolicy
        let newPayload: VLTSnapshotPayload?
        let editedRecipe: ProxyProtocolRecipe?
        let existingSummary: VLTFileSummary?
        let secretsDir: String
        let identityPath: String
        let sealKeyPath: String
        let authReason: String
        let forceOverwrite: Bool
        let syncShims: Bool

        init(
            finalName: String,
            policy: VLTPolicy,
            newPayload: VLTSnapshotPayload?,
            editedRecipe: ProxyProtocolRecipe? = nil,
            existingSummary: VLTFileSummary? = nil,
            secretsDir: String = VaultPaths.secretsDir,
            identityPath: String = VaultPaths.defaultVLTIdentityPath,
            sealKeyPath: String = VaultPaths.sealKeyPath,
            authReason: String,
            forceOverwrite: Bool = false,
            syncShims: Bool = true
        ) {
            self.finalName = finalName
            self.policy = policy
            self.newPayload = newPayload
            self.editedRecipe = editedRecipe
            self.existingSummary = existingSummary
            self.secretsDir = secretsDir
            self.identityPath = identityPath
            self.sealKeyPath = sealKeyPath
            self.authReason = authReason
            self.forceOverwrite = forceOverwrite
            self.syncShims = syncShims
        }
    }

    struct SaveResult: Sendable {
        let destPath: String
        let encryptedBytes: Int
    }

    static func saveAccount(
        _ request: SaveRequest,
        leaseManager: AuthLeaseManager? = nil,
        warmSandboxManager: WarmCLISandboxManager? = nil,
        laContextProvider: ((_ requiresStrictBiometry: Bool, _ reason: String) throws -> LAContext)? = nil
    ) throws -> SaveResult {
        try FileSecurity.ensurePrivateDirectory(request.secretsDir, mode: 0o700)

        let existingPath = request.existingSummary?.path
        let destPath = request.secretsDir + "/" + request.finalName
        let isSameFileEdit = (existingPath != nil && existingPath == destPath)
        let keepOldSecret = (existingPath != nil && request.newPayload == nil)

        let previous: VerifiedSecretSnapshot?
        if let existingPath {
            guard let expectedPolicy = request.existingSummary?.vltPolicy,
                  let resolved = try? VLTVaultResolver.resolve(
                      cliName: expectedPolicy.cli,
                      profileHint: expectedPolicy.profile,
                      explicitVLT: existingPath,
                      secretsDir: request.secretsDir,
                      sealKeyPath: request.sealKeyPath
                  ),
                  resolved.policy == expectedPolicy else {
                throw BrokerError.malformedCredential("凭据封条验证失败或策略已变更，请重新打开凭据")
            }
            previous = resolved.snapshot
        } else {
            previous = nil
        }

        let oldProtection = request.existingSummary?.vltPolicy?.effectiveProtection ?? .userPresence
        let newProtection = request.policy.effectiveProtection
        let needsEvaluation = (keepOldSecret && oldProtection.requiresAuthentication) || newProtection.requiresAuthentication
        let requiresStrictBiometry = (keepOldSecret && oldProtection == .biometryCurrentSet) || (newProtection == .biometryCurrentSet)

        let laCtx: LAContext?
        if needsEvaluation {
            if let laContextProvider {
                laCtx = try laContextProvider(requiresStrictBiometry, request.authReason)
            } else {
                laCtx = try BiometricEvaluator.evaluateFreshContext(
                    requiresStrictBiometry: requiresStrictBiometry,
                    reason: request.authReason
                )
            }
        } else {
            laCtx = nil
        }
        defer { laCtx?.invalidate() }

        var plainToSeal: Data
        var policyToSeal = request.policy
        if keepOldSecret, let previous {
            let oldIdPath = VaultPaths.vltIdentityPath(for: oldProtection, baseUserPresencePath: request.identityPath)
            let (oldIds, _) = try VLTIdentityData.parseFile(at: oldIdPath)
            var rawDecrypted = try VLTContainerEngine.decrypt(
                ageData: previous.ciphertext,
                identities: oldIds,
                laContext: oldProtection.requiresAuthentication ? laCtx : nil,
                sealKeyPath: request.sealKeyPath
            )
            defer { zeroData(&rawDecrypted) }
            var verifiedOldSnapshot = try VLTSnapshotPayload.decode(from: rawDecrypted)
            defer { verifiedOldSnapshot.clearContents() }
            let actualKind: VLTCredentialKind = verifiedOldSnapshot.files.isEmpty ? .envOverride : .sandboxSnapshot
            if let editedRecipe = request.editedRecipe {
                verifiedOldSnapshot.proxyRecipe = editedRecipe
            }
            let stamped = try ProxyCredentialExtractor.stampAuthoritativePolicy(
                policy: request.policy.withCredentialKind(actualKind),
                payload: verifiedOldSnapshot
            )
            policyToSeal = stamped.policy
            plainToSeal = try stamped.payload.encodeCanonical()
        } else if let newPayload = request.newPayload {
            let actualKind: VLTCredentialKind = newPayload.files.isEmpty ? .envOverride : .sandboxSnapshot
            let stamped = try ProxyCredentialExtractor.stampAuthoritativePolicy(
                policy: request.policy.withCredentialKind(actualKind),
                payload: newPayload
            )
            policyToSeal = stamped.policy
            plainToSeal = try stamped.payload.encodeCanonical()
        } else {
            throw BrokerError.malformedCredential("未提供账号密钥内容")
        }
        defer { zeroData(&plainToSeal) }

        let targetIdPath = VaultPaths.vltIdentityPath(
            for: policyToSeal.effectiveProtection,
            baseUserPresencePath: request.identityPath
        )
        _ = try VLTIdentityData.ensureHardwarePQIdentity(
            at: targetIdPath,
            protection: policyToSeal.effectiveProtection
        )
        let (targetIds, _) = try VLTIdentityData.parseFile(at: targetIdPath)
        let recipient = try VLTIdentityData.deriveVerifiedNativeL5Recipient(from: targetIds)

        let existingACL: [HarnessAccessEntry] = previous.map {
            GVLTACLEngine.extractVerifiedACL(from: $0.ciphertext, sealKeyPath: request.sealKeyPath)
        } ?? []

        let encrypted = try VLTContainerEngine.encrypt(
            plaintext: plainToSeal,
            recipientString: recipient,
            policy: .nativeGVLTv2,
            vltPolicy: policyToSeal,
            sealKeyPath: request.sealKeyPath,
            laContext: policyToSeal.effectiveProtection.requiresAuthentication ? laCtx : nil,
            harnessACL: existingACL
        )
        guard Int64(encrypted.count) <= VaultLimits.maxEncryptedCredentialBytes else {
            throw FileSecurityError.fileTooLarge(destPath, VaultLimits.maxEncryptedCredentialBytes)
        }

        if let previous {
            try FileSecurity.verifyCurrentSecret(previous, under: request.secretsDir)
        }
        let exclusiveCreate = !(isSameFileEdit || request.forceOverwrite)
        try FileSecurity.atomicWritePrivateFile(
            encrypted,
            to: destPath,
            mode: 0o600,
            dirMode: 0o700,
            exclusiveCreate: exclusiveCreate,
            expectedFile: isSameFileEdit ? previous?.identity : nil
        )

        if let newBase = FileSecurity.canonicalSecretBaseKey(fileName: request.finalName, under: request.secretsDir) {
            leaseManager?.lockBaseResource(newBase)
            warmSandboxManager?.closeSandbox(forBaseKey: newBase)
        }
        if let oldPath = existingPath, oldPath != destPath {
            let oldFile = (oldPath as NSString).lastPathComponent
            if let oldBase = FileSecurity.canonicalSecretBaseKey(fileName: oldFile, under: request.secretsDir) {
                leaseManager?.lockBaseResource(oldBase)
                warmSandboxManager?.closeSandbox(forBaseKey: oldBase)
            }
            if let previous {
                let dirFD = try FileSecurity.openVerifiedPrivateDirectory(request.secretsDir)
                defer { close(dirFD) }
                var st = stat()
                guard fstatat(dirFD, oldFile, &st, AT_SYMLINK_NOFOLLOW) == 0,
                      previous.identity.matchesPrivateFile(st),
                      unlinkat(dirFD, oldFile, 0) == 0 else {
                    throw BrokerError.malformedCredential("新凭据已保存，旧文件已变更或无法删除")
                }
            }
        }
        if request.syncShims {
            VLTSymlinkShimManager.syncShims(secretsDir: request.secretsDir)
        }
        return SaveResult(destPath: destPath, encryptedBytes: encrypted.count)
    }

    static func deleteAccount(
        fileName: String,
        baseLeaseKey: String,
        secretsDir: String,
        leaseManager: AuthLeaseManager,
        warmSandboxManager: WarmCLISandboxManager? = nil,
        syncShims: Bool = true
    ) throws {
        leaseManager.lockBaseResource(baseLeaseKey)
        warmSandboxManager?.closeSandbox(forBaseKey: baseLeaseKey)
        let dirFD = try FileSecurity.openVerifiedPrivateDirectory(secretsDir, mode: 0o700)
        defer { close(dirFD) }
        guard unlinkat(dirFD, fileName, 0) == 0 else {
            throw VaultAccountServiceError.deleteFailed(errno)
        }
        leaseManager.lockBaseResource(baseLeaseKey)
        if syncShims {
            VLTSymlinkShimManager.syncShims(secretsDir: secretsDir)
        }
    }

    @discardableResult
    static func mutateACL(
        summary: VLTFileSummary,
        baseLeaseKey: String,
        canonicalID: String,
        action: HarnessACLAction,
        secretsDir: String,
        identityPath: String,
        sealKeyPath: String = VaultPaths.sealKeyPath,
        leaseManager: AuthLeaseManager,
        warmSandboxManager: WarmCLISandboxManager
    ) throws -> GVLTACLEngine.ACLMutationResult {
        let fileName = URL(fileURLWithPath: summary.path).lastPathComponent
        let prot = summary.vltPolicy?.effectiveProtection ?? .userPresence
        let credTitle = summary.vltPolicy?.subtitleLabel ?? (fileName as NSString).deletingPathExtension

        let res = try AuthorizedMutationRunner.run(
            protection: prot,
            baseKey: baseLeaseKey,
            leaseManager: leaseManager,
            resourceBuilder: {
                let targetIdPath = VaultPaths.vltIdentityPath(for: prot, baseUserPresencePath: identityPath)
                let (_, idSHA) = try VLTIdentityData.parseFile(at: targetIdPath)
                let (cipherBytes, _) = try FileSecurity.readPrivateRegularFile(
                    at: summary.path,
                    maxBytes: VaultLimits.maxEncryptedCredentialBytes,
                    requirePrivatePermissions: true
                )
                let cipherSHA = FileSecurity.ciphertextDigest(cipherBytes)
                return LeaseResource.cliSecret(
                    canonicalPath: summary.path,
                    ciphertextSHA256: cipherSHA,
                    identitySHA256: idSHA,
                    callerCategory: "ui-acl",
                    displayNameOverride: credTitle
                )
            },
            reason: "确认\(action.actionTitle)并重签「\(credTitle)」硬件封条",
            hudBadge: "VLTv2",
            hudPrimary: credTitle,
            hudSecondary: "Glass Vault 希望\(action.actionTitle)",
            allowCompanion: prot == .userPresence
        ) { ctx in
            try GVLTACLEngine.mutateACLInPlace(
                fileName: fileName,
                under: secretsDir,
                sealKeyPath: sealKeyPath,
                laContext: ctx,
                sealProtectionOverride: prot,
                leaseManager: leaseManager
            ) { entries in
                action.apply(canonicalID: canonicalID, to: &entries)
            }
        }

        if res.whitelistEmpty && (action == .blacklist || action == .remove) {
            leaseManager.lockBaseResource(baseLeaseKey)
        }
        if action == .blacklist {
            warmSandboxManager.closeSandbox(forBaseKey: baseLeaseKey)
            leaseManager.lockBaseResource(baseLeaseKey)
        }
        return res
    }
}

// MARK: - Domain Service for SSH Key ACL & Hardware Self-Test

enum SSHKeyService {
    struct SignSelfTestResult: Sendable {
        let passed: Bool
        let rawSignatureBytes: Int
        let wireSignatureBytes: Int
        let algorithmIdentifier: String
    }

    @discardableResult
    static func mutateACL(
        record: VaultKeyRecord,
        baseLeaseKey: String,
        canonicalID: String,
        action: HarnessACLAction,
        keyStore: VaultKeyStore,
        leaseManager: AuthLeaseManager,
        tunnelManager: SSHTunnelManager
    ) throws -> (changed: Bool, whitelistEmpty: Bool) {
        let res = try AuthorizedMutationRunner.run(
            protection: record.protection,
            baseKey: baseLeaseKey,
            leaseManager: leaseManager,
            resourceBuilder: {
                LeaseResource.sshKey(
                    id: record.id,
                    name: record.name,
                    callerCategory: "ui-acl"
                )
            },
            reason: "确认\(action.actionTitle)并重签「\(record.name)」名单硬件封条",
            hudBadge: record.algorithm.shortBadge,
            hudPrimary: record.name,
            hudSecondary: "Glass Vault 希望\(action.actionTitle)",
            allowCompanion: record.supportsCompanionUnlock
        ) { ctx in
            try keyStore.mutateHarnessACL(keyID: record.id, laContext: ctx) { entries in
                action.apply(canonicalID: canonicalID, to: &entries)
            }
        }

        if res.whitelistEmpty && (action == .blacklist || action == .remove) {
            leaseManager.lockBaseResource(baseLeaseKey)
        }
        if action == .blacklist {
            tunnelManager.disconnectTunnels(forKeyID: record.id, reason: "caller blacklisted in UI")
            leaseManager.lockBaseResource(baseLeaseKey)
        }
        return res
    }

    static func runSignSelfTest(
        record: VaultKeyRecord,
        keyStore: VaultKeyStore,
        leaseManager: AuthLeaseManager
    ) throws -> SignSelfTestResult {
        let challenge = VLTContainerEngine.randomBytes(count: 64)
        let resource = LeaseResource.sshKey(
            id: record.id,
            name: record.name,
            callerCategory: "unverified"
        )
        let prepared = try leaseManager.prepareContext(
            for: resource,
            protection: record.protection,
            reason: "对密钥「\(record.name) · \(record.algorithm.shortBadge)」执行硬件签名自检",
            requestedTTL: 0,
            callerVerified: true,
            hudBadge: record.algorithm.shortBadge,
            hudPrimary: record.name,
            hudSecondary: "Glass Vault 希望使用此密钥执行签名自检",
            hudFooter: "",
            callerDisplay: "Glass Vault UI",
            notificationTitle: nil,
            allowLeaseCaching: false,
            allowCompanion: record.supportsCompanionUnlock
        )
        var finalized = false
        defer {
            if !finalized {
                leaseManager.abortPrepared(prepared)
            }
        }
        let rawSig = try keyStore.sign(data: challenge, with: record, laContext: prepared.context)
        try leaseManager.finalizeAndCommit(prepared)
        finalized = true
        let sigBlob = SSHWireCodec.signatureBlob(for: record, rawSignature: rawSig)
        let ok = SSHWireCodec.verify(signatureBlob: sigBlob, for: challenge, record: record)
        return SignSelfTestResult(
            passed: ok,
            rawSignatureBytes: rawSig.count,
            wireSignatureBytes: sigBlob.count,
            algorithmIdentifier: SSHWireCodec.effectiveIdentifier(for: record)
        )
    }
}
