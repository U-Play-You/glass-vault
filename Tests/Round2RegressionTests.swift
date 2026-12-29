import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Network
import Security
import os

extension GlassVaultTestsMain {
    static func testRound2Regressions(tmpRoot: String, identityPath: String, recipientPQ: String) {
        // 1. R2-H01 & R2-M09: Self code identity CDHash must resolve cleanly
        expect(ProcessInspector.selfIdentity != nil, "R2-H01: ProcessInspector.selfIdentity must be non-nil")

        // 2. R2-H02: Final generation check catches LOCK before finalizeAndCommit
        let lm = AuthLeaseManager(installSystemObservers: false)
        let res = LeaseResource.sshKey(id: UUID(), name: "r2", callerCategory: "terminal:apple:com.apple.ssh")
        let prep = try! lm.prepareContext(
            for: res,
            protection: .unlockedDevice,
            reason: "test",
            requestedTTL: 0,
            callerVerified: true,
            hudBadge: "P-384",
            hudPrimary: "host",
            hudSecondary: "detail",
            hudFooter: "footer",
            callerDisplay: "test"
        )
        lm.lockAll(reason: "test-revoke")
        do {
            try lm.finalizeAndCommit(prep)
            fail("R2-H02: finalizeAndCommit must fail after lockAll")
        } catch AuthLeaseError.revokedDuringAuthentication {
            // expected
        } catch {
            fail("R2-H02: unexpected error \(error)")
        }

        // R3-M01: Retry inheriting original generation MUST fail immediately after lockAll
        do {
            _ = try lm.prepareContext(
                for: res,
                protection: .unlockedDevice,
                reason: "retry test",
                requestedTTL: nil,
                callerVerified: true,
                hudBadge: "P-384",
                hudPrimary: "host",
                hudSecondary: "detail",
                hudFooter: "footer",
                callerDisplay: "test",
                forcePrompt: true,
                inheritedGlobalGen: prep.capturedGlobalGeneration,
                inheritedBaseGen: prep.capturedBaseGeneration,
                inheritedDeadline: prep.requestDeadline
            )
            fail("R3-M01: retry inheriting stale generation must fail")
        } catch AuthLeaseError.revokedDuringAuthentication {
            // expected
        } catch {
            fail("R3-M01: unexpected error \(error)")
        }

        // 3. R2-M04: PromptStateMachine atomic freeze (cancel vs late approve)
        let sm = AuthLeaseManager.PromptStateMachine(initialTTL: 900, canCacheLease: true, allowPasswordFallback: true)
        let dummyCtx = LAContext()
        sm.setTTL(3600)
        expect(sm.currentTTL() == 3600, "R2-M04: TTL update while pending failed")
        sm.requestCancel("user rejected", context: dummyCtx)
        sm.setTTL(0) // must be ignored after terminal state
        expect(sm.currentTTL() == 3600, "R2-M04: TTL mutated after terminal state")
        sm.completeFromLA(ok: true, error: nil, context: dummyCtx) // late approval must not override cancel
        let out = sm.wait(until: .now() + 1, context: dummyCtx)
        if case .cancelled = out {} else { fail("R2-M04: expected .cancelled outcome") }

        // 4. R2-M01/M02: Mock delegate returning .cancelled exits cleanly without evaluatePolicy
        let mockDel = MockCancelDelegate()
        lm.feedbackDelegate = mockDel
        let biometryCheck = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        if biometryCheck {
            let bgSem = DispatchSemaphore(value: 0)
            var caughtErr: Error?
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    _ = try lm.prepareContext(
                        for: res,
                        protection: .biometryCurrentSet,
                        reason: "mock cancel test",
                        requestedTTL: 0,
                        callerVerified: true,
                        hudBadge: "P-384",
                        hudPrimary: "host",
                        hudSecondary: "detail",
                        hudFooter: "footer",
                        callerDisplay: "test"
                    )
                } catch {
                    caughtErr = error
                }
                bgSem.signal()
            }
            expect(bgSem.wait(timeout: .now() + 5) == .success, "R2-M02: mock cancel test timed out")
            if case AuthLeaseError.authenticationCancelled? = caughtErr {
                expect(mockDel.didPresent && mockDel.didDismiss, "R2-M02: delegate present/dismiss not called")
            } else {
                fail("R2-M02: unexpected error \(String(describing: caughtErr))")
            }
        }
        lm.feedbackDelegate = nil

        // 5. R2-M05: Strict UserDefaults rejects string "600" and boolean true
        let ud = UserDefaults.standard
        let prevSSH = ud.object(forKey: "glassvault.defaultSSHTTL")
        defer {
            if let prevSSH { ud.set(prevSSH, forKey: "glassvault.defaultSSHTTL") } else { ud.removeObject(forKey: "glassvault.defaultSSHTTL") }
        }
        ud.set("600", forKey: "glassvault.defaultSSHTTL")
        expect(lm.defaultSSHTTLSeconds == 0, "R2-M05: string '600' must fail closed to 0")
        ud.set(true, forKey: "glassvault.defaultSSHTTL")
        expect(lm.defaultSSHTTLSeconds == 0, "R2-M05: boolean true must fail closed to 0")

        // 6. R2-H03: SSH payload strict checks (hasSignature == false or bad service -> .raw; unbound -> isVerifiedTarget == false)
        var badSvc = OpenSSHWriter()
        badSvc.writeData(Data([1, 2, 3, 4]))
        badSvc.writeUInt8(50)
        badSvc.writeString("root")
        badSvc.writeString("evil-service")
        badSvc.writeString("publickey")
        badSvc.writeUInt8(1)
        badSvc.writeString("ecdsa-sha2-nistp384")
        badSvc.writeData(Data([9, 9]))
        if case .raw = SSHTargetResolver.decodeSignPayload(badSvc.data) {} else {
            fail("R2-H03: non-ssh-connection service must decode as .raw")
        }

        var goodUnbound = OpenSSHWriter()
        goodUnbound.writeData(Data([1, 2, 3, 4]))
        goodUnbound.writeUInt8(50)
        goodUnbound.writeString("root")
        goodUnbound.writeString("ssh-connection")
        goodUnbound.writeString("publickey")
        goodUnbound.writeUInt8(1)
        goodUnbound.writeString("ecdsa-sha2-nistp384")
        goodUnbound.writeData(Data([9, 9]))
        let decodedUnbound = SSHTargetResolver.decodeSignPayload(goodUnbound.data)
        let resolvedUnbound = SSHTargetResolver.resolve(
            payload: decodedUnbound,
            boundHostKeyBlob: nil,
            peerIdentity: VerifiedPeerIdentity(pid: 0, displayCaller: "ssh", leasePrincipal: "apple:com.apple.ssh")
        )
        expect(!resolvedUnbound.isVerifiedTarget && resolvedUnbound.purposeScope == "ssh-unbound", "R2-H03: unbound SSH must not be verified")
        expect(resolvedUnbound.primaryTitle.hasPrefix("未绑定 SSH 主机"), "R3-M03: unbound SSH must display explicit unverified title")

        // 7. R2-H04, R2-H05, R2-M13, R4-H03, R4-M07: Self-verifying hardware SE vault.json signature + delete .bak + corrupt SE blob rejection + deadline enforcement (zero Keychain anchor)
        let v2Path = tmpRoot + "/v2/vault.json"
        let v2Pubs = tmpRoot + "/v2/pubs"
        let v2Store = VaultKeyStore(vaultFilePath: v2Path, publicKeysDir: v2Pubs)
        var revokedIDs: [UUID] = []
        v2Store.onKeyMutated = { id, kind in
            if case .deleted = kind { revokedIDs.append(id) }
        }
        let k1 = try! v2Store.createKey(name: "k1", algorithm: .ecdsaP384, protection: .unlockedDevice)
        let k2 = try! v2Store.createKey(name: "k2", algorithm: .ecdsaP256, protection: .unlockedDevice)
        try! v2Store.deleteKey(id: k1.id)
        expect(revokedIDs == [k1.id], "R2-H05: deleteKey must trigger onKeyMutated revocation")
        if let bakText = try? String(contentsOfFile: v2Path + ".bak", encoding: .utf8) {
            expect(!bakText.contains(k1.id.uuidString), "R2-M13: deleted key UUID must not remain in vault.json.bak")
        }

        // Reload valid self-verifying vault.json cleanly without any Keychain anchor
        let cleanReload = VaultKeyStore(vaultFilePath: v2Path, publicKeysDir: v2Pubs)
        expect(cleanReload.loadState == .loaded && cleanReload.allKeys().count == 1, "Valid self-verifying vault.json must reload cleanly")

        // Tamper vault.json on disk (flip exposedToSSHAgent) -> reload MUST enter .loadFailed!
        let origJSON = try! String(contentsOfFile: v2Path, encoding: .utf8)
        let tamperedJSON = origJSON.replacingOccurrences(of: "\"exposedToSSHAgent\" : true", with: "\"exposedToSSHAgent\" : false")
        expect(tamperedJSON != origJSON, "R2-H04: test setup failed to locate exposedToSSHAgent")
        try! FileSecurity.atomicWritePrivateFile(Data(tamperedJSON.utf8), to: v2Path, mode: 0o600, dirMode: 0o700)
        let tamperedReload = VaultKeyStore(vaultFilePath: v2Path, publicKeysDir: v2Pubs)
        if case .loadFailed = tamperedReload.loadState {} else {
            fail("R2-H04: tampered vault.json MUST enter .loadFailed")
        }

        // R4-H03 Root Cause 4: Corrupt integritySEKeyBlob must fail immediately on load
        var jsonObj = try! JSONSerialization.jsonObject(with: Data(origJSON.utf8)) as! [String: Any]
        jsonObj["integritySEKeyBlob"] = Data("corrupt-se-blob".utf8).base64EncodedString()
        let corruptBlobData = try! JSONSerialization.data(withJSONObject: jsonObj)
        try! FileSecurity.atomicWritePrivateFile(corruptBlobData, to: v2Path, mode: 0o600, dirMode: 0o700)
        let corruptBlobReload = VaultKeyStore(vaultFilePath: v2Path, publicKeysDir: v2Pubs)
        if case .loadFailed = corruptBlobReload.loadState {} else {
            fail("R4-H03: corrupt integritySEKeyBlob MUST enter .loadFailed immediately on load")
        }
        expect(k2.uniquePublicKeyFileName.contains(k2.id.uuidString.lowercased()), "R2-L01: .pub filename must contain full UUID")

        // R4-M07: finalizeAndCommit MUST reject a prepared context whose requestDeadline has passed
        let deadlineMgr = AuthLeaseManager(installSystemObservers: false)
        let expiredPrepared = PreparedAuthContext(
            context: LAContext(),
            didEvaluatePolicy: false,
            leaseID: UUID(),
            flightID: nil,
            cachedLeaseID: nil,
            usedGlobalBypassID: nil,
            resource: LeaseResource.cliSecret(canonicalPath: "/tmp/a.vlt", ciphertextSHA256: "aa", identitySHA256: "bb", callerCategory: "terminal:self"),
            effectiveTTL: 0,
            shouldRememberTTL: false,
            capturedGlobalGeneration: 0,
            capturedBaseGeneration: 0,
            capturedSettingsGeneration: 0,
            requestDeadline: .now() - .seconds(1),
            callerDisplay: "test",
            notificationTitle: nil
        )
        do {
            try deadlineMgr.finalizeAndCommit(expiredPrepared)
            fail("R4-M07: finalizeAndCommit must reject expired requestDeadline")
        } catch AuthLeaseError.authenticationTimedOut {
            // expected
        } catch {
            fail("R4-M07: unexpected error \(error)")
        }

        // Verify hardware recipient derivation from single snapshot still succeeds
        let (parsedIDs, _) = try! VLTIdentityData.parseFile(at: identityPath)
        let allRecs = try! VLTIdentityData.deriveVerifiedRecipients(from: parsedIDs)
        expect(allRecs.contains(recipientPQ), "R3-H02: deriveVerifiedRecipients missing PQ recipient")

        // 8. R2-M08: Real 2048-bit RSA HostKey verifyHostKeySignature with leading 0x00 mpint (no crash!)
        let rsaParams: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 2048
        ]
        var rsaErr: Unmanaged<CFError>?
        guard let rsaPriv = SecKeyCreateRandomKey(rsaParams as CFDictionary, &rsaErr),
              let rsaPub = SecKeyCopyPublicKey(rsaPriv),
              let rsaDER = SecKeyCopyExternalRepresentation(rsaPub, &rsaErr) as Data? else {
            fail("R2-M08: failed to generate test RSA-2048 key")
        }
        // Parse PKCS#1 RSAPublicKey DER (SEQUENCE { INTEGER n, INTEGER e })
        let (modBytes, expBytes) = parsePKCS1RSADer(rsaDER)
        var hkW = OpenSSHWriter()
        hkW.writeString("ssh-rsa")
        hkW.writeMPInt(fromUnsignedBigEndian: expBytes)
        hkW.writeMPInt(fromUnsignedBigEndian: modBytes)
        let sessionID = VLTContainerEngine.randomBytes(count: 32)
        guard let rsaSig = SecKeyCreateSignature(rsaPriv, .rsaSignatureMessagePKCS1v15SHA256, sessionID as CFData, &rsaErr) as Data? else {
            fail("R2-M08: failed to sign with test RSA-2048 key")
        }
        var sigW = OpenSSHWriter()
        sigW.writeString("rsa-sha2-256")
        sigW.writeData(rsaSig)
        expect(
            SSHTargetResolver.verifyHostKeySignature(hostKeyBlob: hkW.data, sessionID: sessionID, signatureBlob: sigW.data),
            "R2-M08: valid RSA-2048 HostKey signature must verify without crashing"
        )

        // 9. R2-L03: Strict SSH algorithm name vendor@domain check
        expect(SSHWireCodec.isValidSSHAlgorithmName("publickey-hostbound-v00@openssh.com"), "R2-L03: valid vendor alg rejected")
        expect(!SSHWireCodec.isValidSSHAlgorithmName("a@b@c.com"), "R2-L03: multiple @ accepted")
        expect(!SSHWireCodec.isValidSSHAlgorithmName("alg@"), "R2-L03: empty domain accepted")
        expect(!SSHWireCodec.isValidSSHAlgorithmName("alg@.bad.com"), "R2-L03: leading dot accepted")

        // 10. Account classification tag extraction & unconditional routing-flag stripping (all snapshots run as default)
        expect(VLTPolicy.extractAccountHint(fromArgs: ["-p", "team-a", "sts", "GetCallerIdentity"]) == "team-a", "Account hint -p failed")
        expect(VLTPolicy.extractAccountHint(fromArgs: ["--profile=prod", "s3", "ls"]) == "prod", "Account hint --profile= failed")
        expect(VLTPolicy.extractAccountHint(fromArgs: ["--gv-account", "work", "repo", "list"]) == "work", "Account hint --gv-account failed")
        expect(
            VLTPolicy.stripMatchingAccountProfileArgs(["-p", "team-a", "sts", "GetCallerIdentity"], accountTag: "team-a")
                == ["sts", "GetCallerIdentity"],
            "Strip matching -p accountTag failed"
        )
        expect(
            VLTPolicy.stripMatchingAccountProfileArgs(["--gv-account=work", "repo", "list"], accountTag: "work")
                == ["repo", "list"],
            "Strip matching --gv-account= accountTag failed"
        )
        expect(
            VLTPolicy.stripMatchingAccountProfileArgs(["-p", "8080", "serve"], accountTag: "work")
                == ["-p", "8080", "serve"],
            "Non-matching -p port flag must not be stripped"
        )

        // 11. Hardware SE `.userPresence` expired/unauthenticated cached `LAContext` with `interactionNotAllowed = true`
        // MUST fail fast with zero system CoreAuthUI popup and be classified by `isRetryableStaleContextError`
        let upIdPath = tmpRoot + "/up-se-identity.txt"
        let upSealPath = tmpRoot + "/up-se-seal.json"
        let upRec = try! VLTIdentityData.ensureHardwarePQIdentity(at: upIdPath, protection: .userPresence)
        let (upIDs, _) = try! VLTIdentityData.parseFile(at: upIdPath)
        let upCipher = try! VLTContainerEngine.encrypt(
            plaintext: Data("stale-context-check".utf8),
            recipientString: upRec,
            policy: .nativeGVLTv2,
            sealKeyPath: upSealPath
        )
        let staleSimCtx = LAContext()
        staleSimCtx.interactionNotAllowed = true
        do {
            _ = try VLTContainerEngine.decrypt(
                ageData: upCipher,
                identities: upIDs,
                laContext: staleSimCtx,
                sealKeyPath: upSealPath
            )
            fail("Unevaluated non-interactive LAContext must not decrypt .userPresence ML-KEM-1024+P384 ciphertext")
        } catch {
            expect(
                AuthLeaseManager.isRetryableStaleContextError(error),
                "ML-KEM-1024+P384 non-interactive stale LAContext error must be retryable via LiquidGlassHUD, got: \(error)"
            )
        }

        let upAC = try! KeyProtectionLevel.userPresence.makeSecAccessControl()
        let (upToid, upPub) = try! HardwareSEP384.generate(accessControl: upAC)
        let staleSignCtx = LAContext()
        staleSignCtx.interactionNotAllowed = true
        do {
            _ = try HardwareSEP384.sign(
                data: Data("ssh-sign-stale-check".utf8),
                toid: upToid,
                expectedPublicKey: upPub,
                laContext: staleSignCtx
            )
            fail("Unevaluated non-interactive LAContext must not sign with .userPresence SE P-384 key")
        } catch {
            expect(
                AuthLeaseManager.isRetryableStaleContextError(error),
                "SE P-384 non-interactive stale LAContext error must be retryable via LiquidGlassHUD, got: \(error)"
            )
        }

        // 12. Embedded LiquidGlassHUD in-card retry on transient `LAError.authenticationFailed` (must stay in HUD, not jump to system dialog)
        let retryMgr = AuthLeaseManager(installSystemObservers: false)
        let retryDel = MockInCardRetryDelegate()
        retryMgr.feedbackDelegate = retryDel
        let evalLock = OSAllocatedUnfairLock()
        nonisolated(unsafe) var evalCalls = 0
        retryMgr.policyEvaluatorForTesting = { _, _, _, reply in
            evalLock.lock()
            evalCalls += 1
            let n = evalCalls
            evalLock.unlock()
            if n == 1 {
                reply(false, NSError(domain: LAErrorDomain, code: LAError.authenticationFailed.rawValue))
            } else {
                reply(true, nil)
            }
        }
        let retrySem = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var retryPrep: PreparedAuthContext? = nil
        nonisolated(unsafe) var retryErr: Error? = nil
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                retryPrep = try retryMgr.prepareContext(
                    for: res,
                    protection: .userPresence,
                    reason: "in-card retry test",
                    requestedTTL: 900,
                    callerVerified: true,
                    hudBadge: "VLTv2",
                    hudPrimary: "gh → api.github.com",
                    hudSecondary: "Codex 请求使用 gh.vlt",
                    hudFooter: "",
                    callerDisplay: "Codex"
                )
            } catch {
                retryErr = error
            }
            retrySem.signal()
        }
        expect(retrySem.wait(timeout: .now() + 5) == .success, "In-card retry test timed out")
        expect(retryErr == nil && retryPrep != nil, "In-card retry should succeed on 2nd embedded attempt: \(String(describing: retryErr))")
        expect(evalCalls == 2 && retryDel.presentCount == 2 && retryDel.dismissCount == 1, "In-card retry must re-arm HUD in-place without intermediate dismiss")
        expect(retryDel.lastHint?.contains("未识别指纹") == true, "In-card retry must surface retry hint text")
        expect(retryPrep?.context.interactionNotAllowed == true, "Approved PreparedAuthContext must enforce interactionNotAllowed = true")
        if let rp = retryPrep {
            retryMgr.abortPrepared(rp)
        }

        // 13. Caller-Behavior Two-Slot Lease Invariant (`常规终端` vs `Agent` ONLY — zero per-server or per-refresh stacking)
        let slotMgr = AuthLeaseManager(installSystemObservers: false)
        let slotLock = OSAllocatedUnfairLock()
        nonisolated(unsafe) var slotPrompts = 0
        slotMgr.policyEvaluatorForTesting = { _, _, _, reply in
            slotLock.lock()
            slotPrompts += 1
            slotLock.unlock()
            reply(true, nil)
        }
        func runAuthOffMain(_ resToAuth: LeaseResource, callerLabel: String) -> PreparedAuthContext {
            let sem = DispatchSemaphore(value: 0)
            nonisolated(unsafe) var outPrep: PreparedAuthContext? = nil
            DispatchQueue.global(qos: .userInitiated).async {
                let p = try! slotMgr.prepareContext(
                    for: resToAuth,
                    protection: .userPresence,
                    reason: "two-slot test",
                    requestedTTL: 900,
                    callerVerified: true,
                    hudBadge: "P-384",
                    hudPrimary: "server",
                    hudSecondary: "detail",
                    hudFooter: "",
                    callerDisplay: callerLabel
                )
                try! slotMgr.finalizeAndCommit(p)
                outPrep = p
                sem.signal()
            }
            expect(sem.wait(timeout: .now() + 5) == .success, "Two-slot auth helper timed out")
            return outPrep!
        }

        // (a) Same SSH key used by Agent across Server A, Server B, and Git SSHSIG -> 1 prompt, 1 active `Agent` lease
        let sharedSSHID = UUID()
        let sshAgentCall1 = runAuthOffMain(
            LeaseResource.sshKey(id: sharedSSHID, name: "Agent", callerCategory: "agent:apple:com.apple.ssh"),
            callerLabel: "Codex"
        )
        let sshAgentCall2 = runAuthOffMain(
            LeaseResource.sshKey(id: sharedSSHID, name: "Agent", callerCategory: "agent:apple:com.apple.ssh"),
            callerLabel: "Antigravity"
        )
        let sshAgentGitCall = runAuthOffMain(
            LeaseResource.sshKey(id: sharedSSHID, name: "Agent", callerCategory: "agent:apple:com.apple.ssh-keygen"),
            callerLabel: "Codex"
        )
        expect(slotPrompts == 1, "Expected 1 Touch ID prompt across multi-server + Git Agent SSH calls, got \(slotPrompts)")
        expect(sshAgentCall1.didEvaluatePolicy && !sshAgentCall2.didEvaluatePolicy && !sshAgentGitCall.didEvaluatePolicy,
               "Subsequent Agent SSH/Git calls on same key must hit cached Agent lease")
        let sshSnapsAfterAgent = slotMgr.currentSnapshots().filter { $0.baseKey == "ssh:\(sharedSSHID.uuidString)" }
        expect(sshSnapsAfterAgent.count == 1 && sshSnapsAfterAgent[0].callerCategoryTitle == "Agent",
               "Expected exactly 1 Agent lease on SSH key, got \(sshSnapsAfterAgent.map(\.callerCategoryTitle))")

        // Same SSH key used by `常规终端` across multiple servers -> 1 prompt for terminal, total 2 slots (`常规终端`, `Agent`)
        let sshTermCall1 = runAuthOffMain(
            LeaseResource.sshKey(id: sharedSSHID, name: "Agent", callerCategory: "terminal:apple:com.apple.ssh"),
            callerLabel: "Terminal"
        )
        let sshTermCall2 = runAuthOffMain(
            LeaseResource.sshKey(id: sharedSSHID, name: "Agent", callerCategory: "terminal:apple:com.apple.ssh-keygen"),
            callerLabel: "iTerm2"
        )
        expect(slotPrompts == 2 && sshTermCall1.didEvaluatePolicy && !sshTermCall2.didEvaluatePolicy,
               "Terminal SSH calls must prompt once and stay isolated from Agent lease")
        let sshSnapsBoth = slotMgr.currentSnapshots().filter { $0.baseKey == "ssh:\(sharedSSHID.uuidString)" }
        expect(sshSnapsBoth.map(\.callerCategoryTitle) == ["常规终端", "Agent"],
               "Expected deterministic ['常规终端', 'Agent'] two-slot SSH leases, got \(sshSnapsBoth.map(\.callerCategoryTitle))")

        // Independent SSH key still prompts independently
        let secondSSHID = UUID()
        _ = runAuthOffMain(
            LeaseResource.sshKey(id: secondSSHID, name: "Git", callerCategory: "agent"),
            callerLabel: "Codex"
        )
        expect(slotPrompts == 3, "Independent SSH key must not reuse another key's lease")

        // (b) `.vlt` CLI secret: 2 slots (`常规终端` + `Agent`) survive legitimate OAuth rotation (`0` extra prompts),
        // while unauthorized external ciphertext replacement evicts in-place without stacking a 3rd bar!
        let vltPath = "/tmp/two-slot-cloud.vlt"
        let vltBase = "cli:\(vltPath)"
        let vltTermV1 = runAuthOffMain(
            LeaseResource.cliSecret(canonicalPath: vltPath, ciphertextSHA256: "cipher-v1", identitySHA256: "id-1", callerCategory: "terminal"),
            callerLabel: "Terminal"
        )
        let vltAgentV1 = runAuthOffMain(
            LeaseResource.cliSecret(canonicalPath: vltPath, ciphertextSHA256: "cipher-v1", identitySHA256: "id-1", callerCategory: "agent"),
            callerLabel: "Codex"
        )
        expect(slotPrompts == 5, "Initial terminal + agent unlock of .vlt must prompt once each")

        // Legitimate OAuth refresh advances both slots in-place from cipher-v1 -> cipher-v2
        slotMgr.updateAuthorizedCiphertext(
            forBaseKey: vltBase,
            expectedPreviousCiphertextSHA256: "cipher-v1",
            newCiphertextSHA256: "cipher-v2",
            identitySHA256: "id-1"
        )
        let vltTermV2 = runAuthOffMain(
            LeaseResource.cliSecret(canonicalPath: vltPath, ciphertextSHA256: "cipher-v2", identitySHA256: "id-1", callerCategory: "terminal"),
            callerLabel: "Terminal"
        )
        let vltAgentV2 = runAuthOffMain(
            LeaseResource.cliSecret(canonicalPath: vltPath, ciphertextSHA256: "cipher-v2", identitySHA256: "id-1", callerCategory: "agent"),
            callerLabel: "Antigravity"
        )
        expect(slotPrompts == 5 && !vltTermV2.didEvaluatePolicy && !vltAgentV2.didEvaluatePolicy,
               "Authorized OAuth .vlt refresh must preserve both 常规终端 and Agent leases with 0 prompts")
        expect(slotMgr.isSessionAuthorized(vltTermV1) && slotMgr.isSessionAuthorized(vltAgentV1),
               "Active sessions must remain authorized across legitimate OAuth refresh")

        // Unauthorized external file swap (`cipher-swapped` without `updateAuthorizedCiphertext`) -> evicts Agent slot in-place & re-prompts!
        let vltAgentSwapped = runAuthOffMain(
            LeaseResource.cliSecret(canonicalPath: vltPath, ciphertextSHA256: "cipher-swapped", identitySHA256: "id-1", callerCategory: "agent"),
            callerLabel: "Codex"
        )
        expect(slotPrompts == 6 && vltAgentSwapped.didEvaluatePolicy,
               "Unauthorized external .vlt ciphertext swap must evict stale lease and prompt Touch ID")
        expect(!slotMgr.isSessionAuthorized(vltAgentV1) && slotMgr.isSessionAuthorized(vltAgentSwapped),
               "Old session before external ciphertext swap must be revoked")
        let vltSnapsFinal = slotMgr.currentSnapshots().filter { $0.baseKey == vltBase }
        expect(vltSnapsFinal.map(\.callerCategoryTitle) == ["常规终端", "Agent"],
               "External swap replacement must happen in-place with at most 2 slots, got \(vltSnapsFinal.map(\.callerCategoryTitle))")
        slotMgr.lockAll(reason: "two-slot test cleanup")

        // 14. One-Time Touch ID Card TTL Override vs Settings-Driven Default Selected Position
        let oneTimeMgr = AuthLeaseManager(installSystemObservers: false)
        let oneTimeDel = MockOneTimeTTLDelegate()
        oneTimeMgr.feedbackDelegate = oneTimeDel
        oneTimeMgr.policyEvaluatorForTesting = { _, _, _, reply in
            reply(true, nil)
        }
        let savedSSHTTL = ud.object(forKey: "glassvault.defaultSSHTTL")
        defer {
            if let savedSSHTTL { ud.set(savedSSHTTL, forKey: "glassvault.defaultSSHTTL") }
            else { ud.removeObject(forKey: "glassvault.defaultSSHTTL") }
        }

        func runPromptWithCard(_ resToAuth: LeaseResource, clickTTL: TimeInterval?) -> PreparedAuthContext {
            oneTimeDel.lock.lock()
            oneTimeDel.simulatedUserClickTTL = clickTTL
            oneTimeDel.lock.unlock()
            let sem = DispatchSemaphore(value: 0)
            nonisolated(unsafe) var outPrep: PreparedAuthContext? = nil
            DispatchQueue.global(qos: .userInitiated).async {
                let p = try! oneTimeMgr.prepareContext(
                    for: resToAuth,
                    protection: .userPresence,
                    reason: "one-time ttl test",
                    requestedTTL: nil,
                    callerVerified: true,
                    hudBadge: "P-384",
                    hudPrimary: "host",
                    hudSecondary: "Codex 希望使用 SSH 登录 · 密钥 Agent",
                    hudFooter: "",
                    callerDisplay: "Codex"
                )
                try! oneTimeMgr.finalizeAndCommit(p)
                outPrep = p
                sem.signal()
            }
            expect(sem.wait(timeout: .now() + 5) == .success, "One-time TTL prompt timed out")
            return outPrep!
        }

        // Set Settings default SSH TTL to 15m (900s); user clicks one-time 1h (3600s) on the Touch ID card
        oneTimeMgr.defaultSSHTTLSeconds = 900
        let pOneTime1h = runPromptWithCard(
            LeaseResource.sshKey(id: UUID(), name: "k-onetime-1", callerCategory: "agent"),
            clickTTL: 3600
        )
        expect(pOneTime1h.effectiveTTL == 3600, "One-time 1h selection on Touch ID card must apply 3600s to this unlock")
        expect(oneTimeMgr.defaultSSHTTLSeconds == 900, "One-time Touch ID selection must NOT overwrite Settings default (expected 900s, got \(oneTimeMgr.defaultSSHTTLSeconds))")

        // Next prompt on another key without changing Settings -> default highlighted position is STILL 15m (900s); user clicks one-time 立即锁定 (0s)
        let pOneTimeZero = runPromptWithCard(
            LeaseResource.sshKey(id: UUID(), name: "k-onetime-2", callerCategory: "agent"),
            clickTTL: 0
        )
        expect(pOneTimeZero.effectiveTTL == 0, "One-time 0s selection on Touch ID card must lock immediately after this unlock")
        expect(oneTimeMgr.defaultSSHTTLSeconds == 900, "One-time 0s selection must NOT overwrite Settings default or tighten sibling 1h lease")
        expect(oneTimeMgr.isSessionAuthorized(pOneTime1h), "Sibling active 1h lease must remain alive when another prompt picks one-time 0s")

        // Now modify Settings default SSH TTL to 1h (3600s) -> next Touch ID card's initial default position moves to 3600s!
        oneTimeMgr.defaultSSHTTLSeconds = 3600
        let pFollowSettings = runPromptWithCard(
            LeaseResource.sshKey(id: UUID(), name: "k-onetime-3", callerCategory: "agent"),
            clickTTL: nil
        )
        expect(pFollowSettings.effectiveTTL == 3600, "Default prompt without override must use new Settings default 3600s")
        expect(oneTimeDel.observedInitialTTLs == [900, 900, 3600],
               "Card default selected TTL positions must track Settings [900, 900, 3600], got \(oneTimeDel.observedInitialTTLs)")
        oneTimeMgr.lockAll(reason: "one-time ttl test cleanup")

        // 15. `VLTCredentialKind` (`凭证覆写` vs `沙盒快照`) header round-trip & remark displayName check
        let envPol = VLTPolicy(
            cli: "dnsctl",
            executablePath: "/usr/bin/true",
            profile: nil,
            accountLabel: "Cloudflare",
            allowedHosts: ["api.cloudflare.com"],
            credentialKind: .envOverride,
            protection: .unlockedDevice
        )
        let envPayload = try! VLTSnapshotPayload(
            envVars: [VLTSnapshotEnvVar(name: "CF_API_TOKEN", value: "tok_test_123456")],
            files: []
        ).encodeCanonical()
        let envVltPath = tmpRoot + "/env-kind-check.vlt"
        let envCipher = try! VLTContainerEngine.encrypt(
            plaintext: envPayload,
            recipientString: upRec,
            policy: .nativeGVLTv2,
            vltPolicy: envPol,
            sealKeyPath: upSealPath,
            sealProtectionOverride: .unlockedDevice
        )
        try! FileSecurity.atomicWritePrivateFile(envCipher, to: envVltPath, mode: 0o600, dirMode: 0o700)
        let envSummary = VLTContainerEngine.inspectFile(at: envVltPath, sealKeyPath: upSealPath)
        expect(envSummary?.vltPolicy?.subtitleLabel == "Cloudflare" && envSummary?.credentialKindBadge == "凭证覆写",
               "Expected remark 'Cloudflare' and badge '凭证覆写', got \(String(describing: envSummary?.vltPolicy?.subtitleLabel)) / \(String(describing: envSummary?.credentialKindBadge))")

        // Inferred `credentialKind` when header omits explicit field: small env-only payload infers `凭证覆写`
        let inferredEnvPol = VLTPolicy(
            cli: "dnsctl",
            executablePath: "/usr/bin/true",
            profile: nil,
            accountLabel: "Cloudflare",
            allowedHosts: ["api.cloudflare.com"],
            protection: .unlockedDevice
        )
        let legacyEnvPath = tmpRoot + "/legacy-env-check.vlt"
        let legacyEnvCipher = try! VLTContainerEngine.encrypt(
            plaintext: envPayload,
            recipientString: upRec,
            policy: .nativeGVLTv2,
            vltPolicy: inferredEnvPol,
            sealKeyPath: upSealPath,
            sealProtectionOverride: .unlockedDevice
        )
        try! FileSecurity.atomicWritePrivateFile(legacyEnvCipher, to: legacyEnvPath, mode: 0o600, dirMode: 0o700)
        let legacyEnvSummary = VLTContainerEngine.inspectFile(at: legacyEnvPath, sealKeyPath: upSealPath)
        expect(legacyEnvSummary?.credentialKindBadge == "凭证覆写",
               "Legacy env-override .vlt must infer '凭证覆写', got \(String(describing: legacyEnvSummary?.credentialKindBadge))")

        let remarkLeaseRes = LeaseResource.cliSecret(
            canonicalPath: envVltPath,
            ciphertextSHA256: "sha",
            identitySHA256: "id",
            callerCategory: "agent",
            displayNameOverride: envPol.subtitleLabel
        )
        expect(remarkLeaseRes.displayName == "Cloudflare", "CLI LeaseResource displayName must use remark label")

        // 16. Per-`.vlt` Hardware `KeyProtectionLevel` Isolation (`unlockedDevice` zero-prompt vs `userPresence` Touch ID + anti-downgrade)
        let mixedDir = tmpRoot + "/mixed-prot"
        let mixedSecretsDir = mixedDir + "/secrets"
        let mixedRunDir = mixedDir + "/run"
        let mixedBinDir = mixedDir + "/bin"
        try! FileSecurity.ensurePrivateDirectory(mixedSecretsDir)
        try! FileSecurity.ensurePrivateDirectory(mixedRunDir)
        try! FileManager.default.createDirectory(atPath: mixedBinDir, withIntermediateDirectories: true)

        let baseMixedIdPath = mixedDir + "/se-pq-identity.txt"
        let unlockedMixedIdPath = VaultPaths.vltIdentityPath(for: .unlockedDevice, baseUserPresencePath: baseMixedIdPath)
        let biometryMixedIdPath = VaultPaths.vltIdentityPath(for: .biometryCurrentSet, baseUserPresencePath: baseMixedIdPath)
        expect(unlockedMixedIdPath.hasSuffix("-unlocked.txt") && biometryMixedIdPath.hasSuffix("-biometry.txt"),
               "VaultPaths.vltIdentityPath suffix derivation failed")

        let recUserPresence = try! VLTIdentityData.ensureHardwarePQIdentity(at: baseMixedIdPath, protection: .userPresence)
        let recUnlocked = try! VLTIdentityData.ensureHardwarePQIdentity(at: unlockedMixedIdPath, protection: .unlockedDevice)
        expect(recUserPresence != recUnlocked, "Distinct KeyProtectionLevel hardware SE identities must have distinct PQ recipients")

        let unlockedPolicy = VLTPolicy(
            cli: "id",
            executablePath: "/usr/bin/id",
            profile: "free",
            accountLabel: "免验证账号",
            allowedHosts: ["api.example.com"],
            credentialKind: .envOverride,
            protection: .unlockedDevice
        )
        let lockedPolicy = VLTPolicy(
            cli: "id",
            executablePath: "/usr/bin/id",
            profile: "strict",
            accountLabel: "需验证账号",
            allowedHosts: ["api.example.com"],
            credentialKind: .envOverride,
            protection: .userPresence
        )
        let dummyEnvBytes = try! VLTSnapshotPayload(
            envVars: [VLTSnapshotEnvVar(name: "DEMO_KEY", value: "demo_val_12345678")],
            files: []
        ).encodeCanonical()

        let mixedSealPath = mixedDir + "/se-seal-key.json"
        let mixedUnlockedSealDoc = try! GVLTSealEngine.ensureSealKey(for: .unlockedDevice, baseSealKeyPath: mixedSealPath)
        // Seed a headless-signable `.userPresence` seal key file inside `mixedDir` for automated testing
        let mixedPresenceSealDoc = GVLTSealKeyDocument(
            version: mixedUnlockedSealDoc.version,
            algorithm: mixedUnlockedSealDoc.algorithm,
            protection: .userPresence,
            mldsa87SEBlob: mixedUnlockedSealDoc.mldsa87SEBlob,
            mldsa87PublicKey: mixedUnlockedSealDoc.mldsa87PublicKey,
            p384Toid: mixedUnlockedSealDoc.p384Toid,
            p384PublicKey: mixedUnlockedSealDoc.p384PublicKey
        )
        let mixedPresenceSealPath = VaultPaths.sealKeyPath(for: .userPresence, baseSealKeyPath: mixedSealPath)
        try! FileSecurity.atomicWritePrivateFile(
            try! JSONEncoder().encode(mixedPresenceSealDoc),
            to: mixedPresenceSealPath,
            mode: 0o600,
            dirMode: 0o700
        )

        let unlockedVLT = try! VLTContainerEngine.encrypt(
            plaintext: dummyEnvBytes,
            recipientString: recUnlocked,
            policy: .nativeGVLTv2,
            vltPolicy: unlockedPolicy,
            sealKeyPath: mixedSealPath
        )
        let testPresenceCtx = LAContext()
        defer { testPresenceCtx.invalidate() }
        let lockedVLT = try! VLTContainerEngine.encrypt(
            plaintext: dummyEnvBytes,
            recipientString: recUserPresence,
            policy: .nativeGVLTv2,
            vltPolicy: lockedPolicy,
            sealKeyPath: mixedSealPath,
            laContext: testPresenceCtx,
            sealProtectionOverride: .userPresence
        )
        try! FileSecurity.atomicWritePrivateFile(unlockedVLT, to: mixedSecretsDir + "/id-free.vlt", mode: 0o600, dirMode: 0o700)
        try! FileSecurity.atomicWritePrivateFile(lockedVLT, to: mixedSecretsDir + "/id-strict.vlt", mode: 0o600, dirMode: 0o700)

        let mixedLeaseMgr = AuthLeaseManager(installSystemObservers: false)
        nonisolated(unsafe) var mixedPromptCount = 0
        mixedLeaseMgr.policyEvaluatorForTesting = { _, _, _, reply in
            mixedPromptCount += 1
            // Reject Touch ID to prove `.unlockedDevice` NEVER calls evaluatePolicy while `.userPresence` DOES require it!
            reply(false, NSError(domain: LAErrorDomain, code: LAError.userCancel.rawValue))
        }
        let mixedAudit = AuditLogStore(logPath: mixedDir + "/audit.jsonl", retentionDays: 30)
        let mixedSock = mixedRunDir + "/vault.sock"
        let mixedServer = CLIVaultServer(
            socketPath: mixedSock,
            secretsDir: mixedSecretsDir,
            identityPath: baseMixedIdPath,
            sealKeyPath: mixedSealPath,
            runtimeDir: mixedRunDir,
            shimBinDir: mixedBinDir,
            leaseManager: mixedLeaseMgr,
            auditLog: mixedAudit,
            identityRequiresAuth: true,
            sealRequiresAuth: false,
            harnessResolver: { _ in
                VerifiedHarnessIdentity(
                    canonicalID: "apple:com.apple.Terminal",
                    displayName: "Terminal",
                    trustTier: .applePlatform,
                    identifier: "com.apple.Terminal",
                    teamID: nil,
                    cdhashPrefix: nil,
                    trustPosture: .terminal
                )
            }
        )
        try! mixedServer.start()
        defer { mixedServer.stop() }

        // (a) `.unlockedDevice` `.vlt` on `identityRequiresAuth: true` server -> executes inside daemon with ZERO Touch ID prompts!
        var freePipe: [Int32] = [-1, -1]
        expect(Darwin.pipe(&freePipe) == 0, "freePipe failed")
        guard case .success(let freeExit) = CLIVaultClient.executeInSandbox(
            cliName: "id",
            profileHint: "free",
            explicitVLT: nil,
            args: ["-u"],
            callerCwd: mixedDir,
            stdinFD: -1,
            stdoutFD: freePipe[1],
            stderrFD: freePipe[1],
            interceptSignals: false,
            socketPath: mixedSock
        ) else {
            close(freePipe[0]); close(freePipe[1])
            fail("Expected .unlockedDevice .vlt to unwrap & execute in daemon without Touch ID prompt")
        }
        close(freePipe[1])
        let freeOut = (try? FileSecurity.readAllFD(freePipe[0], maxBytes: 256)) ?? Data()
        close(freePipe[0])
        expect(freeExit == 0 && !freeOut.isEmpty && mixedPromptCount == 0,
               "Expected exit 0 and 0 Touch ID prompts on .unlockedDevice .vlt, got exit=\(freeExit) prompts=\(mixedPromptCount)")
        expect(mixedAudit.snapshot().contains { $0.credential == "id-free.vlt" && $0.outcome == .unlockedDevice },
               "Audit log must record .unlockedDevice outcome for免验证 .vlt")

        // (a2) Exercise the `SCM_RIGHTS` 4-FD Unix socket channel end-to-end!
        var fbPipe: [Int32] = [-1, -1]
        expect(Darwin.pipe(&fbPipe) == 0, "fbPipe failed")
        guard case .success(let fbExit) = CLIVaultClient.executeInSandbox(
            cliName: "id",
            profileHint: "free",
            explicitVLT: nil,
            args: ["-u"],
            callerCwd: mixedDir,
            stdinFD: -1,
            stdoutFD: fbPipe[1],
            stderrFD: fbPipe[1],
            interceptSignals: false,
            socketPath: mixedSock
        ) else {
            close(fbPipe[0]); close(fbPipe[1])
            fail("Unix socket executeInSandbox failed on .unlockedDevice .vlt")
        }
        close(fbPipe[1])
        let fbOut = String(decoding: (try? FileSecurity.readAllFD(fbPipe[0], maxBytes: 256)) ?? Data(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        close(fbPipe[0])
        expect(fbExit == 0 && fbOut == String(getuid()),
               "Unix socket executeInSandbox failed: exit=\(fbExit) out=\(fbOut)")

        // (b) `.userPresence` `.vlt` on the exact same server -> MUST trigger Touch ID prompt (`mixedPromptCount == 1`) and reject on cancel!
        if case .success(let unexpectedCode) = CLIVaultClient.executeInSandbox(
            cliName: "id",
            profileHint: "strict",
            explicitVLT: nil,
            args: ["-u"],
            callerCwd: mixedDir,
            stdinFD: -1,
            stdoutFD: -1,
            stderrFD: -1,
            interceptSignals: false,
            socketPath: mixedSock
        ) {
            fail(".userPresence .vlt unexpectedly bypassed Touch ID with code \(unexpectedCode)")
        }
        expect(mixedPromptCount == 1, "Expected .userPresence .vlt to invoke Touch ID policy evaluator once, got \(mixedPromptCount)")

        // (c) Anti-downgrade check: ciphertext encrypted to `.userPresence` hardware SE key CANNOT be decrypted by `.unlockedDevice` SE identity!
        let (unlockedIDsOnly, _) = try! VLTIdentityData.parseFile(at: unlockedMixedIdPath)
        do {
            _ = try VLTContainerEngine.decrypt(ageData: lockedVLT, identities: unlockedIDsOnly, laContext: nil, sealKeyPath: mixedSealPath)
            fail("Hardware anti-downgrade violated: .unlockedDevice SE key unwrapped .userPresence ciphertext!")
        } catch VLTContainerError.noMatchingIdentity {
            // Expected cryptographic isolation across hardware identities
        } catch {
            fail("Expected VLTContainerError.noMatchingIdentity on cross-protection unwrap, got: \(error)")
        }

        // 17. Apple Watch (`cwtch` / `.companion`) Hardware ACL Detection, `LAPolicy` Selection & Non-Destructive `.vlt` Auto-Upgrade
        do {
            // (a) Hardware `cwtch` ACL marker across new vs legacy SE keys
            let watchKeyDir = tmpRoot + "/watch-keystore"
            let watchStore = VaultKeyStore(
                vaultFilePath: watchKeyDir + "/vault.json",
                publicKeysDir: watchKeyDir + "/pub"
            )
            let newWatchKey = try! watchStore.createKey(
                name: "watch-p384",
                algorithm: .ecdsaP384,
                protection: .userPresence
            )
            let strictBioKey = try! watchStore.createKey(
                name: "strict-p384",
                algorithm: .ecdsaP384,
                protection: .biometryCurrentSet
            )
            let unlockedKey = try! watchStore.createKey(
                name: "free-p384",
                algorithm: .ecdsaP384,
                protection: .unlockedDevice
            )
            expect(newWatchKey.supportsCompanionUnlock, "Newly created .userPresence SE key must carry cwtch (supportsCompanionUnlock == true)")
            expect(newWatchKey.effectiveProtectionShortLabel == "Touch ID / Watch / 密码", "Watch-capable key shortLabel mismatch")
            expect(!strictBioKey.supportsCompanionUnlock, ".biometryCurrentSet key must NEVER allow Apple Watch companion unlock")
            expect(!unlockedKey.supportsCompanionUnlock, ".unlockedDevice key must report supportsCompanionUnlock == false")

            var cfErr: Unmanaged<CFError>?
            let legacyPreWatchAC = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.userPresence, .privateKeyUsage],
                &cfErr
            )!
            let (legacyToid, legacyPub) = try! HardwareSEP384.generate(accessControl: legacyPreWatchAC)
            expect(!KeyProtectionLevel.seBlobSupportsCompanion(legacyToid), "Pre-Watch [.userPresence] SE blob must not report cwtch")
            let legacyRecord = VaultKeyRecord(
                id: UUID(),
                name: "legacy-ssh",
                comment: nil,
                algorithm: .ecdsaP384,
                wireIdentifierOverride: nil,
                protection: .userPresence,
                exposedToSSHAgent: true,
                createdAt: Date(),
                publicKeyPrimary: legacyPub,
                publicKeySecondary: nil,
                seBlobPrimary: legacyToid,
                seBlobSecondary: nil
            )
            expect(!legacyRecord.supportsCompanionUnlock && legacyRecord.effectiveProtectionShortLabel == "Touch ID / 密码",
                   "Legacy pre-Watch VaultKeyRecord must report legacy protection label without Watch")

            // (b) Newly generated `.userPresence` hardware PQ identity carries `cwtch` (`companion`) natively
            let watchDir = tmpRoot + "/watch-native"
            let watchSecrets = watchDir + "/secrets"
            let watchRun = watchDir + "/run"
            let watchBin = watchDir + "/bin"
            try! FileSecurity.ensurePrivateDirectory(watchSecrets, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(watchRun, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(watchBin, mode: 0o700)

            let watchIdentityPath = watchDir + "/se-pq-identity.txt"
            let watchRec = try! VLTIdentityData.ensureHardwarePQIdentity(at: watchIdentityPath, protection: .userPresence)
            let (watchIDs, _) = try! VLTIdentityData.parseFile(at: watchIdentityPath)
            expect(watchIDs.count == 1 && watchIDs[0].supportsCompanionUnlock,
                   "Native .userPresence PQ identity must embed cwtch (companion) hardware ACL")
            let idempotentRec = try! VLTIdentityData.ensureHardwarePQIdentity(at: watchIdentityPath, protection: .userPresence)
            expect(idempotentRec == watchRec, "ensureHardwarePQIdentity must be idempotent")

            let watchPolicy = VLTPolicy(
                cli: "id",
                executablePath: "/usr/bin/id",
                profile: "watchnative",
                accountLabel: "Watch原生测试",
                allowedHosts: ["api.example.com"],
                credentialKind: .envOverride,
                protection: .userPresence
            )
            let watchPlain = try! VLTSnapshotPayload(
                envVars: [VLTSnapshotEnvVar(name: "WATCH_TOKEN", value: "watch_val_1234567890")],
                files: []
            ).encodeCanonical()
            let watchVLT = try! VLTContainerEngine.encrypt(
                plaintext: watchPlain,
                recipientString: watchRec,
                policy: .nativeGVLTv2,
                vltPolicy: watchPolicy,
                sealKeyPath: upSealPath,
                sealProtectionOverride: .unlockedDevice
            )
            // Note: unlockedDevice seal on .userPresence .vlt is now strictly rejected as tampered/mismatched!
            let mismatchInspect = VLTContainerEngine.inspectFile(at: {
                let p = watchSecrets + "/mismatch.vlt"
                try! FileSecurity.atomicWritePrivateFile(watchVLT, to: p, mode: 0o600, dirMode: 0o700)
                return p
            }(), sealKeyPath: upSealPath)!
            expect(mismatchInspect.isTampered && !mismatchInspect.isSealVerified,
                   "Mismatched unlockedDevice seal on .userPresence .vlt must be strictly rejected")
        }

        // 18. Ancestor SecCode Harness Verification, Passive Whitelist/Blacklist & Hardware-Sealed ACL Tamper Tests
        do {
            let uid = getuid()
            // 18.1 Process-tree resolution rules
            let termLinks: [pid_t: ProcessInspector.ProcessLink] = [
                300: .init(parent: 200, euid: uid, ruid: uid, shortName: "glassvault", startMicros: 30, hasControllingTTY: true),
                200: .init(parent: 100, euid: uid, ruid: uid, shortName: "zsh", startMicros: 20, hasControllingTTY: true),
                100: .init(parent: 1, euid: uid, ruid: uid, shortName: "Terminal", startMicros: 10, hasControllingTTY: false),
            ]
            let termPaths: [pid_t: String] = [
                300: "/Applications/Glass Vault.app/Contents/MacOS/GlassVault",
                200: "/bin/zsh",
                100: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            ]
            let termCodes: [pid_t: ProcessInspector.VerifiedCodeIdentity] = [
                100: .init(tier: .applePlatform, canonicalID: "apple:com.apple.Terminal", identifier: "com.apple.Terminal", teamID: nil, cdhashHex: "9e40629107530dfd9289"),
            ]
            let resTerm = ProcessInspector.resolveHarnessIdentity(
                fromStartPID: 300,
                trustResolver: { _ in .terminal },
                lookup: { termLinks[$0] },
                pathForPID: { termPaths[$0] ?? "" },
                codeVerifier: { pid, _, _ in termCodes[pid] }
            )
            expect(resTerm.canonicalID == "apple:com.apple.Terminal" && resTerm.trustTier == .applePlatform && resTerm.displayName == "Terminal",
                   "Expected Terminal apple platform identity, got \(resTerm)")

            // Antigravity helper binary collapses into enclosing Antigravity.app (same Team ID)
            let agLinks: [pid_t: ProcessInspector.ProcessLink] = [
                310: .init(parent: 210, euid: uid, ruid: uid, shortName: "glassvault", startMicros: 30, hasControllingTTY: false),
                210: .init(parent: 110, euid: uid, ruid: uid, shortName: "language_server", startMicros: 20, hasControllingTTY: false),
                110: .init(parent: 1, euid: uid, ruid: uid, shortName: "Antigravity", startMicros: 10, hasControllingTTY: false),
            ]
            let agPaths: [pid_t: String] = [
                310: "/Applications/Glass Vault.app/Contents/MacOS/GlassVault",
                210: "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
                110: "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            ]
            let agCodes: [pid_t: ProcessInspector.VerifiedCodeIdentity] = [
                210: .init(tier: .developerTeam, canonicalID: "team:EQHXZ8M8AV:language_server", identifier: "language_server", teamID: "EQHXZ8M8AV", cdhashHex: "9838c7f23fb48a7a7364"),
                110: .init(tier: .developerTeam, canonicalID: "team:EQHXZ8M8AV:com.google.antigravity", identifier: "com.google.antigravity", teamID: "EQHXZ8M8AV", cdhashHex: "4a73d97c2251ebc6a811"),
            ]
            let resAG = ProcessInspector.resolveHarnessIdentity(
                fromStartPID: 310,
                trustResolver: { _ in .agent },
                lookup: { agLinks[$0] },
                pathForPID: { agPaths[$0] ?? "" },
                codeVerifier: { pid, _, _ in agCodes[pid] }
            )
            expect(resAG.canonicalID == "team:EQHXZ8M8AV:com.google.antigravity" && resAG.displayName == "Antigravity",
                   "Expected Antigravity helper to collapse into enclosing app bundle, got \(resAG)")

            // Codex inside Terminal.app: inner Codex MUST take precedence and NEVER inherit Terminal
            let cxLinks: [pid_t: ProcessInspector.ProcessLink] = [
                320: .init(parent: 220, euid: uid, ruid: uid, shortName: "glassvault", startMicros: 30, hasControllingTTY: true),
                220: .init(parent: 120, euid: uid, ruid: uid, shortName: "codex", startMicros: 20, hasControllingTTY: true),
                120: .init(parent: 1, euid: uid, ruid: uid, shortName: "Terminal", startMicros: 10, hasControllingTTY: false),
            ]
            let cxPaths: [pid_t: String] = [
                320: "/Applications/Glass Vault.app/Contents/MacOS/GlassVault",
                220: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
                120: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            ]
            let cxCodes: [pid_t: ProcessInspector.VerifiedCodeIdentity] = [
                220: .init(tier: .developerTeam, canonicalID: "team:2DC432GLL2:codex", identifier: "codex", teamID: "2DC432GLL2", cdhashHex: "c196fdf55963b1ace595"),
                120: .init(tier: .applePlatform, canonicalID: "apple:com.apple.Terminal", identifier: "com.apple.Terminal", teamID: nil, cdhashHex: "9e40629107530dfd9289"),
            ]
            let resCX = ProcessInspector.resolveHarnessIdentity(
                fromStartPID: 320,
                trustResolver: { _ in .agent },
                lookup: { cxLinks[$0] },
                pathForPID: { cxPaths[$0] ?? "" },
                codeVerifier: { pid, _, _ in cxCodes[pid] }
            )
            expect(resCX.canonicalID == "team:2DC432GLL2:codex" && resCX.displayName == "Codex" && resCX.trustPosture == .agent,
                   "Expected Codex inside Terminal to resolve as Codex, got \(resCX)")

            // Script interpreter (`node` / `python3`) inside Terminal.app MUST be forced `.unverified`
            let pyLinks: [pid_t: ProcessInspector.ProcessLink] = [
                330: .init(parent: 230, euid: uid, ruid: uid, shortName: "glassvault", startMicros: 30, hasControllingTTY: true),
                230: .init(parent: 130, euid: uid, ruid: uid, shortName: "python3.13", startMicros: 20, hasControllingTTY: true),
                130: .init(parent: 1, euid: uid, ruid: uid, shortName: "Terminal", startMicros: 10, hasControllingTTY: false),
            ]
            let pyPaths: [pid_t: String] = [
                330: "/Applications/Glass Vault.app/Contents/MacOS/GlassVault",
                230: "/opt/homebrew/bin/python3.13",
                130: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            ]
            let resPy = ProcessInspector.resolveHarnessIdentity(
                fromStartPID: 330,
                trustResolver: { _ in .terminal },
                lookup: { pyLinks[$0] },
                pathForPID: { pyPaths[$0] ?? "" },
                codeVerifier: { pid, _, _ in termCodes[100].map { _ in .init(tier: .applePlatform, canonicalID: "apple:com.apple.Terminal", identifier: "com.apple.Terminal", teamID: nil, cdhashHex: "9e40629107530dfd9289") } }
            )
            expect(!resPy.isCryptographicallyVerified && resPy.canonicalID == nil && resPy.trustTier == .unverified,
                   "Script interpreter inside Terminal MUST NOT inherit Terminal trust, got \(resPy)")

            // 18.2 `.vlt`-embedded `GVLTACL1` passive whitelist growth + blacklisting + zero external files
            let aclDir = tmpRoot + "/harness-acl-test"
            let aclSecrets = aclDir + "/secrets"
            let aclRun = aclDir + "/run"
            let aclBin = aclDir + "/bin"
            let aclBaseIDPath = aclDir + "/se-pq-identity.txt"
            let aclIDPath = VaultPaths.vltIdentityPath(for: .unlockedDevice, baseUserPresencePath: aclBaseIDPath)
            let aclSealPath = aclDir + "/se-seal-key.json"
            try! FileSecurity.ensurePrivateDirectory(aclDir, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(aclSecrets, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(aclRun, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(aclBin, mode: 0o700)

            _ = try! VLTIdentityData.ensureHardwarePQIdentity(at: aclIDPath, protection: .unlockedDevice)
            let aclUnlockedRec = try! VLTIdentityData.deriveVerifiedNativeL5Recipient(fromIdentityFile: aclIDPath)
            let aclPolicy = VLTPolicy(
                cli: "id", executablePath: "/usr/bin/id", profile: "acltest",
                accountLabel: "ACL 测试", allowedHosts: ["api.example.com"],
                credentialKind: .envOverride, protection: .unlockedDevice
            )
            let aclPlain = try! VLTSnapshotPayload(
                envVars: [VLTSnapshotEnvVar(name: "ACL_TOKEN", value: "acl_val_1234567890")],
                files: []
            ).encodeCanonical()
            let aclCipher = try! VLTContainerEngine.encrypt(plaintext: aclPlain, recipientString: aclUnlockedRec, policy: .nativeGVLTv2, vltPolicy: aclPolicy, sealKeyPath: aclSealPath)
            let aclVLTPath = aclSecrets + "/id-acltest.vlt"
            try! FileSecurity.atomicWritePrivateFile(aclCipher, to: aclVLTPath, mode: 0o600, dirMode: 0o700)

            let initialSummary = VLTContainerEngine.inspectFile(at: aclVLTPath, sealKeyPath: aclSealPath)!
            expect(initialSummary.isSealVerified && initialSummary.harnessACL.isEmpty,
                   "New .vlt must start with empty embedded whitelist and blacklist")

            let activeHarnessBox = OSAllocatedUnfairLock(initialState: resTerm)
            let aclLeaseMgr = AuthLeaseManager(installSystemObservers: false)
            let aclSock = aclRun + "/vault.sock"
            let aclAudit = AuditLogStore(logPath: aclDir + "/audit.jsonl", retentionDays: 30)
            let aclServer = CLIVaultServer(
                socketPath: aclSock,
                secretsDir: aclSecrets,
                identityPath: aclBaseIDPath,
                sealKeyPath: aclSealPath,
                runtimeDir: aclRun,
                shimBinDir: aclBin,
                leaseManager: aclLeaseMgr,
                auditLog: aclAudit,
                identityRequiresAuth: true,
                harnessResolver: { _ in activeHarnessBox.withLockUnchecked { $0 } }
            )
            try! aclServer.start()
            defer { aclServer.stop() }

            // Terminal runs `.unlockedDevice` `.vlt` -> succeeds and is passively written directly inside `id-acltest.vlt` (`GVLTACL1`)
            let termRes = CLIVaultClient.executeInSandbox(
                cliName: "id", profileHint: "acltest", explicitVLT: nil, args: ["-u"],
                callerCwd: aclDir, stdinFD: -1, stdoutFD: -1, stderrFD: -1,
                interceptSignals: false, socketPath: aclSock
            )
            guard case .success(let rcTerm) = termRes else {
                fail("Terminal acltest call failed: \(termRes)")
            }
            expect(rcTerm == 0, "Expected exit 0 for Terminal acltest")
            let afterTermSummary = VLTContainerEngine.inspectFile(at: aclVLTPath, sealKeyPath: aclSealPath)!
            expect(afterTermSummary.isSealVerified
                   && HarnessACLHelper.allowedEntries(from: afterTermSummary.harnessACL).map(\.canonicalID) == ["apple:com.apple.Terminal"],
                   "Expected Terminal to be passively sealed directly inside .vlt GVLTACL1")

            // Decryption must still succeed transparently with `GVLTACL1` embedded inside `.vlt`,
            // preserving the exact original inner plaintext bytes.
            let (aclIDs, _) = try! VLTIdentityData.parseFile(at: aclIDPath)
            let rawAfterACL = try! Data(contentsOf: URL(fileURLWithPath: aclVLTPath))
            let decAfterACL = try! VLTContainerEngine.decrypt(ageData: rawAfterACL, identities: aclIDs, laContext: nil, sealKeyPath: aclSealPath)
            expect(decAfterACL == aclPlain,
                   "VLTContainerEngine.decrypt must cleanly strip GVLTACL1 and preserve exact original inner plaintext")

            // Unverified script runs `.unlockedDevice` `.vlt` -> succeeds once (unlockedDevice) but MUST NEVER be written into `.vlt`
            activeHarnessBox.withLockUnchecked { $0 = resPy }
            guard case .success(let rcPy) = CLIVaultClient.executeInSandbox(
                cliName: "id", profileHint: "acltest", explicitVLT: nil, args: ["-u"],
                callerCwd: aclDir, stdinFD: -1, stdoutFD: -1, stderrFD: -1,
                interceptSignals: false, socketPath: aclSock
            ) else { fail("Script acltest call failed") }
            expect(rcPy == 0, "Expected exit 0 for unlockedDevice script single call")
            let afterScriptSummary = VLTContainerEngine.inspectFile(at: aclVLTPath, sealKeyPath: aclSealPath)!
            expect(afterScriptSummary.harnessACL.count == 1,
                   "Unverified script must NEVER be added to .vlt embedded whitelist")

            // 18.3 Blacklist Antigravity directly inside `.vlt` (0 Touch ID) -> hard-blocked even on `.unlockedDevice` `.vlt`
            _ = try! GVLTACLEngine.mutateACLInPlace(
                fileName: "id-acltest.vlt", under: aclSecrets, sealKeyPath: aclSealPath, leaseManager: aclLeaseMgr
            ) { entries in
                HarnessACLHelper.setRule(.deny, in: &entries, harness: resAG)
            }
            let rawAfterDeny = try! Data(contentsOf: URL(fileURLWithPath: aclVLTPath))
            let decAfterDeny = try! VLTContainerEngine.decrypt(ageData: rawAfterDeny, identities: aclIDs, laContext: nil, sealKeyPath: aclSealPath)
            expect(decAfterDeny == decAfterACL, "In-place GVLTACL1 mutation must preserve exact inner plaintext bytes")
            activeHarnessBox.withLockUnchecked { $0 = resAG }
            if case .success = CLIVaultClient.executeInSandbox(
                cliName: "id", profileHint: "acltest", explicitVLT: nil, args: ["-u"],
                callerCwd: aclDir, stdinFD: -1, stdoutFD: -1, stderrFD: -1,
                interceptSignals: false, socketPath: aclSock
            ) {
                fail("Blacklisted Antigravity must be hard-blocked even on .unlockedDevice .vlt")
            }
            let afterDenySummary = VLTContainerEngine.inspectFile(at: aclVLTPath, sealKeyPath: aclSealPath)!
            expect(afterDenySummary.isSealVerified
                   && HarnessACLHelper.deniedEntries(from: afterDenySummary.harnessACL).map(\.canonicalID) == ["team:EQHXZ8M8AV:com.google.antigravity"],
                   "Expected Antigravity blacklist entry persisted inside .vlt")

            // Test AuthLeaseManager whitelist lease sharing vs non-whitelisted Harness prompt
            let shareLM = AuthLeaseManager(installSystemObservers: false)
            let prevShareTTL = shareLM.defaultCLITTLSeconds
            shareLM.defaultCLITTLSeconds = 900
            defer { shareLM.defaultCLITTLSeconds = prevShareTTL }
            let shareEvalCount = OSAllocatedUnfairLock(initialState: 0)
            shareLM.policyEvaluatorForTesting = { _, _, _, reply in
                shareEvalCount.withLockUnchecked { $0 += 1 }
                reply(true, nil)
            }
            let sharedRes = LeaseResource.cliSecret(
                canonicalPath: aclVLTPath, ciphertextSHA256: "sha-share", identitySHA256: "id-share", callerCategory: "whitelist"
            )
            func runPrepareOffMain(
                _ lm: AuthLeaseManager,
                res: LeaseResource,
                caller: String,
                allowReuse: Bool
            ) -> PreparedAuthContext {
                let sem = DispatchSemaphore(value: 0)
                let box = OSAllocatedUnfairLock<PreparedAuthContext?>(initialState: nil)
                DispatchQueue.global(qos: .userInitiated).async {
                    let prep = try! lm.prepareContext(
                        for: res, protection: .userPresence, reason: "acl-share-test", callerVerified: true,
                        hudBadge: "VLTv2", hudPrimary: "p", hudSecondary: "s", hudFooter: "", callerDisplay: caller,
                        allowLeaseCaching: true, allowExistingLeaseReuse: allowReuse
                    )
                    box.withLockUnchecked { $0 = prep }
                    sem.signal()
                }
                expect(sem.wait(timeout: .now() + .seconds(5)) == .success, "runPrepareOffMain timed out")
                return box.withLockUnchecked { $0! }
            }
            let p1 = runPrepareOffMain(shareLM, res: sharedRes, caller: "Terminal", allowReuse: false)
            try! shareLM.finalizeAndCommit(p1)
            expect(shareEvalCount.withLockUnchecked { $0 } == 1 && p1.didEvaluatePolicy, "First unlock must prompt")
            let p2 = runPrepareOffMain(shareLM, res: sharedRes, caller: "Antigravity", allowReuse: false)
            try! shareLM.finalizeAndCommit(p2)
            expect(shareEvalCount.withLockUnchecked { $0 } == 2 && p2.didEvaluatePolicy, "Non-whitelisted harness must prompt even when unlocked")
            let p3 = runPrepareOffMain(shareLM, res: sharedRes, caller: "Terminal", allowReuse: true)
            try! shareLM.finalizeAndCommit(p3)
            expect(shareEvalCount.withLockUnchecked { $0 } == 2 && !p3.didEvaluatePolicy && p3.cachedLeaseID != nil,
                   "Whitelisted harness must reuse unlocked whitelist lease with 0 prompts")

            // 18.4 Tampering 1 byte inside `.vlt`'s `GVLTACL1` block MUST fail outer `GVLTSIG1` seal verification before Touch ID
            var vltBytes = try! Data(contentsOf: URL(fileURLWithPath: aclVLTPath))
            let (rawSealedForLen, _) = GVLTSealEngine.stripAndInspectSeal(vltBytes, sealKeyPath: aclSealPath)
            let aclByteIdx = max(0, rawSealedForLen.count - 20)
            vltBytes[aclByteIdx] ^= 0x01
            try! FileSecurity.atomicWritePrivateFile(vltBytes, to: aclVLTPath, mode: 0o600, dirMode: 0o700)
            let tamperedVLTSummary = VLTContainerEngine.inspectFile(at: aclVLTPath, sealKeyPath: aclSealPath)!
            expect(tamperedVLTSummary.isTampered && tamperedVLTSummary.harnessACL.isEmpty,
                   "Flipping 1 byte inside .vlt GVLTACL1 must fail hardware seal verification")
            activeHarnessBox.withLockUnchecked { $0 = resTerm }
            if case .success = CLIVaultClient.executeInSandbox(
                cliName: "id", profileHint: "acltest", explicitVLT: nil, args: ["-u"],
                callerCwd: aclDir, stdinFD: -1, stdoutFD: -1, stderrFD: -1,
                interceptSignals: false, socketPath: aclSock
            ) {
                fail("Tampered .vlt GVLTACL1 must be blocked before Touch ID")
            }

            // 18.5 SSH `VaultKeyRecord.harnessACL` embedded inside hardware-signed `vault.json`
            let sshACLDir = tmpRoot + "/ssh-acl-vault"
            let sshVaultPath = sshACLDir + "/vault.json"
            let sshPubDir = sshACLDir + "/pubs"
            try! FileSecurity.ensurePrivateDirectory(sshACLDir, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(sshPubDir, mode: 0o700)
            let sshStore = VaultKeyStore(vaultFilePath: sshVaultPath, publicKeysDir: sshPubDir, syncPublicKeyFilesOnLoad: false)
            let sshRec = try! sshStore.createKey(name: "ACLKey", algorithm: .ecdsaP384, protection: .unlockedDevice)
            expect(sshStore.harnessACL(forKeyID: sshRec.id).isEmpty, "New SSH key must start with empty embedded ACL")
            _ = try! sshStore.mutateHarnessACL(keyID: sshRec.id) { entries in
                HarnessACLHelper.recordAllowedAccess(in: &entries, harness: resTerm)
            }
            _ = try! sshStore.mutateHarnessACL(keyID: sshRec.id) { entries in
                HarnessACLHelper.setRule(.deny, in: &entries, harness: resAG)
            }
            let reloadedSSHStore = VaultKeyStore(vaultFilePath: sshVaultPath, publicKeysDir: sshPubDir, syncPublicKeyFilesOnLoad: false)
            expect(reloadedSSHStore.loadState == .loaded, "vault.json with embedded harnessACL must pass SE P-256 signature verification")
            let loadedACL = reloadedSSHStore.harnessACL(forKeyID: sshRec.id)
            expect(HarnessACLHelper.allowedEntries(from: loadedACL).map(\.canonicalID) == ["apple:com.apple.Terminal"]
                   && HarnessACLHelper.deniedEntries(from: loadedACL).map(\.canonicalID) == ["team:EQHXZ8M8AV:com.google.antigravity"],
                   "Expected SSH key allow/deny ACL persisted inside vault.json")
            expect(reloadedSSHStore.verifyHarnessACLSeal(for: reloadedSSHStore.key(id: sshRec.id)!) == .verified,
                   "Unlocked SSH key ACL must carry a valid hardware harnessACLSeal")

            // 18.6 Tiered hardware `.vlt` outer seals & SSH `harnessACLSeal` anti-forgery verification
            let tierSealBase = tmpRoot + "/tiered-seal/se-seal-key.json"
            try! FileSecurity.ensurePrivateDirectory(tmpRoot + "/tiered-seal", mode: 0o700)
            let unlockedSealDoc = try! GVLTSealEngine.ensureSealKey(for: .unlockedDevice, baseSealKeyPath: tierSealBase)
            let presenceSealDoc = try! GVLTSealEngine.ensureSealKey(for: .userPresence, baseSealKeyPath: tierSealBase)
            let biometrySealDoc = try! GVLTSealEngine.ensureSealKey(for: .biometryCurrentSet, baseSealKeyPath: tierSealBase)
            expect(unlockedSealDoc.effectiveProtection == .unlockedDevice, "unlocked seal protection mismatch")
            expect(presenceSealDoc.effectiveProtection == .userPresence
                   && KeyProtectionLevel.seBlobSupportsCompanion(presenceSealDoc.mldsa87SEBlob)
                   && KeyProtectionLevel.seBlobSupportsCompanion(presenceSealDoc.p384Toid),
                   "presence seal key must embed hardware cwtch companion ACL")
            expect(biometrySealDoc.effectiveProtection == .biometryCurrentSet
                   && !KeyProtectionLevel.seBlobSupportsCompanion(biometrySealDoc.mldsa87SEBlob)
                   && !KeyProtectionLevel.seBlobSupportsCompanion(biometrySealDoc.p384Toid),
                   "biometry seal key must NOT allow companion unlock")

            // Missing LAContext MUST fail closed for `.userPresence` and `.biometryCurrentSet`
            let sampleCoreBytes = Data("glassvault-tier-seal-probe".utf8)
            var presenceNilFailed = false
            do {
                _ = try GVLTSealEngine.seal(sampleCoreBytes, protection: .userPresence, baseSealKeyPath: tierSealBase, laContext: nil)
            } catch { presenceNilFailed = true }
            expect(presenceNilFailed, ".userPresence seal without LAContext must fail closed")

            var biometryNilFailed = false
            do {
                _ = try GVLTSealEngine.seal(sampleCoreBytes, protection: .biometryCurrentSet, baseSealKeyPath: tierSealBase, laContext: nil)
            } catch { biometryNilFailed = true }
            expect(biometryNilFailed, ".biometryCurrentSet seal without LAContext must fail closed")

            // Unauthenticated `LAContext` (`interactionNotAllowed = true`) MUST be rejected by Secure Enclave hardware
            let unauthSealCtx = LAContext()
            unauthSealCtx.interactionNotAllowed = true
            defer { unauthSealCtx.invalidate() }
            var presenceUnauthFailed = false
            do {
                _ = try GVLTSealEngine.seal(sampleCoreBytes, protection: .userPresence, baseSealKeyPath: tierSealBase, laContext: unauthSealCtx)
            } catch { presenceUnauthFailed = true }
            expect(presenceUnauthFailed, ".userPresence seal with unauthenticated LAContext must be rejected by SE hardware")

            // Mismatched `.unlockedDevice`-sealed `.userPresence` `.vlt`: strictly rejected as `.invalid`,
            // drops all untrusted ACL entries, and refuses ACL mutation.
            let legDir = tmpRoot + "/mismatched-seal-check"
            try! FileSecurity.ensurePrivateDirectory(legDir, mode: 0o700)
            let legPol = VLTPolicy(
                cli: "id", executablePath: "/usr/bin/id", profile: "legseal",
                accountLabel: "封条降级拦截", allowedHosts: ["api.example.com"],
                credentialKind: .envOverride, protection: .userPresence
            )
            var forgedEntries: [HarnessAccessEntry] = []
            _ = HarnessACLHelper.recordAllowedAccess(in: &forgedEntries, harness: resTerm)
            _ = HarnessACLHelper.setRule(.deny, in: &forgedEntries, harness: resAG)
            let legVLT = try! VLTContainerEngine.encrypt(
                plaintext: aclPlain,
                recipientString: aclUnlockedRec,
                policy: .nativeGVLTv2,
                vltPolicy: legPol,
                sealKeyPath: tierSealBase,
                sealProtectionOverride: .unlockedDevice,
                harnessACL: forgedEntries
            )
            let legPath = legDir + "/id-legseal.vlt"
            try! FileSecurity.atomicWritePrivateFile(legVLT, to: legPath, mode: 0o600, dirMode: 0o700)
            let legInspect = VLTContainerEngine.inspectFile(at: legPath, sealKeyPath: tierSealBase)!
            expect(legInspect.isTampered && !legInspect.isSealVerified && legInspect.vltPolicy == nil,
                   "Mismatched unlockedDevice-sealed .userPresence .vlt must report tampered/invalid")
            expect(legInspect.harnessACL.isEmpty,
                   "Mismatched seal inspection must not trust embedded ACL entries")
            var refusedLegacyMutate = false
            do {
                _ = try GVLTACLEngine.mutateACLInPlace(
                    fileName: "id-legseal.vlt",
                    under: legDir,
                    sealKeyPath: tierSealBase
                ) { entries in
                    HarnessACLHelper.recordAllowedAccess(in: &entries, harness: resTerm)
                }
            } catch { refusedLegacyMutate = true }
            expect(refusedLegacyMutate, "mutateACLInPlace must refuse mismatched seal tier")

            // Tampering 1 byte of SSH `harnessACL` even AFTER re-signing outer `vault.json` MUST trigger `.invalid`!
            var rawVaultJSON = try! JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: sshVaultPath))) as! [String: Any]
            var jsonKeys = rawVaultJSON["keys"] as! [[String: Any]]
            let forgedBlobData = Data(base64Encoded: rawVaultJSON["integritySEKeyBlob"] as! String)!
            let forgedIntegritySK = try! SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: forgedBlobData)
            var mutatedACL = jsonKeys[0]["harnessACL"] as! [[String: Any]]
            mutatedACL[0]["rule"] = "allowAfterUnlock"
            mutatedACL[1]["rule"] = "allowAfterUnlock"
            jsonKeys[0]["harnessACL"] = mutatedACL
            rawVaultJSON["keys"] = jsonKeys
            let reEncodedKeys = try! JSONSerialization.data(withJSONObject: rawVaultJSON["keys"]!)
            let reDecodedRecords = try! JSONDecoder().decode([VaultKeyRecord].self, from: reEncodedKeys)
            struct ProbeCanonical: Codable { let version: Int; let revision: UInt64; let keys: [VaultKeyRecord] }
            let probeEnc = JSONEncoder(); probeEnc.outputFormatting = [.sortedKeys]
            let probeBytes = try! probeEnc.encode(ProbeCanonical(
                version: rawVaultJSON["version"] as! Int,
                revision: (rawVaultJSON["revision"] as! NSNumber).uint64Value,
                keys: reDecodedRecords
            ))
            rawVaultJSON["signature"] = (try! forgedIntegritySK.signature(for: probeBytes).rawRepresentation).base64EncodedString()
            let forgedVaultData = try! JSONSerialization.data(withJSONObject: rawVaultJSON, options: [.prettyPrinted, .sortedKeys])
            let forgedVaultPath = sshACLDir + "/vault-forged.json"
            try! FileSecurity.atomicWritePrivateFile(forgedVaultData, to: forgedVaultPath, mode: 0o600, dirMode: 0o700)
            let forgedStore = VaultKeyStore(vaultFilePath: forgedVaultPath, publicKeysDir: sshPubDir, syncPublicKeyFilesOnLoad: false)
            expect(forgedStore.loadState == .loaded, "Outer vault.json re-signed with unlockedDevice integrity key loads")
            expect(forgedStore.verifyHarnessACLSeal(for: forgedStore.key(id: sshRec.id)!) == .invalid,
                   "Forged SSH harnessACL must fail per-key hardware harnessACLSeal verification")

            // `.userPresence` SSH key MUST reject missing or unauthenticated `LAContext` when mutating ACL
            let strictSSHKey = try! sshStore.createKey(name: "StrictACLKey", algorithm: .ecdsaP384, protection: .userPresence)
            var strictNilFailed = false
            do {
                _ = try sshStore.mutateHarnessACL(keyID: strictSSHKey.id, laContext: nil) { entries in
                    HarnessACLHelper.recordAllowedAccess(in: &entries, harness: resTerm)
                }
            } catch { strictNilFailed = true }
            expect(strictNilFailed, ".userPresence SSH key ACL mutation without LAContext must fail closed")
            var strictUnauthFailed = false
            do {
                _ = try sshStore.mutateHarnessACL(keyID: strictSSHKey.id, laContext: unauthSealCtx) { entries in
                    HarnessACLHelper.recordAllowedAccess(in: &entries, harness: resTerm)
                }
            } catch { strictUnauthFailed = true }
            expect(strictUnauthFailed, ".userPresence SSH key ACL mutation with unauthenticated LAContext must be rejected by SE hardware")
        }

        // 19. Phase 2: `vault-ssh` PQ KEX Enforcement, Short-Path Mux Gateway (`SCM_RIGHTS` & Clean Deny Handshake), `fileKey` Warm Sandbox & Keep-Alive Tiers
        do {
            // 19.1 `VLTContainerEngine.unwrapFileKeyAndDecrypt` + `decryptWithFileKey` round-trip & 1-byte tamper rejection
            let p2Dir = FileManager.default.temporaryDirectory.appendingPathComponent("gv-p2-\(UUID().uuidString)").path
            try! FileSecurity.ensurePrivateDirectory(p2Dir, mode: 0o700)
            defer { try? FileManager.default.removeItem(atPath: p2Dir) }
            let p2IDPath = p2Dir + "/se-identity.txt"
            let p2SealPath = p2Dir + "/se-seal-key.json"
            let p2Recip = try! VLTIdentityData.ensureHardwarePQIdentity(at: p2IDPath, protection: .unlockedDevice)
            _ = try! GVLTSealEngine.ensureSealKey(for: .unlockedDevice, baseSealKeyPath: p2SealPath)
            let p2Plain = Data("vault-ssh-warm-sandbox-payload-secret-0123456789".utf8)
            let p2Policy = VLTPolicy(
                cli: "aws",
                executablePath: "/usr/bin/true",
                profile: "p2",
                accountLabel: "P2 Warm Test",
                allowedHosts: ["sts.amazonaws.com"],
                credentialKind: .envOverride,
                protection: .unlockedDevice
            )
            let p2VLT = try! VLTContainerEngine.encrypt(
                plaintext: p2Plain,
                recipientString: p2Recip,
                policy: .nativeGVLTv2,
                vltPolicy: p2Policy,
                sealKeyPath: p2SealPath
            )
            let (p2IDs, _) = try! VLTIdentityData.parseFile(at: p2IDPath)
            let unwrapped = try! VLTContainerEngine.unwrapFileKeyAndDecrypt(
                ageData: p2VLT,
                identities: p2IDs,
                laContext: nil,
                sealKeyPath: p2SealPath
            )
            expect(unwrapped.plaintext == p2Plain && unwrapped.fileKey.count == 32,
                   "19.1: unwrapFileKeyAndDecrypt must return matching plaintext and 32B fileKey")
            let warmDecrypted = try! VLTContainerEngine.decryptWithFileKey(ageData: p2VLT, fileKey: unwrapped.fileKey, sealKeyPath: p2SealPath)
            expect(warmDecrypted == p2Plain, "19.1: decryptWithFileKey round-trip mismatch")

            // Tamper 1 byte in inner payload / HMAC -> rejected
            var tamperedInner = p2VLT
            tamperedInner[min(tamperedInner.count - 200, max(10, tamperedInner.count / 2))] ^= 0x55
            var innerTamperFailed = false
            do {
                _ = try VLTContainerEngine.decryptWithFileKey(ageData: tamperedInner, fileKey: unwrapped.fileKey, sealKeyPath: p2SealPath)
            } catch { innerTamperFailed = true }
            expect(innerTamperFailed, "19.1: decryptWithFileKey must reject 1-byte tampered ciphertext/HMAC")

            // Tamper 1 byte in outer GVLTSIG1 seal -> rejected
            var tamperedSeal = p2VLT
            tamperedSeal[tamperedSeal.count - 2] ^= 0xFF
            var sealTamperFailed = false
            do {
                _ = try VLTContainerEngine.decryptWithFileKey(ageData: tamperedSeal, fileKey: unwrapped.fileKey, sealKeyPath: p2SealPath)
            } catch { sealTamperFailed = true }
            expect(sealTamperFailed, "19.1: decryptWithFileKey must reject 1-byte tampered outer GVLTSIG1 seal")

            // 19.2 `WarmCLISandboxManager` 15m/1h/6h/24h registration, tightenAll, and closeAll wipe
            let warmMgr = WarmCLISandboxManager()
            let p2SHA = FileSecurity.ciphertextDigest(p2VLT)
            let p2IDSHA = FileSecurity.ciphertextDigest(Data(p2Recip.utf8))
            for ttl in [900.0, 3600.0, 21_600.0, 86_400.0] {
                let s = warmMgr.registerSession(
                    baseKey: "cli:\(p2Dir)/\(Int(ttl)).vlt",
                    canonicalPath: "\(p2Dir)/\(Int(ttl)).vlt",
                    fileName: "\(Int(ttl)).vlt",
                    displayName: "Warm \(Int(ttl))",
                    credentialKind: .envOverride,
                    allowedHostsDisplay: "sts.amazonaws.com",
                    ciphertextSHA256: p2SHA,
                    identitySHA256: p2IDSHA,
                    fileKey: unwrapped.fileKey,
                    ttl: ttl
                )
                expect(s != nil && s!.remainingSeconds <= Int(ttl) && s!.remainingSeconds > Int(ttl) - 10,
                       "19.2: warm session registration failed for TTL \(ttl)")
            }
            expect(warmMgr.currentSnapshots().count == 4, "19.2: expected 4 warm sessions")
            let warmHit = warmMgr.decryptUsingWarmSession(
                baseKey: "cli:\(p2Dir)/900.vlt",
                ciphertext: p2VLT,
                ciphertextSHA256: p2SHA,
                identitySHA256: p2IDSHA,
                sealKeyPath: p2SealPath
            )
            expect(warmHit?.plaintext == p2Plain, "19.2: decryptUsingWarmSession failed")
            warmMgr.tightenAll(maxRemaining: 900)
            expect(warmMgr.currentSnapshots().allSatisfy { $0.remainingSeconds <= 901 },
                   "19.2: tightenAll(900) must clamp all active warm sessions")
            warmMgr.closeAll(reason: "phase2 test cleanup")
            expect(warmMgr.currentSnapshots().isEmpty, "19.2: closeAll must clear and wipe all warm sessions")

            // 19.3 `SSHTunnelManager` PQ KEX parsing & strictly controlled fallback
            let pqStderr = "debug1: kex: algorithm: mlkem768x25519-sha256\ndebug1: kex: host key algorithm: ssh-ed25519\n"
            let parsedPQ = SSHTunnelManager.parseNegotiatedKEX(fromStderr: pqStderr)
            expect(parsedPQ == "mlkem768x25519-sha256" && SSHTunnelManager.isPostQuantumKEX(parsedPQ!),
                   "19.3: failed to parse PQ KEX algorithm")
            let legacyPeerErr = """
                Unable to negotiate with 10.0.0.1 port 22: no matching key exchange method found. Their offer: curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256
                """
            expect(SSHTunnelManager.shouldAllowClassicalKEXFallback(stderrText: legacyPeerErr),
                   "19.3: classical fallback must be allowed when remote advertises zero PQ algorithms")
            let pqPeerMismatchErr = """
                Unable to negotiate with 10.0.0.2 port 22: no matching key exchange method found. Their offer: mlkem768x25519-sha256,curve25519-sha256
                """
            expect(!SSHTunnelManager.shouldAllowClassicalKEXFallback(stderrText: pqPeerMismatchErr),
                   "19.3: classical fallback MUST be refused when remote advertises mlkem768")
            let sntrupPeerMismatchErr = """
                Unable to negotiate with 10.0.0.3 port 22: no matching key exchange method found. Their offer: sntrup761x25519-sha512@openssh.com,curve25519-sha256
                """
            expect(!SSHTunnelManager.shouldAllowClassicalKEXFallback(stderrText: sntrupPeerMismatchErr),
                   "19.3: classical fallback MUST be refused when remote advertises sntrup761")
            expect(!SSHTunnelManager.shouldAllowClassicalKEXFallback(stderrText: "Permission denied (publickey)."),
                   "19.3: classical fallback MUST be refused for non-KEX errors")

            // 19.3b Pre-auth SSH forwarding detection avoids double Touch ID on `-L`/`-R`/`-D`
            expect(SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-N", "-L", "8443:127.0.0.1:8443", "aliyun-sh"]),
                   "19.3b: -N -L must bypass shared mux")
            expect(SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-NL8443:127.0.0.1:8443", "aliyun-sh"]),
                   "19.3b: clustered -NL must bypass shared mux")
            expect(SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-fNR", "9000:127.0.0.1:9000", "aliyun-sh"]),
                   "19.3b: clustered -fNR must bypass shared mux")
            expect(SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-D", "1080", "aliyun-sh"]),
                   "19.3b: -D dynamic forward must bypass shared mux")
            expect(SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-o", "LocalForward=8443 127.0.0.1:8443", "aliyun-sh"]),
                   "19.3b: -o LocalForward must bypass shared mux")
            expect(SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-oDynamicForward=1080", "aliyun-sh"]),
                   "19.3b: attached -oDynamicForward must bypass shared mux")
            expect(!SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "aliyun-sh", "echo", "-L", "8443"]),
                   "19.3b: -L inside remote command must NOT trigger bypass")
            expect(!SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-l", "Luser", "-i", "/tmp/id_R", "-p", "22", "aliyun-sh"]),
                   "19.3b: option values containing L/R/D must NOT false-trigger")
            expect(!SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-W", "10.0.0.1:22", "jump"]),
                   "19.3b: ProxyJump -W stdio forward must continue using mux")
            expect(!SSHTunnelManager.sshArgsRequireDirectConnection(["ssh", "-O", "exit", "aliyun-sh"]),
                   "19.3b: -O control requests must still hit mux gateway for audit blocking")

            // 19.4 `SSHTunnelManager` mux gateway: short socket path, unregistered drop, clean mux v4 deny handshake, bidirectional `SCM_RIGHTS` FD relay
            expect(VaultPaths.sshMuxGatewaySocketPath.utf8.count < 104,
                   "19.4: production mux gateway socket path must fit macOS 104B sun_path")
            let muxDir = "/tmp/gvmux-\(UUID().uuidString.prefix(8))"
            try! FileSecurity.ensurePrivateDirectory(muxDir, mode: 0o700)
            defer { try? FileManager.default.removeItem(atPath: muxDir) }
            let gwSock = muxDir + "/mux"
            let masterSock = muxDir + "/m"
            let mastersSubdir = muxDir + "/t"
            expect(gwSock.utf8.count < 104 && masterSock.utf8.count < 104, "19.4: test unix paths exceed 104B")

            try! FileSecurity.ensurePrivateDirectory(muxDir + "/ks/pubs", mode: 0o700)
            let p2KeyStore = VaultKeyStore(vaultFilePath: muxDir + "/ks/vault.json", publicKeysDir: muxDir + "/ks/pubs", syncPublicKeyFilesOnLoad: false)
            let p2LM = AuthLeaseManager(installSystemObservers: false)
            let p2Audit = AuditLogStore(logPath: muxDir + "/audit.jsonl", retentionDays: 7)
            let p2Agent = UnifiedSSHAgent(socketPath: muxDir + "/a.sock", keyStore: p2KeyStore, leaseManager: p2LM, auditLog: p2Audit)
            let p2TunnelMgr = SSHTunnelManager(
                muxSocketPath: gwSock,
                vaultSSHPath: VaultPaths.bundledVaultSSHPath,
                sshAgentSocketPath: muxDir + "/a.sock",
                sshConfigPath: muxDir + "/ssh_config",
                keyStore: p2KeyStore,
                leaseManager: p2LM,
                sshAgent: p2Agent,
                auditLog: p2Audit
            )
            try! p2TunnelMgr.start()
            defer { p2TunnelMgr.stop() }

            // Start mock master socket that echoes payload bytes and acknowledges any received SCM_RIGHTS fd
            let mockMasterBound = try! SocketIO.bindPrivateUnixSocket(path: masterSock, backlog: 8)
            defer {
                _ = Darwin.shutdown(mockMasterBound.fd, SHUT_RDWR)
                close(mockMasterBound.fd)
                SocketIO.safeUnlinkBoundSocket(mockMasterBound)
            }
            let masterFDSeen = OSAllocatedUnfairLock(initialState: "")
            DispatchQueue.global().async {
                let cfd = Darwin.accept(mockMasterBound.fd, nil, nil)
                guard cfd >= 0 else { return }
                defer { close(cfd) }
                var dataBuf = [UInt8](repeating: 0, count: 64)
                let cmsgSize = ((MemoryLayout<cmsghdr>.size + 3) & ~3) + 4
                var ctrlBuf = [UInt8](repeating: 0, count: cmsgSize)
                let n: Int = dataBuf.withUnsafeMutableBytes { db in
                    ctrlBuf.withUnsafeMutableBytes { cb in
                        var iov = iovec(iov_base: db.baseAddress, iov_len: db.count)
                        var msg = msghdr()
                        msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                        msg.msg_iovlen = 1
                        msg.msg_control = cb.baseAddress
                        msg.msg_controllen = socklen_t(cb.count)
                        return recvmsg(cfd, &msg, 0)
                    }
                }
                if n > 0 {
                    let text = String(decoding: dataBuf[0..<n], as: UTF8.self)
                    var seenFDText = ""
                    ctrlBuf.withUnsafeBytes { cb in
                        if let ch = cb.bindMemory(to: cmsghdr.self).baseAddress,
                           ch.pointee.cmsg_level == SOL_SOCKET,
                           ch.pointee.cmsg_type == SCM_RIGHTS {
                            let hdrAlign = (MemoryLayout<cmsghdr>.size + 3) & ~3
                            let rfd = cb.loadUnaligned(fromByteOffset: hdrAlign, as: Int32.self)
                            var fdBuf = [UInt8](repeating: 0, count: 32)
                            let fn = Darwin.read(rfd, &fdBuf, fdBuf.count)
                            if fn > 0 { seenFDText = String(decoding: fdBuf[0..<fn], as: UTF8.self) }
                            close(rfd)
                        }
                    }
                    masterFDSeen.withLockUnchecked { $0 = seenFDText }
                    let reply = Data(("ECHO:" + text + "|FD:" + seenFDText).utf8)
                    _ = reply.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress, $0.count) }
                }
            }

            func connectMux() -> Int32 {
                let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
                guard fd >= 0 else { return -1 }
                var addr = sockaddr_un()
                addr.sun_family = sa_family_t(AF_UNIX)
                let bytes = Array(gwSock.utf8CString)
                withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                    for (i, b) in bytes.enumerated() { buf[i] = UInt8(bitPattern: b) }
                }
                let rc = withUnsafePointer(to: &addr) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                    }
                }
                guard rc == 0 else { close(fd); return -1 }
                return fd
            }

            func putU32(_ v: UInt32, into d: inout Data) {
                var be = v.bigEndian
                withUnsafeBytes(of: &be) { d.append(contentsOf: $0) }
            }
            func getU32(_ d: Data, at off: Int) -> UInt32 {
                (UInt32(d[off]) << 24) | (UInt32(d[off + 1]) << 16) | (UInt32(d[off + 2]) << 8) | UInt32(d[off + 3])
            }
            func sendMuxPkt(_ fd: Int32, _ payload: Data) {
                var frame = Data()
                putU32(UInt32(payload.count), into: &frame)
                frame.append(payload)
                _ = SocketIO.sendAll(fd: fd, data: frame)
            }
            func recvMuxPkt(_ fd: Int32) -> Data? {
                var hdr = [UInt8](repeating: 0, count: 4)
                guard Darwin.read(fd, &hdr, 4) == 4 else { return nil }
                let len = Int(getU32(Data(hdr), at: 0))
                var body = [UInt8](repeating: 0, count: len)
                var got = 0
                while got < len {
                    let n = body.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress!.advanced(by: got), len - got) }
                    if n <= 0 { return nil }
                    got += n
                }
                return Data(body)
            }
            func sendDummyFD(_ sockFD: Int32) {
                var p: [Int32] = [0, 0]
                expect(pipe(&p) == 0, "19.4b: pipe failed")
                let cmsgLenVal = ((MemoryLayout<cmsghdr>.size + 3) & ~3) + MemoryLayout<Int32>.size
                var ctrl = [UInt8](repeating: 0, count: cmsgLenVal)
                var b: UInt8 = 0
                let sent: Int = withUnsafeMutablePointer(to: &b) { bp in
                    ctrl.withUnsafeMutableBytes { cb in
                        let ch = cb.bindMemory(to: cmsghdr.self).baseAddress!
                        ch.pointee.cmsg_len = socklen_t(cmsgLenVal)
                        ch.pointee.cmsg_level = SOL_SOCKET
                        ch.pointee.cmsg_type = SCM_RIGHTS
                        let hdrAlign = (MemoryLayout<cmsghdr>.size + 3) & ~3
                        cb.storeBytes(of: p[0], toByteOffset: hdrAlign, as: Int32.self)
                        var iov = iovec(iov_base: bp, iov_len: 1)
                        var msg = msghdr()
                        msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                        msg.msg_iovlen = 1
                        msg.msg_control = cb.baseAddress
                        msg.msg_controllen = socklen_t(cb.count)
                        return sendmsg(sockFD, &msg, 0)
                    }
                }
                close(p[0]); close(p[1])
                expect(sent == 1, "19.4b: sendDummyFD failed")
            }

            // (a) Unregistered client -> closed immediately with 0 bytes
            let unregFD = connectMux()
            expect(unregFD >= 0, "19.4a: connectMux failed")
            var probe = [UInt8](repeating: 0, count: 16)
            let unregN = Darwin.read(unregFD, &probe, probe.count)
            close(unregFD)
            expect(unregN <= 0, "19.4a: unregistered mux client must be dropped immediately")

            // (b) Registered `deniedRoutes` client speaking mux v4 -> receives SESSION_OPENED + EXIT_MESSAGE(255)
            let selfStartMicros = ProcessInspector.processStartMicros(pid: getpid())!
            p2TunnelMgr.registerDeniedRouteForTesting(pid: getpid(), startMicros: selfStartMicros)
            let denyFD = connectMux()
            expect(denyFD >= 0, "19.4b: connectMux failed")
            var helloPkt = Data(); putU32(0x0000_0001, into: &helloPkt); putU32(4, into: &helloPkt)
            sendMuxPkt(denyFD, helloPkt)
            let helloResp = recvMuxPkt(denyFD)
            expect(helloResp != nil && getU32(helloResp!, at: 0) == 0x0000_0001 && getU32(helloResp!, at: 4) == 4,
                   "19.4b: denied mux client must receive MUX_MSG_HELLO v4")
            var alivePkt = Data(); putU32(0x1000_0004, into: &alivePkt); putU32(7, into: &alivePkt)
            sendMuxPkt(denyFD, alivePkt)
            let aliveResp = recvMuxPkt(denyFD)
            expect(aliveResp != nil && getU32(aliveResp!, at: 0) == 0x8000_0005 && getU32(aliveResp!, at: 4) == 7,
                   "19.4b: denied mux client must receive MUX_S_ALIVE")
            var sessPkt = Data(); putU32(0x1000_0002, into: &sessPkt); putU32(9, into: &sessPkt)
            sendMuxPkt(denyFD, sessPkt)
            for _ in 0..<3 { sendDummyFD(denyFD) }
            let openedResp = recvMuxPkt(denyFD)
            let exitResp = recvMuxPkt(denyFD)
            close(denyFD)
            expect(openedResp != nil && getU32(openedResp!, at: 0) == 0x8000_0006 && getU32(openedResp!, at: 4) == 9,
                   "19.4b: denied mux client must receive MUX_S_SESSION_OPENED")
            expect(exitResp != nil && getU32(exitResp!, at: 0) == 0x8000_0004 && getU32(exitResp!, at: 8) == 255,
                   "19.4b: denied mux client must receive MUX_S_EXIT_MESSAGE(255)")

            // (c) Registered `pendingRoutes` client -> zero-disk anonymous socketpair FD feeding + mux policy check + bidirectional `SCM_RIGHTS` FD relay
            var mockFeedPair: [Int32] = [-1, -1]
            expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &mockFeedPair) == 0, "19.4c: socketpair failed")
            defer { close(mockFeedPair[1]) }

            let mockMasterFDSeen = OSAllocatedUnfairLock(initialState: "")
            DispatchQueue.global().async {
                func receivePassedFD(_ ctl: Int32) -> Int32 {
                    var b: UInt8 = 0
                    let cmsgSz = ((MemoryLayout<cmsghdr>.size + 3) & ~3) + 4
                    var cb = [UInt8](repeating: 0, count: cmsgSz)
                    var gotFD: Int32 = -1
                    let n: Int = withUnsafeMutablePointer(to: &b) { bp in
                        cb.withUnsafeMutableBytes { cr in
                            var iov = iovec(iov_base: bp, iov_len: 1)
                            var msg = msghdr()
                            msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                            msg.msg_iovlen = 1
                            msg.msg_control = cr.baseAddress
                            msg.msg_controllen = socklen_t(cr.count)
                            let r = recvmsg(ctl, &msg, 0)
                            if r == 1, let ch = cr.bindMemory(to: cmsghdr.self).baseAddress,
                               ch.pointee.cmsg_level == SOL_SOCKET, ch.pointee.cmsg_type == SCM_RIGHTS {
                                let hdrAlign = (MemoryLayout<cmsghdr>.size + 3) & ~3
                                gotFD = cr.loadUnaligned(fromByteOffset: hdrAlign, as: Int32.self)
                            }
                            return r
                        }
                    }
                    return n == 1 ? gotFD : -1
                }
                for reqIdx in 0..<2 {
                    let cfd = receivePassedFD(mockFeedPair[1])
                    guard cfd >= 0 else { return }
                    defer { close(cfd) }
                    // Send master HELLO v4
                    var mHello = Data(); putU32(0x0000_0001, into: &mHello); putU32(4, into: &mHello)
                    sendMuxPkt(cfd, mHello)
                    guard recvMuxPkt(cfd) != nil else { continue }
                    if reqIdx == 0 {
                        // First client sends forbidden MUX_C_OPEN_FWD -> gateway intercepts before forwarding here
                        continue
                    }
                    // Second client sends MUX_C_NEW_SESSION + SCM_RIGHTS fd
                    _ = recvMuxPkt(cfd)
                    var dataBuf = [UInt8](repeating: 0, count: 64)
                    let cmsgSize = ((MemoryLayout<cmsghdr>.size + 3) & ~3) + 4
                    var ctrlBuf = [UInt8](repeating: 0, count: cmsgSize)
                    let n: Int = dataBuf.withUnsafeMutableBytes { db in
                        ctrlBuf.withUnsafeMutableBytes { cb in
                            var iov = iovec(iov_base: db.baseAddress, iov_len: db.count)
                            var msg = msghdr()
                            msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                            msg.msg_iovlen = 1
                            msg.msg_control = cb.baseAddress
                            msg.msg_controllen = socklen_t(cb.count)
                            return recvmsg(cfd, &msg, 0)
                        }
                    }
                    if n > 0 {
                        let text = String(decoding: dataBuf[0..<n], as: UTF8.self)
                        var seenFDText = ""
                        ctrlBuf.withUnsafeBytes { cb in
                            if let ch = cb.bindMemory(to: cmsghdr.self).baseAddress,
                               ch.pointee.cmsg_level == SOL_SOCKET,
                               ch.pointee.cmsg_type == SCM_RIGHTS {
                                let hdrAlign = (MemoryLayout<cmsghdr>.size + 3) & ~3
                                let rfd = cb.loadUnaligned(fromByteOffset: hdrAlign, as: Int32.self)
                                var fdBuf = [UInt8](repeating: 0, count: 32)
                                let fn = Darwin.read(rfd, &fdBuf, fdBuf.count)
                                if fn > 0 { seenFDText = String(decoding: fdBuf[0..<fn], as: UTF8.self) }
                                close(rfd)
                            }
                        }
                        mockMasterFDSeen.withLockUnchecked { $0 = seenFDText }
                        let reply = Data(("ECHO:" + text + "|FD:" + seenFDText).utf8)
                        _ = reply.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress, $0.count) }
                    }
                }
            }

            let tid = p2TunnelMgr.registerDirectMasterForTesting(muxFeedFD: mockFeedPair[0])
            expect(!FileManager.default.fileExists(atPath: mastersSubdir),
                   "19.4c: zero-disk tunnel manager must NOT create legacy t/ masters directory")

            // (c1) Forbidden MUX_C_OPEN_FWD must be rejected at gateway with MUX_S_PERMISSION_DENIED
            p2TunnelMgr.registerPendingRouteForTesting(pid: getpid(), startMicros: selfStartMicros, tunnelID: tid)
            let fwdFD = connectMux()
            expect(fwdFD >= 0, "19.4c1: connectMux failed")
            _ = recvMuxPkt(fwdFD)
            sendMuxPkt(fwdFD, helloPkt)
            var openFwdPkt = Data(); putU32(0x1000_0006, into: &openFwdPkt); putU32(17, into: &openFwdPkt)
            sendMuxPkt(fwdFD, openFwdPkt)
            let fwdResp = recvMuxPkt(fwdFD)
            close(fwdFD)
            expect(fwdResp != nil && getU32(fwdResp!, at: 0) == 0x8000_0002 && getU32(fwdResp!, at: 4) == 17,
                   "19.4c1: gateway must reject MUX_C_OPEN_FWD with MUX_S_PERMISSION_DENIED")

            // (c2) Valid MUX_C_NEW_SESSION + SCM_RIGHTS FD relay succeeds
            p2TunnelMgr.registerPendingRouteForTesting(pid: getpid(), startMicros: selfStartMicros, tunnelID: tid)
            let okFD = connectMux()
            expect(okFD >= 0, "19.4c2: connectMux failed")
            _ = recvMuxPkt(okFD)
            sendMuxPkt(okFD, helloPkt)
            var okSessPkt = Data(); putU32(0x1000_0002, into: &okSessPkt); putU32(18, into: &okSessPkt)
            sendMuxPkt(okFD, okSessPkt)
            var pipeFDs: [Int32] = [0, 0]
            expect(pipe(&pipeFDs) == 0, "19.4c2: pipe failed")
            let fdPayload = Data("SCM-OK".utf8)
            _ = fdPayload.withUnsafeBytes { Darwin.write(pipeFDs[1], $0.baseAddress, $0.count) }
            close(pipeFDs[1])
            let msgBytes = Array("PING".utf8)
            let cmsgLenVal = ((MemoryLayout<cmsghdr>.size + 3) & ~3) + MemoryLayout<Int32>.size
            var sendCtrl = [UInt8](repeating: 0, count: cmsgLenVal)
            let sentN: Int = msgBytes.withUnsafeBytes { mb in
                sendCtrl.withUnsafeMutableBytes { cb in
                    let ch = cb.bindMemory(to: cmsghdr.self).baseAddress!
                    ch.pointee.cmsg_len = socklen_t(cmsgLenVal)
                    ch.pointee.cmsg_level = SOL_SOCKET
                    ch.pointee.cmsg_type = SCM_RIGHTS
                    let hdrAlign = (MemoryLayout<cmsghdr>.size + 3) & ~3
                    cb.storeBytes(of: pipeFDs[0], toByteOffset: hdrAlign, as: Int32.self)
                    var iov = iovec(iov_base: UnsafeMutableRawPointer(mutating: mb.baseAddress), iov_len: mb.count)
                    var msg = msghdr()
                    msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                    msg.msg_iovlen = 1
                    msg.msg_control = cb.baseAddress
                    msg.msg_controllen = socklen_t(cb.count)
                    return sendmsg(okFD, &msg, 0)
                }
            }
            close(pipeFDs[0])
            expect(sentN == 4, "19.4c2: sendmsg with SCM_RIGHTS failed (sentN=\(sentN), errno=\(errno))")
            var recvBuf = [UInt8](repeating: 0, count: 64)
            let recvN = Darwin.read(okFD, &recvBuf, recvBuf.count)
            close(okFD)
            let replyStr = recvN > 0 ? String(decoding: recvBuf[0..<recvN], as: UTF8.self) : ""
            expect(replyStr == "ECHO:PING|FD:SCM-OK" && mockMasterFDSeen.withLockUnchecked({ $0 }) == "SCM-OK",
                   "19.4c2: mux gateway relay mismatch: \(replyStr)")

            // (c3) Regression: Concurrent mux relay teardown must NOT race `activeBridgeFDs` (SIGSEGV in Set.remove)
            for round in 0..<12 {
                var stressFeed: [Int32] = [-1, -1]
                expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &stressFeed) == 0, "19.4c3: socketpair failed")
                let mockGroup = DispatchGroup()
                let openedBridgeFDs = OSAllocatedUnfairLock<[Int32]>(initialState: [])
                let feedReadFD = stressFeed[1]
                mockGroup.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer {
                        close(feedReadFD)
                        mockGroup.leave()
                    }
                    let cmsgSize = ((MemoryLayout<cmsghdr>.size + 3) & ~3) + MemoryLayout<Int32>.size
                    while true {
                        var dummy: UInt8 = 0
                        var ctrl = [UInt8](repeating: 0, count: cmsgSize)
                        var receivedFD: Int32 = -1
                        let n: Int = ctrl.withUnsafeMutableBytes { cb in
                            withUnsafeMutableBytes(of: &dummy) { db in
                                var iov = iovec(iov_base: db.baseAddress, iov_len: 1)
                                var msg = msghdr()
                                msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                                msg.msg_iovlen = 1
                                msg.msg_control = cb.baseAddress
                                msg.msg_controllen = socklen_t(cb.count)
                                let r = recvmsg(feedReadFD, &msg, 0)
                                if r > 0 && msg.msg_controllen >= socklen_t(cmsgSize) {
                                    let hdrAlign = (MemoryLayout<cmsghdr>.size + 3) & ~3
                                    receivedFD = cb.loadUnaligned(fromByteOffset: hdrAlign, as: Int32.self)
                                }
                                return r
                            }
                        }
                        if n <= 0 || receivedFD < 0 { break }
                        let bfd = receivedFD
                        openedBridgeFDs.withLockUnchecked { $0.append(bfd) }
                        mockGroup.enter()
                        DispatchQueue.global(qos: .userInitiated).async {
                            defer {
                                close(bfd)
                                mockGroup.leave()
                            }
                            sendMuxPkt(bfd, helloPkt)
                            _ = recvMuxPkt(bfd) // client HELLO
                            _ = recvMuxPkt(bfd) // MUX_C_NEW_SESSION
                            // Hold open until gateway tears down the tunnel via shutdown(SHUT_RDWR)
                            var sink = [UInt8](repeating: 0, count: 16)
                            while Darwin.read(bfd, &sink, sink.count) > 0 {}
                        }
                    }
                }

                let stressTid = p2TunnelMgr.registerDirectMasterForTesting(muxFeedFD: stressFeed[0])
                var clientFDs: [Int32] = []
                for idx in 0..<8 {
                    p2TunnelMgr.registerPendingRouteForTesting(pid: getpid(), startMicros: selfStartMicros, tunnelID: stressTid)
                    let cfd = connectMux()
                    expect(cfd >= 0, "19.4c3: round \(round) client \(idx) connectMux failed")
                    _ = recvMuxPkt(cfd)
                    sendMuxPkt(cfd, helloPkt)
                    var sessPkt = Data(); putU32(0x1000_0002, into: &sessPkt); putU32(UInt32(100 + idx), into: &sessPkt)
                    sendMuxPkt(cfd, sessPkt)
                    clientFDs.append(cfd)
                }
                // Let relay threads insert into `activeBridgeFDs` and block in `poll`
                usleep(15_000)
                // Tear down concurrently while all 8 relay threads wake and remove their FDs
                p2TunnelMgr.disconnectTunnel(id: stressTid)
                let readDone = DispatchGroup()
                for cfd in clientFDs {
                    readDone.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        var buf = [UInt8](repeating: 0, count: 16)
                        while Darwin.read(cfd, &buf, buf.count) > 0 {}
                        close(cfd)
                        readDone.leave()
                    }
                }
                expect(readDone.wait(timeout: .now() + 3.0) == .success,
                       "19.4c3: round \(round) mux clients must exit cleanly on concurrent disconnectTunnel")
                expect(mockGroup.wait(timeout: .now() + 3.0) == .success,
                       "19.4c3: round \(round) mock master must exit cleanly when muxFeedFD closes")
                expect(!p2TunnelMgr.currentSnapshots().contains(where: { $0.id == stressTid }),
                       "19.4c3: round \(round) disconnected tunnel must be removed from snapshots")
            }
        }

        // 20. On-Demand `GlassVaultAuthHelper.app` Encrypted Unnamed Socketpair IPC, Mutual CDHash Pinning & Direction-B `LAContext`
        do {
            let selfInfo = AuthHelperCodeIdentity.inspectSelf()
            expect(selfInfo != nil, "20.1: AuthHelperCodeIdentity.inspectSelf() must succeed")
            let me = selfInfo!
            let myPID = getpid()

            // 20.1 Full mutual LOCAL_PEERTOKEN + CDHash + X25519 + HKDF-SHA256 + ChaCha20-Poly1305 round-trip
            var sv: [Int32] = [-1, -1]
            expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &sv) == 0, "20.1: socketpair failed")
            let pChanBox = OSAllocatedUnfairLock<AuthHelperChannel?>(initialState: nil)
            let hChanBox = OSAllocatedUnfairLock<AuthHelperChannel?>(initialState: nil)
            let hsGroup = DispatchGroup()
            hsGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let c = try? AuthHelperChannel.handshakeForTesting(
                    fd: sv[0], isParent: true, expectedPeerPID: myPID,
                    expectedPeerIdentifier: me.identifier, expectedPeerCDHash: me.cdhash,
                    expectedTeamID: me.teamID, selfCDHash: me.cdhash
                )
                pChanBox.withLockUnchecked { $0 = c }
                hsGroup.leave()
            }
            hsGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let c = try? AuthHelperChannel.handshakeForTesting(
                    fd: sv[1], isParent: false, expectedPeerPID: myPID,
                    expectedPeerIdentifier: me.identifier, expectedPeerCDHash: me.cdhash,
                    expectedTeamID: me.teamID, selfCDHash: me.cdhash
                )
                hChanBox.withLockUnchecked { $0 = c }
                hsGroup.leave()
            }
            expect(hsGroup.wait(timeout: .now() + .seconds(5)) == .success, "20.1: handshake timed out")
            guard let pChan = pChanBox.withLockUnchecked({ $0 }),
                  let hChan = hChanBox.withLockUnchecked({ $0 }) else {
                fail("20.1: mutual AuthHelperChannel handshake failed")
            }
            defer { pChan.close(); hChan.close() }

            let promptPayload = AuthHelperPromptPayload(
                token: 42,
                kindRaw: "sshKey",
                badge: "P-384",
                primaryTitle: "kcs",
                secondaryDetail: "Terminal 希望连接 kcs",
                footerText: "",
                externalizedContextB64: Data("0123456789abcdef".utf8).base64EncodedString(),
                policyRawValue: LAPolicy.deviceOwnerAuthenticationWithBiometrics.rawValue,
                localizedReason: "test reason",
                initialTTL: 900,
                canCacheLease: true,
                allowPasswordFallback: true,
                isCompanionOnly: false,
                isCompanionAvailable: false,
                promptHintText: nil,
                secCodeBadgeText: "Apple 签名 · com.apple.Terminal",
                secCodeVerified: true,
                canBlacklist: true
            )
            try! pChan.send(AuthHelperParentMessage.present(promptPayload))
            let gotParent = try! hChan.receive(AuthHelperParentMessage.self, timeoutMs: 2_000)
            if case .present(let rx) = gotParent {
                expect(rx.token == 42 && rx.primaryTitle == "kcs" && rx.canBlacklist, "20.1: decrypted prompt mismatch")
            } else {
                fail("20.1: expected .present message")
            }
            try! hChan.send(AuthHelperChildMessage.evaluateResult(token: 42, ok: true, errorCode: nil, errorDomain: nil, errorMessage: nil))
            let gotChild = try! pChan.receive(AuthHelperChildMessage.self, timeoutMs: 2_000)
            if case .evaluateResult(let tok, let ok, _, _, _) = gotChild {
                expect(tok == 42 && ok, "20.1: decrypted evaluateResult mismatch")
            } else {
                fail("20.1: expected .evaluateResult message")
            }

            // 20.2 Reject wrong CDHash, wrong PID, and 1-byte tampered AEAD ciphertext
            var badSV: [Int32] = [-1, -1]
            expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &badSV) == 0, "20.2: socketpair failed")
            let wrongHash = Data(repeating: 0xAA, count: me.cdhash.count)
            let badHashSem = DispatchSemaphore(value: 0)
            var badHashRejected = false
            DispatchQueue.global().async {
                do {
                    _ = try AuthHelperChannel.handshakeForTesting(
                        fd: badSV[0], isParent: true, expectedPeerPID: myPID,
                        expectedPeerIdentifier: me.identifier, expectedPeerCDHash: wrongHash,
                        expectedTeamID: me.teamID, selfCDHash: me.cdhash, timeoutMs: 1_000
                    )
                } catch { badHashRejected = true }
                _ = Darwin.close(badSV[0])
                badHashSem.signal()
            }
            _ = try? AuthHelperChannel.handshakeForTesting(
                fd: badSV[1], isParent: false, expectedPeerPID: myPID,
                expectedPeerIdentifier: me.identifier, expectedPeerCDHash: me.cdhash,
                expectedTeamID: me.teamID, selfCDHash: me.cdhash, timeoutMs: 1_000
            )
            _ = Darwin.close(badSV[1])
            expect(badHashSem.wait(timeout: .now() + .seconds(3)) == .success && badHashRejected,
                   "20.2: handshake must reject mismatched CDHash")

            var pidSV: [Int32] = [-1, -1]
            expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &pidSV) == 0, "20.2: socketpair(pid) failed")
            let badPIDSem = DispatchSemaphore(value: 0)
            var badPIDRejected = false
            DispatchQueue.global().async {
                do {
                    _ = try AuthHelperChannel.handshakeForTesting(
                        fd: pidSV[0], isParent: true, expectedPeerPID: myPID + 9999,
                        expectedPeerIdentifier: me.identifier, expectedPeerCDHash: me.cdhash,
                        expectedTeamID: me.teamID, selfCDHash: me.cdhash, timeoutMs: 1_000
                    )
                } catch { badPIDRejected = true }
                _ = Darwin.close(pidSV[0])
                badPIDSem.signal()
            }
            _ = try? AuthHelperChannel.handshakeForTesting(
                fd: pidSV[1], isParent: false, expectedPeerPID: myPID,
                expectedPeerIdentifier: me.identifier, expectedPeerCDHash: me.cdhash,
                expectedTeamID: me.teamID, selfCDHash: me.cdhash, timeoutMs: 1_000
            )
            _ = Darwin.close(pidSV[1])
            expect(badPIDSem.wait(timeout: .now() + .seconds(3)) == .success && badPIDRejected,
                   "20.2: handshake must reject mismatched PID")

            // Tamper 1 byte of an encrypted frame -> AEAD open must reject
            var rawSV: [Int32] = [-1, -1]
            expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &rawSV) == 0, "20.2: raw socketpair failed")
            let tGroup = DispatchGroup()
            let tpBox = OSAllocatedUnfairLock<AuthHelperChannel?>(initialState: nil)
            let thBox = OSAllocatedUnfairLock<AuthHelperChannel?>(initialState: nil)
            tGroup.enter()
            DispatchQueue.global().async {
                let c = try? AuthHelperChannel.handshakeForTesting(
                    fd: rawSV[0], isParent: true, expectedPeerPID: myPID,
                    expectedPeerIdentifier: me.identifier, expectedPeerCDHash: me.cdhash,
                    expectedTeamID: me.teamID, selfCDHash: me.cdhash
                )
                tpBox.withLockUnchecked { $0 = c }
                tGroup.leave()
            }
            tGroup.enter()
            DispatchQueue.global().async {
                let c = try? AuthHelperChannel.handshakeForTesting(
                    fd: rawSV[1], isParent: false, expectedPeerPID: myPID,
                    expectedPeerIdentifier: me.identifier, expectedPeerCDHash: me.cdhash,
                    expectedTeamID: me.teamID, selfCDHash: me.cdhash
                )
                thBox.withLockUnchecked { $0 = c }
                tGroup.leave()
            }
            _ = tGroup.wait(timeout: .now() + .seconds(3))
            if let tp = tpBox.withLockUnchecked({ $0 }), let th = thBox.withLockUnchecked({ $0 }) {
                defer { tp.close(); th.close() }
                // Write a forged length + garbage ciphertext+tag directly into `rawSV[0]` so `th.receiveRawPayload` MUST fail AEAD
                let forged = Data([0x00, 0x00, 0x00, 0x14]) + Data(repeating: 0x5A, count: 20)
                _ = forged.withUnsafeBytes { Darwin.write(rawSV[0], $0.baseAddress, $0.count) }
                var aeadFailed = false
                do {
                    _ = try th.receiveRawPayload(timeoutMs: 1_000)
                } catch AuthHelperChannelError.cryptoFailed {
                    aeadFailed = true
                } catch {
                    aeadFailed = true
                }
                expect(aeadFailed, "20.2: tampered ChaCha20-Poly1305 frame must fail AEAD authentication")
            } else {
                _ = Darwin.close(rawSV[0]); _ = Darwin.close(rawSV[1])
                fail("20.2: tamper test handshake failed")
            }

            // 20.3 `LAContextExternalizer` round-trip shares underlying coreauthd ACM context
            let parentLACtx = LAContext()
            let extBytes = LAContextExternalizer.extract(from: parentLACtx)
            expect(extBytes != nil && extBytes!.count == 16, "20.3: expected 16B externalizedContext")
            autoreleasepool {
                let childLACtx = LAContextExternalizer.reconstruct(from: extBytes!)
                expect(childLACtx != nil, "20.3: reconstruct failed")
                let okSet = childLACtx!.setCredential(Data("gv-ext-probe".utf8), type: .applicationPassword)
                expect(okSet && childLACtx!.isCredentialSet(.applicationPassword), "20.3: child setCredential failed")
            }
            expect(parentLACtx.isCredentialSet(.applicationPassword),
                   "20.3: parent LAContext must retain credential state after reconstructed child dealloc")

            // 20.4 Real built `GlassVaultAuthHelper.app` rejects unauthorized caller / invalid FD with exit 77
            let helperExeCandidates = [
                FileManager.default.currentDirectoryPath + "/build/Glass Vault.app/Contents/Helpers/GlassVaultAuthHelper.app/Contents/MacOS/GlassVaultAuthHelper",
                "/Applications/Glass Vault.app/Contents/Helpers/GlassVaultAuthHelper.app/Contents/MacOS/GlassVaultAuthHelper",
            ]
            if let helperExe = helperExeCandidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: helperExe)
                proc.arguments = ["--glassvault-auth-helper"]
                proc.standardInput = FileHandle.nullDevice
                proc.standardOutput = FileHandle.nullDevice
                proc.standardError = FileHandle.nullDevice
                try! proc.run()
                proc.waitUntilExit()
                expect(proc.terminationStatus == 77,
                       "20.4: unauthorized helper launch must fail closed with exit 77, got \(proc.terminationStatus)")
            } else {
                print("  SKIP: 20.4 requires built GlassVaultAuthHelper.app")
            }
        }

        // 21. 2026-12-22 Security Audit Remediation Regression Suite
        do {
            let s21Dir = FileManager.default.temporaryDirectory.appendingPathComponent("gv-s21-\(UUID().uuidString)").path
            try! FileSecurity.ensurePrivateDirectory(s21Dir, mode: 0o700)
            defer { try? FileManager.default.removeItem(atPath: s21Dir) }

            // 21.1 Global Bypass TTL clamping & cascading teardown of derived warm sandboxes and tunnels
            let lm21 = AuthLeaseManager(installSystemObservers: false)
            let warm21 = WarmCLISandboxManager()
            let ks21 = VaultKeyStore(vaultFilePath: s21Dir + "/v.json", publicKeysDir: s21Dir + "/p", syncPublicKeyFilesOnLoad: false)
            let audit21 = AuditLogStore(logPath: s21Dir + "/a.jsonl", retentionDays: 7)
            let agent21 = UnifiedSSHAgent(socketPath: s21Dir + "/sa.sock", keyStore: ks21, leaseManager: lm21, auditLog: audit21)
            let tm21 = SSHTunnelManager(
                muxSocketPath: s21Dir + "/mux",
                vaultSSHPath: VaultPaths.bundledVaultSSHPath,
                sshAgentSocketPath: s21Dir + "/sa.sock",
                sshConfigPath: s21Dir + "/ssh_config",
                keyStore: ks21,
                leaseManager: lm21,
                sshAgent: agent21,
                auditLog: audit21
            )
            lm21.onBypassEnded = { bid, reason in
                warm21.closeSandboxes(originBypassID: bid, reason: reason)
                tm21.disconnectTunnels(originBypassID: bid, reason: reason)
            }
            let origDefaultCLITTL = lm21.defaultCLITTLSeconds
            lm21.defaultCLITTLSeconds = 86_400 // User default is 24h
            defer { lm21.defaultCLITTLSeconds = origDefaultCLITTL }
            let bypassCtx = LAContext()
            let bypassID = lm21.injectGlobalBypassForTesting(laContext: bypassCtx, duration: 300) // 5m bypass
            let bypassPrep = try! lm21.prepareContext(
                for: LeaseResource.cliSecret(canonicalPath: s21Dir + "/b.vlt", ciphertextSHA256: "abc", identitySHA256: "def", callerCategory: "whitelist"),
                protection: .userPresence,
                reason: "bypass clamp test",
                requestedTTL: nil,
                callerVerified: true,
                hudBadge: "VLTv2", hudPrimary: "p", hudSecondary: "s", hudFooter: "",
                callerDisplay: "Terminal", notificationTitle: nil,
                allowLeaseCaching: true, allowExistingLeaseReuse: false, allowGlobalBypass: true
            )
            let committed = try! lm21.commitAndExtractSessionLease(bypassPrep)
            expect(committed.originBypassID == bypassID && committed.ttl <= 300.5 && committed.ttl > 290,
                   "21.1: Global Bypass MUST clamp 24h default TTL down to bypass remaining (got \(committed.ttl))")
            let fk = Data((0..<32).map { UInt8($0 + 1) })
            let derivedWarm = warm21.registerSession(
                baseKey: "cli:derived", canonicalPath: s21Dir + "/b.vlt", fileName: "b.vlt",
                displayName: "B", credentialKind: .envOverride, allowedHostsDisplay: "api.example.com",
                ciphertextSHA256: "abc", identitySHA256: "def", fileKey: fk, ttl: committed.ttl, originBypassID: bypassID
            )
            let indepWarm = warm21.registerSession(
                baseKey: "cli:indep", canonicalPath: s21Dir + "/i.vlt", fileName: "i.vlt",
                displayName: "I", credentialKind: .envOverride, allowedHostsDisplay: "api.example.com",
                ciphertextSHA256: "123", identitySHA256: "456", fileKey: fk, ttl: 3600, originBypassID: nil
            )
            let derivedTunnelID = tm21.registerDirectMasterForTesting(masterSocketPath: s21Dir + "/unused1")
            let keyForMutation = UUID()
            let keyBoundTunnelID = tm21.registerDirectMasterForTesting(muxFeedFD: -1, keyID: keyForMutation, ttl: 600, originBypassID: nil)
            let bypassBoundTunnelID = tm21.registerDirectMasterForTesting(muxFeedFD: -1, keyID: UUID(), ttl: 300, originBypassID: bypassID)
            _ = derivedTunnelID
            lm21.invalidateBypassIfMatching(bypassID)
            expect(derivedWarm != nil && !warm21.isSessionActive(id: derivedWarm!.id),
                   "21.1: ending Global Bypass must destroy derived warm sandboxes")
            expect(indepWarm != nil && warm21.isSessionActive(id: indepWarm!.id),
                   "21.1: ending Global Bypass must NOT destroy independent warm sandboxes")
            expect(tm21.currentSnapshots().contains(where: { $0.id == keyBoundTunnelID })
                   && !tm21.currentSnapshots().contains(where: { $0.id == bypassBoundTunnelID }),
                   "21.1: ending Global Bypass must disconnect derived tunnels only")

            // 21.2 Key deletion / revocation disconnects bound SSH tunnels immediately
            tm21.disconnectTunnels(forKeyID: keyForMutation, reason: "test delete key")
            expect(!tm21.currentSnapshots().contains(where: { $0.id == keyBoundTunnelID }),
                   "21.2: disconnectTunnels(forKeyID:) must terminate bound SSH tunnel")

            // 21.3 Auto-whitelist strictly requires Apple / Developer Team signature
            var aclEntries: [HarnessAccessEntry] = []
            let appleID = VerifiedHarnessIdentity(canonicalID: "apple:com.apple.Terminal", displayName: "Terminal", trustTier: .applePlatform, identifier: "com.apple.Terminal", teamID: nil, cdhashPrefix: "aaaa11112222", trustPosture: .terminal)
            let devID = VerifiedHarnessIdentity(canonicalID: "team:ABCD123456:com.example.tool", displayName: "Tool", trustTier: .developerTeam, identifier: "com.example.tool", teamID: "ABCD123456", cdhashPrefix: "bbbb11112222", trustPosture: .agent)
            let adhocID = VerifiedHarnessIdentity(canonicalID: "cdhash:deadbeef00112233", displayName: "AdHoc", trustTier: .pinnedCDHash, identifier: "a.out", teamID: nil, cdhashPrefix: "deadbeef0011", trustPosture: .agent)
            expect(HarnessACLHelper.recordAllowedAccess(in: &aclEntries, harness: appleID), "21.3: Apple signature must auto-whitelist")
            expect(HarnessACLHelper.recordAllowedAccess(in: &aclEntries, harness: devID), "21.3: Developer Team signature must auto-whitelist")
            expect(!HarnessACLHelper.recordAllowedAccess(in: &aclEntries, harness: adhocID), "21.3: ad-hoc CDHash MUST NOT auto-whitelist")
            expect(aclEntries.count == 2, "21.3: expected only 2 trusted whitelist entries")

            // 21.4 WarmCLISandboxManager encrypts refreshed OAuth snapshot in RAM & rejects tampering
            let s21IDPath = s21Dir + "/id.txt"
            let s21SealPath = s21Dir + "/seal.json"
            let s21Recip = try! VLTIdentityData.ensureHardwarePQIdentity(at: s21IDPath, protection: .unlockedDevice)
            _ = try! GVLTSealEngine.ensureSealKey(for: .unlockedDevice, baseSealKeyPath: s21SealPath)
            let origPlain = Data("orig-oauth-token-111111".utf8)
            let s21Pol = VLTPolicy(cli: "id", executablePath: "/usr/bin/id", allowedHosts: ["api.example.com"], credentialKind: .sandboxSnapshot, protection: .unlockedDevice)
            let s21VLT = try! VLTContainerEngine.encrypt(plaintext: origPlain, recipientString: s21Recip, policy: .nativeGVLTv2, vltPolicy: s21Pol, sealKeyPath: s21SealPath, sealProtectionOverride: .unlockedDevice)
            let (s21IDs, s21IDSHA) = try! VLTIdentityData.parseFile(at: s21IDPath)
            let s21Unwrap = try! VLTContainerEngine.unwrapFileKeyAndDecrypt(ageData: s21VLT, identities: s21IDs, laContext: nil, sealKeyPath: s21SealPath)
            let s21SHA = FileSecurity.ciphertextDigest(s21VLT)
            let encWarm = warm21.registerSession(
                baseKey: "cli:enc", canonicalPath: s21Dir + "/enc.vlt", fileName: "enc.vlt",
                displayName: "Enc", credentialKind: .sandboxSnapshot, allowedHostsDisplay: "api.example.com",
                ciphertextSHA256: s21SHA, identitySHA256: s21IDSHA, fileKey: s21Unwrap.fileKey, ttl: 900
            )!
            let refreshedSecret = Data("FRESH-OAUTH-SECRET-VALUE-999999".utf8)
            warm21.storeRefreshedSnapshotInRAM(sessionID: encWarm.id, canonicalEncodedPayload: refreshedSecret)
            let rawRAMBytes = warm21.encryptedRefreshedSnapshotBytesForTesting(sessionID: encWarm.id)!
            expect(rawRAMBytes.range(of: refreshedSecret) == nil, "21.4: refreshed OAuth snapshot MUST be encrypted in RAM (zero plaintext bytes)")
            let warmDec = warm21.decryptUsingWarmSession(baseKey: "cli:enc", ciphertext: s21VLT, ciphertextSHA256: s21SHA, identitySHA256: s21IDSHA, sealKeyPath: s21SealPath)
            expect(warmDec?.plaintext == refreshedSecret, "21.4: encrypted RAM OAuth snapshot must decrypt cleanly")
            expect(warm21.tamperEncryptedSnapshotForTesting(sessionID: encWarm.id), "21.4: tamper helper failed")
            let warmTampered = warm21.decryptUsingWarmSession(baseKey: "cli:enc", ciphertext: s21VLT, ciphertextSHA256: s21SHA, identitySHA256: s21IDSHA, sealKeyPath: s21SealPath)
            expect(warmTampered == nil && !warm21.isSessionActive(id: encWarm.id), "21.4: tampered RAM snapshot must fail closed and evict warm session")

            // 21.5 `mlock` failure degrades gracefully to single-shot execution
            let badMlockBuf = MlockedSecretBuffer(copying: fk, forceMlockFailure: true)
            expect(!badMlockBuf.isPageLocked, "21.5: forced mlock failure must report isPageLocked == false")
            warm21.forceMlockFailureForTesting = true
            let deniedWarm = warm21.registerSession(
                baseKey: "cli:nomlock", canonicalPath: s21Dir + "/n.vlt", fileName: "n.vlt",
                displayName: "NoMlock", credentialKind: .envOverride, allowedHostsDisplay: "api.example.com",
                ciphertextSHA256: s21SHA, identitySHA256: s21IDSHA, fileKey: fk, ttl: 900
            )
            expect(deniedWarm == nil, "21.5: registerSession must return nil when mlock fails")
            warm21.forceMlockFailureForTesting = false

            // 21.6 `VLTExecutableIdentity` detects 1-byte tampering on unsigned scripts
            let scriptDir = VaultPaths.dataDir + "/gv-test-\(UUID().uuidString.prefix(6))"
            try! FileSecurity.ensurePrivateDirectory(scriptDir, mode: 0o700)
            defer { try? FileManager.default.removeItem(atPath: scriptDir) }
            let scriptPath = scriptDir + "/mocktool"
            try! Data("#!/bin/sh\necho ok\n".utf8).write(to: URL(fileURLWithPath: scriptPath))
            chmod(scriptPath, 0o700)
            let basePol = VLTPolicy(cli: "mocktool", executablePath: scriptPath, allowedHosts: ["api.example.com"])
            let firstSnap = try! basePol.validateExecutableSnapshotOnDisk(enforceBoundIdentity: false)
            expect(firstSnap.identity.kind == .fileSHA256 && firstSnap.identity.interpreterSHA256 != nil,
                   "21.6: unsigned script must capture fileSHA256 + interpreterSHA256")
            let boundPol = basePol.withExecutableIdentity(firstSnap.identity)
            _ = try! boundPol.validateExecutableSnapshotOnDisk(enforceBoundIdentity: true)
            try! Data("#!/bin/sh\necho evil\n".utf8).write(to: URL(fileURLWithPath: scriptPath))
            chmod(scriptPath, 0o700)
            var mismatchCaught = false
            do {
                _ = try boundPol.validateExecutableSnapshotOnDisk(enforceBoundIdentity: true)
            } catch BrokerError.executableIdentityMismatch {
                mismatchCaught = true
            } catch {
                fail("21.6: unexpected error \(error)")
            }
            expect(mismatchCaught, "21.6: modified script MUST trigger executableIdentityMismatch")

            // 21.7 Route 1 Proxy Credential Injection: Tier classification + end-to-end TLS 1.3 MITM header substitution, Basic auth, Host fronting reject, response scrub
            let ghPol = VLTPolicy(cli: "gh", executablePath: "/usr/bin/true", allowedHosts: ["api.github.com"], credentialKind: .envOverride)
            let awsPol = VLTPolicy(cli: "aws", executablePath: "/usr/bin/true", allowedHosts: ["sts.amazonaws.com"], credentialKind: .sandboxSnapshot)
            let unknownPol = VLTPolicy(cli: "customtool", executablePath: "/usr/bin/true", allowedHosts: ["api.example.com"], credentialKind: .envOverride, proxyInjectionMode: .disabled)
            expect(VLTSecurityTier.classify(policy: ghPol, credentialKind: .envOverride) == .proxyPlaceholderInjection,
                   "21.7: gh envOverride must classify as Tier 1")
            expect(VLTSecurityTier.classify(policy: awsPol, credentialKind: .sandboxSnapshot) == .proxyPlaceholderInjection,
                   "21.7: aws must now classify as Tier 1 (SigV4 proxy re-signing)")
            expect(VLTSecurityTier.classify(policy: unknownPol, credentialKind: .envOverride) == .seatbeltRAMDisk,
                   "21.7: explicitly disabled proxy mode must classify as Tier 2 fallback")
            let realTok = "ghp_REAL_SUPER_SECRET_TOKEN_9876543210"
            let ghPayload = VLTSnapshotPayload(envVars: [VLTSnapshotEnvVar(name: "GH_TOKEN", value: realTok)], files: [])
            let builtPlan = ProxyInjectionPlan.build(policy: ghPol, payload: ghPayload)!
            let placeholder = builtPlan.sanitizedPayload.envVars[0].value
            expect(placeholder != realTok && placeholder.hasPrefix("ghp_"),
                   "21.7: placeholder must hide real token while preserving vendor prefix")
            let awsPayload = VLTSnapshotPayload(envVars: [
                VLTSnapshotEnvVar(name: "AWS_ACCESS_KEY_ID", value: "AKIAIOSFODNN7EXAMPLE"),
                VLTSnapshotEnvVar(name: "AWS_SECRET_ACCESS_KEY", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            ], files: [])
            let awsPlan = ProxyInjectionPlan.build(policy: awsPol, payload: awsPayload)
            expect(awsPlan?.protocolKind == .awsSigV4
                   && awsPlan?.sanitizedPayload.envVars[0].value.hasPrefix("AKIAGVPH") == true
                   && awsPlan?.sanitizedPayload.envVars[1].value != "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                   "21.7: AWS credentials must auto-upgrade to Tier 1 SigV4 re-signing with fake AK/SK")
            awsPlan?.session.wipe()

            // Real loopback TLS 1.3 upstream server + SNIDomainGatewaySession MITM proxy test
            let upCA = try! EphemeralMITMCertAuthority(commonName: "Mock Upstream CA")
            let upLeaf = try! upCA.leafIdentity(for: "api.github.com")
            let upTLSOpts = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(upTLSOpts.securityProtocolOptions, sec_identity_create(upLeaf)!)
            sec_protocol_options_add_tls_application_protocol(upTLSOpts.securityProtocolOptions, "http/1.1")
            let upParams = NWParameters(tls: upTLSOpts, tcp: NWProtocolTCP.Options())
            upParams.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            let upListener = try! NWListener(using: upParams)
            let upSeenAuth = OSAllocatedUnfairLock(initialState: "")
            let upReadySem = DispatchSemaphore(value: 0)
            upListener.stateUpdateHandler = { st in if case .ready = st { upReadySem.signal() } }
            upListener.newConnectionHandler = { conn in
                conn.start(queue: DispatchQueue.global(qos: .userInitiated))
                conn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, _, _ in
                    guard let data, let text = String(data: data, encoding: .utf8) else { conn.cancel(); return }
                    upSeenAuth.withLockUnchecked { $0 = text }
                    let body = "ECHO:\(realTok)"
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                    conn.send(content: Data(resp.utf8), completion: .contentProcessed { _ in conn.cancel() })
                }
            }
            upListener.start(queue: DispatchQueue.global(qos: .userInitiated))
            defer { upListener.cancel() }
            expect(upReadySem.wait(timeout: .now() + .seconds(5)) == .success, "21.7: mock TLS upstream failed to start")
            let upPort = upListener.port!.rawValue

            let mitmGW = try! SNIDomainGatewaySession(
                vltFileName: "gh.vlt",
                allowedHosts: ["api.github.com"],
                isStillAuthorized: { true },
                onPolicyBlocked: { _ in },
                proxyInjector: builtPlan.session,
                customUpstreamTrustedCAForTesting: upCA.caCertificate,
                customUpstreamHostPortOverrideForTesting: ("127.0.0.1", upPort)
            )
            defer { mitmGW.stop() }

            // Full end-to-end TLS 1.3 client -> CONNECT -> MITM proxy (substitutes Bearer placeholder -> real) -> TLS 1.3 upstream -> scrubs response echo
            let e2eProxyURL = "http://127.0.0.1:\(mitmGW.proxyPort)"
            let e2eCAPEMPath = s21Dir + "/ephemeral-ca.pem"
            try! builtPlan.session.authority.caCertificatePEM.write(to: URL(fileURLWithPath: e2eCAPEMPath))
            let curlProc = Process()
            curlProc.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            curlProc.arguments = [
                "-v", "-sS", "--max-time", "10",
                "-x", e2eProxyURL,
                "--cacert", e2eCAPEMPath,
                "-H", "Authorization: Bearer \(placeholder)",
                "https://api.github.com/user",
            ]
            let curlOut = Pipe()
            let curlErr = Pipe()
            curlProc.standardOutput = curlOut
            curlProc.standardError = curlErr
            try! curlProc.run()
            curlProc.waitUntilExit()
            let curlBody = String(decoding: curlOut.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            let curlErrStr = String(decoding: curlErr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            expect(curlProc.terminationStatus == 0,
                   "21.7: end-to-end TLS MITM curl failed (rc=\(curlProc.terminationStatus), err=\(curlErrStr))")
            let seenByUpstream = upSeenAuth.withLockUnchecked { $0 }
            expect(seenByUpstream.contains("Authorization: Bearer \(realTok)") && !seenByUpstream.contains(placeholder),
                   "21.7: upstream must receive real Bearer token substituted by gateway")
            expect(curlBody.hasPrefix("ECHO:") && !curlBody.contains(realTok) && curlBody.count == "ECHO:\(realTok)".count,
                   "21.7: gateway must scrub real secret echo in HTTP response body (got \(curlBody))")
            let basicPH = Data("user:\(placeholder)".utf8).base64EncodedString()
            let basicReq = Data("GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Basic \(basicPH)\r\n\r\n".utf8)
            let subEngine21 = ProxySecretSubstitutionEngine(mappings: [(placeholder: placeholder, realValue: realTok)])
            let rewrittenBasic = subEngine21.rewriteHTTPRequestHeaders(basicReq, expectedHost: "api.github.com")
            let expectedBasicReal = Data("user:\(realTok)".utf8).base64EncodedString()
            expect(rewrittenBasic != nil && String(decoding: rewrittenBasic!, as: UTF8.self).contains("Authorization: Basic \(expectedBasicReal)"),
                   "21.7: Basic auth placeholder substitution failed")
            let frontingReq = Data("GET /user HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer \(placeholder)\r\n\r\n".utf8)
            expect(subEngine21.rewriteHTTPRequestHeaders(frontingReq, expectedHost: "api.github.com") == nil,
                   "21.7: Host domain fronting request MUST be rejected")
            let scrubbedResp = subEngine21.scrubHTTPResponseBytes(Data("body=\(realTok)!".utf8))
            expect(scrubbedResp.count == "body=\(realTok)!".utf8.count && !String(decoding: scrubbedResp, as: UTF8.self).contains(realTok),
                   "21.7: response scrubber must mask real secret with same-length stars")
            subEngine21.wipe()
            expect(subEngine21.scrubHTTPResponseBytes(Data("body=\(realTok)!".utf8)) == Data("body=\(realTok)!".utf8),
                   "21.7: after wipe() real secret table must be empty")
            builtPlan.session.wipe()

            // 21.8 Verify patched `vault-ssh` supports zero-disk `GLASSVAULT_MUX_FEED_FD`
            let vssh = VaultPaths.bundledVaultSSHPath
            if FileManager.default.isExecutableFile(atPath: vssh) {
                let vdata = (try? Data(contentsOf: URL(fileURLWithPath: vssh))) ?? Data()
                expect(vdata.range(of: Data("GLASSVAULT_MUX_FEED_FD".utf8)) != nil
                       && vdata.range(of: Data("Blocked by Glass Vault mux policy".utf8)) != nil,
                       "21.8: bundled vault-ssh missing zero-disk anonymous mux patch")
            }

            // 21.9 Existing-tunnel join / `raceWinner` MUST NOT bypass authorization for non-whitelisted callers
            let joinKey = try! ks21.createKey(name: "JoinGuardKey", algorithm: .ecdsaP384, protection: .userPresence)
            let joinSSHConfig = s21Dir + "/join_ssh_config"
            let joinPubPath = s21Dir + "/p/join.pub"
            try! Data((joinKey.openSSHPublicKeyLine + "\n").utf8).write(to: URL(fileURLWithPath: joinPubPath))
            let cfgText = """
                Host joinguard
                    HostName 127.0.0.1
                    Port 2222
                    User tester
                    IdentityFile \(joinPubPath)
                """
            try! Data(cfgText.utf8).write(to: URL(fileURLWithPath: joinSSHConfig))
            let joinTM = SSHTunnelManager(
                muxSocketPath: s21Dir + "/join-mux",
                vaultSSHPath: VaultPaths.bundledVaultSSHPath,
                sshAgentSocketPath: s21Dir + "/sa.sock",
                sshConfigPath: joinSSHConfig,
                keyStore: ks21,
                leaseManager: lm21,
                sshAgent: agent21,
                auditLog: audit21
            )
            // Seed a live tunnel matching `tester@127.0.0.1:2222|<joinKey.id>` so `ensureTunnelRecursive` hits existing-tunnel join path
            let fakeRouteKey = "tester@127.0.0.1:2222|\(joinKey.id.uuidString)"
            _ = joinTM.registerDirectMasterForTesting(muxFeedFD: -1, keyID: joinKey.id, ttl: 120, originBypassID: nil)
            // Lock immediately so any authorization attempt on `JoinGuardKey` fails closed without prompting UI
            let joinCheckRes = joinTM.authorizeExistingTunnelJoinForTesting(
                alias: "joinguard",
                host: "127.0.0.1",
                port: 2222,
                user: "tester",
                routeKey: fakeRouteKey,
                record: joinKey,
                harness: adhocID
            )
            expect(!joinCheckRes, "21.9: existing-tunnel join MUST refuse un-whitelisted caller when not authorized")

            // 21.10 `github.com` MUST route through `vault-ssh` tunnel logic (no hardcoded `.fallbackDirect` exclusion)
            let ghCfgText = """
                Host github.com
                    HostName ssh.github.com
                    Port 443
                    User git
                    IdentityFile \(joinPubPath)
                """
            let ghSSHConfig = s21Dir + "/gh_ssh_config"
            try! Data(ghCfgText.utf8).write(to: URL(fileURLWithPath: ghSSHConfig))
            let ghTM = SSHTunnelManager(
                muxSocketPath: s21Dir + "/gh-mux",
                vaultSSHPath: VaultPaths.bundledVaultSSHPath,
                sshAgentSocketPath: s21Dir + "/sa.sock",
                sshConfigPath: ghSSHConfig,
                keyStore: ks21,
                leaseManager: lm21,
                sshAgent: agent21,
                auditLog: audit21
            )
            let prevPolicyEval21 = lm21.policyEvaluatorForTesting
            let ghPrompted = OSAllocatedUnfairLock(initialState: false)
            lm21.policyEvaluatorForTesting = { _, _, _, reply in
                ghPrompted.withLockUnchecked { $0 = true }
                reply(false, NSError(domain: LAErrorDomain, code: LAError.userCancel.rawValue))
            }
            defer { lm21.policyEvaluatorForTesting = prevPolicyEval21 }
            var ghResp = SSHEnsureResponse(outcome: .fallbackDirect, message: nil)
            let ghSem = DispatchSemaphore(value: 0)
            DispatchQueue.global(qos: .userInitiated).async {
                ghResp = ghTM.handleSSHEnsure(
                    request: SSHEnsureRequest(
                        host: "ssh.github.com",
                        port: 443,
                        user: "git",
                        alias: "github.com",
                        sshPID: getpid(),
                        sshStartMicros: 1
                    ),
                    harness: adhocID,
                    trustPosture: .terminal,
                    invocation: ProcessInspector.captureInvocationSnapshot(fromStartPID: getpid(), caller: "GlassVaultTests")
                )
                ghSem.signal()
            }
            _ = ghSem.wait(timeout: .now() + .seconds(10))
            expect(ghResp.outcome == .denied && ghPrompted.withLockUnchecked { $0 },
                   "21.10: github.com must enter vault-ssh tunnel auth flow instead of hardcoded .fallbackDirect (got \(ghResp.outcome), msg=\(ghResp.message ?? "nil"))")
        }

        // 22. Decoupled 5-Protocol Credential Elimination + Kernel `childPID` Proxy Binding + Zero-Persistent-RAM-Disk Verification
        do {
            let s22Dir = FileManager.default.temporaryDirectory.appendingPathComponent("gv-s22-\(UUID().uuidString)").path
            try! FileSecurity.ensurePrivateDirectory(s22Dir, mode: 0o700)
            defer { try? FileManager.default.removeItem(atPath: s22Dir) }

            // 22.1 Universal extractor & masked key tree (JSON / INI / YAML / TOML / .netrc / custom recipe — ZERO plaintext leaked)
            let aliSecret = "TEST_ALI_SECRET_9988776655443322"
            let aliJSON = Data("""
                {"current":"default","profiles":[{"name":"default","access_key_id":"LTAI_TEST_REAL_123456","access_key_secret":"\(aliSecret)","region_id":"cn-hangzhou"}]}
                """.utf8)
            let aliPol = VLTPolicy(cli: "aliyun", executablePath: "/usr/bin/true", allowedHosts: ["*.aliyuncs.com"])
            let aliPay = VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".aliyun/config.json", data: aliJSON)])
            let aliNodes = ProxyCredentialExtractor.inspectMaskedKeyTree(payload: aliPay)
            expect(aliNodes.allSatisfy { !$0.maskedPreview.contains(aliSecret) } && aliNodes.contains(where: { $0.suggestedRole == .secretAccessKey }),
                   "22.1: masked key tree must hide Aliyun secret and suggest role")
            let aliPlan = ProxyInjectionPlan.build(policy: aliPol, payload: aliPay)!
            expect(aliPlan.protocolKind == .aliyunSignature
                   && !String(decoding: aliPlan.sanitizedPayload.files[0].data, as: UTF8.self).contains(aliSecret),
                   "22.1: Aliyun sanitized config must not contain real secret")
            aliPlan.session.wipe()

            let cfSecret = "cfat_REAL_CLOUDFLARE_TOKEN_55443322"
            let cfINI = Data("[CloudFlare]\ntoken = \(cfSecret)\n".utf8)
            let cfPol = VLTPolicy(cli: "cli4", executablePath: "/usr/bin/true", allowedHosts: ["api.cloudflare.com"])
            let cfPlan = ProxyInjectionPlan.build(policy: cfPol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".cloudflare/cloudflare.cfg", data: cfINI)]))!
            expect(cfPlan.protocolKind == .headerSubstitution && !String(decoding: cfPlan.sanitizedPayload.files[0].data, as: UTF8.self).contains(cfSecret),
                   "22.1: cli4 cloudflare.cfg must auto-promote to Tier 1 headerSubstitution")
            cfPlan.session.wipe()

            let tomlSecret = "glpat-REAL_TOML_TOKEN_11223344"
            let tomlData = Data("[registry]\ntoken = \"\(tomlSecret)\"\n".utf8)
            let tomlPlan = ProxyInjectionPlan.build(policy: cfPol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".cargo/credentials.toml", data: tomlData)]))!
            expect(tomlPlan.protocolKind == .headerSubstitution && !String(decoding: tomlPlan.sanitizedPayload.files[0].data, as: UTF8.self).contains(tomlSecret),
                   "22.1: TOML token extraction failed")
            tomlPlan.session.wipe()

            let netrcSecret = "NETRC_REAL_PASSWORD_778899"
            let netrcData = Data("machine api.example.com login bot password \(netrcSecret)\n".utf8)
            let netrcPlan = ProxyInjectionPlan.build(policy: cfPol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".netrc", data: netrcData)]))!
            expect(netrcPlan.protocolKind == .headerSubstitution && !String(decoding: netrcPlan.sanitizedPayload.files[0].data, as: UTF8.self).contains(netrcSecret),
                   "22.1: .netrc password extraction failed")
            netrcPlan.session.wipe()

            let recipeSecret = "CUSTOM_RECIPE_VALUE_88776655"
            let customYAML = Data("custom_field: \(recipeSecret)\n".utf8)
            let customRecipe = ProxyProtocolRecipe(
                protocolKind: .headerSubstitution,
                fieldMappings: [ProxyFieldMapping(sourceKind: .file, sourcePath: ".foo/cfg.yml", keyPath: "custom_field", role: .token)]
            )
            let recipePlan = ProxyInjectionPlan.build(
                policy: cfPol,
                payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".foo/cfg.yml", data: customYAML)], proxyRecipe: customRecipe)
            )!
            expect(recipePlan.protocolKind == .headerSubstitution && !String(decoding: recipePlan.sanitizedPayload.files[0].data, as: UTF8.self).contains(recipeSecret),
                   "22.1: custom recipe extraction failed")
            recipePlan.session.wipe()

            // 22.2 AWS SigV4 Engine — exact signature verification + `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` strip-to-`UNSIGNED-PAYLOAD`
            let fakeAWS_AK = "AKIAGVPH000011112222"
            let realAWS_AK = "AKIAIOSFODNN7EXAMPLE"
            let realAWS_SK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            let awsEngine = AWSSigV4EgressEngine(pairs: [
                AWSSigV4CredentialPair(fakeAccessKeyID: fakeAWS_AK, realAccessKeyID: realAWS_AK, realSecretAccessKey: realAWS_SK, fakeSessionToken: nil, realSessionToken: nil)
            ])
            let emptyHash = AWSSigV4EgressEngine.emptySHA256
            let sigV4Req = Data("""
                GET /?Action=GetCallerIdentity&Version=2011-06-15 HTTP/1.1\r
                Host: sts.amazonaws.com\r
                X-Amz-Date: 20261222T080000Z\r
                X-Amz-Content-Sha256: \(emptyHash)\r
                Authorization: AWS4-HMAC-SHA256 Credential=\(fakeAWS_AK)/20261222/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=0000000000000000000000000000000000000000000000000000000000000000\r
                \r\n
                """.utf8)
            if case .forwardStreaming(let outHdr, let strip) = awsEngine.handleRequest(rawHeader: sigV4Req, expectedHost: "sts.amazonaws.com") {
                let outStr = String(decoding: outHdr, as: UTF8.self)
                let canonReq = "GET\n/\nAction=GetCallerIdentity&Version=2011-06-15\nhost:sts.amazonaws.com\nx-amz-content-sha256:\(emptyHash)\nx-amz-date:20261222T080000Z\n\nhost;x-amz-content-sha256;x-amz-date\n\(emptyHash)"
                let s2s = "AWS4-HMAC-SHA256\n20261222T080000Z\n20261222/us-east-1/sts/aws4_request\n\(ProxyHTTPCodec.sha256Hex(Data(canonReq.utf8)))"
                let kD = ProxyHTTPCodec.hmacSHA256(key: Data(("AWS4" + realAWS_SK).utf8), message: Data("20261222".utf8))
                let kR = ProxyHTTPCodec.hmacSHA256(key: kD, message: Data("us-east-1".utf8))
                let kS = ProxyHTTPCodec.hmacSHA256(key: kR, message: Data("sts".utf8))
                let kK = ProxyHTTPCodec.hmacSHA256(key: kS, message: Data("aws4_request".utf8))
                let expectedSig = ProxyHTTPCodec.hmacSHA256Hex(key: kK, message: Data(s2s.utf8))
                expect(!strip && outStr.contains("Credential=\(realAWS_AK)/20261222/us-east-1/sts/aws4_request")
                       && outStr.contains("Signature=\(expectedSig)"),
                       "22.2: AWS SigV4 re-signed signature mismatch")
            } else {
                fail("22.2: expected forwardStreaming for AWS SigV4 with x-amz-content-sha256")
            }
            let streamReq = Data("""
                PUT /bucket/obj.bin HTTP/1.1\r
                Host: s3.amazonaws.com\r
                X-Amz-Date: 20261222T080000Z\r
                Content-Encoding: aws-chunked\r
                X-Amz-Decoded-Content-Length: 1024\r
                X-Amz-Content-Sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r
                Authorization: AWS4-HMAC-SHA256 Credential=\(fakeAWS_AK)/20261222/us-east-1/s3/aws4_request, SignedHeaders=content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length, Signature=deadbeef\r
                \r\n
                """.utf8)
            if case .forwardStreaming(let outHdr, let strip) = awsEngine.handleRequest(rawHeader: streamReq, expectedHost: "s3.amazonaws.com") {
                let outStr = String(decoding: outHdr, as: UTF8.self)
                expect(strip && outStr.contains("UNSIGNED-PAYLOAD") && outStr.contains("Content-Length: 1024") && !outStr.contains("aws-chunked"),
                       "22.2: aws-chunked streaming request must rewrite to UNSIGNED-PAYLOAD + Content-Length")
            } else {
                fail("22.2: expected streaming decode for aws-chunked")
            }
            awsEngine.wipe()

            // 22.3 Aliyun Engine — ACS3 V3 + RPC V1 Query/Form + ROA V2 + OSS V1 exact signature verification
            let fakeAliAK = "LTAIGVPH0123456789ab"
            let realAliAK = "LTAI_REAL_KEY_99999"
            let realAliSK = "REAL_ALI_SECRET_KEY_1234567890"
            let aliEngine = AliyunSignatureEgressEngine(pairs: [
                AliyunCredentialPair(fakeAccessKeyID: fakeAliAK, realAccessKeyID: realAliAK, realAccessKeySecret: realAliSK, fakeSecurityToken: nil, realSecurityToken: nil)
            ])
            let acs3Req = Data("""
                GET /?Action=DescribeRegions HTTP/1.1\r
                Host: ecs.aliyuncs.com\r
                x-acs-content-sha256: \(emptyHash)\r
                x-acs-date: 2026-12-22T08:00:00Z\r
                Authorization: ACS3-HMAC-SHA256 Credential=\(fakeAliAK),SignedHeaders=host;x-acs-content-sha256;x-acs-date,Signature=0000\r
                \r\n
                """.utf8)
            if case .forwardStreaming(let outHdr, _) = aliEngine.handleRequest(rawHeader: acs3Req, expectedHost: "ecs.aliyuncs.com") {
                let outStr = String(decoding: outHdr, as: UTF8.self)
                let canon = "GET\n/\nAction=DescribeRegions\nhost:ecs.aliyuncs.com\nx-acs-content-sha256:\(emptyHash)\nx-acs-date:2026-12-22T08:00:00Z\n\nhost;x-acs-content-sha256;x-acs-date\n\(emptyHash)"
                let expectedACS3 = ProxyHTTPCodec.hmacSHA256Hex(key: Data(realAliSK.utf8), message: Data(("ACS3-HMAC-SHA256\n" + ProxyHTTPCodec.sha256Hex(Data(canon.utf8))).utf8))
                expect(outStr.contains("Credential=\(realAliAK)") && outStr.contains("Signature=\(expectedACS3)"),
                       "22.3: ACS3-HMAC-SHA256 re-signing mismatch")
            } else { fail("22.3: ACS3 must forwardStreaming") }

            let rpcReq = Data("GET /?AccessKeyId=\(fakeAliAK)&Action=DescribeInstances&Signature=OLD HTTP/1.1\r\nHost: ecs.aliyuncs.com\r\n\r\n".utf8)
            if case .forwardStreaming(let outHdr, _) = aliEngine.handleRequest(rawHeader: rpcReq, expectedHost: "ecs.aliyuncs.com") {
                let outStr = String(decoding: outHdr, as: UTF8.self)
                let cq = "AccessKeyId=\(ProxyHTTPCodec.rfc3986Encode(realAliAK))&Action=DescribeInstances"
                let expectedRPC = ProxyHTTPCodec.rfc3986Encode(ProxyHTTPCodec.hmacSHA1Base64(key: Data((realAliSK + "&").utf8), message: Data("GET&%2F&\(ProxyHTTPCodec.rfc3986Encode(cq))".utf8)))
                expect(outStr.contains("AccessKeyId=\(realAliAK)") && outStr.contains("Signature=\(expectedRPC)"),
                       "22.3: Aliyun RPC V1 query re-signing mismatch")
            } else { fail("22.3: RPC query must forwardStreaming") }

            let roaReq = Data("GET /clusters HTTP/1.1\r\nHost: cs.aliyuncs.com\r\nAccept: application/json\r\nContent-Type: application/json\r\nDate: Tue, 22 Dec 2026 08:00:00 GMT\r\nAuthorization: acs \(fakeAliAK):OLD\r\n\r\n".utf8)
            if case .forwardStreaming(let outHdr, _) = aliEngine.handleRequest(rawHeader: roaReq, expectedHost: "cs.aliyuncs.com") {
                let expectedROA = ProxyHTTPCodec.hmacSHA1Base64(key: Data(realAliSK.utf8), message: Data("GET\napplication/json\n\napplication/json\nTue, 22 Dec 2026 08:00:00 GMT\n/clusters".utf8))
                expect(String(decoding: outHdr, as: UTF8.self).contains("Authorization: acs \(realAliAK):\(expectedROA)"),
                       "22.3: Aliyun ROA V2 re-signing mismatch")
            } else { fail("22.3: ROA must forwardStreaming") }

            let ossReq = Data("GET /mybucket/obj HTTP/1.1\r\nHost: oss-cn-hangzhou.aliyuncs.com\r\nDate: Tue, 22 Dec 2026 08:00:00 GMT\r\nAuthorization: OSS \(fakeAliAK):OLD\r\n\r\n".utf8)
            if case .forwardStreaming(let outHdr, _) = aliEngine.handleRequest(rawHeader: ossReq, expectedHost: "oss-cn-hangzhou.aliyuncs.com") {
                let expectedOSS = ProxyHTTPCodec.hmacSHA1Base64(key: Data(realAliSK.utf8), message: Data("GET\n\n\nTue, 22 Dec 2026 08:00:00 GMT\n/mybucket/obj".utf8))
                expect(String(decoding: outHdr, as: UTF8.self).contains("Authorization: OSS \(realAliAK):\(expectedOSS)"),
                       "22.3: Aliyun OSS V1 re-signing mismatch")
            } else { fail("22.3: OSS must forwardStreaming") }
            aliEngine.wipe()

            // 22.4 OAuth2 Refresh Engine — dummy JWT preserves claims + token rotation + API Bearer swap
            func b64url(_ s: String) -> String {
                Data(s.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            }
            let realAT = "\(b64url("{\"alg\":\"RS256\"}")).\(b64url("{\"exp\":1893456000,\"tid\":\"tenant-1\",\"aud\":\"https://management.azure.com\"}")).REAL_SIG_PART"
            let realRT = "0.REAL_REFRESH_TOKEN_INITIAL_12345"
            let rotatedRT = "0.REAL_REFRESH_TOKEN_ROTATED_99999"
            let rotatedAT = "\(b64url("{\"alg\":\"RS256\"}")).\(b64url("{\"exp\":1893499999,\"tid\":\"tenant-1\",\"aud\":\"https://management.azure.com\"}")).ROTATED_SIG"
            let msalJSON = try! JSONSerialization.data(withJSONObject: [
                "AccessToken": ["k1": ["secret": realAT]],
                "RefreshToken": ["r1": ["secret": realRT]],
            ])
            let azPol = VLTPolicy(cli: "az", executablePath: "/usr/bin/true", allowedHosts: ["login.microsoftonline.com", "management.azure.com"])
            let azPlan = ProxyInjectionPlan.build(policy: azPol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".azure/msal_token_cache.json", data: msalJSON)]))!
            expect(azPlan.protocolKind == .oauth2Refresh, "22.4: MSAL cache must auto-select oauth2Refresh")
            let sanMSAL = try! JSONSerialization.jsonObject(with: azPlan.sanitizedPayload.files[0].data) as! [String: Any]
            let dummyRT = ((sanMSAL["RefreshToken"] as! [String: Any])["r1"] as! [String: Any])["secret"] as! String
            let dummyAT = ((sanMSAL["AccessToken"] as! [String: Any])["k1"] as! [String: Any])["secret"] as! String
            expect(dummyRT.hasPrefix("gvrt_") && dummyAT.contains(".gvjwt_") && !dummyAT.contains("REAL_SIG_PART"),
                   "22.4: sanitized MSAL cache must contain dummy RT and dummy JWT")
            let payloadSeg = dummyAT.split(separator: ".")[1]
            let padded = String(payloadSeg).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            let rem = padded.count % 4
            let claimsData = Data(base64Encoded: rem == 0 ? padded : padded + String(repeating: "=", count: 4 - rem))!
            let claims = try! JSONSerialization.jsonObject(with: claimsData) as! [String: Any]
            expect((claims["exp"] as? Int) == 1893456000 && (claims["tid"] as? String) == "tenant-1",
                   "22.4: dummy JWT must preserve exp and tid claims")
            let refreshReqRaw = Data("POST /tenant/oauth2/v2.0/token HTTP/1.1\r\nHost: login.microsoftonline.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n".utf8)
            let refreshBody = Data("grant_type=refresh_token&refresh_token=\(dummyRT)".utf8)
            let rwRef = azPlan.session.egressEngine.rewriteBufferedRequest(rawHeader: refreshReqRaw, body: refreshBody, expectedHost: "login.microsoftonline.com")!
            expect(String(decoding: rwRef.body, as: UTF8.self).contains(realRT), "22.4: refresh request must swap dummy RT -> real RT")
            let mockRespJSON = try! JSONSerialization.data(withJSONObject: ["access_token": rotatedAT, "refresh_token": rotatedRT, "expires_in": 3600])
            let mockRespHdr = Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(mockRespJSON.count)\r\n\r\n".utf8)
            let rwResp = azPlan.session.egressEngine.rewriteBufferedResponse(rawHeader: mockRespHdr, body: mockRespJSON, host: "login.microsoftonline.com", requestTarget: "/tenant/oauth2/v2.0/token")!
            let rwRespObj = try! JSONSerialization.jsonObject(with: rwResp.body) as! [String: Any]
            let newDummyAT = rwRespObj["access_token"] as! String
            expect(newDummyAT != rotatedAT && newDummyAT.contains(".gvjwt_"), "22.4: refresh response must mask rotated access_token")
            let apiReq = Data("GET /subscriptions HTTP/1.1\r\nHost: management.azure.com\r\nAuthorization: Bearer \(newDummyAT)\r\n\r\n".utf8)
            if case .forwardStreaming(let apiOut, _) = azPlan.session.egressEngine.handleRequest(rawHeader: apiReq, expectedHost: "management.azure.com") {
                expect(String(decoding: apiOut, as: UTF8.self).contains("Authorization: Bearer \(rotatedAT)"),
                       "22.4: API request must substitute new dummy JWT -> rotated real JWT")
            } else { fail("22.4: API request must forwardStreaming") }
            let rotatedSaved = azPlan.session.takeUpdatedRealPayloadIfRotated()!
            expect(String(decoding: rotatedSaved.files[0].data, as: UTF8.self).contains(rotatedRT),
                   "22.4: rotated refresh_token must be captured for re-sealing")
            azPlan.session.wipe()

            // 22.4b YAML OAuth2 Refresh (GitHub CLI `hosts.yml` direct keys + embedded JSON + form-urlencoded response)
            let ghPol = VLTPolicy(cli: "gh", executablePath: "/usr/bin/true", allowedHosts: ["api.github.com", "github.com"])
            // Static PAT without refresh_token MUST stay on headerSubstitution
            let staticGHYAML = Data("github.com:\n    user: octocat\n    oauth_token: ghp_STATIC_TOKEN_1234567890abcdef\n".utf8)
            let staticGHPlan = ProxyInjectionPlan.build(policy: ghPol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".config/gh/hosts.yml", data: staticGHYAML)]))!
            expect(staticGHPlan.protocolKind == .headerSubstitution, "22.4b: static gh PAT without refresh_token must stay headerSubstitution")
            staticGHPlan.session.wipe()

            // Direct YAML keys (`oauth_token` + `refresh_token`, duplicated under users & host)
            let realGHU = "ghu_INITIAL_ACCESS_1234567890abcdef"
            let realGHR = "ghr_INITIAL_REFRESH_1234567890abcdef"
            let rotGHU = "ghu_ROTATED_ACCESS_fedcba0987654321"
            let rotGHR = "ghr_ROTATED_REFRESH_fedcba0987654321"
            let expGHYAML = Data("""
            github.com:
                git_protocol: https
                users:
                    octocat:
                        oauth_token: \(realGHU)
                        oauth_token_expires_at: 2025-01-01T00:00:00Z
                        refresh_token: \(realGHR)
                        refresh_token_expires_at: 2025-06-01T00:00:00Z
                user: octocat
                oauth_token: \(realGHU)
                refresh_token: \(realGHR)
            """.utf8)
            let ghPlan = ProxyInjectionPlan.build(policy: ghPol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".config/gh/hosts.yml", data: expGHYAML)]))!
            expect(ghPlan.protocolKind == .oauth2Refresh, "22.4b: expiring gh hosts.yml must auto-select oauth2Refresh")
            let sanGHYAML = String(decoding: ghPlan.sanitizedPayload.files[0].data, as: UTF8.self)
            expect(!sanGHYAML.contains(realGHU) && !sanGHYAML.contains(realGHR), "22.4b: real gh tokens must not leak into sanitized hosts.yml")
            let ghLines = sanGHYAML.components(separatedBy: "\n")
            let dummyGHUs = ghLines.compactMap { l -> String? in
                let t = l.trimmingCharacters(in: .whitespaces)
                return t.hasPrefix("oauth_token: ") ? String(t.dropFirst("oauth_token: ".count)) : nil
            }
            let dummyGHRs = ghLines.compactMap { l -> String? in
                let t = l.trimmingCharacters(in: .whitespaces)
                return t.hasPrefix("refresh_token: ") ? String(t.dropFirst("refresh_token: ".count)) : nil
            }
            expect(dummyGHUs.count == 2 && dummyGHUs[0] == dummyGHUs[1] && dummyGHUs[0].hasPrefix("ghu_"),
                   "22.4b: duplicate oauth_token must share deduplicated ghu_ placeholder")
            expect(dummyGHRs.count == 2 && dummyGHRs[0] == dummyGHRs[1] && dummyGHRs[0].hasPrefix("ghr_"),
                   "22.4b: duplicate refresh_token must share deduplicated ghr_ placeholder")

            let ghRefHdr = Data("POST /login/oauth/access_token HTTP/1.1\r\nHost: github.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n".utf8)
            let ghRefBody = Data("client_id=Iv1.123&grant_type=refresh_token&refresh_token=\(dummyGHRs[0])".utf8)
            let ghRwReq = ghPlan.session.egressEngine.rewriteBufferedRequest(rawHeader: ghRefHdr, body: ghRefBody, expectedHost: "github.com")!
            expect(String(decoding: ghRwReq.body, as: UTF8.self).contains("refresh_token=\(realGHR)"),
                   "22.4b: POST /login/oauth/access_token must swap dummy ghr_ -> real ghr_")

            let ghFormResp = Data("access_token=\(rotGHU)&expires_in=28800&refresh_token=\(rotGHR)&refresh_token_expires_in=15897600&scope=&token_type=bearer".utf8)
            let ghFormHdr = Data("HTTP/1.1 200 OK\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: \(ghFormResp.count)\r\n\r\n".utf8)
            let ghRwResp = ghPlan.session.egressEngine.rewriteBufferedResponse(rawHeader: ghFormHdr, body: ghFormResp, host: "github.com", requestTarget: "/login/oauth/access_token")!
            let ghRwFormStr = String(decoding: ghRwResp.body, as: UTF8.self)
            expect(!ghRwFormStr.contains(rotGHU) && !ghRwFormStr.contains(rotGHR) && ghRwFormStr.contains("access_token=ghu_") && ghRwFormStr.contains("refresh_token=ghr_"),
                   "22.4b: form-urlencoded refresh response must mask rotated ghu_/ghr_ with prefix-preserving placeholders")
            let ghRotatedPayload = ghPlan.session.takeUpdatedRealPayloadIfRotated()!
            let ghRotatedStr = String(decoding: ghRotatedPayload.files[0].data, as: UTF8.self)
            expect(ghRotatedStr.contains(rotGHU) && ghRotatedStr.contains(rotGHR) && !ghRotatedStr.contains(realGHU) && !ghRotatedStr.contains(realGHR) && !ghRotatedStr.contains("2025-01-01T00:00:00Z"),
                   "22.4b: rotated gh payload must update both oauth_token, refresh_token, and expires_at")
            ghPlan.session.wipe()

            // Embedded JSON `refreshable_oauth_token` inside YAML
            let embYAML = Data("github.com:\n    users:\n        octocat:\n            refreshable_oauth_token: '{\"token\":\"\(realGHU)\",\"expires_at\":\"2025-01-01T00:00:00Z\",\"refresh_token\":\"\(realGHR)\"}'\n".utf8)
            let embPlan = ProxyInjectionPlan.build(policy: ghPol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".config/gh/hosts.yml", data: embYAML)]))!
            expect(embPlan.protocolKind == .oauth2Refresh, "22.4b: embedded JSON refreshable_oauth_token in YAML must auto-select oauth2Refresh")
            let sanEmb = String(decoding: embPlan.sanitizedPayload.files[0].data, as: UTF8.self)
            expect(!sanEmb.contains(realGHU) && !sanEmb.contains(realGHR) && sanEmb.contains("\"refresh_token\":\"ghr_") && sanEmb.contains("\"token\":\"ghu_"),
                   "22.4b: embedded JSON in YAML must preserve JSON structure with ghu_/ghr_ placeholders")
            embPlan.session.wipe()

            // 22.5 Upstream mTLS Engine — real offline TLS 1.3 mutual-TLS server requiring client cert
            let (clientKeyPEM, clientCertPEM) = try! EphemeralMITMCertAuthority.makeDummyClientKeyAndCertPEM()
            let kubeYAML = Data("apiVersion: v1\nusers:\n- name: admin\n  user:\n    client-certificate-data: \(clientCertPEM.base64EncodedString())\n    client-key-data: \(clientKeyPEM.base64EncodedString())\n".utf8)
            let kubePol = VLTPolicy(cli: "kubectl", executablePath: "/usr/bin/true", allowedHosts: ["k8s.example.com"])
            let kubePlan = ProxyInjectionPlan.build(policy: kubePol, payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".kube/config", data: kubeYAML)]))!
            expect(kubePlan.protocolKind == .upstreamMTLS && kubePlan.session.upstreamClientIdentity != nil
                   && !String(decoding: kubePlan.sanitizedPayload.files[0].data, as: UTF8.self).contains(clientKeyPEM.base64EncodedString()),
                   "22.5: kubeconfig must auto-select upstreamMTLS with in-memory SecIdentity and replace real key with throwaway cert")

            let mtlsCA = try! EphemeralMITMCertAuthority(commonName: "Mock mTLS Server CA")
            let mtlsLeaf = try! mtlsCA.leafIdentity(for: "k8s.example.com")
            let mtlsOpts = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(mtlsOpts.securityProtocolOptions, sec_identity_create(mtlsLeaf)!)
            sec_protocol_options_add_tls_application_protocol(mtlsOpts.securityProtocolOptions, "http/1.1")
            sec_protocol_options_set_peer_authentication_required(mtlsOpts.securityProtocolOptions, true)
            let mtlsVerifiedClient = OSAllocatedUnfairLock(initialState: false)
            sec_protocol_options_set_verify_block(mtlsOpts.securityProtocolOptions, { _, trust, complete in
                let st = sec_trust_copy_ref(trust).takeRetainedValue()
                let count = SecTrustGetCertificateCount(st)
                mtlsVerifiedClient.withLockUnchecked { $0 = (count > 0) }
                complete(count > 0)
            }, DispatchQueue.global(qos: .userInitiated))
            let mtlsParams = NWParameters(tls: mtlsOpts, tcp: NWProtocolTCP.Options())
            mtlsParams.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            let mtlsSrv = try! NWListener(using: mtlsParams)
            let mtlsReady = DispatchSemaphore(value: 0)
            mtlsSrv.stateUpdateHandler = { st in if case .ready = st { mtlsReady.signal() } }
            mtlsSrv.newConnectionHandler = { conn in
                conn.start(queue: DispatchQueue.global(qos: .userInitiated))
                conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                    guard data != nil else { conn.cancel(); return }
                    let body = "MTLS_OK"
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                    conn.send(content: Data(resp.utf8), completion: .contentProcessed { _ in conn.cancel() })
                }
            }
            mtlsSrv.start(queue: DispatchQueue.global(qos: .userInitiated))
            defer { mtlsSrv.cancel() }
            expect(mtlsReady.wait(timeout: .now() + .seconds(5)) == .success, "22.5: mock mTLS server failed to start")
            let mtlsGW = try! SNIDomainGatewaySession(
                vltFileName: "kube.vlt",
                allowedHosts: ["k8s.example.com"],
                isStillAuthorized: { true },
                onPolicyBlocked: { _ in },
                proxyInjector: kubePlan.session,
                customUpstreamTrustedCAForTesting: mtlsCA.caCertificate,
                customUpstreamHostPortOverrideForTesting: ("127.0.0.1", mtlsSrv.port!.rawValue)
            )
            defer { mtlsGW.stop() }
            let mtlsCAPEMPath = s22Dir + "/mtls-ca.pem"
            try! kubePlan.session.authority.caCertificatePEM.write(to: URL(fileURLWithPath: mtlsCAPEMPath))
            let mtlsCurl = runShell("/usr/bin/curl", ["-sS", "--max-time", "10", "-x", "http://127.0.0.1:\(mtlsGW.proxyPort)", "--cacert", mtlsCAPEMPath, "https://k8s.example.com/api"])
            expect(mtlsCurl.code == 0 && String(decoding: mtlsCurl.out, as: UTF8.self) == "MTLS_OK" && mtlsVerifiedClient.withLockUnchecked { $0 },
                   "22.5: end-to-end mTLS failed (code=\(mtlsCurl.code), err=\(String(decoding: mtlsCurl.err, as: UTF8.self)))")
            kubePlan.session.wipe()

            // 22.6 Kernel `childPID` proxy socket ownership enforcement (fail-closed pre-spawn, decoy, self, descendant)
            let boundGW = try! SNIDomainGatewaySession(
                vltFileName: "bound.vlt",
                allowedHosts: ["api.github.com"],
                isStillAuthorized: { true },
                onPolicyBlocked: { _ in },
                requireChildPIDBinding: true
            )
            defer { boundGW.stop() }
            var bAddr = sockaddr_in()
            bAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            bAddr.sin_family = sa_family_t(AF_INET)
            bAddr.sin_port = boundGW.proxyPort.bigEndian
            bAddr.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
            // Pre-spawn fail-closed: before `setAllowedChildTreeRootPID` is called, ANY connection MUST be rejected with 403
            let preSpawnFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            let pConnRC = withUnsafePointer(to: &bAddr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(preSpawnFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            expect(pConnRC == 0, "22.6: pre-spawn loopback connect failed")
            _ = SocketIO.sendAll(fd: preSpawnFD, data: Data("CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n".utf8))
            var pBuf = [UInt8](repeating: 0, count: 256)
            let pLen = Darwin.read(preSpawnFD, &pBuf, pBuf.count)
            close(preSpawnFD)
            expect(pLen > 0 && String(decoding: pBuf[0..<pLen], as: UTF8.self).hasPrefix("HTTP/1.1 403"),
                   "22.6: pre-spawn connection before childPID binding MUST fail-closed with 403")
            let decoy = Process()
            decoy.executableURL = URL(fileURLWithPath: "/bin/sleep")
            decoy.arguments = ["5"]
            try! decoy.run()
            defer { decoy.terminate() }
            boundGW.setAllowedChildTreeRootPID(decoy.processIdentifier) // unrelated process -> our direct connection MUST be rejected!
            let outsiderFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            let bConnRC = withUnsafePointer(to: &bAddr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(outsiderFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            expect(bConnRC == 0, "22.6: loopback connect failed")
            _ = SocketIO.sendAll(fd: outsiderFD, data: Data("CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n".utf8))
            var rBuf = [UInt8](repeating: 0, count: 256)
            let rLen = Darwin.read(outsiderFD, &rBuf, rBuf.count)
            close(outsiderFD)
            expect(rLen > 0 && String(decoding: rBuf[0..<rLen], as: UTF8.self).hasPrefix("HTTP/1.1 403"),
                   "22.6: unauthorized same-UID process outside childPID tree MUST be rejected with 403")
            boundGW.setAllowedChildTreeRootPID(getpid())
            let selfOwnedFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            let sConnRC = withUnsafePointer(to: &bAddr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(selfOwnedFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            expect(sConnRC == 0, "22.6: self-owned loopback connect failed")
            _ = SocketIO.sendAll(fd: selfOwnedFD, data: Data("CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n".utf8))
            var sBuf = [UInt8](repeating: 0, count: 256)
            let sLen = Darwin.read(selfOwnedFD, &sBuf, sBuf.count)
            close(selfOwnedFD)
            expect(sLen > 0 && String(decoding: sBuf[0..<sLen], as: UTF8.self).hasPrefix("HTTP/1.1 200"),
                   "22.6: socket owned by childPID tree must pass server-side ownership check with 200")
            let pyChild = runShell("/usr/bin/python3", [
                "-c",
                "import socket; s=socket.create_connection(('127.0.0.1', \(boundGW.proxyPort)), 5); s.sendall(b'CONNECT api.github.com:443 HTTP/1.1\\r\\nHost: api.github.com:443\\r\\n\\r\\n'); print(s.recv(64).decode('latin1'), end='')"
            ])
            expect(pyChild.code == 0 && String(decoding: pyChild.out, as: UTF8.self).hasPrefix("HTTP/1.1 200"),
                   "22.6: descendant child process must pass proc_listchildpids ownership check with 200 (code=\(pyChild.code))")

            // 22.7 Plain temp dir (`preferRAMDisk: false`) + writable `approvedProjectCwd` with `.env`/`.git/hooks` denied
            let plainWS = try! EphemeralSandboxWorkspace(snapshot: nil, preferRAMDisk: false)
            defer { plainWS.secureWipeAndRemove() }
            expect(!plainWS.isBackedByRAMDisk, "22.7: protocol-matched CLI workspace must NOT require RAM disk")
            let realTmpPtr = realpath(s22Dir, nil)!
            let realS21 = String(cString: realTmpPtr)
            free(realTmpPtr)
            let projDir = realS21 + "/proj"
            try! FileManager.default.createDirectory(atPath: projDir + "/.git/hooks", withIntermediateDirectories: true)
            try! Data("SECRET=1".utf8).write(to: URL(fileURLWithPath: projDir + "/.env"))
            let writableProfile = SeatbeltSandboxProfile.generate(
                ephemeralHomeDir: plainWS.homeDir,
                ephemeralTmpDir: plainWS.tmpDir,
                resolvedExecutablePath: "/bin/sh",
                approvedProjectCwd: projDir,
                proxyPort: boundGW.proxyPort,
                allowProjectCwdWrite: true
            )
            let writeProj = runShell("/usr/bin/sandbox-exec", ["-p", writableProfile, "/bin/sh", "-c", "echo ok > '\(projDir)/out.txt'"])
            let readEnv = runShell("/usr/bin/sandbox-exec", ["-p", writableProfile, "/bin/sh", "-c", "cat '\(projDir)/.env'"])
            let writeHook = runShell("/usr/bin/sandbox-exec", ["-p", writableProfile, "/bin/sh", "-c", "echo bad > '\(projDir)/.git/hooks/pre-commit'"])
            expect(writeProj.code == 0 && readEnv.code != 0 && writeHook.code != 0,
                   "22.7: lightweight Seatbelt fence must allow project write while denying .env and .git/hooks")

            // 22.8 `detectedProxyProtocol` persistence round-trip & preview-page presentation states
            let s22IDPath = s22Dir + "/s22-identity.txt"
            let s22SealPath = s22Dir + "/s22-seal.json"
            let s22Recip = try! VLTIdentityData.ensureHardwarePQIdentity(at: s22IDPath, protection: .unlockedDevice)
            let s22AWSPol = VLTPolicy(
                cli: "aws",
                executablePath: "/usr/bin/true",
                allowedHosts: ["*.amazonaws.com"],
                credentialKind: .envOverride,
                protection: .unlockedDevice,
                detectedProxyProtocol: .awsSigV4
            )
            let s22Payload = try! VLTSnapshotPayload(envVars: [
                VLTSnapshotEnvVar(name: "AWS_ACCESS_KEY_ID", value: "AKIAIOSFODNN7EXAMPLE"),
                VLTSnapshotEnvVar(name: "AWS_SECRET_ACCESS_KEY", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
            ]).encodeCanonical()
            let s22VLTBytes = try! VLTContainerEngine.encrypt(
                plaintext: s22Payload,
                recipientString: s22Recip,
                policy: .nativeGVLTv2,
                vltPolicy: s22AWSPol,
                sealKeyPath: s22SealPath,
                sealProtectionOverride: .unlockedDevice
            )
            let s22VLTPath = s22Dir + "/aws-detected.vlt"
            try! FileSecurity.atomicWritePrivateFile(s22VLTBytes, to: s22VLTPath, mode: 0o600, dirMode: 0o700)
            let s22Summary = VLTContainerEngine.inspectFile(at: s22VLTPath, sealKeyPath: s22SealPath)!
            expect(s22Summary.vltPolicy?.detectedProxyProtocol == .awsSigV4,
                   "22.8: detectedProxyProtocol must round-trip through .vlt header")
            let awsPres = s22Summary.vltPolicy!.proxyEnginePresentation
            expect(awsPres.title == "AWS SigV4 重签 · 自动识别" && awsPres.headerBadge == "AWS SigV4 重签" && awsPres.isZeroPlaintext && !awsPres.isPendingDetection,
                   "22.8: auto-detected AWS presentation mismatch: \(awsPres)")

            let disabledPres = s22AWSPol.withProxyInjectionMode(.disabled).proxyEnginePresentation
            expect(disabledPres.title == "已关闭 · 按需内存盘兜底" && disabledPres.headerBadge == nil && !disabledPres.isZeroPlaintext && !disabledPres.isPendingDetection,
                   "22.8: disabled presentation mismatch")

            let manualPres = s22AWSPol.withProxyProtocolHint(.aliyunSignature).proxyEnginePresentation
            expect(manualPres.title == "阿里云签名重签 · 手动指定" && manualPres.headerBadge == "阿里云签名重签" && manualPres.isZeroPlaintext && !manualPres.isPendingDetection,
                   "22.8: manual override presentation mismatch")

            let fallbackPres = s22AWSPol.withDetectedProxyProtocol(.disabled).proxyEnginePresentation
            expect(fallbackPres.title == "未命中代理协议 · 按需内存盘兜底" && fallbackPres.headerBadge == nil && !fallbackPres.isZeroPlaintext && !fallbackPres.isPendingDetection,
                   "22.8: auto-detected RAM disk fallback presentation mismatch")

            let pendingPres = s22AWSPol.withDetectedProxyProtocol(nil).proxyEnginePresentation
            expect(pendingPres.title == "待首次解锁识别 · 自动匹配" && pendingPres.headerBadge == nil && !pendingPres.isZeroPlaintext && pendingPres.isPendingDetection,
                   "22.8: pending legacy presentation mismatch")

            // 22.9 Inner ciphertext authoritative `proxyPolicy` + fail-closed anti-downgrade + outer mirror cross-check
            let s22RawAWS = VLTSnapshotPayload(envVars: [
                VLTSnapshotEnvVar(name: "AWS_ACCESS_KEY_ID", value: "AKIAIOSFODNN7EXAMPLE"),
                VLTSnapshotEnvVar(name: "AWS_SECRET_ACCESS_KEY", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
            ])
            let s22AutoBase = VLTPolicy(cli: "aws", executablePath: "/usr/bin/true", allowedHosts: ["*.amazonaws.com"], credentialKind: .envOverride, protection: .unlockedDevice)
            let s22Stamped = try! ProxyCredentialExtractor.stampAuthoritativePolicy(policy: s22AutoBase, payload: s22RawAWS)
            expect(s22Stamped.payload.proxyPolicy == VLTAuthoritativeProxyPolicy(protocolKind: .awsSigV4, requireProxyInjection: true, isExplicitOverride: false)
                   && s22Stamped.policy.detectedProxyProtocol == .awsSigV4,
                   "22.9a: stampAuthoritativePolicy must lock inner AWS SigV4 authority and outer mirror")
            if case let .proxyInjected(plan) = ProxyInjectionPlan.resolve(policy: s22Stamped.policy, payload: s22Stamped.payload) {
                expect(plan.protocolKind == .awsSigV4, "22.9a: resolved plan must be awsSigV4")
                plan.session.wipe()
            } else {
                fail("22.9a: stamped AWS policy must resolve to .proxyInjected")
            }

            // 22.9b Cross-check rejections (outer disabled / hint mismatch / detected mirror mismatch)
            let outerDisabledCheck = ProxyInjectionPlan.resolve(policy: s22Stamped.policy.withProxyInjectionMode(.disabled), payload: s22Stamped.payload)
            let outerHintMismatch = ProxyInjectionPlan.resolve(policy: s22Stamped.policy.withProxyProtocolHint(.headerSubstitution), payload: s22Stamped.payload)
            let outerMirrorMismatch = ProxyInjectionPlan.resolve(policy: s22Stamped.policy.withDetectedProxyProtocol(.headerSubstitution), payload: s22Stamped.payload)
            var rejectedCount = 0
            for res in [outerDisabledCheck, outerHintMismatch, outerMirrorMismatch] {
                if case .rejected = res { rejectedCount += 1 }
            }
            expect(rejectedCount == 3, "22.9b: all 3 outer-vs-inner mismatches MUST fail-closed with .rejected (got \(rejectedCount))")

            // 22.9c Payload drift fail-closed (inner requires AWS SigV4, payload only has FOO=bar -> MUST reject, NEVER fallback to RAM disk)
            var driftedPayload = VLTSnapshotPayload(envVars: [VLTSnapshotEnvVar(name: "FOO", value: "bar")])
            driftedPayload.proxyPolicy = VLTAuthoritativeProxyPolicy(protocolKind: .awsSigV4, requireProxyInjection: true, isExplicitOverride: false)
            if case .rejected = ProxyInjectionPlan.resolve(policy: s22Stamped.policy, payload: driftedPayload) {
                // ok
            } else {
                fail("22.9c: payload drift under inner requireProxyInjection MUST fail-closed with .rejected")
            }

            // 22.9d Explicit RAM disk fallback & reverse mismatch
            let plainBarPayload = VLTSnapshotPayload(envVars: [VLTSnapshotEnvVar(name: "FOO", value: "bar")])
            let disabledStamped = try! ProxyCredentialExtractor.stampAuthoritativePolicy(
                policy: s22AutoBase.withProxyInjectionMode(.disabled),
                payload: plainBarPayload
            )
            expect(disabledStamped.payload.proxyPolicy == VLTAuthoritativeProxyPolicy(protocolKind: .disabled, requireProxyInjection: false, isExplicitOverride: true),
                   "22.9d: explicit disabled must stamp inner disabled authority")
            if case .explicitRAMDiskFallback = ProxyInjectionPlan.resolve(policy: disabledStamped.policy, payload: disabledStamped.payload) {
                // ok
            } else {
                fail("22.9d: matching disabled authority must resolve to .explicitRAMDiskFallback")
            }
            let reverseMismatch = ProxyInjectionPlan.resolve(
                policy: disabledStamped.policy.withProxyInjectionMode(.auto).withProxyProtocolHint(nil).withDetectedProxyProtocol(.awsSigV4),
                payload: disabledStamped.payload
            )
            if case .rejected = reverseMismatch {
                // ok
            } else {
                fail("22.9d: outer claiming proxy while inner requires disabled MUST fail-closed with .rejected")
            }

            // 22.9e Manual override mismatch at seal time throws
            var overrideThrew = false
            do {
                _ = try ProxyCredentialExtractor.stampAuthoritativePolicy(
                    policy: s22AutoBase.withProxyProtocolHint(.awsSigV4),
                    payload: plainBarPayload
                )
            } catch {
                overrideThrew = true
            }
            expect(overrideThrew, "22.9e: manual override that cannot match payload MUST throw at seal time")

            // 22.10 Live CLI compatibility regressions (`gh` 2.108 refreshable_oauth_token YAML + Python VERIFY_X509_STRICT SKI/AKI)
            // 22.10a `gh` hosts.yml metadata guard
            let ghHostsYAML = Data("""
                github.com:
                    users:
                        demo:
                            refreshable_oauth_token:
                                access_token: ghu_REAL_ACCESS_TOKEN_1122334455
                                expires_at: 2027-06-22T09:00:00Z
                                refresh_token: ghr_REAL_REFRESH_TOKEN_6677889900
                                refresh_token_expires_at: 2027-06-22T09:00:00Z
                    refresh_log_path: /tmp/gh-refresh.log
                    git_protocol: https
                    user: demo
                """.utf8)
            let ghPol22 = VLTPolicy(cli: "gh", executablePath: "/usr/bin/true", allowedHosts: ["api.github.com", "github.com"])
            let ghPlan22 = ProxyInjectionPlan.build(
                policy: ghPol22,
                payload: VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".config/gh/hosts.yml", data: ghHostsYAML)])
            )!
            let ghSanStr = String(decoding: ghPlan22.sanitizedPayload.files[0].data, as: UTF8.self)
            expect(ghPlan22.protocolKind == .oauth2Refresh
                   && !ghSanStr.contains("ghu_REAL_ACCESS_TOKEN_1122334455")
                   && !ghSanStr.contains("ghr_REAL_REFRESH_TOKEN_6677889900")
                   && ghSanStr.contains("expires_at: 2027-06-22T09:00:00Z")
                   && ghSanStr.contains("refresh_token_expires_at: 2027-06-22T09:00:00Z")
                   && ghSanStr.contains("refresh_log_path: /tmp/gh-refresh.log"),
                   "22.10a: gh refreshable_oauth_token YAML must auto-select oauth2Refresh and replace tokens while preserving timestamps and paths")
            ghPlan22.session.wipe()

            // 22.10b EphemeralMITMCertAuthority SKI/AKI/KeyUsage passes Python OpenSSL 3.x VERIFY_X509_STRICT
            let strictCA = try! EphemeralMITMCertAuthority(commonName: "Strict Test CA")
            let strictLeaf = try! strictCA.leafIdentity(for: "strict.example.com")
            let strictOpts = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(strictOpts.securityProtocolOptions, sec_identity_create(strictLeaf)!)
            let strictParams = NWParameters(tls: strictOpts, tcp: NWProtocolTCP.Options())
            strictParams.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            let strictSrv = try! NWListener(using: strictParams)
            let strictReady = DispatchSemaphore(value: 0)
            strictSrv.stateUpdateHandler = { st in if case .ready = st { strictReady.signal() } }
            strictSrv.newConnectionHandler = { conn in
                conn.start(queue: DispatchQueue.global(qos: .userInitiated))
                conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, _ in
                    guard data != nil else { conn.cancel(); return }
                    let body = "STRICT_OK"
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                    conn.send(content: Data(resp.utf8), completion: .contentProcessed { _ in conn.cancel() })
                }
            }
            strictSrv.start(queue: DispatchQueue.global(qos: .userInitiated))
            defer { strictSrv.cancel() }
            expect(strictReady.wait(timeout: .now() + .seconds(5)) == .success, "22.10b: strict mock TLS server failed to start")
            let strictCAPath = s22Dir + "/strict-ca.pem"
            try! strictCA.caCertificatePEM.write(to: URL(fileURLWithPath: strictCAPath))
            let pyStrict = runShell("/usr/bin/python3", [
                "-c",
                "import ssl, socket; ctx=ssl.create_default_context(cafile='\(strictCAPath)'); ctx.verify_flags |= getattr(ssl, 'VERIFY_X509_STRICT', 0); s=socket.create_connection(('127.0.0.1', \(strictSrv.port!.rawValue)), 5); ss=ctx.wrap_socket(s, server_hostname='strict.example.com'); ss.sendall(b'GET / HTTP/1.1\\r\\nHost: strict.example.com\\r\\nConnection: close\\r\\n\\r\\n'); print(ss.recv(512).decode('latin1'), end='')"
            ])
            expect(pyStrict.code == 0 && String(decoding: pyStrict.out, as: UTF8.self).contains("STRICT_OK"),
                   "22.10b: ephemeral CA/leaf must pass OpenSSL VERIFY_X509_STRICT (code=\(pyStrict.code), err=\(String(decoding: pyStrict.err, as: UTF8.self)))")
        }

        // Section 23: Hardware-Confirmed Batch CLI Executable Rebind (`glassvault rebind` / GUI)
        do {
            let s23Dir = VaultPaths.dataDir + "/gv-s23-\(UUID().uuidString.prefix(6))"
            let s23Secrets = s23Dir + "/secrets"
            let s23Run = s23Dir + "/run"
            let s23Bin = s23Dir + "/bin"
            try! FileSecurity.ensurePrivateDirectory(s23Secrets, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(s23Run, mode: 0o700)
            try! FileSecurity.ensurePrivateDirectory(s23Bin, mode: 0o700)
            defer { try? FileManager.default.removeItem(atPath: s23Dir) }

            let s23SealPath = s23Dir + "/se-seal-key.json"
            _ = try! GVLTSealEngine.ensureSealKey(for: .unlockedDevice, baseSealKeyPath: s23SealPath)
            let s23IdPath = s23Dir + "/vlt-id.txt"
            let s23Recipient = try! VLTIdentityData.ensureHardwarePQIdentity(at: s23IdPath, protection: .unlockedDevice)

            let scriptA = s23Dir + "/mockcli-a"
            let scriptB = s23Dir + "/mockcli-b"
            let missingScript = s23Dir + "/mockcli-missing"
            try! Data("#!/bin/sh\necho a-v1\n".utf8).write(to: URL(fileURLWithPath: scriptA))
            try! Data("#!/bin/sh\necho b-v1\n".utf8).write(to: URL(fileURLWithPath: scriptB))
            try! Data("#!/bin/sh\necho m-v1\n".utf8).write(to: URL(fileURLWithPath: missingScript))
            chmod(scriptA, 0o700)
            chmod(scriptB, 0o700)
            chmod(missingScript, 0o700)

            let polA0 = VLTPolicy(cli: "mockcli-a", executablePath: scriptA, allowedHosts: ["api.example.com"], credentialKind: .envOverride, protection: .unlockedDevice)
            let snapA0 = try! polA0.validateExecutableSnapshotOnDisk(enforceBoundIdentity: false)
            let polA = polA0.withExecutableIdentity(snapA0.identity)

            let polB0 = VLTPolicy(cli: "mockcli-b", executablePath: scriptB, allowedHosts: ["api.example.com"], credentialKind: .envOverride, protection: .unlockedDevice)
            let snapB0 = try! polB0.validateExecutableSnapshotOnDisk(enforceBoundIdentity: false)
            let polB = polB0.withExecutableIdentity(snapB0.identity)

            let polMissing0 = VLTPolicy(cli: "mockcli-m", executablePath: missingScript, allowedHosts: ["api.example.com"], credentialKind: .envOverride, protection: .unlockedDevice)
            let snapM0 = try! polMissing0.validateExecutableSnapshotOnDisk(enforceBoundIdentity: false)
            let polM = polMissing0.withExecutableIdentity(snapM0.identity)

            // 23.1 `inspectExecutableDrift` states + shared cache
            var driftCache: [String: Result<VerifiedExecutableSnapshot, Error>] = [:]
            expect(polA.inspectExecutableDrift(cache: &driftCache) == .matched, "23.1: unmodified script must report .matched")
            if case .invalidExecutable = polA0.inspectExecutableDrift(cache: &driftCache) {
                // ok (reused cached snapshot; missing executableIdentity is rejected)
            } else {
                fail("23.1: unbound policy must report .invalidExecutable")
            }
            expect(driftCache.count == 1, "23.1: shared driftCache must deduplicate lookups by executablePath")

            // Tamper scriptA, scriptB; delete missingScript
            try! Data("#!/bin/sh\necho a-v2\n".utf8).write(to: URL(fileURLWithPath: scriptA))
            try! Data("#!/bin/sh\necho b-v2\n".utf8).write(to: URL(fileURLWithPath: scriptB))
            chmod(scriptA, 0o700)
            chmod(scriptB, 0o700)
            try! FileManager.default.removeItem(atPath: missingScript)
            driftCache.removeAll()
            if case .changed = polA.inspectExecutableDrift(cache: &driftCache) {
                // ok
            } else {
                fail("23.1: modified scriptA must report .changed")
            }
            if case .invalidExecutable = polM.inspectExecutableDrift(cache: &driftCache) {
                // ok
            } else {
                fail("23.1: deleted executable must report .invalidExecutable")
            }

            // Build sealed `.vlt` files with ACL + inner authoritative `proxyPolicy`
            let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
            let testACL: [HarnessAccessEntry] = [
                HarnessAccessEntry(
                    canonicalID: "apple:com.apple.Terminal",
                    displayName: "Terminal",
                    trustTier: .applePlatform,
                    identifier: "com.apple.Terminal",
                    teamID: nil,
                    cdhashPrefix: nil,
                    rule: .allowAfterUnlock,
                    firstSeenEpochMs: nowMs,
                    lastSeenEpochMs: nowMs
                ),
                HarnessAccessEntry(
                    canonicalID: "team:BADTEAM:com.evil.tool",
                    displayName: "EvilTool",
                    trustTier: .developerTeam,
                    identifier: "com.evil.tool",
                    teamID: "BADTEAM",
                    cdhashPrefix: nil,
                    rule: .deny,
                    firstSeenEpochMs: nowMs,
                    lastSeenEpochMs: nowMs
                )
            ]
            let encodedACLJSON = String(decoding: try! JSONEncoder().encode(testACL), as: UTF8.self)
            expect(!encodedACLJSON.contains("callCount"), "23.1: HarnessAccessEntry must no longer encode callCount")
            let legacyACLJSON = Data("[{\"canonicalID\":\"apple:com.apple.Terminal\",\"displayName\":\"Terminal\",\"trustTier\":\"\(HarnessTrustTier.applePlatform.rawValue)\",\"rule\":\"allowAfterUnlock\",\"firstSeenEpochMs\":1,\"lastSeenEpochMs\":1,\"callCount\":1}]".utf8)
            let decodedLegacyACL = try! JSONDecoder().decode([HarnessAccessEntry].self, from: legacyACLJSON)
            expect(decodedLegacyACL.count == 1 && decodedLegacyACL[0].canonicalID == "apple:com.apple.Terminal",
                   "23.1: legacy HarnessAccessEntry JSON containing callCount must still decode cleanly")
            let makeSealedVLT: (VLTPolicy, String, String) -> (Data, VLTPolicy, VLTAuthoritativeProxyPolicy) = { basePol, envName, envVal in
                let rawPayload = VLTSnapshotPayload(envVars: [VLTSnapshotEnvVar(name: envName, value: envVal)])
                let stamped = try! ProxyCredentialExtractor.stampAuthoritativePolicy(policy: basePol, payload: rawPayload)
                let canon = try! stamped.payload.encodeCanonical()
                let ct = try! VLTContainerEngine.encrypt(
                    plaintext: canon,
                    recipientString: s23Recipient,
                    policy: .nativeGVLTv2,
                    vltPolicy: stamped.policy,
                    sealKeyPath: s23SealPath,
                    laContext: nil,
                    sealProtectionOverride: .unlockedDevice,
                    harnessACL: testACL
                )
                return (ct, stamped.policy, stamped.payload.proxyPolicy!)
            }

            let (ctA, _, authPolA) = makeSealedVLT(polA, "API_TOKEN", "s23_tok_aaaaaaaaaaaaaaaaaaaaaa")
            let (ctB, _, authPolB) = makeSealedVLT(polB, "API_TOKEN", "s23_tok_bbbbbbbbbbbbbbbbbbbbbb")
            let (ctM, _, _) = makeSealedVLT(polM, "API_TOKEN", "s23_tok_mmmmmmmmmmmmmmmmmmmmmm")
            var tamperedBytes = ctA
            tamperedBytes[tamperedBytes.count / 2] ^= 0x55

            let pathA = s23Secrets + "/rebind-a.vlt"
            let pathB = s23Secrets + "/rebind-b.vlt"
            let pathM = s23Secrets + "/rebind-m.vlt"
            let pathT = s23Secrets + "/rebind-t.vlt"
            try! FileSecurity.atomicWritePrivateFile(ctA, to: pathA, mode: 0o600, dirMode: 0o700)
            try! FileSecurity.atomicWritePrivateFile(ctB, to: pathB, mode: 0o600, dirMode: 0o700)
            try! FileSecurity.atomicWritePrivateFile(ctM, to: pathM, mode: 0o600, dirMode: 0o700)
            try! FileSecurity.atomicWritePrivateFile(tamperedBytes, to: pathT, mode: 0o600, dirMode: 0o700)

            // 23.2 External XPC `REBIND_CHANGED` MUST be completely removed (returns unknown command)
            let termLease = AuthLeaseManager(installSystemObservers: false)
            let termAudit = AuditLogStore(logPath: s23Dir + "/audit-term.jsonl", retentionDays: 30)
            let termWarm = WarmCLISandboxManager()
            let termSock = s23Run + "/term.sock"
            let termServer = CLIVaultServer(
                socketPath: termSock,
                secretsDir: s23Secrets,
                identityPath: s23IdPath,
                sealKeyPath: s23SealPath,
                runtimeDir: s23Run,
                shimBinDir: s23Bin,
                leaseManager: termLease,
                warmSandboxManager: termWarm,
                auditLog: termAudit,
                identityRequiresAuth: false,
                sealRequiresAuth: false,
                callerTrustResolver: { _ in .terminal },
                harnessResolver: { _ in
                    VerifiedHarnessIdentity(
                        canonicalID: "apple:com.apple.Terminal",
                        displayName: "Terminal",
                        trustTier: .applePlatform,
                        identifier: "com.apple.Terminal",
                        teamID: nil,
                        cdhashPrefix: nil,
                        trustPosture: .terminal
                    )
                }
            )
            try! termServer.start()
            defer { termServer.stop() }

            let removedRes = CLIVaultClient.send("REBIND_CHANGED e30=", socketPath: termSock)
            if case .failure(.protocolError(let msg)) = removedRes {
                expect(msg == "unknown command", "23.2: REBIND_CHANGED must be removed (got \(msg))")
            } else {
                fail("23.2: REBIND_CHANGED XPC endpoint MUST fail with unknown command")
            }
            expect((try! Data(contentsOf: URL(fileURLWithPath: pathA))) == ctA, "23.2: rejected REBIND_CHANGED must not mutate rebind-a.vlt")

            // Runtime execution of a mismatched executable MUST fail closed even for a verified `.terminal` caller
            let mismatchExecRes = CLIVaultClient.executeInSandbox(
                cliName: "mockcli-a",
                profileHint: nil,
                explicitVLT: "rebind-a.vlt",
                args: [],
                interceptSignals: false,
                socketPath: termSock,
                executionTimeoutSec: 10
            )
            if case .failure(.protocolError(let msg)) = mismatchExecRes {
                expect(msg.contains("签名或哈希已变更，已拒绝执行"), "23.2: unexpected mismatch error: \(msg)")
            } else {
                fail("23.2: runtime execution MUST fail closed on mismatched executable (got \(mismatchExecRes))")
            }
            expect(termAudit.snapshot().contains(where: { $0.outcome == .tamperedBlocked && $0.target.contains("绑定程序身份变更") }),
                   "23.2: runtime mismatch must record .tamperedBlocked audit event")

            // 23.3 ManagedBrewStore package token validation & privileged script invariants
            expect(ManagedBrewStore.isValidPackageToken("gh"), "23.3: gh valid")
            expect(ManagedBrewStore.isValidPackageToken("aliyun-cli"), "23.3: aliyun-cli valid")
            expect(ManagedBrewStore.isValidPackageToken("python@3.14"), "23.3: python@3.14 valid")
            expect(ManagedBrewStore.isValidPackageToken("stripe/stripe-cli/stripe"), "23.3: tap/repo/pkg valid")
            for badTok in ["", "-v", "--force", "gh;id", "gh $(id)", "a/../b", "a//b", "/opt/evil", "a/b/c/d"] {
                expect(!ManagedBrewStore.isValidPackageToken(badTok), "23.3: bad package token '\(badTok)' must be rejected")
            }
            let bootstrapScript = try! ManagedBrewStoreRunner.renderScript(for: .bootstrap)
            expect(bootstrapScript.hasPrefix("#!/bin/zsh -l\n"), "23.3: bootstrap script must use login zsh to load ~/.zprofile proxy vars")
            expect(bootstrapScript.contains("cd /tmp"), "23.3: bootstrap script must cd /tmp")
            expect(!bootstrapScript.contains("sudo brew"), "23.3: bootstrap script must NEVER run sudo brew")
            expect(bootstrapScript.contains("HOMEBREW_NO_SUDO=1") && bootstrapScript.contains("HOMEBREW_NO_ASK=1"),
                   "23.3: bootstrap script must place HOMEBREW_NO_SUDO=1 and HOMEBREW_NO_ASK=1 in owner env")
            expect(bootstrapScript.contains("IsHidden 1"), "23.3: bootstrap script must hide dedicated user")
            expect(bootstrapScript.contains("gv_detect_proxy") && bootstrapScript.contains("gv_sync_owner_brew_env"),
                   "23.3: bootstrap script must detect and sync proxy settings into owner brew.env")
            expect(bootstrapScript.contains("scutil --proxy"), "23.3: bootstrap script must fall back to macOS scutil --proxy")
            expect(bootstrapScript.contains("http_proxy=%s") && bootstrapScript.contains("https_proxy=%s")
                   && bootstrapScript.contains("all_proxy=%s") && bootstrapScript.contains("no_proxy=%s"),
                   "23.3: owner brew.env must write lowercase proxy keys accepted by Homebrew")
            expect(bootstrapScript.contains("/usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c"),
                   "23.3: bootstrap curl download must receive validated proxy environment")

            let installScript = try! ManagedBrewStoreRunner.renderScript(for: .install(package: "azure-cli", isCask: true))
            expect(installScript.contains("gv_detect_proxy")
                   && installScript.contains("/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c"),
                   "23.3: install script must detect proxy and execute inside a single sudo -H -u brewvault call")
            expect(!installScript.contains("sudo brew") && !installScript.contains("as-brew-user"),
                   "23.3: install script must NEVER run sudo brew or double-sudo as-brew-user")
            expect(installScript.contains("http_proxy=%s") && installScript.contains("https_proxy=%s")
                   && installScript.contains("all_proxy=%s") && installScript.contains("no_proxy=%s"),
                   "23.3: install script must write lowercase proxy keys into owner brew.env")

            let upgradeScript = try! ManagedBrewStoreRunner.renderScript(for: .upgrade(package: nil))
            expect(upgradeScript.contains("gv_detect_proxy")
                   && upgradeScript.contains("/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c")
                   && upgradeScript.contains("autoremove </dev/null")
                   && upgradeScript.contains("cleanup --prune=all -s </dev/null"),
                   "23.3: upgrade script must detect proxy, run in single sudo -H -u brewvault call, and auto-prune cache & orphans")
            expect(!upgradeScript.contains("sudo brew") && !upgradeScript.contains("as-brew-user"),
                   "23.3: upgrade script must NEVER run sudo brew or double-sudo as-brew-user")
            expect(installScript.contains("cleanup --prune=all -s </dev/null"),
                   "23.3: install script must auto-prune download cache")

            let uninstallScript = try! ManagedBrewStoreRunner.renderScript(for: .uninstall(package: "gh", isCask: false))
            expect(uninstallScript.contains("/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c")
                   && uninstallScript.contains("autoremove </dev/null")
                   && uninstallScript.contains("cleanup --prune=all -s </dev/null")
                   && !uninstallScript.contains("sudo brew"),
                   "23.3: uninstall script must run as dedicated owner without sudo brew and auto-prune orphans & cache")

            let cleanupScript = try! ManagedBrewStoreRunner.renderScript(for: .cleanupCache)
            expect(cleanupScript.contains("/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c")
                   && cleanupScript.contains("autoremove </dev/null")
                   && cleanupScript.contains("cleanup --prune=all -s </dev/null")
                   && !cleanupScript.contains("sudo brew"),
                   "23.3: cleanupCache script must prune orphans & caches as dedicated owner without sudo brew")

            let repairScript = try! ManagedBrewStoreRunner.renderScript(for: .repairPermissions)
            expect(repairScript.contains("chown -R") && repairScript.contains("chmod -R go-w") && repairScript.contains("chmod -RN"),
                   "23.3: repairPermissions script must restore owner, strip go-w, and clear ACLs")

            // Validate generated script syntax via `/bin/zsh -n` across all 6 operations
            for (label, script) in [
                ("bootstrap", bootstrapScript),
                ("install", installScript),
                ("upgrade", upgradeScript),
                ("uninstall", uninstallScript),
                ("cleanupCache", cleanupScript),
                ("repairPermissions", repairScript),
            ] {
                let tmpScript = s23Dir + "/syntax-\(label).zsh"
                try! Data(script.utf8).write(to: URL(fileURLWithPath: tmpScript))
                let z = Process()
                z.executableURL = URL(fileURLWithPath: "/bin/zsh")
                z.arguments = ["-n", tmpScript]
                try! z.run()
                z.waitUntilExit()
                expect(z.terminationStatus == 0, "23.3: generated \(label) script failed zsh -n syntax check")
            }
            expect((try? ManagedBrewStoreRunner.renderScript(for: .install(package: "bad;id", isCask: false))) == nil,
                   "23.3: invalid package token must throw before script generation")

            // Runtime zsh execution check for generated gv_valid_proxy_url / gv_valid_no_proxy / gv_detect_proxy
            if let cutRange = bootstrapScript.range(of: "\ngv_rc=0\n") {
                let helperPrefix = String(bootstrapScript[..<cutRange.lowerBound])
                let proxyProbeScript = helperPrefix + """
                \n
                gv_valid_proxy_url "http://127.0.0.1:8080" || exit 11
                gv_valid_proxy_url "https://proxy.example.com:8443/" || exit 12
                gv_valid_proxy_url "socks5h://[::1]:1080" || exit 13
                gv_valid_proxy_url "http://user:p+w@127.0.0.1:3128" || exit 14
                ! gv_valid_proxy_url "http://127.0.0.1:8080;id" || exit 15
                ! gv_valid_proxy_url "http://127.0.0.1:8080 bad" || exit 16
                gv_valid_no_proxy "localhost,127.0.0.1,.local,::1" || exit 17
                http_proxy="http://127.0.0.1:8080" https_proxy="http://127.0.0.1:8080" all_proxy="" no_proxy="localhost,127.0.0.1" gv_detect_proxy >/dev/null
                [[ "${GV_HTTP_PROXY}" == "http://127.0.0.1:8080" ]] || exit 18
                [[ "${GV_HTTPS_PROXY}" == "http://127.0.0.1:8080" ]] || exit 19
                [[ "${GV_NO_PROXY}" == "localhost,127.0.0.1" ]] || exit 20
                """
                let probePath = s23Dir + "/proxy-probe.zsh"
                try! Data(proxyProbeScript.utf8).write(to: URL(fileURLWithPath: probePath))
                let zp = Process()
                zp.executableURL = URL(fileURLWithPath: "/bin/zsh")
                zp.arguments = [probePath]
                try! zp.run()
                zp.waitUntilExit()
                expect(zp.terminationStatus == 0, "23.3: runtime zsh proxy validation probe failed (exit \(zp.terminationStatus))")
            } else {
                fail("23.3: bootstrapScript missing gv_rc=0 boundary")
            }

            // ANSI & carriage-return live log buffer formatting
            var logBuf = ManagedBrewLogBuffer()
            logBuf.appendChunk("\u{1B}[32mOK\u{1B}[0m\n10%\r50%\r100%\n")
            logBuf.flush()
            expect(logBuf.renderedText == "OK\n100%",
                   "23.3: ManagedBrewLogBuffer must strip ANSI and overwrite CR progress (got '\(logBuf.renderedText)')")

            // Embedded PTY controlling /dev/tty verification
            let ttyLog = OSAllocatedUnfairLock(initialState: "")
            let ttyRes = try! ManagedBrewStoreRunner.runEmbedded(
                scriptText: "#!/bin/zsh\necho tty-live-ok > /dev/tty\n",
                timeoutSeconds: 10,
                onLogUpdated: { text in ttyLog.withLock { $0 = text } },
                onPasswordPrompt: { _, reply in reply(nil) }
            )
            expect(ttyRes.exitCode == 0 && !ttyRes.timedOut && !ttyRes.cancelled,
                   "23.3: embedded PTY /dev/tty test failed (res=\(ttyRes))")
            expect(ttyLog.withLock { $0 }.contains("tty-live-ok"),
                   "23.3: embedded PTY must attach controlling /dev/tty (got '\(ttyLog.withLock { $0 })')")

            // Embedded PTY cancellation verification
            let cancelStart = clock_gettime_nsec_np(CLOCK_MONOTONIC)
            let cancelRes = try! ManagedBrewStoreRunner.runEmbedded(
                scriptText: "#!/bin/zsh\nsleep 30\n",
                timeoutSeconds: 15,
                onHandleReady: { h in
                    DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(150)) {
                        h.cancel()
                    }
                },
                onLogUpdated: { _ in },
                onPasswordPrompt: { _, reply in reply(nil) }
            )
            let cancelElapsedMs = (clock_gettime_nsec_np(CLOCK_MONOTONIC) &- cancelStart) / 1_000_000
            expect(cancelRes.cancelled && cancelElapsedMs < 5000,
                   "23.3: embedded PTY cancellation must terminate promptly (res=\(cancelRes), elapsed=\(cancelElapsedMs)ms)")

            // 23.4 Isolated read-only prefix & executable verification (using injectable currentUID & isWritable)
            expect(ManagedBrewStore.defaultPrefix == "/opt/vbrew" && ManagedBrewStore.defaultPrefix.utf8.count <= 13,
                   "23.4: defaultPrefix must stay <= 13 bytes for Homebrew Tier-1 bottle relocation")
            let fakeCurrentUID = uid_t(99999)
            if case .failure = ManagedBrewStore.verifyIsolatedReadOnlyPrefix(
                at: "/opt/vbrew",
                expectedParentRoot: "/opt",
                currentUID: 0,
                isWritable: { _ in false }
            ) {
                // ok: root owner rejected by prefix verification
            }
            if case .failure = ManagedBrewStore.verifyIsolatedReadOnlyPrefix(
                at: "/opt/sub/vbrew",
                expectedParentRoot: "/opt",
                currentUID: fakeCurrentUID,
                isWritable: { _ in false }
            ) {
                // ok: nested path rejected
            } else {
                fail("23.4: nested prefix under /opt must be rejected")
            }
            if case .failure = ManagedBrewStore.verifyIsolatedReadOnlyPrefix(
                at: "/opt/vbrew",
                expectedParentRoot: "/opt",
                currentUID: fakeCurrentUID,
                isWritable: { $0 == "/opt" }
            ) {
                // ok: writable parent rejected
            } else {
                fail("23.4: writable /opt must be rejected")
            }
            // Reject current-user writable external binary under requireManagedStore: true
            let extPol = VLTPolicy(cli: "mockcli-a", executablePath: scriptA, allowedHosts: ["api.example.com"])
            expect((try? extPol.validateExecutableSnapshotOnDisk(enforceBoundIdentity: false, requireManagedStore: true)) == nil,
                   "23.4: requireManagedStore MUST reject current-user writable external path")

            // 23.5 Seatbelt profile read-only prefix & PATH hardening
            let isoProfile = SeatbeltSandboxProfile.generate(
                realHomeDir: VaultPaths.homeDir,
                ephemeralHomeDir: s23Dir + "/home",
                ephemeralTmpDir: s23Dir + "/tmp",
                resolvedExecutablePath: "/opt/vbrew/Cellar/gh/2.0/bin/gh",
                approvedProjectCwd: nil,
                proxyPort: 54321,
                additionalReadOnlyPrefixes: ["/opt/vbrew"]
            )
            expect(isoProfile.contains("(subpath \"/opt/vbrew\")"), "23.5: Seatbelt profile must allow file-read-data on /opt/vbrew")
            let writeBlock = isoProfile.components(separatedBy: "(allow file-write*").last?.components(separatedBy: ")").first ?? ""
            expect(!writeBlock.contains("/opt/vbrew"), "23.5: Seatbelt profile must NOT allow file-write* on /opt/vbrew")
            let isoEnv = SeatbeltSandboxRunner.buildIsolatedEnvironment(
                baseEnv: [:],
                ephemeralHomeDir: s23Dir + "/home",
                ephemeralTmpDir: s23Dir + "/tmp",
                proxyPort: 54321,
                injectedVars: [],
                isolatedReadOnlyPrefix: "/opt/vbrew"
            )
            expect(isoEnv["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin:/opt/vbrew/bin:/usr/local/bin",
                   "23.5: isolated CLI PATH must put /opt/vbrew/bin and exclude /opt/homebrew/bin (got \(isoEnv["PATH"] ?? "nil"))")

            // 23.6 UI-only syncManagedBrewIdentitiesFromUI dry-run, live batch sync, managedPrefix filter, and skip/idempotence
            let prodFiltered = termServer.syncManagedBrewIdentitiesFromUI(
                fileNames: nil,
                dryRun: true,
                managedPrefix: ManagedBrewStore.defaultPrefix
            )
            expect(prodFiltered.changedCount == 0 && prodFiltered.skippedCount == 4,
                   "23.6: managedPrefix filter must skip non-/opt/vbrew credentials (got \(prodFiltered))")

            let dryResp = termServer.syncManagedBrewIdentitiesFromUI(fileNames: nil, dryRun: true, managedPrefix: nil)
            expect(dryResp.scannedCount == 4 && dryResp.changedCount == 2 && dryResp.reboundCount == 0 && dryResp.skippedCount == 2 && dryResp.failedCount == 0,
                   "23.6: unexpected dry-run counts: \(dryResp)")
            expect((try! Data(contentsOf: URL(fileURLWithPath: pathA))) == ctA
                   && (try! Data(contentsOf: URL(fileURLWithPath: pathB))) == ctB,
                   "23.6: dry-run must leave .vlt ciphertext byte-identical")

            let (s23IDs, s23IDSHA) = try! VLTIdentityData.parseFile(at: s23IdPath)
            let snapAFile = try! FileSecurity.loadVerifiedSecretSnapshot(rawPath: "rebind-a.vlt", under: s23Secrets)
            let baseKeyA = FileSecurity.canonicalSecretBaseKey(fileName: "rebind-a.vlt", under: s23Secrets)!
            let warmA = termWarm.registerSession(
                baseKey: baseKeyA,
                canonicalPath: snapAFile.canonicalPath,
                fileName: "rebind-a.vlt",
                displayName: "mockcli-a",
                credentialKind: .envOverride,
                allowedHostsDisplay: "api.example.com",
                ciphertextSHA256: snapAFile.ciphertextSHA256,
                identitySHA256: s23IDSHA,
                fileKey: Data(repeating: 0x11, count: 32),
                ttl: 600
            )!

            let liveResp = termServer.syncManagedBrewIdentitiesFromUI(fileNames: nil, dryRun: false, managedPrefix: nil)
            expect(liveResp.changedCount == 2 && liveResp.reboundCount == 2 && liveResp.skippedCount == 2 && liveResp.failedCount == 0,
                   "23.6: unexpected live sync counts: \(liveResp)")
            expect(!termWarm.isSessionActive(id: warmA.id), "23.6: live sync must evict warm sandbox for updated credential")

            for (fname, expectedAuthPol) in [("rebind-a.vlt", authPolA), ("rebind-b.vlt", authPolB)] {
                let freshSnap = try! FileSecurity.loadVerifiedSecretSnapshot(rawPath: fname, under: s23Secrets)
                let (sealed, status) = GVLTSealEngine.stripAndInspectSeal(freshSnap.ciphertext, sealKeyPath: s23SealPath)
                expect(status == .verified, "23.6: synced \(fname) must have verified hardware seal")
                let (core, acl) = try! GVLTACLEngine.stripAndParseTrailer(sealed)
                let hasWhitelist = acl.contains { $0.canonicalID == "apple:com.apple.Terminal" && $0.rule == .allowAfterUnlock }
                let hasBlacklist = acl.contains { $0.canonicalID == "team:BADTEAM:com.evil.tool" && $0.rule == .deny }
                expect(hasWhitelist && hasBlacklist, "23.6: synced \(fname) must preserve GVLTACL1 whitelist & blacklist")
                let (hdr, _) = try! VLTContainerEngine.parseHeader(from: core)
                _ = try! hdr.vltPolicy!.validateExecutableSnapshotOnDisk(enforceBoundIdentity: true)
                let plain = try! VLTContainerEngine.decrypt(ageData: freshSnap.ciphertext, identities: s23IDs, laContext: nil, sealKeyPath: s23SealPath)
                let decoded = try! VLTSnapshotPayload.decode(from: plain)
                expect(decoded.proxyPolicy == expectedAuthPol, "23.6: synced \(fname) must preserve inner authoritative proxyPolicy")
            }

            expect((try! Data(contentsOf: URL(fileURLWithPath: pathM))) == ctM, "23.6: missing-executable .vlt must stay untouched")
            expect((try! Data(contentsOf: URL(fileURLWithPath: pathT))) == tamperedBytes, "23.6: tampered .vlt must stay untouched")
            let againResp = termServer.syncManagedBrewIdentitiesFromUI(fileNames: nil, dryRun: false, managedPrefix: nil)
            expect(againResp.changedCount == 0 && againResp.reboundCount == 0 && againResp.skippedCount == 2 && againResp.failedCount == 0,
                   "23.6: follow-up sync must report 0 changes (got \(againResp))")

            // 23.7 Authenticated batch sync (identityRequiresAuth: true) must NOT self-invalidate after item 0
            try! Data("#!/bin/sh\necho a-v3\n".utf8).write(to: URL(fileURLWithPath: scriptA))
            try! Data("#!/bin/sh\necho b-v3\n".utf8).write(to: URL(fileURLWithPath: scriptB))
            chmod(scriptA, 0o700)
            chmod(scriptB, 0o700)
            let authBatchSecrets = s23Dir + "/auth-secrets"
            try! FileSecurity.ensurePrivateDirectory(authBatchSecrets, mode: 0o700)
            try! FileSecurity.atomicWritePrivateFile(
                try! Data(contentsOf: URL(fileURLWithPath: pathA)),
                to: authBatchSecrets + "/rebind-a.vlt",
                mode: 0o600,
                dirMode: 0o700
            )
            try! FileSecurity.atomicWritePrivateFile(
                try! Data(contentsOf: URL(fileURLWithPath: pathB)),
                to: authBatchSecrets + "/rebind-b.vlt",
                mode: 0o600,
                dirMode: 0o700
            )
            let s23AuthUnlockedIdPath = VaultPaths.vltIdentityPath(for: .unlockedDevice, baseUserPresencePath: s23IdPath)
            try! FileSecurity.atomicWritePrivateFile(
                try! Data(contentsOf: URL(fileURLWithPath: s23IdPath)),
                to: s23AuthUnlockedIdPath,
                mode: 0o600,
                dirMode: 0o700
            )
            let authBatchLease = AuthLeaseManager(installSystemObservers: false)
            nonisolated(unsafe) var authBatchPromptCount = 0
            authBatchLease.policyEvaluatorForTesting = { _, _, _, reply in
                authBatchPromptCount += 1
                reply(true, nil)
            }
            let authBatchAudit = AuditLogStore(logPath: s23Dir + "/audit-auth-batch.jsonl", retentionDays: 30)
            let authBatchSock = s23Run + "/auth-batch.sock"
            let authBatchServer = CLIVaultServer(
                socketPath: authBatchSock,
                secretsDir: authBatchSecrets,
                identityPath: s23IdPath,
                sealKeyPath: s23SealPath,
                runtimeDir: s23Run,
                shimBinDir: s23Bin,
                leaseManager: authBatchLease,
                auditLog: authBatchAudit,
                identityRequiresAuth: true,
                sealRequiresAuth: false,
                callerTrustResolver: { _ in .terminal },
                harnessResolver: { _ in
                    VerifiedHarnessIdentity(
                        canonicalID: "apple:com.apple.Terminal",
                        displayName: "Terminal",
                        trustTier: .applePlatform,
                        identifier: "com.apple.Terminal",
                        teamID: nil,
                        cdhashPrefix: nil,
                        trustPosture: .terminal
                    )
                }
            )
            try! authBatchServer.start()
            defer { authBatchServer.stop() }
            nonisolated(unsafe) let authBatchServerRef = authBatchServer
            nonisolated(unsafe) var authBatchRespOpt: VLTRebindResponse? = nil
            let authBatchSem = DispatchSemaphore(value: 0)
            DispatchQueue.global(qos: .userInitiated).async {
                authBatchRespOpt = authBatchServerRef.syncManagedBrewIdentitiesFromUI(fileNames: nil, dryRun: false, managedPrefix: nil)
                authBatchSem.signal()
            }
            expect(authBatchSem.wait(timeout: .now() + .seconds(15)) == .success, "23.7: authenticated batch sync timed out")
            guard let authBatchResp = authBatchRespOpt else {
                fail("23.7: authenticated batch sync returned nil")
            }
            expect(authBatchPromptCount == 1, "23.7: authenticated batch sync must prompt exactly ONCE (got \(authBatchPromptCount), resp=\(authBatchResp))")
            expect(authBatchResp.changedCount == 2 && authBatchResp.reboundCount == 2 && authBatchResp.failedCount == 0,
                   "23.7: authenticated batch sync must update ALL items without self-invalidation (got \(authBatchResp))")
            for fname in ["rebind-a.vlt", "rebind-b.vlt"] {
                let freshSnap = try! FileSecurity.loadVerifiedSecretSnapshot(rawPath: fname, under: authBatchSecrets)
                let (sealed, status) = GVLTSealEngine.stripAndInspectSeal(freshSnap.ciphertext, sealKeyPath: s23SealPath)
                expect(status == .verified, "23.7: synced \(fname) must have verified hardware seal")
                let (core, _) = try! GVLTACLEngine.stripAndParseTrailer(sealed)
                let (hdr, _) = try! VLTContainerEngine.parseHeader(from: core)
                _ = try! hdr.vltPolicy!.validateExecutableSnapshotOnDisk(enforceBoundIdentity: true)
            }
        }

        print("  OK: all Codex Round 2 regression checks + two-slot, one-time TTL, credential-kind, per-VLT protection, Apple Watch upgrade, tiered hardware seals, SecCode caller ACL, Phase 2 vault-ssh/warm-sandbox, AuthHelper IPC, 2026-12-22 Audit Remediation & Managed Brew Store passed")
    }

}
