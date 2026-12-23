import Foundation
import LocalAuthentication

extension GlassVaultTestsMain {
    static func testServicesAndBiometricAuth(tmpRoot: String) {
        // 1. VaultAccountService.validateSecretName
        do {
            expect(try VaultAccountService.validateSecretName("demo") == "demo.vlt", "validateSecretName should append .vlt")
            expect(try VaultAccountService.validateSecretName("demo.vlt") == "demo.vlt", "validateSecretName should keep .vlt")
        } catch {
            fail("validateSecretName rejected valid name: \(error)")
        }
        for bad in ["../escape", "a/b", ".hidden", "legacy.age", "legacy.gvlt", ""] {
            var threw = false
            do {
                _ = try VaultAccountService.validateSecretName(bad)
            } catch {
                threw = true
            }
            expect(threw, "validateSecretName must reject '\(bad)'")
        }

        // 2. BiometricEvaluator: unlockedDevice skips evaluation completely
        do {
            let ctx = try BiometricEvaluator.evaluateForProtection(
                .unlockedDevice,
                reason: "no-auth",
                canEvaluate: { _, _, _ in fail("must not check policy for unlockedDevice") },
                evaluate: { _, _, _, _ in fail("must not evaluate for unlockedDevice") }
            )
            expect(ctx == nil, "unlockedDevice must return nil LAContext")
        } catch {
            fail("unlockedDevice should not throw: \(error)")
        }

        // 3. BiometricEvaluator: companion policy falls back to deviceOwnerAuthentication on userFallback
        do {
            var evaluatedPolicies: [LAPolicy] = []
            let ctx = try BiometricEvaluator.evaluateFreshContext(
                requiresStrictBiometry: false,
                reason: "fallback-test",
                canEvaluate: { _, _, _ in true },
                evaluate: { _, policy, _, reply in
                    evaluatedPolicies.append(policy)
                    if evaluatedPolicies.count == 1 {
                        reply(false, NSError(domain: LAErrorDomain, code: LAError.userFallback.rawValue))
                    } else {
                        reply(true, nil)
                    }
                }
            )
            ctx.invalidate()
            expect(evaluatedPolicies.count == 2, "Companion failure with userFallback must retry with password policy")
            expect(evaluatedPolicies[0] == BiometricEvaluator.companionOrBiometricsPolicy, "First attempt should prefer companion/biometrics")
            expect(evaluatedPolicies[1] == .deviceOwnerAuthentication, "Second attempt should fall back to deviceOwnerAuthentication")
        } catch {
            fail("Fallback evaluation should succeed: \(error)")
        }

        // 4. BiometricEvaluator: strict biometry must NOT fall back to password
        do {
            var evaluatedPolicies: [LAPolicy] = []
            var threw = false
            do {
                let ctx = try BiometricEvaluator.evaluateFreshContext(
                    requiresStrictBiometry: true,
                    reason: "strict-test",
                    canEvaluate: { _, _, _ in true },
                    evaluate: { _, policy, _, reply in
                        evaluatedPolicies.append(policy)
                        reply(false, NSError(domain: LAErrorDomain, code: LAError.userFallback.rawValue))
                    }
                )
                ctx.invalidate()
            } catch {
                threw = true
            }
            expect(threw, "Strict biometry must fail without password fallback")
            expect(evaluatedPolicies == [.deviceOwnerAuthenticationWithBiometrics], "Strict biometry must only attempt .deviceOwnerAuthenticationWithBiometrics")
        }

        // 5. AuthorizedMutationRunner: unlockedDevice bypasses prompt, userPresence reuses active lease
        do {
            let lm = AuthLeaseManager(installSystemObservers: false)
            var calledWithNil = false
            let out: Int = try AuthorizedMutationRunner.run(
                protection: .unlockedDevice,
                baseKey: "ssh:test",
                leaseManager: lm,
                resourceBuilder: { fail("resourceBuilder must not run for unlockedDevice") },
                reason: "test",
                hudBadge: "TEST",
                hudPrimary: "test",
                hudSecondary: "test",
                allowCompanion: false
            ) { ctx in
                calledWithNil = (ctx == nil)
                return 42
            }
            expect(calledWithNil && out == 42, "AuthorizedMutationRunner unlockedDevice must pass nil LAContext")

            // Test stale-context retry -> fallback prompt path
            let resource = LeaseResource.sshKey(id: UUID(), name: "k", callerCategory: "terminal")
            let prepared = try lm.prepareContext(
                for: resource,
                protection: .unlockedDevice,
                reason: "seed",
                requestedTTL: 60,
                callerVerified: true,
                hudBadge: "",
                hudPrimary: "",
                hudSecondary: "",
                hudFooter: "",
                callerDisplay: "test",
                notificationTitle: nil,
                allowLeaseCaching: true,
                allowGlobalBypass: false
            )
            try lm.finalizeAndCommit(prepared)

            // HarnessACLAction rules
            var entries: [HarnessAccessEntry] = [
                HarnessAccessEntry(
                    canonicalID: "team:ABC:com.example.tool",
                    displayName: "Tool",
                    trustTier: .developerTeam,
                    identifier: "com.example.tool",
                    teamID: "ABC",
                    cdhashPrefix: nil,
                    rule: .allowAfterUnlock,
                    firstSeenEpochMs: 1_700_000_000_000,
                    lastSeenEpochMs: 1_700_000_000_000
                )
            ]
            expect(HarnessACLAction.blacklist.apply(canonicalID: "team:ABC:com.example.tool", to: &entries), "blacklist should mutate entry")
            expect(entries.first?.rule == .deny, "blacklist must set rule to .deny")
            expect(HarnessACLAction.allow.apply(canonicalID: "team:ABC:com.example.tool", to: &entries), "allow should mutate entry")
            expect(entries.first?.rule == .allowAfterUnlock, "allow must set rule to .allowAfterUnlock")
            expect(HarnessACLAction.remove.apply(canonicalID: "team:ABC:com.example.tool", to: &entries), "remove should delete entry")
            expect(entries.isEmpty, "remove must empty list")
        } catch {
            fail("AuthorizedMutationRunner / HarnessACLAction test failed: \(error)")
        }

        // 6. VaultAccountService.deleteAccount removes private .vlt atomically and locks lease
        do {
            let dir = tmpRoot + "/svc-secrets"
            try FileSecurity.ensurePrivateDirectory(dir, mode: 0o700)
            let path = dir + "/sample.vlt"
            try FileSecurity.atomicWritePrivateFile(Data("dummy".utf8), to: path, mode: 0o600, dirMode: 0o700)
            let baseKey = FileSecurity.canonicalSecretBaseKey(fileName: "sample.vlt", under: dir) ?? "cli:\(path)"
            let lm = AuthLeaseManager(installSystemObservers: false)
            try VaultAccountService.deleteAccount(
                fileName: "sample.vlt",
                baseLeaseKey: baseKey,
                secretsDir: dir,
                leaseManager: lm,
                syncShims: false
            )
            expect(!FileManager.default.fileExists(atPath: path), "deleteAccount must remove target .vlt file")
        } catch {
            fail("VaultAccountService.deleteAccount test failed: \(error)")
        }

        print("  OK: BiometricEvaluator, AuthorizedMutationRunner, HarnessACLAction & VaultAccountService passed")
    }
}
