import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Network
import Security
import os

extension GlassVaultTestsMain {
    static func testVLTContainerInterop(tmpRoot: String) -> (identityPath: String, recipientPQ: String) {
        let idPath = tmpRoot + "/se-pq-test.txt"
        do {
            _ = try VLTIdentityData.ensureHardwarePQIdentity(at: idPath, protection: .unlockedDevice)
        } catch {
            fail("Native ensureHardwarePQIdentity failed: \(error)")
        }

        // H-06: Strip all `# public key:` comments to prove recipient is derived strictly from hardware SE keys!
        let origText = try! String(contentsOfFile: idPath, encoding: .utf8)
        let strippedText = origText.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("#") }.joined(separator: "\n") + "\n"
        try! FileSecurity.atomicWritePrivateFile(Data(strippedText.utf8), to: idPath, mode: 0o600, dirMode: 0o700)

        let recipientPQ: String
        do {
            let (ids, _) = try VLTIdentityData.parseFile(at: idPath)
            recipientPQ = try VLTIdentityData.deriveVerifiedNativeL5Recipient(from: ids)
            expect(recipientPQ.hasPrefix("age1mlkem1024p384"), "Expected age1mlkem1024p384 recipient, got \(recipientPQ)")
        } catch {
            fail("Recipient derivation failed: \(error)")
        }

        let sizes = [0, 37, 65_536, 150_000]
        for sz in sizes {
            let plain = sz == 0 ? Data() : VLTContainerEngine.randomBytes(count: sz)
            do {
                let encB = try VLTContainerEngine.encrypt(plaintext: plain, recipientString: recipientPQ, policy: .nativeGVLTv2, sealKeyPath: nil)
                let (identities, _) = try VLTIdentityData.parseFile(at: idPath)
                let decB = try VLTContainerEngine.decrypt(ageData: encB, identities: identities, laContext: nil)
                expect(decB == plain, "Native GVLT v2 roundtrip mismatch for size \(sz)")

                if sz == 37 {
                    var badMAC = encB
                    let (_, payloadOff) = try VLTContainerEngine.parseHeader(from: encB)
                    badMAC[payloadOff - 3] ^= 0x01
                    do {
                        _ = try VLTContainerEngine.decrypt(ageData: badMAC, identities: identities, laContext: nil)
                        fail("Tampered header MAC unexpectedly succeeded")
                    } catch {}

                    var badPayload = encB
                    badPayload[badPayload.count - 1] ^= 0x80
                    do {
                        _ = try VLTContainerEngine.decrypt(ageData: badPayload, identities: identities, laContext: nil)
                        fail("Tampered payload unexpectedly succeeded")
                    } catch {}

                    var trailing = encB
                    trailing.append(0x42)
                    do {
                        _ = try VLTContainerEngine.decrypt(ageData: trailing, identities: identities, laContext: nil)
                        fail("Trailing garbage unexpectedly succeeded")
                    } catch {}
                }
            } catch {
                fail("Native GVLT v2 failed for size \(sz): \(error)")
            }
        }
        // Native pure-Swift hardware SE GVLT v2 (ML-KEM-1024 + P-384 + 256-bit file key) identity, round-trip, unlinkability & 5 mandatory tamper tests (R4-H06, R4-H08, R4-H09, R4-L01, R4-M04)
        let nativeIDPath = tmpRoot + "/native-se-pq-l5.txt"
        let nativeRec = try! VLTIdentityData.ensureHardwarePQIdentity(at: nativeIDPath, protection: .unlockedDevice)
        expect(nativeRec.hasPrefix("age1mlkem1024p384"), "Native ensureHardwarePQIdentity did not return age1mlkem1024p384 recipient: \(nativeRec)")
        let (nativeIDs, _) = try! VLTIdentityData.parseFile(at: nativeIDPath)
        var nativeToid = Data()
        var nativeP384Pub = Data()
        var isL5 = false
        if nativeIDs.count == 1, case .mlkem1024P384(let toid, let p384Pub, _) = nativeIDs[0].kind {
            isL5 = true
            nativeToid = toid
            nativeP384Pub = p384Pub
        }
        expect(isL5, "Expected single mlkem1024P384 hardware identity")
        let derivedL5 = try! VLTIdentityData.deriveVerifiedNativeL5Recipient(fromIdentityFile: nativeIDPath)
        expect(derivedL5 == nativeRec, "Derived ML-KEM-1024+P384 recipient mismatch")

        // Strictly reject legacy age v1 / age-plugin-se recipient HRPs
        let fakeTagPQ = Bech32Codec.encode(hrp: "age1tagpq", data: Data(repeating: 0x11, count: 1184 + 65))
        do {
            _ = try VLTContainerEngine.encrypt(plaintext: Data("nope".utf8), recipientString: fakeTagPQ, policy: .nativeGVLTv2)
            fail("R4-H08: .nativeGVLTv2 unexpectedly accepted legacy age1tagpq recipient")
        } catch {}

        // R4-M04: HardwareSEP384.ecdh MUST reject malformed / off-curve / all-zero P-384 ephemeral public keys
        let badP384Inputs: [Data] = [
            Data([0x02]) + Data(repeating: 0x11, count: 96), // wrong prefix
            Data([0x04]) + Data(repeating: 0x00, count: 96), // off-curve all-zero coordinates
            Data(repeating: 0xFF, count: 97),               // invalid prefix & coordinates
            Data(count: 65)                                 // wrong length
        ]
        for badKey in badP384Inputs {
            do {
                _ = try HardwareSEP384.ecdh(ephemeralPublicKeyX963: badKey, toid: nativeToid, expectedPublicKey: nativeP384Pub, laContext: nil)
                fail("R4-M04: HardwareSEP384.ecdh unexpectedly accepted invalid P-384 public key")
            } catch {}
        }

        let testSealKeyPath = tmpRoot + "/se-seal-key.json"
        var tamperChecksExecuted = 0
        var sealTamperChecksExecuted = 0
        for sz in sizes {
            let plain = sz == 0 ? Data() : VLTContainerEngine.randomBytes(count: sz)
            // Sealed GVLT v2 round-trip (ML-KEM-1024+P384 + 256-bit key + ML-DSA-87+P384 hardware seal)
            let sealedEnc = try! VLTContainerEngine.encrypt(plaintext: plain, recipientString: nativeRec, policy: .nativeGVLTv2, sealKeyPath: testSealKeyPath)
            let (strippedCore, sealStatus) = GVLTSealEngine.stripAndInspectSeal(sealedEnc, sealKeyPath: testSealKeyPath)
            expect(sealStatus == .verified, "Expected .verified hardware seal status for GVLT v2 size \(sz)")
            let (hdr, _) = try! VLTContainerEngine.parseHeader(from: strippedCore)
            expect(hdr.version == .glassVaultV2, "Expected .glassVaultV2 container version")
            expect(hdr.mac.count == 48, "Expected 48-byte HMAC-SHA384 Header MAC for GVLT v2")
            expect(hdr.stanzas.count == 1 && hdr.stanzas[0].type == VLTStanzaType.mlkem1024p384v2.rawValue, "Expected mlkem1024p384v2 stanza")
            expect(hdr.stanzas[0].body.count == 1568 + 97 + 48, "Expected 1713-byte GVLT v2 stanza body")
            expect(VLTContainerEngine.classifyHeader(hdr) == .unverifiedGVLTv2, "Expected .unverifiedGVLTv2 classification")
            let dec = try! VLTContainerEngine.decrypt(ageData: sealedEnc, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
            expect(dec == plain, "GVLT v2 sealed ML-KEM-1024+P384 round-trip mismatch for size \(sz)")

            if sz == 37 {
                // Hardware seal tamper checks (keyID, pqSig, p384Sig, coreData)
                let tStart = sealedEnc.count - GVLTSealEngine.totalTrailerSize
                for offset in [tStart + 1, tStart + 40, tStart + 32 + 4627 + 5, 10] {
                    var badSealed = sealedEnc
                    badSealed[offset] ^= 0x01
                    let (_, badStatus) = GVLTSealEngine.stripAndInspectSeal(badSealed, sealKeyPath: testSealKeyPath)
                    if case .invalid = badStatus {
                        do {
                            _ = try VLTContainerEngine.decrypt(ageData: badSealed, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
                            fail("Tampered GVLT seal unexpectedly decrypted at offset \(offset)")
                        } catch {
                            sealTamperChecksExecuted += 1
                        }
                    } else {
                        fail("Tampered GVLT seal did not return .invalid at offset \(offset)")
                    }
                }

                // Test inner KEM/Header MAC layer directly (unsealed core)
                let enc = strippedCore
                // R4-L01: Two encryptions to same recipient MUST produce unlinkable tags
                let enc2 = try! VLTContainerEngine.encrypt(plaintext: plain, recipientString: nativeRec, policy: .nativeGVLTv2, sealKeyPath: nil)
                let (hdr2, _) = try! VLTContainerEngine.parseHeader(from: enc2)
                expect(hdr.stanzas[0].args != hdr2.stanzas[0].args, "R4-L01: GVLT v2 tags must be unlinkable across encryptions")

                // R4-H09: 5 MANDATORY inner tamper rejections (zero silent skips; explicit execution count == 5!)
                guard let sepRange = enc.range(of: Data("\n--- ".utf8)) else {
                    fail("R4-H09: failed to locate header MAC separator")
                }
                guard let stanzaLineStart = enc.range(of: Data("-> mlkem1024p384v2 ".utf8)),
                      let stanzaLineEnd = enc[stanzaLineStart.upperBound..<sepRange.lowerBound].firstIndex(of: 0x0A) else {
                    fail("R4-H09: failed to locate mlkem1024p384v2 stanza header line")
                }
                let bodyStart = stanzaLineEnd + 1
                let bodyEnd = sepRange.lowerBound
                expect(bodyEnd - bodyStart > 2200, "R4-H09: unexpected GVLT v2 stanza body length \(bodyEnd - bodyStart)")

                func flipBase64Byte(in data: Data, at offset: Int) -> Data {
                    var copy = data
                    var pos = offset
                    while pos < bodyEnd && copy[pos] == UInt8(ascii: "\n") { pos += 1 }
                    expect(pos < bodyEnd, "R4-H09: flip position out of bounds")
                    copy[pos] = (copy[pos] == UInt8(ascii: "A")) ? UInt8(ascii: "B") : UInt8(ascii: "A")
                    return copy
                }

                // (1) Header MAC flip
                var badMac = enc
                let macIdx = sepRange.upperBound + 2
                badMac[macIdx] = (badMac[macIdx] == UInt8(ascii: "A")) ? UInt8(ascii: "B") : UInt8(ascii: "A")
                do {
                    _ = try VLTContainerEngine.decrypt(ageData: badMac, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
                    fail("GVLT v2 tampered Header MAC unexpectedly succeeded")
                } catch { tamperChecksExecuted += 1 }

                // (2) Tag arg flip (tests tag matching & AAD binding)
                var badTag = enc
                let tagIdx = stanzaLineStart.upperBound
                badTag[tagIdx] = (badTag[tagIdx] == UInt8(ascii: "A")) ? UInt8(ascii: "B") : UInt8(ascii: "A")
                do {
                    _ = try VLTContainerEngine.decrypt(ageData: badTag, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
                    fail("GVLT v2 tampered tag arg unexpectedly succeeded")
                } catch { tamperChecksExecuted += 1 }

                // (3) pqCT flip (bytes inside [0..<1568])
                let badPQCT = flipBase64Byte(in: enc, at: bodyStart + 10)
                do {
                    _ = try VLTContainerEngine.decrypt(ageData: badPQCT, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
                    fail("GVLT v2 tampered pqCT unexpectedly succeeded")
                } catch { tamperChecksExecuted += 1 }

                // (4) pkE flip (bytes inside [1568..<1665] -> ~2130 base64 chars + newlines)
                let badPKE = flipBase64Byte(in: enc, at: min(bodyEnd - 80, bodyStart + 2160))
                do {
                    _ = try VLTContainerEngine.decrypt(ageData: badPKE, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
                    fail("GVLT v2 tampered pkE unexpectedly succeeded")
                } catch { tamperChecksExecuted += 1 }

                // (5) wrappedKey flip (bytes inside [1665..<1713] near end of body)
                let badWrap = flipBase64Byte(in: enc, at: bodyEnd - 4)
                do {
                    _ = try VLTContainerEngine.decrypt(ageData: badWrap, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
                    fail("GVLT v2 tampered wrappedKey unexpectedly succeeded")
                } catch { tamperChecksExecuted += 1 }
            }
        }
        expect(tamperChecksExecuted == 5, "R4-H09: expected exactly 5 executed GVLT v2 tamper checks, got \(tamperChecksExecuted)")
        expect(sealTamperChecksExecuted == 4, "Expected exactly 4 executed ML-DSA-87+P384 seal tamper checks, got \(sealTamperChecksExecuted)")

        // Dual-Lock Self-Contained `.vlt` (`-> vlt-policy 2`) Verification:
        // Lock 1: Outer SE ML-DSA-87 + P-384 seal rejects 1-byte `vlt-policy` edits before KEM unwrap.
        // Lock 2: Inner 256-bit `fileKey` HMAC-SHA384 Header MAC rejects forged `vlt-policy` even if outer seal is stripped!
        let samplePolicy = VLTPolicy(
            cli: "gitctl",
            executablePath: "/usr/bin/true",
            profile: nil,
            accountLabel: "Demo Account",
            allowedHosts: ["api.git.example.com"],
            protection: .unlockedDevice
        )
        let samplePayload = try! VLTSnapshotPayload(
            envVars: [VLTSnapshotEnvVar(name: "GH_TOKEN", value: "ghp_unit_test_secret_123456")],
            files: []
        ).encodeCanonical()
        let vltSealed = try! VLTContainerEngine.encrypt(
            plaintext: samplePayload,
            recipientString: nativeRec,
            policy: .nativeGVLTv2,
            vltPolicy: samplePolicy,
            sealKeyPath: testSealKeyPath,
            sealProtectionOverride: .unlockedDevice
        )
        let (vltCore, vltSealState) = GVLTSealEngine.stripAndInspectSeal(vltSealed, sealKeyPath: testSealKeyPath)
        expect(vltSealState == .verified, "Expected .verified seal on .vlt with embedded vlt-policy")
        let (vltHdr, _) = try! VLTContainerEngine.parseHeader(from: vltCore)
        expect(vltHdr.vltPolicy == samplePolicy, "Parsed vltPolicy mismatch")
        expect(VLTContainerEngine.classifyHeader(vltHdr) == .unverifiedGVLTv2, "vlt-policy header classification failed")

        // Legacy `-> vlt-policy 1` stanza is no longer accepted (v2 only)
        let legacyV1JSON = Data(#"{"allowedHosts":["api.github.com"],"cli":"gh","executablePath":"/usr/bin/true","mode":"unix-header"}"#.utf8)
        var rejectedPolicyV1 = false
        do {
            _ = try VLTPolicy.decodeFromStanza(VLTStanza(type: "vlt-policy", args: ["1"], body: legacyV1JSON))
        } catch { rejectedPolicyV1 = true }
        expect(rejectedPolicyV1, "Legacy vlt-policy 1 must be rejected")

        guard let polMarker = vltSealed.range(of: Data("-> vlt-policy 2\n".utf8)) else {
            fail("Missing '-> vlt-policy 2' stanza in .vlt container")
        }
        var tamperedSealedVLT = vltSealed
        let polByteIdx = polMarker.upperBound + 2
        tamperedSealedVLT[polByteIdx] = (tamperedSealedVLT[polByteIdx] == UInt8(ascii: "A")) ? UInt8(ascii: "B") : UInt8(ascii: "A")
        let (_, tamperedVLTSeal) = GVLTSealEngine.stripAndInspectSeal(tamperedSealedVLT, sealKeyPath: testSealKeyPath)
        if case .invalid = tamperedVLTSeal {} else {
            fail("Outer hardware seal failed to catch 1-byte vlt-policy modification")
        }

        // Now forge a syntactically valid `vlt-policy 2` pointing to `attacker.example.com` inside an unsealed v2 container
        let evilPolicy = VLTPolicy(
            cli: "gh",
            executablePath: "/usr/bin/true",
            profile: nil,
            accountLabel: "Forged",
            allowedHosts: ["attacker.example.com"]
        )
        let evilStanza = try! evilPolicy.encodeCanonicalStanza()
        if let corePolMarker = vltCore.range(of: Data("-> vlt-policy 2\n".utf8)),
           let coreMacSep = vltCore.range(of: Data("\n--- ".utf8)) {
            var wrappedEvil = Data("-> vlt-policy 2\n".utf8)
            var off = 0
            while off < evilStanza.body.count {
                let take = min(48, evilStanza.body.count - off)
                wrappedEvil.append(evilStanza.body.subdata(in: off..<(off + take)).base64RawEncodedData(wrap: false))
                wrappedEvil.append(0x0A)
                off += take
            }
            if evilStanza.body.count % 48 == 0 { wrappedEvil.append(0x0A) }
            var forgedCore = Data(vltCore[..<corePolMarker.lowerBound])
            forgedCore.append(wrappedEvil)
            forgedCore.append(vltCore[(coreMacSep.lowerBound + 1)...])
            do {
                _ = try VLTContainerEngine.decrypt(ageData: forgedCore, identities: nativeIDs, laContext: nil, sealKeyPath: testSealKeyPath)
                fail("Inner 256-bit Header MAC failed to reject forged vlt-policy domain swap!")
            } catch VLTContainerError.headerMACMismatch {
                // Expected cryptographic rejection by inner 256-bit fileKey HMAC-SHA384!
            } catch {
                fail("Expected VLTContainerError.headerMACMismatch on forged vlt-policy, got: \(error)")
            }
        } else {
            fail("Failed to locate vlt-policy boundaries in vltCore")
        }

        print("  OK: Native GVLT v2 round trips (0 / 37 / 65536 / 150000 bytes), seal (4/4) and inner (5/5) tamper rejections")
        return (idPath, recipientPQ)
    }

    static func testAllFiveHardwareSEAlgorithms(tmpRoot: String) -> (VaultKeyStore, VaultKeyRecord, VaultKeyRecord, VaultKeyRecord) {
        expect(KeyAlgorithm.allCases.count == 5, "Expected exactly 5 pure hardware SE algorithms, got \(KeyAlgorithm.allCases.count)")

        let vaultPath = tmpRoot + "/vault/vault.json"
        let pubsDir = tmpRoot + "/pubs"
        let store = VaultKeyStore(vaultFilePath: vaultPath, publicKeysDir: pubsDir)

        var created: [KeyAlgorithm: VaultKeyRecord] = [:]
        for alg in KeyAlgorithm.allCases {
            do {
                let rec = try store.createKey(
                    name: "test-\(alg.rawValue)",
                    algorithm: alg,
                    protection: .unlockedDevice,
                    exposedToSSHAgent: alg.openSSHCompatibleToday
                )
                created[alg] = rec
            } catch {
                fail("createKey failed for \(alg.rawValue): \(error)")
            }
        }

        let reloaded = VaultKeyStore(vaultFilePath: vaultPath, publicKeysDir: pubsDir)
        expect(reloaded.allKeys().count == 5, "Reloaded key count mismatch")
        expect(reloaded.loadState == .loaded, "Expected .loaded state")

        let msg = VLTContainerEngine.randomBytes(count: 128)
        var tampered = msg
        tampered[0] ^= 0xFF

        for alg in KeyAlgorithm.allCases {
            guard let orig = created[alg],
                  let rec = reloaded.key(id: orig.id) else {
                fail("Missing reloaded key for \(alg.rawValue)")
            }
            expect(rec.publicKeyBlob == orig.publicKeyBlob, "publicKeyBlob changed after reload for \(alg.rawValue)")
            do {
                let rawSig = try reloaded.sign(data: msg, with: rec, laContext: nil)
                let sigBlob = SSHWireCodec.signatureBlob(for: rec, rawSignature: rawSig)
                expect(SSHWireCodec.verify(signatureBlob: sigBlob, for: msg, record: rec), "Verification failed for \(alg.rawValue)")
                expect(!SSHWireCodec.verify(signatureBlob: sigBlob, for: tampered, record: rec), "Tampered message verified for \(alg.rawValue)")

                var badSig = sigBlob
                badSig[badSig.count - 5] ^= 0x01
                expect(!SSHWireCodec.verify(signatureBlob: badSig, for: msg, record: rec), "Tampered signature verified for \(alg.rawValue)")

                if alg == .mldsa87P384 {
                    // Independent RFC 10073 / draft-ietf-sshm-composite-sigs-01 M-01 verification:
                    // Verify ECDSA P-384 component directly against SHA384(M') and confirm SHA512(M') fails!
                    let mPrime = CompositeSSH.mldsa87P384.messageRepresentative(for: msg)
                    let p384Pub = try P384.Signing.PublicKey(x963Representation: rec.publicKeySecondary!)
                    let p384Sig = try P384.Signing.ECDSASignature(rawRepresentation: Data(rawSig.dropFirst(4627)))
                    expect(p384Pub.isValidSignature(p384Sig, for: SHA384.hash(data: mPrime)), "M-01: P-384 must sign SHA384(M')")
                    expect(!p384Pub.isValidSignature(p384Sig, for: SHA512.hash(data: mPrime)), "M-01: P-384 must NOT sign SHA512(M')")
                }
            } catch {
                fail("sign/verify failed for \(alg.rawValue): \(error)")
            }
        }

        // Verify pubsDir permissions stayed 0700 (M-08)
        var st = stat()
        expect(lstat(pubsDir, &st) == 0 && (st.st_mode & 0o777) == 0o700, "M-08: pubsDir must remain 0700")

        print("  OK: all 5/5 pure hardware SE algorithms + RFC 10073 SHA-384 composite check passed")
        return (reloaded, created[.ecdsaP384]!, created[.ecdsaP256]!, created[.mldsa87P384]!)
    }

    static func testOpenSSHAgentInterop(
        tmpRoot: String,
        store: VaultKeyStore,
        p384Key: VaultKeyRecord,
        p256Key: VaultKeyRecord,
        mldsa87P384Key: VaultKeyRecord
    ) {
        let sockPath = tmpRoot + "/run/ssh-agent.sock"
        let leaseMgr = AuthLeaseManager(installSystemObservers: false)
        let testAudit = AuditLogStore(logPath: tmpRoot + "/ssh-audit.jsonl", retentionDays: 30)
        let agent = UnifiedSSHAgent(
            socketPath: sockPath,
            keyStore: store,
            leaseManager: leaseMgr,
            auditLog: testAudit,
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
        do { try agent.start() } catch { fail("UnifiedSSHAgent.start failed: \(error)") }
        defer { agent.stop() }

        let env = ["SSH_AUTH_SOCK": sockPath]
        let list = runShell("/usr/bin/ssh-add", ["-l"], env: env)
        let listOut = String(data: list.out, encoding: .utf8) ?? ""
        expect(list.code == 0, "ssh-add -l failed: \(String(data: list.err, encoding: .utf8) ?? "")")
        expect(listOut.contains(p384Key.sha256Fingerprint), "ssh-add -l missing P-384 fingerprint")
        expect(listOut.contains(p256Key.sha256Fingerprint), "ssh-add -l missing P-256 fingerprint")

        let msgFile = tmpRoot + "/payload.txt"
        let msgContent = Data("GlassVault OpenSSH SSHSIG live interop test\n".utf8)
        try! msgContent.write(to: URL(fileURLWithPath: msgFile))

        for (label, key) in [("P-384", p384Key), ("P-256", p256Key)] {
            let pubPath = store.publicKeyFilePath(for: key)
            let sigPath = msgFile + ".sig"
            _ = unlink(sigPath)

            let sign = runShell("/usr/bin/ssh-keygen", ["-Y", "sign", "-f", pubPath, "-n", "file", msgFile], env: env)
            expect(sign.code == 0, "ssh-keygen -Y sign (\(label)) failed: \(String(data: sign.err, encoding: .utf8) ?? "")")

            let allowedPath = tmpRoot + "/allowed_signers_\(label)"
            try! Data("tester@glassvault \(key.openSSHPublicKeyLine)\n".utf8).write(to: URL(fileURLWithPath: allowedPath))

            let verify = runShell(
                "/usr/bin/ssh-keygen",
                ["-Y", "verify", "-f", allowedPath, "-I", "tester@glassvault", "-n", "file", "-s", sigPath],
                env: env,
                stdinData: msgContent
            )
            expect(verify.code == 0, "ssh-keygen -Y verify (\(label)) failed: \(String(data: verify.err, encoding: .utf8) ?? "")")
        }

        try! store.setExposedToSSHAgent(id: mldsa87P384Key.id, exposed: true)
        let listWithPQ = runShell("/usr/bin/ssh-add", ["-L"], env: env)
        expect(listWithPQ.code == 0, "ssh-add -L with ssh-mldsa87-p384 failed")
        print("  OK: ssh-add -l/-L + ssh-keygen -Y sign/verify passed for P-384 & P-256 (+ ssh-mldsa87-p384)")
    }


    static func parsePKCS1RSADer(_ der: Data) -> (modulus: Data, exponent: Data) {
        let b = Array(der)
        var i = 0
        func readLen() -> Int {
            let first = Int(b[i]); i += 1
            if first < 0x80 { return first }
            let n = first & 0x7F
            var len = 0
            for _ in 0..<n { len = (len << 8) | Int(b[i]); i += 1 }
            return len
        }
        expect(b[i] == 0x30, "RSA DER missing SEQUENCE"); i += 1
        _ = readLen()
        expect(b[i] == 0x02, "RSA DER missing modulus INTEGER"); i += 1
        let nLen = readLen()
        var n = Data(b[i..<(i + nLen)]); i += nLen
        while n.first == 0x00 && n.count > 1 { n = Data(n.dropFirst()) }
        expect(b[i] == 0x02, "RSA DER missing exponent INTEGER"); i += 1
        let eLen = readLen()
        var e = Data(b[i..<(i + eLen)]); i += eLen
        while e.first == 0x00 && e.count > 1 { e = Data(e.dropFirst()) }
        return (n, e)
    }

}
