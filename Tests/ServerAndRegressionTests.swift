import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Network
import Security
import os

extension GlassVaultTestsMain {
    static func testCLIVaultServer(tmpRoot: String, identityPath: String, recipientPQ: String) {
        let secretsDir = tmpRoot + "/secrets"
        try! FileSecurity.ensurePrivateDirectory(secretsDir, mode: 0o700)
        let sealKeyPath = tmpRoot + "/se-seal-key.json"
        _ = try! GVLTSealEngine.ensureSealKey(for: .unlockedDevice, baseSealKeyPath: sealKeyPath)

        // Ensure native ML-KEM-1024 + P-384 hardware SE identity for `.vlt` v2 container tests
        let nativeIdentityPath = tmpRoot + "/vlt-server-id.txt"
        let nativeRecipient = try! VLTIdentityData.ensureHardwarePQIdentity(at: nativeIdentityPath, protection: .unlockedDevice)
        _ = (identityPath, recipientPQ)

        // 0. Unit-test VLTSnapshotPayload validation, secret extraction, and zero-lag StreamingSecretRedactor
        expect(VLTSnapshotPayload.normalizeAndValidateRelativePath("../etc/passwd") == nil, "Path traversal accepted")
        expect(VLTSnapshotPayload.normalizeAndValidateRelativePath("/abs/path") == nil, "Absolute path accepted")
        expect(!VLTSnapshotPayload.isValidEnvName("DYLD_INSERT_LIBRARIES"), "DYLD env accepted")
        expect(!VLTSnapshotPayload.isValidEnvName("HTTPS_PROXY"), "Reserved HTTPS_PROXY accepted")

        let ghHostsYML = """
        git.example.com:
            git_protocol: ssh
            users:
                demo-user:
                    oauth_token: gho_RealSecretOAuthToken9876543210ABCDEF
            user: demo-user
        """
        let ghPayload = VLTSnapshotPayload(
            envVars: [],
            files: [VLTSnapshotFile(relativePath: ".config/gitctl/hosts.yml", data: Data(ghHostsYML.utf8))]
        )
        let extractedGHSecrets = ghPayload.extractSensitiveValues()
        expect(extractedGHSecrets.contains(Data("gho_RealSecretOAuthToken9876543210ABCDEF".utf8)), "Failed to extract oauth_token from YAML")
        expect(!extractedGHSecrets.contains(Data("demo-user".utf8)) && !extractedGHSecrets.contains(Data("git.example.com".utf8)),
               "Non-secret username or host must NOT be marked for redaction")

        let redactor = StreamingSecretRedactor(secrets: extractedGHSecrets)
        // Zero-lag check: interactive prompt without newline must flush immediately
        let promptOut = redactor.processChunk(Data("Continue? [y/N]: ".utf8))
        expect(String(data: promptOut, encoding: .utf8) == "Continue? [y/N]: ", "Interactive prompt suffered buffering lag!")
        // Split-chunk check: secret split across 3 chunks must be 100% masked to [REDACTED]
        var splitOut = Data()
        splitOut.append(redactor.processChunk(Data("tok=gho_RealSe".utf8)))
        splitOut.append(redactor.processChunk(Data("cretOAuthToken987654".utf8)))
        splitOut.append(redactor.processChunk(Data("3210ABCDEF!\n".utf8)))
        splitOut.append(redactor.flushRemaining())
        expect(String(data: splitOut, encoding: .utf8) == "tok=[REDACTED]!\n",
               "Split-chunk secret leaked through StreamingSecretRedactor: \(String(decoding: splitOut, as: UTF8.self))")

        // TLS ClientHello SNI parser checks (single record, fragmented records, missing SNI, ECH 0xfe0d rejection)
        let helloSingle = makeSyntheticTLSClientHello(sniHost: "api.git.example.com")
        expect((try? TLSClientHelloInspector.parseBufferedRecords(helloSingle)) == "api.git.example.com", "Single-record SNI parse failed")
        let helloSplit = makeSyntheticTLSClientHello(sniHost: "sts.region1.cloud.example.com", splitRecords: true)
        expect((try? TLSClientHelloInspector.parseBufferedRecords(helloSplit)) == "sts.region1.cloud.example.com", "Fragmented ClientHello SNI parse failed")
        let helloNoSNI = makeSyntheticTLSClientHello(sniHost: nil)
        do {
            _ = try TLSClientHelloInspector.parseBufferedRecords(helloNoSNI)
            fail("Missing SNI ClientHello must be rejected")
        } catch TLSClientHelloInspector.InspectError.missingSNI {} catch { fail("Unexpected error: \(error)") }
        let helloECH = makeSyntheticTLSClientHello(sniHost: "api.git.example.com", includeECH: true)
        do {
            _ = try TLSClientHelloInspector.parseBufferedRecords(helloECH)
            fail("TLS ECH (0xfe0d) must be rejected to prevent hidden inner SNI divergence")
        } catch TLSClientHelloInspector.InspectError.encryptedClientHelloForbidden {} catch { fail("Unexpected error: \(error)") }

        let selfExecutablePath: String = {
            if let p = realpath(CommandLine.arguments[0], nil) {
                defer { free(p) }
                return String(cString: p)
            }
            return CommandLine.arguments[0]
        }()

        let ghPolicy = VLTPolicy(
            cli: "gitctl",
            executablePath: selfExecutablePath,
            profile: nil,
            allowedHosts: ["api.git.example.com", "uploads.git.example.com"],
            protection: .unlockedDevice,
            proxyInjectionMode: .disabled
        )
        let cfPolicy = VLTPolicy(
            cli: "dnsctl",
            executablePath: selfExecutablePath,
            profile: nil,
            allowedHosts: ["api.dns.example.com"],
            protection: .unlockedDevice
        )
        let aliAlphaPolicy = VLTPolicy(
            cli: "cloudctl",
            executablePath: selfExecutablePath,
            profile: "alpha",
            allowedHosts: ["*.cloud.example.com"],
            protection: .unlockedDevice
        )
        let aliBetaPolicy = VLTPolicy(
            cli: "cloudctl",
            executablePath: selfExecutablePath,
            profile: "beta",
            allowedHosts: ["*.cloud.example.com"],
            protection: .unlockedDevice
        )

        let cfPayload = VLTSnapshotPayload(
            envVars: [VLTSnapshotEnvVar(name: "DNS_API_TOKEN", value: "dns_real_token_value_1234567890")],
            files: []
        )
        let aliAlphaPayload = VLTSnapshotPayload(
            envVars: [
                VLTSnapshotEnvVar(name: "CLOUD_ACCESS_KEY_ID", value: "AKID_SYNTHETIC_ALPHA"),
                VLTSnapshotEnvVar(name: "CLOUD_ACCESS_KEY_SECRET", value: "SECRET_SYNTHETIC_ALPHA_ABCDEFGHIJ"),
            ],
            files: []
        )
        let aliBetaPayload = VLTSnapshotPayload(
            envVars: [
                VLTSnapshotEnvVar(name: "CLOUD_ACCESS_KEY_ID", value: "AKID_SYNTHETIC_BETA"),
                VLTSnapshotEnvVar(name: "CLOUD_ACCESS_KEY_SECRET", value: "SECRET_SYNTHETIC_BETA_ABCDEFGHIJ"),
            ],
            files: []
        )

        let ghVLT = try! VLTContainerEngine.encrypt(
            plaintext: try! ghPayload.encodeCanonical(),
            recipientString: nativeRecipient,
            policy: .nativeGVLTv2,
            vltPolicy: ghPolicy,
            sealKeyPath: sealKeyPath,
            sealProtectionOverride: .unlockedDevice
        )
        let cfVLT = try! VLTContainerEngine.encrypt(
            plaintext: try! cfPayload.encodeCanonical(),
            recipientString: nativeRecipient,
            policy: .nativeGVLTv2,
            vltPolicy: cfPolicy,
            sealKeyPath: sealKeyPath,
            sealProtectionOverride: .unlockedDevice
        )
        let aliAlphaVLT = try! VLTContainerEngine.encrypt(
            plaintext: try! aliAlphaPayload.encodeCanonical(),
            recipientString: nativeRecipient,
            policy: .nativeGVLTv2,
            vltPolicy: aliAlphaPolicy,
            sealKeyPath: sealKeyPath,
            sealProtectionOverride: .unlockedDevice
        )
        let aliBetaVLT = try! VLTContainerEngine.encrypt(
            plaintext: try! aliBetaPayload.encodeCanonical(),
            recipientString: nativeRecipient,
            policy: .nativeGVLTv2,
            vltPolicy: aliBetaPolicy,
            sealKeyPath: sealKeyPath,
            sealProtectionOverride: .unlockedDevice
        )

        let ghVltPath = secretsDir + "/gitctl.vlt"
        try! FileSecurity.atomicWritePrivateFile(ghVLT, to: ghVltPath, mode: 0o600, dirMode: 0o700, exclusiveCreate: true)
        try! FileSecurity.atomicWritePrivateFile(cfVLT, to: secretsDir + "/dns-tool.vlt", mode: 0o600, dirMode: 0o700, exclusiveCreate: true)
        try! FileSecurity.atomicWritePrivateFile(aliAlphaVLT, to: secretsDir + "/cloud-alpha.vlt", mode: 0o600, dirMode: 0o700, exclusiveCreate: true)
        try! FileSecurity.atomicWritePrivateFile(aliBetaVLT, to: secretsDir + "/cloud-beta.vlt", mode: 0o600, dirMode: 0o700, exclusiveCreate: true)

        // World-readable .vlt, non-.vlt files, outside files, and symlinks MUST be rejected
        let worldReadablePath = secretsDir + "/loose.vlt"
        try! FileSecurity.atomicWritePrivateFile(ghVLT, to: worldReadablePath, mode: 0o644, dirMode: 0o700)
        let legacyGvltPath = secretsDir + "/old.gvlt"
        try! FileSecurity.atomicWritePrivateFile(ghVLT, to: legacyGvltPath, mode: 0o600, dirMode: 0o700)
        let txtPath = secretsDir + "/plain.txt"
        try! Data("nope".utf8).write(to: URL(fileURLWithPath: txtPath))
        let outsidePath = tmpRoot + "/outside.vlt"
        try! ghVLT.write(to: URL(fileURLWithPath: outsidePath))
        let symlinkPath = secretsDir + "/escape.vlt"
        _ = symlink(outsidePath, symlinkPath)

        expect((try? FileSecurity.loadVerifiedSecretSnapshot(rawPath: ghVltPath, under: secretsDir, maxBytes: VaultLimits.maxEncryptedCredentialBytes)) != nil, "Direct snapshot .vlt failed")
        expect((try? FileSecurity.loadVerifiedSecretSnapshot(rawPath: "gitctl", under: secretsDir, maxBytes: VaultLimits.maxEncryptedCredentialBytes)) != nil, "Bare-name .vlt snapshot failed")
        for bad in [secretsDir + "/../outside.vlt", symlinkPath, txtPath, legacyGvltPath, worldReadablePath, "/etc/passwd"] {
            expect((try? FileSecurity.loadVerifiedSecretSnapshot(rawPath: bad, under: secretsDir, maxBytes: VaultLimits.maxEncryptedCredentialBytes)) == nil, "Expected snapshot failure for \(bad)")
        }
        _ = unlink(worldReadablePath)
        _ = unlink(legacyGvltPath)
        _ = unlink(symlinkPath)

        // Verify VLTContainerEngine.inspectFile previews verified vltPolicy & headerPreview without Touch ID
        func resolveGit() -> VLTVaultResolver.ResolvedVLTAccount? {
            try? VLTVaultResolver.resolve(cliName: "gitctl", profileHint: nil, explicitVLT: "gitctl.vlt",
                                          secretsDir: secretsDir, sealKeyPath: sealKeyPath)
        }
        expect(resolveGit()?.policy == ghPolicy && resolveGit()?.policy == ghPolicy, "Warm resolver lookup")
        expect(FileSecurity.ciphertextDigest(ghVLT) == SHA256.hash(data: ghVLT).map { String(format: "%02x", $0) }.joined(),
               "Optimized ciphertext digest changed lease identity")
        expect((try? VLTVaultResolver.resolve(cliName: "dnsctl", profileHint: nil, explicitVLT: "gitctl.vlt",
                                             secretsDir: secretsDir, sealKeyPath: sealKeyPath)) == nil, "Cross-CLI cached policy")
        let cachedFD = open(ghVltPath, O_RDWR | O_NOFOLLOW)
        var before = stat()
        expect(cachedFD >= 0 && fstat(cachedFD, &before) == 0, "Cache fixture open")
        var changed = ghVLT[25] ^ 1
        var times = [before.st_atimespec, before.st_mtimespec]
        expect(pwrite(cachedFD, &changed, 1, 25) == 1 && futimens(cachedFD, &times) == 0, "Cache fixture mutation")
        expect(resolveGit() == nil, "Digest mismatch accepted with restored mtime and same inode")
        close(cachedFD)
        try! FileSecurity.atomicWritePrivateFile(ghVLT, to: ghVltPath)
        expect(resolveGit()?.policy == ghPolicy, "Resolver failed to recover after valid replacement")
        if let inspected = VLTContainerEngine.inspectFile(at: ghVltPath, sealKeyPath: sealKeyPath) {
            expect(inspected.isSealVerified && inspected.vltPolicy == ghPolicy, "inspectFile failed to expose verified vltPolicy")
            expect(inspected.headerPreview.contains("-> vlt-policy 2"), "inspectFile headerPreview missing vlt-policy 2 stanza")
        } else {
            fail("inspectFile returned nil for gh.vlt")
        }

        // Disallowed binaries (`/bin/sh`, `/usr/bin/curl`, `/usr/bin/env`, `/usr/bin/python3`, `/usr/bin/security`) cannot be bound or resolved
        for forbiddenName in ["sh", "curl", "env", "python3", "security", "glassvault", "brew"] {
            expect(VLTPolicy.resolveManagedExecutablePath(forCLI: forbiddenName) == nil,
                   "resolveManagedExecutablePath must reject forbidden binary '\(forbiddenName)'")
        }
        // Must NEVER fall back to external `/usr/bin/id` or `/opt/homebrew/bin`
        expect(VLTPolicy.resolveManagedExecutablePath(forCLI: "id") == nil,
               "resolveManagedExecutablePath must NOT resolve external /usr/bin/id")
        for forbiddenBin in ["/bin/sh", "/usr/bin/curl", "/usr/bin/env", "/usr/bin/python3", "/usr/bin/security"] {
            let badPolicy = VLTPolicy(
                cli: "badtool",
                executablePath: forbiddenBin,
                profile: nil,
                allowedHosts: ["api.cloudflare.com"]
            )
            expect((try? badPolicy.validateStructuralRules()) == nil, "Forbidden binary \(forbiddenBin) must be rejected by VLTPolicy")
        }

        // Mock upstream TCP dialer using local socketpair so SNIDomainGatewaySession is tested 100% offline
        final class MockUpstreamRecorder: @unchecked Sendable {
            private let lock = OSAllocatedUnfairLock()
            private var dialedHosts: [String] = []
            func recordDial(_ host: String) { lock.lock(); dialedHosts.append(host); lock.unlock() }
            func takeDialedHosts() -> [String] { lock.lock(); defer { lock.unlock() }; let c = dialedHosts; dialedHosts.removeAll(); return c }
        }
        let upstreamRecorder = MockUpstreamRecorder()
        let mockDialer: @Sendable (String, UInt16) throws -> Int32 = { host, port in
            expect(port == 443, "SNI gateway must only dial port 443")
            upstreamRecorder.recordDial(host)
            var fds: [Int32] = [-1, -1]
            guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
                throw BrokerError.upstreamConnectionFailed("socketpair failed")
            }
            let gatewayFD = fds[0]
            let serverFD = fds[1]
            DispatchQueue.global().async {
                defer { close(serverFD) }
                _ = SocketIO.configureStream(serverFD)
                let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
                var buf = [UInt8](repeating: 0, count: 4096)
                if SocketIO.waitForIO(fd: serverFD, events: POLLIN, deadlineNs: dl) {
                    let n = Darwin.read(serverFD, &buf, buf.count)
                    if n > 0 {
                        let sni = (try? TLSClientHelloInspector.parseBufferedRecords(Data(buf[0..<n]))) ?? "invalid"
                        let reply = Data("MOCK-TLS-UPSTREAM-OK:\(sni)\n".utf8)
                        _ = SocketIO.sendAll(fd: serverFD, data: reply, deadlineNs: dl)
                    }
                }
            }
            return gatewayFD
        }

        final class PostureBox: @unchecked Sendable {
            var value: CallerTrustPosture = .terminal
        }
        let simulatedPosture = PostureBox()
        let sockPath = tmpRoot + "/run/vault.sock"
        let leaseMgr = AuthLeaseManager(installSystemObservers: false)
        let prevCLITTL = UserDefaults.standard.object(forKey: "glassvault.defaultCLITTL")
        leaseMgr.defaultCLITTLSeconds = 900
        defer {
            if let prevCLITTL { UserDefaults.standard.set(prevCLITTL, forKey: "glassvault.defaultCLITTL") }
            else { UserDefaults.standard.removeObject(forKey: "glassvault.defaultCLITTL") }
        }

        let shimBinDir = tmpRoot + "/bin"
        let fakeTargetBin = "/Applications/Glass Vault.app/Contents/MacOS/GlassVault"
        let userCustomFile = shimBinDir + "/my-own-tool"
        try! FileManager.default.createDirectory(atPath: shimBinDir, withIntermediateDirectories: true)
        try! Data("keep-me".utf8).write(to: URL(fileURLWithPath: userCustomFile))
        _ = Darwin.symlink(fakeTargetBin, shimBinDir + "/vercel")
        _ = Darwin.symlink(fakeTargetBin, shimBinDir + "/glassvault")

        let syncedCLIs = VLTSymlinkShimManager.syncShims(
            secretsDir: secretsDir,
            sealKeyPath: sealKeyPath,
            binDir: shimBinDir,
            targetBinaryOverride: fakeTargetBin
        )
        expect(syncedCLIs == Set(["cloudctl", "dnsctl", "gitctl"]), "Unexpected synced CLI shims: \(syncedCLIs)")
        expect(!FileManager.default.fileExists(atPath: shimBinDir + "/vercel"), "Stale vercel shim symlink was not pruned")
        var checkSt = stat()
        expect(lstat(shimBinDir + "/glassvault", &checkSt) == 0, "Primary glassvault symlink must not be removed")
        expect(lstat(userCustomFile, &checkSt) == 0, "User-owned file in ~/.local/bin must not be touched")
        for expectedShim in ["cloudctl", "dnsctl", "gitctl"] {
            expect(lstat(shimBinDir + "/" + expectedShim, &checkSt) == 0 && (checkSt.st_mode & S_IFMT) == S_IFLNK,
                   "Missing automatic argv[0] symlink for \(expectedShim)")
        }

        let testAudit = AuditLogStore(logPath: tmpRoot + "/cli-audit.jsonl", retentionDays: 30)
        let testRAMDisk = HiddenRAMDiskManager(customContainerParent: tmpRoot + "/ram-host")
        defer { _ = testRAMDisk.forceDetachAndReclaim(waitIfPinnedMs: 1000) }
        expect(!testRAMDisk.isMounted, "Hermetic 16 MB test RAM disk must start unmounted")
        let server = CLIVaultServer(
            socketPath: sockPath,
            secretsDir: secretsDir,
            identityPath: nativeIdentityPath,
            sealKeyPath: sealKeyPath,
            runtimeDir: tmpRoot + "/run",
            shimBinDir: shimBinDir,
            leaseManager: leaseMgr,
            auditLog: testAudit,
            ramDiskManager: testRAMDisk,
            managesRAMDiskLifecycle: true,
            identityRequiresAuth: false,
            sealRequiresAuth: false,
            callerTrustResolver: { _ in simulatedPosture.value },
            harnessResolver: { _ in
                VerifiedHarnessIdentity(
                    canonicalID: "apple:com.apple.Terminal",
                    displayName: "Terminal",
                    trustTier: .applePlatform,
                    identifier: "com.apple.Terminal",
                    teamID: nil,
                    cdhashPrefix: nil,
                    trustPosture: simulatedPosture.value
                )
            },
            customUpstreamDialer: mockDialer
        )
        do { try server.start() } catch { fail("CLIVaultServer.start failed: \(error)") }
        defer { server.stop() }

        expect(!testRAMDisk.isMounted, "CLIVaultServer.start() must NOT eagerly mount RAM disk at idle (zero persistent mount points)")
        let ramMnt = try! testRAMDisk.mountPointPath()
        var ramDev = ""

        if case .success(let d) = CLIVaultClient.send("PING", socketPath: sockPath) {
            expect(String(data: d, encoding: .utf8) == "PONG", "PING did not return PONG")
        } else { fail("PING failed") }

        // 1. Permanent Global Ban on Plaintext Export (`GET` MUST fail for ALL callers — 常规终端 and Agent alike)
        for getCmd in ["GET gitctl.vlt", "GET \(ghVltPath)", "GET cloud-beta.vlt"] {
            if case .failure(.protocolError(let err)) = CLIVaultClient.send(getCmd, socketPath: sockPath) {
                expect(err.contains("permanently disabled"), "Expected permanent plaintext ban message, got: \(err)")
            } else {
                fail("Plaintext GET unexpectedly succeeded for \(getCmd)")
            }
        }
        simulatedPosture.value = .agent
        if case .failure(.protocolError(let err)) = CLIVaultClient.send("GET gitctl.vlt", socketPath: sockPath) {
            expect(err.contains("permanently disabled"), "Agent GET must be blocked")
        } else { fail("Agent GET unexpectedly succeeded") }
        simulatedPosture.value = .terminal

        func connectLoopbackGateway(port: UInt16) -> Int32 {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            expect(fd >= 0, "socket() failed")
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
            let rc = withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            expect(rc == 0, "connect loopback SNI gateway failed")
            _ = SocketIO.configureStream(fd)
            return fd
        }

        func readAllUntilClose(fd: Int32, timeoutSec: UInt64 = 5) -> Data {
            let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ timeoutSec * 1_000_000_000
            var out = Data()
            var buf = [UInt8](repeating: 0, count: 4096)
            while SocketIO.waitForIO(fd: fd, events: POLLIN, deadlineNs: dl) {
                let n = Darwin.read(fd, &buf, buf.count)
                if n > 0 { out.append(contentsOf: buf[0..<n]) }
                else if n == 0 { break }
                else if errno != EINTR && errno != EAGAIN { break }
            }
            return out
        }

        // Helper to invoke `CLIVaultClient.executeInSandbox` and capture daemon-scrubbed stdout/stderr pipes
        func runViaDaemon(
            cliName: String,
            profileHint: String? = nil,
            explicitVLT: String? = nil,
            args: [String],
            cwd: String = tmpRoot
        ) -> Result<(code: Int32, out: String, err: String), CLIVaultClient.ClientError> {
            var outPipe: [Int32] = [-1, -1]
            var errPipe: [Int32] = [-1, -1]
            expect(Darwin.pipe(&outPipe) == 0 && Darwin.pipe(&errPipe) == 0, "capture pipe() failed")
            for p in [outPipe[0], outPipe[1], errPipe[0], errPipe[1]] {
                _ = fcntl(p, F_SETFD, FD_CLOEXEC)
            }

            let outBox = OSAllocatedUnfairLock(initialState: Data())
            let errBox = OSAllocatedUnfairLock(initialState: Data())
            let grp = DispatchGroup()
            grp.enter()
            let outR = outPipe[0]
            DispatchQueue.global().async {
                defer { close(outR); grp.leave() }
                var buf = [UInt8](repeating: 0, count: 4096)
                while true {
                    let n = Darwin.read(outR, &buf, buf.count)
                    if n > 0 {
                        let chunk = Array(buf[0..<n])
                        outBox.withLock { $0.append(contentsOf: chunk) }
                    }
                    else if n == 0 || errno != EINTR { break }
                }
            }
            grp.enter()
            let errR = errPipe[0]
            DispatchQueue.global().async {
                defer { close(errR); grp.leave() }
                var buf = [UInt8](repeating: 0, count: 4096)
                while true {
                    let n = Darwin.read(errR, &buf, buf.count)
                    if n > 0 {
                        let chunk = Array(buf[0..<n])
                        errBox.withLock { $0.append(contentsOf: chunk) }
                    }
                    else if n == 0 || errno != EINTR { break }
                }
            }

            let res = CLIVaultClient.executeInSandbox(
                cliName: cliName,
                profileHint: profileHint,
                explicitVLT: explicitVLT,
                args: args,
                callerCwd: cwd,
                stdinFD: -1,
                stdoutFD: outPipe[1],
                stderrFD: errPipe[1],
                interceptSignals: false,
                socketPath: sockPath
            )
            close(outPipe[1])
            close(errPipe[1])
            grp.wait()

            return res.map { code in
                (
                    code: code,
                    out: String(decoding: outBox.withLock { $0 }, as: UTF8.self),
                    err: String(decoding: errBox.withLock { $0 }, as: UTF8.self)
                )
            }
        }

        // 2. Test Daemon-Owned `gitctl.vlt` Sandbox Execution + Live Daemon-Side Redaction + SNI Dual-Domain Gateway + OAuth Refresh + Zero-Wipe
        expect(ProcessInspector.selfCodeSigningRequirementString != nil, "selfCodeSigningRequirementString must be valid")
        _ = upstreamRecorder.takeDialedHosts()
        guard case .success(let gitRun) = runViaDaemon(
            cliName: "gitctl",
            args: ["--mock-cli-child", "inspect-and-rotate"]
        ) else {
            fail("executeInSandbox gitctl.vlt failed")
        }
        expect(gitRun.code == 0, "gitctl inspect-and-rotate failed with code \(gitRun.code): out=\(gitRun.out) err=\(gitRun.err)")
        expect(!gitRun.out.contains("gho_RealSecretOAuthToken9876543210ABCDEF")
               && !gitRun.err.contains("gho_RealSecretOAuthToken9876543210ABCDEF"),
               "Daemon-side StreamingSecretRedactor leaked raw OAuth token to client stdout/stderr!")
        expect(gitRun.out.contains("[REDACTED]") && gitRun.err.contains("[REDACTED]") && gitRun.out.contains("demo-user"),
               "Daemon-side redaction corrupted output: out=\(gitRun.out)")
        expect(upstreamRecorder.takeDialedHosts() == ["api.git.example.com"],
               "Blocked/cleartext/mismatched-SNI probes must never dial upstream")
        expect(!testAudit.snapshot().contains(where: { $0.target.contains("privateMarker") || $0.command.contains("privateMarker") }),
               "Gateway logged an untrusted request target")
        expect((try! Data(contentsOf: URL(fileURLWithPath: testAudit.logPath))).range(of: Data("privateMarker".utf8)) == nil,
               "Gateway leaked untrusted request target bytes into audit database")

        let observedEphHome: String = {
            for line in gitRun.out.split(whereSeparator: \.isNewline) where line.hasPrefix("HOME=") {
                return String(line.dropFirst("HOME=".count))
            }
            return ""
        }()
        expect(!observedEphHome.isEmpty && !FileManager.default.fileExists(atPath: observedEphHome),
               "Daemon must zero-wipe and remove ephemeral HOME before executeInSandbox returns")
        expect(observedEphHome.hasPrefix(ramMnt + "/s-"),
               "Daemon executeInSandbox must materialize .vlt snapshot inside the 16 MB hidden RAM disk (got \(observedEphHome), expected prefix \(ramMnt)/s-)")

        // Verify `gitctl.vlt` on disk was automatically re-encrypted & hardware-sealed with rotated OAuth token inside the daemon!
        do {
            let (reloadedIDs, _) = try! VLTIdentityData.parseFile(at: nativeIdentityPath)
            let refreshedCipher = try! Data(contentsOf: URL(fileURLWithPath: ghVltPath))
            let (_, refreshedSeal) = GVLTSealEngine.stripAndInspectSeal(refreshedCipher, sealKeyPath: sealKeyPath)
            expect(refreshedSeal == .verified, "Auto-refreshed gitctl.vlt must carry a verified ML-DSA-87+P384 hardware seal")
            let refreshedPlain = try! VLTContainerEngine.decrypt(ageData: refreshedCipher, identities: reloadedIDs, laContext: nil, sealKeyPath: sealKeyPath)
            let refreshedPayload = try! VLTSnapshotPayload.decode(from: refreshedPlain)
            let refreshedText = String(decoding: refreshedPayload.files.first?.data ?? Data(), as: UTF8.self)
            expect(refreshedText.contains("gho_RotatedOAuthToken1111222233334444"),
                   "Daemon auto-refresh did not persist rotated OAuth token")
        }

        // Direct unit verification of Seatbelt filesystem/network/TTY boundaries, shared RAM-disk cross-session isolation, & `Darwin.openpty()`
        do {
            let unitWS = try! EphemeralSandboxWorkspace(snapshot: ghPayload, ramDiskManager: testRAMDisk)
            defer { unitWS.secureWipeAndRemove() }
            ramDev = testRAMDisk.mountedDeviceNode ?? ramDev
            var hostTmpSt = stat(), ramMntSt = stat(), ramSfs = statfs()
            expect(lstat(tmpRoot, &hostTmpSt) == 0 && lstat(ramMnt, &ramMntSt) == 0, "lstat on RAM disk mountpoint failed")
            expect(ramMntSt.st_dev != hostTmpSt.st_dev && (ramMntSt.st_mode & 0o777) == 0o700,
                   "16 MB RAM disk must have distinct st_dev and strict 0700 root mode")
            expect(statfs(ramMnt, &ramSfs) == 0
                   && (Int32(bitPattern: ramSfs.f_flags) & (MNT_DONTBROWSE | MNT_NOSUID | MNT_NODEV)) == (MNT_DONTBROWSE | MNT_NOSUID | MNT_NODEV),
                   "16 MB RAM disk must enforce MNT_DONTBROWSE | MNT_NOSUID | MNT_NODEV")
            expect(FileManager.default.fileExists(atPath: ramMnt + "/.metadata_never_index")
                   && FileManager.default.fileExists(atPath: ramMnt + "/.fseventsd/no_log"),
                   "16 MB RAM disk must install Spotlight & FSEvents block sentinels immediately upon mount")
            expect(unitWS.isBackedByRAMDisk && unitWS.rootDir.hasPrefix(ramMnt + "/s-"),
                   "EphemeralSandboxWorkspace must reside on the shared 16 MB hidden RAM disk")
            let unitGW = try! SNIDomainGatewaySession(
                vltFileName: "unit.vlt",
                allowedHosts: ["api.git.example.com"],
                isStillAuthorized: { true },
                onPolicyBlocked: { _ in },
                customUpstreamDialer: mockDialer
            )
            defer { unitGW.stop() }

            let materializedHostsPath = unitWS.homeDir + "/.config/gitctl/hosts.yml"
            var matSt = stat()
            expect(lstat(unitWS.homeDir, &matSt) == 0 && (matSt.st_mode & 0o777) == 0o700, "Ephemeral HOME must be 0700")
            expect(lstat(materializedHostsPath, &matSt) == 0 && (matSt.st_mode & 0o777) == 0o600, "Materialized hosts.yml must be 0600")
            func runSandbox(_ path: String, _ args: [String], cwd: String, control: Int32? = nil) -> Int32 {
                SeatbeltSandboxRunner.executeSandboxed(
                    resolvedExecutablePath: path, args: args, ephemeralHomeDir: unitWS.homeDir,
                    ephemeralTmpDir: unitWS.tmpDir, proxyPort: unitGW.proxyPort,
                    envVars: [], redactSecrets: [], callerCwd: cwd, allowedTTYOverride: .some(nil), controlFD: control,
                    isolateProcessGroup: true, interceptProcessSignals: false
                )
            }
            let hostDest = tmpRoot + "/copy-out"
            let workspaceDest = unitWS.tmpDir + "/internal"
            guard let rootPtr = realpath(tmpRoot, nil) else { fail("Project root") }
            let project = String(cString: rootPtr) + "/project"
            free(rootPtr)
            expect(mkdir(project, 0o700) == 0, "Project fixture")
            let publicFile = project + "/input"
            let marker = Data("ordinary-input".utf8)
            try! marker.write(to: URL(fileURLWithPath: publicFile))
            try! marker.write(to: URL(fileURLWithPath: project + "/.env"))
            expect(symlink(tmpRoot + "/external", project + "/alias") == 0, "Project symlink fixture")
            func runProject(_ executable: String, _ args: [String]) -> Int32 {
                let profile = SeatbeltSandboxProfile.generate(
                    ephemeralHomeDir: unitWS.homeDir, ephemeralTmpDir: unitWS.tmpDir,
                    resolvedExecutablePath: executable, approvedProjectCwd: project, proxyPort: unitGW.proxyPort
                )
                let result = runShell("/usr/bin/sandbox-exec", ["-p", profile, executable] + args)
                if args == [publicFile] {
                    expect(result.out == marker, "Project read failed: \(String(decoding: result.err, as: UTF8.self))")
                }
                return result.code
            }
            expect(runProject("/bin/cat", [publicFile]) == 0, "Project input must remain readable")
            expect(runProject("/bin/cat", [project + "/.env"]) != 0 && runProject("/bin/cat", [project + "/alias"]) != 0,
                   "Project configuration or external symlink readable")
            expect(runProject("/bin/cp", [materializedHostsPath, project + "/snapshot"]) != 0 &&
                   !FileManager.default.fileExists(atPath: project + "/snapshot"), "Approved project allowed snapshot copy")
            expect(runProject("/bin/cp", [materializedHostsPath, publicFile]) != 0 &&
                   (try! Data(contentsOf: URL(fileURLWithPath: publicFile))) == marker, "Project overwrite allowed")
            expect(runSandbox("/bin/cp", [materializedHostsPath, hostDest], cwd: tmpRoot) != 0 &&
                   !FileManager.default.fileExists(atPath: hostDest), "Sandbox wrote into host temporary directory")
            expect(runSandbox("/bin/cp", [materializedHostsPath, workspaceDest], cwd: tmpRoot) == 0,
                   "Private temp writes must work")
            expect(runSandbox("/bin/cat", [tmpRoot + "/external"], cwd: tmpRoot) != 0, "Host temp was readable")
            expect(runSandbox("/bin/cat", ["/dev/ptmx"], cwd: tmpRoot) != 0, "Agent could open a PTY")

            // Shared 16 MB RAM disk cross-sandbox isolation:
            //   1. Sandboxed child MUST NOT be able to `readdir` (`ls`) the shared RAM disk root (`ramMnt`),
            //   2. Sandboxed child MUST NOT be able to read a concurrent sibling sandbox's files on the same RAM disk!
            do {
                let siblingWS = try! EphemeralSandboxWorkspace(snapshot: ghPayload, ramDiskManager: testRAMDisk)
                defer { siblingWS.secureWipeAndRemove() }
                let siblingHosts = siblingWS.homeDir + "/.config/gitctl/hosts.yml"
                expect(FileManager.default.fileExists(atPath: siblingHosts), "Sibling RAM-disk workspace fixture missing")
                expect(runSandbox("/bin/ls", [ramMnt], cwd: tmpRoot) != 0,
                       "Seatbelt MUST block listing (`readdir`) the shared 16 MB RAM disk parent directory!")
                expect(runSandbox("/bin/cat", [siblingHosts], cwd: tmpRoot) != 0,
                       "Seatbelt MUST block reading a concurrent sibling session's file on the shared 16 MB RAM disk!")
            }
            var okPair: [Int32] = [-1, -1]
            expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &okPair) == 0, "Active control socket fixture")
            expect(runSandbox("/usr/bin/true", [], cwd: tmpRoot, control: okPair[0]) == 0, "Control watcher blocked a normal exit")
            close(okPair[0])
            close(okPair[1])

            var pair: [Int32] = [-1, -1]
            expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0, "Control socket fixture")
            close(pair[1])
            expect(runSandbox("/bin/sleep", ["2"], cwd: tmpRoot, control: pair[0]) == 128 + SIGKILL,
                   "Revocation failed to terminate a child")
            close(pair[0])

            let hostProbeSecret = VaultPaths.homeDir + "/.ssh/known_hosts"
            if FileManager.default.fileExists(atPath: hostProbeSecret) {
                expect(runSandbox("/bin/cat", [hostProbeSecret], cwd: tmpRoot) != 0,
                       "Seatbelt MUST block reading ~/.ssh/known_hosts inside sandbox!")
            }
            expect(runSandbox("/usr/bin/security", ["list-keychains"], cwd: tmpRoot) != 0,
                   "Seatbelt MUST block /usr/bin/security inside sandbox!")

            let rogueGateway = try! SNIDomainGatewaySession(
                vltFileName: "rogue.vlt",
                allowedHosts: ["api.github.com"],
                isStillAuthorized: { true },
                onPolicyBlocked: { _ in },
                customUpstreamDialer: mockDialer
            )
            defer { rogueGateway.stop() }
            expect(runSandbox("/usr/bin/nc", ["-z", "-w", "1", "127.0.0.1", String(rogueGateway.proxyPort)], cwd: tmpRoot) != 0,
                   "Seatbelt MUST block TCP connections to any port other than session proxyPort!")
            expect(runSandbox("/usr/bin/nc", ["-z", "-w", "2", "127.0.0.1", String(unitGW.proxyPort)], cwd: tmpRoot) == 0,
                   "Seatbelt must allow TCP connection to authorized session proxyPort")

            // Verify daemon disposable `Darwin.openpty()` (`useEphemeralPTY: true`):
            //   1. Child sees a real interactive TTY (`isatty == 1`, `tcsetattr` raw-mode works),
            //   2. `/dev/tty` and `/dev/ptmx` remain blocked inside Seatbelt,
            //   3. Interactive prompt WITHOUT trailing `\n` flushes within 25ms AND scrubs secrets via `masterFD -> StreamingSecretRedactor`!
            var ptyOutPipe: [Int32] = [-1, -1]
            expect(Darwin.pipe(&ptyOutPipe) == 0, "ptyOutPipe failed")
            let ptySecret = "gho_InteractiveOpenPTYSecret999988887777"
            let ptyOutBox = OSAllocatedUnfairLock(initialState: Data())
            let ptyGrp = DispatchGroup()
            ptyGrp.enter()
            let ptyReadFD = ptyOutPipe[0]
            DispatchQueue.global().async {
                defer { close(ptyReadFD); ptyGrp.leave() }
                var buf = [UInt8](repeating: 0, count: 4096)
                while true {
                    let n = Darwin.read(ptyReadFD, &buf, buf.count)
                    if n > 0 {
                        let chunk = Array(buf[0..<n])
                        ptyOutBox.withLock { $0.append(contentsOf: chunk) }
                    }
                    else if n == 0 || errno != EINTR { break }
                }
            }
            let ptyCode = SeatbeltSandboxRunner.executeSandboxed(
                resolvedExecutablePath: selfExecutablePath,
                args: ["--mock-cli-child", "check-openpty", ptySecret],
                ephemeralHomeDir: unitWS.homeDir,
                ephemeralTmpDir: unitWS.tmpDir,
                proxyPort: unitGW.proxyPort,
                envVars: [],
                redactSecrets: [Data(ptySecret.utf8)],
                callerCwd: tmpRoot,
                passthroughInteractiveTTY: false,
                useEphemeralPTY: true,
                initialWindowRows: 42,
                initialWindowCols: 132,
                stdinFD: -1,
                stdoutFD: ptyOutPipe[1],
                stderrFD: ptyOutPipe[1],
                isolateProcessGroup: true,
                interceptProcessSignals: false
            )
            close(ptyOutPipe[1])
            ptyGrp.wait()
            let ptyText = String(decoding: ptyOutBox.withLock { $0 }, as: UTF8.self)
            expect(ptyCode == 0, "openpty() sandboxed interactive test failed with code \(ptyCode): \(ptyText)")
            expect(!ptyText.contains(ptySecret) && ptyText.contains("OPENPTY_PROMPT=[REDACTED]"),
                   "openpty() masterFD failed to scrub secret on newline-free interactive prompt: \(ptyText)")
            expect(ptyText.contains("WINSZ=42x132"), "openpty() failed to propagate initial window size: \(ptyText)")

            // Interactive controlling-PTY raw-mode regression check for `沙盒录制` (`passthroughInteractiveTTY: true`)
            let ttyProc = Process()
            ttyProc.executableURL = URL(fileURLWithPath: "/usr/bin/script")
            ttyProc.arguments = [
                "-q", "/dev/null",
                selfExecutablePath, "--test-tty-child",
                unitWS.homeDir, unitWS.tmpDir, String(unitGW.proxyPort)
            ]
            ttyProc.standardInput = FileHandle.nullDevice
            ttyProc.standardOutput = FileHandle.nullDevice
            ttyProc.standardError = FileHandle.nullDevice
            try! ttyProc.run()
            let ttyWaitSem = DispatchSemaphore(value: 0)
            ttyProc.terminationHandler = { _ in ttyWaitSem.signal() }
            if ttyWaitSem.wait(timeout: .now() + .seconds(5)) == .timedOut {
                ttyProc.terminate()
                fail("Interactive PTY raw-mode child hung (likely SIGTTOU process-group bug)")
            }
            expect(ttyProc.terminationStatus == 0, "Interactive PTY raw-mode `/bin/stty raw -echo` inside Seatbelt failed with code \(ttyProc.terminationStatus)")

            // Crash-orphan sandbox workspace startup sweep verification
            let orphanParent = tmpRoot + "/orphan-sbx-parent"
            let orphanSnap = VLTSnapshotPayload(
                envVars: [],
                files: [VLTSnapshotFile(relativePath: ".config/tool/token", data: Data("orphan-secret-bytes".utf8), mode: 0o600)]
            )
            let orphanWS = try! EphemeralSandboxWorkspace(snapshot: orphanSnap, customTempParent: orphanParent)
            let orphanRootPath = orphanWS.rootDir
            expect(FileManager.default.fileExists(atPath: orphanRootPath + "/home/.config/tool/token"), "Orphan fixture missing")
            let sweptCount = EphemeralSandboxWorkspace.sweepOrphanWorkspaces(customTempParent: orphanParent)
            expect(sweptCount == 1 && !FileManager.default.fileExists(atPath: orphanRootPath),
                   "sweepOrphanWorkspaces failed to zero-wipe and remove orphan directory")

            let kbGuard = SecureKeyboardGuard(activateImmediately: true)
            kbGuard.disable()
            expect(!kbGuard.isActive, "SecureKeyboardGuard must release deterministically on disable()")
        }

        // Discovery-mode SNI gateway check (used during interactive `沙盒录制`)
        do {
            let discGW = try! SNIDomainGatewaySession(
                vltFileName: "discover.record",
                allowedHosts: [],
                discoveryMode: true,
                isStillAuthorized: { true },
                onPolicyBlocked: { _ in },
                customUpstreamDialer: mockDialer
            )
            defer { discGW.stop() }

            for host in ["auth.example.com", "api.example.com", "auth.example.com"] {
                let cfd = connectLoopbackGateway(port: discGW.proxyPort)
                defer { close(cfd) }
                let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
                _ = SocketIO.sendAll(fd: cfd, data: Data("CONNECT \(host):443 HTTP/1.1\r\nHost: \(host):443\r\n\r\n".utf8), deadlineNs: dl)
                let hdr = SystemProxyUpstreamDialer.readHTTPHeader(fd: cfd, maxBytes: 4096, deadlineNs: dl)
                expect(hdr?.header.hasPrefix("HTTP/1.1 200") == true, "Discovery mode must allow valid HTTPS CONNECT")
                _ = SocketIO.sendAll(fd: cfd, data: makeSyntheticTLSClientHello(sniHost: host), deadlineNs: dl)
                let reply = String(decoding: readAllUntilClose(fd: cfd), as: UTF8.self)
                expect(reply == "MOCK-TLS-UPSTREAM-OK:\(host)\n", "Discovery mode tunnel failed for \(host)")
            }
            _ = upstreamRecorder.takeDialedHosts()
            expect(discGW.recordedDomains() == ["auth.example.com", "api.example.com"],
                   "Unexpected recorded discovery domains: \(discGW.recordedDomains())")

            let badPlainFD = connectLoopbackGateway(port: discGW.proxyPort)
            defer { close(badPlainFD) }
            let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
            _ = SocketIO.sendAll(fd: badPlainFD, data: Data("GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\n\r\n".utf8), deadlineNs: dl)
            let plainResp = String(decoding: readAllUntilClose(fd: badPlainFD), as: UTF8.self)
            expect(plainResp.hasPrefix("HTTP/1.1 403"), "Discovery mode must still reject cleartext HTTP")
            expect(discGW.recordedDomains() == ["auth.example.com", "api.example.com"], "Blocked domain must not enter recordedDomains")
        }

        // 3. Test Two-Tier (`常规终端` vs `Agent`) Principal Isolation + Live Lifeline Disconnect & Lease Revocation!
        simulatedPosture.value = .agent
        expect(simulatedPosture.value.hudCallerLabel == "Agent", "Expected Agent label")
        guard case .success(let agentRun) = runViaDaemon(
            cliName: "gitctl",
            args: ["--mock-cli-child", "check-agent"]
        ) else { fail("Agent executeInSandbox gitctl.vlt failed") }
        expect(agentRun.code == 0 && agentRun.out.contains("AGENT_OK"),
               "Agent check-agent failed: code=\(agentRun.code) out=\(agentRun.out) err=\(agentRun.err)")
        if case .success = CLIVaultClient.send("DELETE_SECRET gitctl.vlt", socketPath: sockPath) {
            fail("Agent delete was authorized")
        }
        let midAudit = testAudit.snapshot()
        expect(midAudit.contains { $0.verifiedPrincipal.hasPrefix("terminal:self:") }, "Missing terminal:self: principal in audit log")
        expect(midAudit.contains { $0.verifiedPrincipal.hasPrefix("agent:self:") }, "Missing isolated agent:self: principal in audit log")
        simulatedPosture.value = .terminal

        // (3a) Live lease revocation (`leaseMgr.lockAll`) mid-command MUST immediately SIGKILL daemon child (`137`) & wipe HOME!
        do {
            var readyPipe: [Int32] = [-1, -1]
            expect(Darwin.pipe(&readyPipe) == 0, "readyPipe failed")
            let revokeCodeBox = OSAllocatedUnfairLock<Int32?>(initialState: nil)
            let doneSem = DispatchSemaphore(value: 0)
            let readyWrite = readyPipe[1]
            DispatchQueue.global().async {
                let r = CLIVaultClient.executeInSandbox(
                    cliName: "gitctl",
                    profileHint: nil,
                    explicitVLT: nil,
                    args: ["--mock-cli-child", "hold-connect"],
                    callerCwd: tmpRoot,
                    stdinFD: -1,
                    stdoutFD: readyWrite,
                    stderrFD: -1,
                    interceptSignals: false,
                    socketPath: sockPath
                )
                close(readyWrite)
                if case .success(let c) = r { revokeCodeBox.withLock { $0 = c } }
                doneSem.signal()
            }
            let readyDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 4_000_000_000
            let line = SocketIO.readLineStrict(fd: readyPipe[0], maxBytes: 512, deadlineNs: readyDL)
            close(readyPipe[0])
            expect(line?.hasPrefix("READY:") == true, "hold-connect child did not reach READY state: \(line ?? "nil")")
            let heldHome = String((line ?? "").dropFirst("READY:".count))
            leaseMgr.lockAll(reason: "session regression")
            expect(doneSem.wait(timeout: .now() + .seconds(3)) == .success, "Revoked sandbox session did not terminate promptly")
            expect(revokeCodeBox.withLock { $0 } == 128 + SIGKILL,
                   "Expected SIGKILL (137) on lease revocation, got \(String(describing: revokeCodeBox.withLock { $0 }))")
            expect(!heldHome.isEmpty && !FileManager.default.fileExists(atPath: heldHome),
                   "Revoked sandbox ephemeral HOME was not wiped immediately")
        }

        // (3b) Abrupt foreground lifeline disconnect (`externalAbortFD` / client `kill -9`) MUST immediately SIGKILL daemon child & wipe HOME!
        do {
            var readyPipe: [Int32] = [-1, -1]
            var abortPair: [Int32] = [-1, -1]
            expect(Darwin.pipe(&readyPipe) == 0 && Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &abortPair) == 0, "abort fixtures")
            let abortCodeBox = OSAllocatedUnfairLock<Int32?>(initialState: nil)
            let doneSem = DispatchSemaphore(value: 0)
            let readyWrite = readyPipe[1]
            let abortRead = abortPair[0]
            DispatchQueue.global().async {
                let r = CLIVaultClient.executeInSandbox(
                    cliName: "gitctl",
                    profileHint: nil,
                    explicitVLT: nil,
                    args: ["--mock-cli-child", "hold-connect"],
                    callerCwd: tmpRoot,
                    stdinFD: -1,
                    stdoutFD: readyWrite,
                    stderrFD: -1,
                    externalAbortFD: abortRead,
                    interceptSignals: false,
                    socketPath: sockPath
                )
                close(readyWrite)
                close(abortRead)
                if case .success(let c) = r { abortCodeBox.withLock { $0 = c } }
                doneSem.signal()
            }
            let readyDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 4_000_000_000
            let line = SocketIO.readLineStrict(fd: readyPipe[0], maxBytes: 512, deadlineNs: readyDL)
            close(readyPipe[0])
            expect(line?.hasPrefix("READY:") == true, "hold-connect child did not reach READY state: \(line ?? "nil")")
            let heldHome = String((line ?? "").dropFirst("READY:".count))
            close(abortPair[1]) // Simulate abrupt client termination / Ctrl+C exit
            expect(doneSem.wait(timeout: .now() + .seconds(3)) == .success, "Aborted lifeline session did not terminate promptly")
            expect(abortCodeBox.withLock { $0 } == 128 + SIGKILL,
                   "Expected SIGKILL (137) on lifeline disconnect, got \(String(describing: abortCodeBox.withLock { $0 }))")
            expect(!heldHome.isEmpty && !FileManager.default.fileExists(atPath: heldHome),
                   "Aborted lifeline ephemeral HOME was not wiped immediately")
        }

        // 4. Test Pre-Touch-ID Hardware Seal Tamper Rejection on `gitctl.vlt`
        let currentGHBytes = try! Data(contentsOf: URL(fileURLWithPath: ghVltPath))
        var diskCorruptedGH = currentGHBytes
        diskCorruptedGH[25] ^= 0x01
        try! FileSecurity.atomicWritePrivateFile(diskCorruptedGH, to: ghVltPath, mode: 0o600, dirMode: 0o700)
        if case .failure(.protocolError(let sealErr)) = runViaDaemon(
            cliName: "gitctl",
            args: ["--mock-cli-child", "check-agent"]
        ) {
            expect(sealErr.contains("seal verification failed"), "Expected hardware seal rejection on tampered gitctl.vlt, got: \(sealErr)")
        } else {
            fail("Tampered gitctl.vlt unexpectedly executed inside daemon sandbox")
        }
        try! FileSecurity.atomicWritePrivateFile(currentGHBytes, to: ghVltPath, mode: 0o600, dirMode: 0o700)

        // 5. Test Multi-Account `.vlt` Disambiguation & Wildcard `*.cloud.example.com` SNI Gateway (`cloud-alpha.vlt` vs `cloud-beta.vlt`)
        if case .failure(.protocolError(let ambigMsg)) = runViaDaemon(
            cliName: "cloudctl",
            args: ["--mock-cli-child", "check-cloud"]
        ) {
            expect(ambigMsg.contains("Multiple .vlt accounts matched"), "Expected multi-account ambiguity error, got: \(ambigMsg)")
        } else {
            fail("Ambiguous multi-account cloudctl call without profileHint/explicitVLT must fail closed")
        }

        for (prof, expectedAK, goneSK) in [
            ("alpha", "AKID_SYNTHETIC_ALPHA", "SECRET_SYNTHETIC_ALPHA_ABCDEFGHIJ"),
            ("beta", "AKID_SYNTHETIC_BETA", "SECRET_SYNTHETIC_BETA_ABCDEFGHIJ")
        ] {
            guard case .success(let cloudRun) = runViaDaemon(
                cliName: "cloudctl",
                profileHint: prof,
                args: ["--profile", prof, "--mock-cli-child", "check-cloud"]
            ) else { fail("executeInSandbox cloud-\(prof).vlt failed") }
            expect(cloudRun.code == 0, "cloud-\(prof).vlt check-cloud failed (\(cloudRun.code)): \(cloudRun.out) \(cloudRun.err)")
            expect(cloudRun.out.contains("AK=\(expectedAK)") && !cloudRun.out.contains(goneSK) && cloudRun.out.contains("SK=[REDACTED]"),
                   "Daemon must inject AK while redacting SK before stdout reaches client: \(cloudRun.out)")
            _ = upstreamRecorder.takeDialedHosts()
        }

        if case .success = CLIVaultClient.send("LOCK_SECRET gitctl.vlt", socketPath: sockPath) {} else { fail("LOCK_SECRET gitctl.vlt failed") }
        if case .success = CLIVaultClient.send("DELETE_SECRET cloud-alpha.vlt", socketPath: sockPath) {
            expect(!FileManager.default.fileExists(atPath: secretsDir + "/cloud-alpha.vlt"), "R4-H07: DELETE_SECRET did not unlink cloud-alpha.vlt")
            var stAli = stat()
            expect(lstat(shimBinDir + "/cloudctl", &stAli) == 0, "cloudctl shim must remain while cloud-beta.vlt still exists")
        } else { fail("R4-H07: DELETE_SECRET cloud-alpha.vlt failed") }
        if case .success = CLIVaultClient.send("DELETE_SECRET cloud-beta.vlt", socketPath: sockPath) {
            var stAli2 = stat()
            expect(lstat(shimBinDir + "/cloudctl", &stAli2) != 0, "cloudctl shim must be auto-pruned once last cloudctl .vlt is deleted")
        } else { fail("DELETE_SECRET cloud-beta.vlt failed") }
        if case .success = CLIVaultClient.send("STATUS", socketPath: sockPath) {} else { fail("STATUS failed") }
        if case .success = CLIVaultClient.send("LOCK", socketPath: sockPath) {} else { fail("LOCK failed") }
        for _ in 0..<40 where testRAMDisk.isMounted { usleep(50_000) }
        expect(!testRAMDisk.isMounted, "16 MB hidden RAM disk must auto-detach after fallback sessions finish (zero persistent mount points at idle)")

        let audit = testAudit.snapshot()
        expect(audit.contains { $0.outcome == .policyBlocked }, "Expected .policyBlocked events in audit log")
        expect(audit.contains { $0.outcome == .tamperedBlocked }, "Expected .tamperedBlocked events in audit log")
        expect(audit.contains { $0.outcome == .unlockedDevice }, "Incorrect unlocked device classification")
        if case .success(let response) = CLIVaultClient.send("HISTORY 5|cli||1", socketPath: sockPath) {
            let history = try! JSONDecoder().decode([AuditEvent].self, from: response)
            expect(!history.isEmpty && history.count <= 5, "CLI history limit")
        } else { fail("Verified CLI failed to read history") }

        server.stop()
        expect(!testRAMDisk.isMounted, "CLIVaultServer.stop() must unmount & eject the 16 MB hidden RAM disk when main program exits")
        var postStopDevSt = stat()
        expect(!ramDev.isEmpty && lstat(ramDev, &postStopDevSt) != 0,
               "Ejected 16 MB RAM disk device \(ramDev) must disappear from /dev on daemon exit")
        print("  OK: 16 MB Hidden Coexisting RAM Disk + 1:1 Env/Snapshot Routing + Seatbelt + Cert-Free TLS SNI Gateway + openpty() + Live Redaction + OAuth Auto-Refresh passed")
    }

    static func testAuditRegressions(tmpRoot: String, identityPath: String) {
        // H-07: Corrupt vault.json must enter .loadFailed and refuse createKey
        let corruptVaultPath = tmpRoot + "/corrupt-vault/vault.json"
        try! FileSecurity.atomicWritePrivateFile(Data("{not valid json".utf8), to: corruptVaultPath, mode: 0o600, dirMode: 0o700)
        let corruptStore = VaultKeyStore(
            vaultFilePath: corruptVaultPath,
            publicKeysDir: tmpRoot + "/corrupt-pubs"
        )
        if case .loadFailed = corruptStore.loadState {} else { fail("H-07: expected .loadFailed for corrupt vault.json") }
        do {
            _ = try corruptStore.createKey(name: "should-fail", algorithm: .ecdsaP384, protection: .unlockedDevice)
            fail("H-07: createKey must fail when vault.json failed to load")
        } catch {}

        // H-08: SingleInstanceLock exclusivity
        let lockPath = tmpRoot + "/lockdir/gv.lock"
        let l1 = SingleInstanceLock(lockPath: lockPath)
        let l2 = SingleInstanceLock(lockPath: lockPath)
        expect((try? l1.tryAcquire()) == true, "H-08: first lock acquire must succeed")
        expect((try? l2.tryAcquire()) == false, "H-08: second lock acquire must fail")
        l1.release()
        expect((try? l2.tryAcquire()) == true, "H-08: acquire after release must succeed")
        l2.release()

        // H-09: exclusiveCreate RENAME_EXCL must refuse overwrite
        let exclPath = tmpRoot + "/excl/secret.age"
        try! FileSecurity.atomicWritePrivateFile(Data("first".utf8), to: exclPath, mode: 0o600, dirMode: 0o700, exclusiveCreate: true)
        do {
            try FileSecurity.atomicWritePrivateFile(Data("second".utf8), to: exclPath, mode: 0o600, dirMode: 0o700, exclusiveCreate: true)
            fail("H-09: RENAME_EXCL must refuse overwriting existing file")
        } catch FileSecurityError.fileAlreadyExists {
            // expected
        } catch {
            fail("H-09: unexpected error \(error)")
        }

        // L-01: Strict RFC 4251 mpint decoding
        for badMPInt in [Data(), Data([0x80, 0x01]), Data([0x00]), Data([0x00, 0x01])] {
            do {
                _ = try SSHWireCodec.strictPositiveMPInt(badMPInt, fixedWidth: 32)
                fail("L-01: bad mpint unexpectedly accepted")
            } catch {}
        }
        expect((try? SSHWireCodec.strictPositiveMPInt(Data([0x00, 0x80]), fixedWidth: 4)) == Data([0x00, 0x00, 0x00, 0x80]), "L-01: valid mpint failed")

        // L-03: legacy age v1 headers must be rejected completely
        let fakeMAC = Data(repeating: 0xAA, count: 32).base64RawEncodedString()
        let badScryptHeader = Data("age-encryption.org/v1\n-> scrypt abc 10\n\n-> p256tagv2 aaaa bbbb\n\n--- \(fakeMAC)\n".utf8)
        do {
            _ = try VLTContainerEngine.parseHeader(from: badScryptHeader)
            fail("L-03: age v1 header must be rejected")
        } catch {}

        // L-09: Strict SSH algorithm identifier validation
        expect(SSHWireCodec.isValidSSHAlgorithmName("ssh-mldsa87-p384"), "L-09 valid alg rejected")
        expect(!SSHWireCodec.isValidSSHAlgorithmName("ssh mldsa\ninject"), "L-09 bad alg accepted")
        expect(!SSHWireCodec.isValidSSHAlgorithmName("SSH-UPPER"), "L-09 uppercase alg accepted")

        // M-07 & Phase 2 keep-alive whitelist (`0 / 15m / 1h / 6h / 24h`) + rememberTTL fail-closed validation
        expect(AuthLeaseManager.allowedDefaultTTLs == [0, 900, 3600, 21_600, 86_400], "allowedDefaultTTLs mismatch")
        expect(AuthLeaseManager.allowedBypassDurations == [300, 600, 900], "allowedBypassDurations mismatch")
        expect(AuthLeaseManager.maxCumulativeLeaseDuration == 86_400, "maxCumulativeLeaseDuration mismatch")
        let ud = UserDefaults.standard
        let prevSSH = ud.object(forKey: "glassvault.defaultSSHTTL")
        let prevCLI = ud.object(forKey: "glassvault.defaultCLITTL")
        defer {
            if let prevSSH { ud.set(prevSSH, forKey: "glassvault.defaultSSHTTL") } else { ud.removeObject(forKey: "glassvault.defaultSSHTTL") }
            if let prevCLI { ud.set(prevCLI, forKey: "glassvault.defaultCLITTL") } else { ud.removeObject(forKey: "glassvault.defaultCLITTL") }
        }
        let lm = AuthLeaseManager(installSystemObservers: false)
        for badTTL in [999_999.0, -5.0, 300.0, 450.0, 600.0, 12345.0] {
            ud.set(badTTL, forKey: "glassvault.defaultSSHTTL")
            ud.set(badTTL, forKey: "glassvault.defaultCLITTL")
            expect(lm.defaultSSHTTLSeconds == 0, "M-07: tampered SSH TTL \(badTTL) must fail closed to 0")
            expect(lm.defaultCLITTLSeconds == 0, "M-07: tampered CLI TTL \(badTTL) must fail closed to 0")
        }
        lm.rememberTTL(900, for: .sshKey)
        expect(lm.defaultSSHTTLSeconds == 900, "rememberTTL(900, .sshKey) failed")
        lm.rememberTTL(3600, for: .cliSecret)
        expect(lm.defaultCLITTLSeconds == 3600, "rememberTTL(3600, .cliSecret) failed")
        lm.rememberTTL(1200, for: .sshKey)
        expect(lm.defaultSSHTTLSeconds == 0, "rememberTTL out-of-whitelist must fail closed to 0")

        // Ensure identityPath still readable
        expect((try? VLTIdentityData.deriveVerifiedPQRecipient(fromIdentityFile: identityPath)) != nil, "H-06 re-check")

        print("  OK: all Codex Round 1 regression checks passed")
    }

    final class MockCancelDelegate: AuthFeedbackDelegate {
        var didPresent = false
        var didDismiss = false
        func presentEmbeddedApproval(
            _ request: ApprovalPresentationRequest,
            onResult: @escaping (ApprovalPresentationResult) -> Void
        ) -> UInt64 {
            didPresent = true
            DispatchQueue.global().async {
                onResult(.cancelled)
            }
            return 42
        }
        func dismissEmbeddedApproval(token: UInt64, restoreFocus: Bool) { didDismiss = true }
        func dismissAllApprovals() { didDismiss = true }
        func finishApprovalSession() {}
        func postUnlockedNotification(leaseID: UUID, resource: LeaseResource, caller: String, titleOverride: String?) {}
        func removeUnlockedNotification(leaseID: UUID) {}
        func clearAllNotifications() {}
    }

    final class MockOneTimeTTLDelegate: AuthFeedbackDelegate {
        let lock = OSAllocatedUnfairLock()
        var observedInitialTTLs: [TimeInterval] = []
        var simulatedUserClickTTL: TimeInterval? = nil

        func presentEmbeddedApproval(
            _ request: ApprovalPresentationRequest,
            onResult: @escaping (ApprovalPresentationResult) -> Void
        ) -> UInt64 {
            lock.lock()
            observedInitialTTLs.append(request.initialTTL)
            let clickOverride = simulatedUserClickTTL
            lock.unlock()
            DispatchQueue.global().async {
                if let clickOverride {
                    request.onTTLChanged(clickOverride)
                }
                onResult(.mounted)
            }
            return 77
        }
        func dismissEmbeddedApproval(token: UInt64, restoreFocus: Bool) {}
        func dismissAllApprovals() {}
        func finishApprovalSession() {}
        func postUnlockedNotification(leaseID: UUID, resource: LeaseResource, caller: String, titleOverride: String?) {}
        func removeUnlockedNotification(leaseID: UUID) {}
        func clearAllNotifications() {}
    }

    final class MockInCardRetryDelegate: AuthFeedbackDelegate {
        let lock = OSAllocatedUnfairLock()
        var presentCount = 0
        var dismissCount = 0
        var lastHint: String? = nil

        func presentEmbeddedApproval(
            _ request: ApprovalPresentationRequest,
            onResult: @escaping (ApprovalPresentationResult) -> Void
        ) -> UInt64 {
            lock.lock()
            presentCount += 1
            lastHint = request.promptHintText
            let tok = UInt64(presentCount)
            lock.unlock()
            DispatchQueue.global().async {
                onResult(.mounted)
            }
            return tok
        }

        func dismissEmbeddedApproval(token: UInt64, restoreFocus: Bool) {
            lock.lock()
            dismissCount += 1
            lock.unlock()
        }
        func dismissAllApprovals() {}
        func finishApprovalSession() {}
        func postUnlockedNotification(leaseID: UUID, resource: LeaseResource, caller: String, titleOverride: String?) {}
        func removeUnlockedNotification(leaseID: UUID) {}
        func clearAllNotifications() {}
    }

}
