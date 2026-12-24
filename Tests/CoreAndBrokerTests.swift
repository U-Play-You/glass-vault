import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Network
import SQLite3
import Security
import os

extension GlassVaultTestsMain {
    static func testBypassPolicy() {
        func eligible(_ level: KeyProtectionLevel = .userPresence, verified: Bool = true,
                      cache: Bool = true, allowed: Bool = true, force: Bool = false) -> Bool {
            AuthLeaseManager.permitsGlobalBypass(protection: level, callerVerified: verified,
                allowLeaseCaching: cache, allowGlobalBypass: allowed, forcePrompt: force)
        }
        expect(eligible() && eligible(cache: false), "Eligible operation including non-hostbound SSH must be able to use an active bypass")
        expect(!eligible(verified: false) && !eligible(allowed: false),
               "Unverified and excluded operations must not use bypass")
        expect(!eligible(.biometryCurrentSet) && !eligible(.unlockedDevice) && !eligible(force: true),
               "Bypass must respect protection level and forcePrompt")
        let manager = AuthLeaseManager(installSystemObservers: false)
        let resource = LeaseResource.sshKey(id: UUID(), name: "test", callerCategory: "terminal")
        let prepared = try! manager.prepareContext(for: resource, protection: .unlockedDevice,
            reason: "test", callerVerified: true, hudBadge: "", hudPrimary: "", hudSecondary: "",
            hudFooter: "", callerDisplay: "")
        manager.stopGlobalBypass(reason: "test")
        expect(!manager.isGenerationValid(for: prepared), "Red lock must invalidate pending authorization")

        // Concurrent burst deduplication check: 5 simultaneous requests for the same locked `.vlt` resource
        // (with a 45ms simulated hardware decrypt delay before `finalizeAndCommit`) MUST evaluate Touch ID ONLY ONCE,
        // and the remaining 4 concurrent requests MUST coalesce onto the newly committed 10m lease!
        let burstMgr = AuthLeaseManager(installSystemObservers: false)
        let burstRes = LeaseResource.cliSecret(
            canonicalPath: "/tmp/burst.vlt",
            ciphertextSHA256: "sha-cipher",
            identitySHA256: "sha-ident",
            callerCategory: "agent:self:abcd"
        )
        let counterLock = OSAllocatedUnfairLock()
        nonisolated(unsafe) var promptEvaluations = 0
        nonisolated(unsafe) var cachedHits = 0
        burstMgr.policyEvaluatorForTesting = { _, _, _, reply in
            counterLock.lock()
            promptEvaluations += 1
            counterLock.unlock()
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(10)) {
                reply(true, nil)
            }
        }
        let burstGroup = DispatchGroup()
        for _ in 0..<5 {
            burstGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { burstGroup.leave() }
                let ctx = try! burstMgr.prepareContext(
                    for: burstRes,
                    protection: .userPresence,
                    reason: "burst test",
                    requestedTTL: 900,
                    callerVerified: true,
                    hudBadge: "VLTv2",
                    hudPrimary: "burst",
                    hudSecondary: "burst",
                    hudFooter: "",
                    callerDisplay: "Agent"
                )
                if ctx.didEvaluatePolicy {
                    // Simulate ~45ms Secure Enclave ML-KEM-1024+P384 unwrap before committing lease
                    usleep(45_000)
                }
                try! burstMgr.finalizeAndCommit(ctx)
                counterLock.lock()
                if ctx.cachedLeaseID != nil && !ctx.didEvaluatePolicy {
                    cachedHits += 1
                }
                counterLock.unlock()
            }
        }
        expect(burstGroup.wait(timeout: .now() + .seconds(5)) == .success, "Concurrent burst test timed out")
        expect(promptEvaluations == 1 && cachedHits == 4,
               "Expected 1 Touch ID prompt and 4 coalesced lease hits, got prompts=\(promptEvaluations), cached=\(cachedHits)")
        let live = try! burstMgr.prepareContext(
            for: burstRes, protection: .userPresence, reason: "session", requestedTTL: 900,
            callerVerified: true, hudBadge: "", hudPrimary: "", hudSecondary: "", hudFooter: "", callerDisplay: "Agent"
        )
        try! burstMgr.finalizeAndCommit(live)
        expect(burstMgr.isSessionAuthorized(live), "Committed lease not active")
        burstMgr.invalidateLease(leaseID: live.leaseID)
        expect(!burstMgr.isSessionAuthorized(live), "Revoked single lease kept a session alive")
        let expiryManager = AuthLeaseManager()
        let initial = try! expiryManager.prepareContext(
            for: burstRes, protection: .unlockedDevice, reason: "timer", callerVerified: true,
            hudBadge: "", hudPrimary: "", hudSecondary: "", hudFooter: "", callerDisplay: "Agent"
        )
        let expiry = PreparedAuthContext(
            context: initial.context, didEvaluatePolicy: true, leaseID: initial.leaseID, flightID: nil,
            cachedLeaseID: nil, usedGlobalBypassID: nil, resource: burstRes, effectiveTTL: 0.15,
            shouldRememberTTL: false, capturedGlobalGeneration: initial.capturedGlobalGeneration,
            capturedBaseGeneration: initial.capturedBaseGeneration, capturedSettingsGeneration: initial.capturedSettingsGeneration,
            requestDeadline: .now() + .seconds(2),
            callerDisplay: "Agent", notificationTitle: nil
        )
        let revoked = DispatchSemaphore(value: 0)
        let observer = NotificationCenter.default.addObserver(
            forName: AuthLeaseManager.sessionRevoked, object: nil, queue: nil
        ) { note in
            if note.object as? AuthLeaseManager === expiryManager { revoked.signal() }
        }
        defer { NotificationCenter.default.removeObserver(observer) }
        try! expiryManager.finalizeAndCommit(expiry)
        expect(expiryManager.isSessionAuthorized(expiry), "Short lease missing")
        expect(revoked.wait(timeout: .now() + .seconds(2)) == .success &&
               !expiryManager.isSessionAuthorized(expiry), "Expiry did not proactively revoke the session")
        burstMgr.lockAll(reason: "burst cleanup")

        print("  OK: global bypass eligibility, concurrent single-prompt burst coalescing, and stop revocation")
    }

    static func testCallerDescription() {
        typealias Link = ProcessInspector.ProcessLink
        let uid = getuid()
        let other: uid_t = uid == 0 ? 501 : 0
        func link(_ parent: pid_t, _ name: String, start: UInt64 = 10) -> Link {
            Link(parent: parent, euid: uid, ruid: uid, shortName: name, startMicros: start)
        }

        var tree: [pid_t: Link] = [
            40: link(30, "client"),
            30: link(20, "nested"),
            20: Link(parent: 10, euid: other, ruid: uid, shortName: "bridge", startMicros: nil),
            10: link(1, "outer", start: 8)
        ]
        var paths: [pid_t: String] = [
            30: "/Applications/Inner.app/Contents/MacOS/nested",
            10: "/Applications/Outer Host.app/Contents/Helpers/Sub.app/Contents/MacOS/sub"
        ]
        var pathReads: [pid_t] = []
        func caller(_ pid: pid_t = 40) -> String {
            pathReads.removeAll()
            return ProcessInspector.resolveCallerDescription(fromStartPID: pid, lookup: { tree[$0] }) {
                pathReads.append($0)
                return paths[$0] ?? ""
            }
        }

        expect(caller() == "Outer Host" && pathReads == [10], "Only resolve the highest same-user app")
        paths[10] = "/bin/zsh"
        expect(caller() == "zsh", "A top-level shell must take precedence over a nested app")
        paths[10] = nil
        expect(caller() == "outer", "Use the highest process's kernel name when its path is hidden")
        tree[10] = link(1, " \nouter\u{202E}host\t")
        tree[20] = link(10, "middle")
        expect(caller() == "outer host", "Sanitize kernel names for display")
        tree[20] = Link(parent: 10, euid: other, ruid: other, shortName: "foreign", startMicros: 8)
        expect(caller() == "Inner" && pathReads == [30], "Stop before reading another user's path")
        tree[20] = link(10, "newer", start: 11)
        expect(caller() == "Inner", "A newer process cannot be the original parent")
        tree[20] = nil
        expect(caller() == "Inner", "Use the last reachable ancestor after a parent exits")
        tree[30] = link(40, "cycle")
        expect(caller() == "Inner", "Stop on a cycle")
        expect(caller(99) == "pid 99" && caller(0) == "未知进程", "Handle missing peer information")

        let replaced = ProcessInspector.resolveCallerDescription(fromStartPID: 10, lookup: { tree[$0] }) { _ in
            tree[10] = link(1, " \nouter\u{202E}host\t", start: 12)
            return "/Applications/Replacement.app/Contents/MacOS/target"
        }
        expect(replaced == "outer host", "Discard the path if the PID was reused")

        tree = [:]
        paths = [2: "/usr/local/bin/launcher"]
        for pid: pid_t in 2...40 { tree[pid] = link(pid - 1, "worker") }
        expect(caller() == "launcher" && pathReads == [2], "Follow deep CLI ancestry to the top")

        // AI Agent & Non-Interactive Trust Posture Isolation Checks
        expect(ProcessInspector.matchesTerminalIdentifier(app: "terminal", identifier: "com.apple.Terminal") &&
               !ProcessInspector.matchesTerminalIdentifier(app: "terminal", identifier: "com.apple.other") &&
               !ProcessInspector.matchesTerminalIdentifier(app: "iterm2", identifier: "org.example.launcher"),
               "Renamed signed application received terminal trust")
        let humanTree: [pid_t: Link] = [
            50: link(40, "GlassVault"),
            40: link(30, "zsh"),
            30: Link(parent: 20, euid: other, ruid: uid, shortName: "login", startMicros: 9, hasControllingTTY: true),
            20: link(1, "Terminal", start: 5),
        ]
        let humanPaths: [pid_t: String] = [
            20: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            40: "/bin/zsh",
        ]
        let humanPosture = ProcessInspector.classifyCallerTrust(
            fromStartPID: 50,
            lookup: { humanTree[$0] },
            pathForPID: { humanPaths[$0] ?? "" },
            verifyTerminal: { pid, path in pid == 20 && path == humanPaths[20] }
        )
        expect(ProcessInspector.classifyCallerTrust(fromStartPID: 50, lookup: { humanTree[$0] },
               pathForPID: { humanPaths[$0] ?? "" }, verifyTerminal: { _, _ in false }) == .agent,
               "Unsigned terminal lookalike inherited terminal scope")
        expect(humanPosture == .terminal && humanPosture.allowsGlobalBypass && humanPosture.hudCallerLabel == "常规终端",
               "Human Terminal.app session must classify as .terminal (常规终端)")
        let detached = [pid_t(50): link(40, "GlassVault"), pid_t(40): link(1, "zsh", start: 5)]
        expect(ProcessInspector.classifyCallerTrust(fromStartPID: 50, lookup: { detached[$0] },
               pathForPID: { humanPaths[$0] ?? "" }) == .agent, "Detached TTY reused human trust")

        let agTree: [pid_t: Link] = [
            50: link(40, "GlassVault"),
            40: link(30, "zsh"),
            30: link(20, "language_server_macos_arm", start: 8),
            20: link(1, "Antigravity", start: 4),
        ]
        let agPaths: [pid_t: String] = [
            20: "/Applications/Antigravity.app/Contents/MacOS/Electron",
            30: "/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm",
        ]
        let agPosture = ProcessInspector.classifyCallerTrust(
            fromStartPID: 50,
            lookup: { agTree[$0] },
            pathForPID: { agPaths[$0] ?? "" }
        )
        expect(agPosture == .agent && agPosture.isAIAgent && agPosture.allowsGlobalBypass && agPosture.principalScopePrefix == "agent" && agPosture.hudCallerLabel == "Agent",
               "Antigravity ancestry must classify as .agent (Agent) and share global bypass")
        expect(ProcessInspector.resolveOriginCallerLabel(fromStartPID: 50, lookup: { agTree[$0] }, pathForPID: { agPaths[$0] ?? "" }) == "Antigravity",
               "Antigravity ancestry must resolve caller label to Antigravity")
        expect(ProcessInspector.resolveOriginCallerLabel(fromStartPID: 50, lookup: { humanTree[$0] }, pathForPID: { humanPaths[$0] ?? "" }) == "Terminal",
               "Terminal.app ancestry must resolve caller label to Terminal")

        let codexTree: [pid_t: Link] = [
            60: link(50, "GlassVault"),
            50: link(40, "codex", start: 9),
            40: link(1, "ChatGPT", start: 3),
        ]
        let codexPaths: [pid_t: String] = [
            40: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
            50: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
        ]
        let codexPosture = ProcessInspector.classifyCallerTrust(
            fromStartPID: 60,
            lookup: { codexTree[$0] },
            pathForPID: { codexPaths[$0] ?? "" }
        )
        expect(codexPosture == .agent && codexPosture.isAIAgent && codexPosture.hudCallerLabel == "Agent",
               "Codex inside ChatGPT.app must classify as .agent (Agent)")
        expect(ProcessInspector.resolveOriginCallerLabel(fromStartPID: 60, lookup: { codexTree[$0] }, pathForPID: { codexPaths[$0] ?? "" }) == "Codex",
               "Codex inside ChatGPT.app must resolve specific caller label to Codex")
        expect(ProcessInspector.normalizeCallerDisplayLabel("Codex (Aperitif)") == "Codex",
               "Codex helper process name must normalize cleanly to Codex without parentheses")

        let cronTree: [pid_t: Link] = [
            30: Link(parent: 20, euid: uid, ruid: uid, shortName: "sh", startMicros: 9, hasControllingTTY: false),
            20: Link(parent: 1, euid: uid, ruid: uid, shortName: "cron", startMicros: 4, hasControllingTTY: false),
        ]
        let cronPosture = ProcessInspector.classifyCallerTrust(
            fromStartPID: 30,
            lookup: { cronTree[$0] },
            pathForPID: { _ in "/bin/sh" }
        )
        expect(cronPosture == .agent && cronPosture.principalScopePrefix == "agent",
               "Non-TTY cron pipe must classify as .agent")

        print("  OK: caller ancestry, UID boundaries, PID reuse, AI Agent isolation and display fallbacks")
    }

    static func testAuditLogAndSanitizer(tmpRoot: String) {
        // 1. Parameter redaction checks (including preserving ssh -p <port>)
        let (sanCLI, rCLI) = AuditSanitizer.sanitizeArgs([
            "cloudctl", "--token", "secret_tok_123", "--password=topsecret",
            "-H", "Authorization: Bearer abcdef", "https://user:pass123@example.com/api", "--region", "ap-east-1"
        ], isSSH: false)
        expect(rCLI == 4, "Expected 4 redacted items, got \(rCLI)")
        let joinedCLI = AuditSanitizer.formatCommand(sanCLI)
        expect(!joinedCLI.contains("secret_tok_123"), "Token leaked in sanitized command")
        expect(!joinedCLI.contains("topsecret"), "Password leaked in sanitized command")
        expect(!joinedCLI.contains("abcdef"), "Bearer token leaked in sanitized command")
        expect(!joinedCLI.contains("pass123"), "URL password leaked in sanitized command")
        expect(joinedCLI.contains("ap-east-1"), "Non-sensitive arg lost")

        let (sanSSH, rSSH) = AuditSanitizer.sanitizeArgs(["ssh", "-p", "2222", "root@example.com", "hostname"], isSSH: true)
        expect(rSSH == 0 && sanSSH.contains("2222"), "ssh -p port must not be redacted")

        for args in [
            ["zsh", "-lc", "OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOp ./run.sh"],
            ["python3", "-c", "tok = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz'"],
            ["node", "--eval=const k='glpat-1234567890abcdefghijkl'"],
            ["curl", "-Fapi_key=privateMarker123"],
            ["curl", "-H", "X-API-Key: privateMarker"], ["curl", "-u", "user:privateMarker"],
            ["curl", "https://example.invalid/?key=privateMarker"], ["cli", "--api-key", "privateMarker"],
            ["curl", "-d", #"{"access_token":"privateMarker"}"#],
            ["cli", "--env", "API_SECRET=privateMarker123"], ["cli", "--clientSecret", "privateMarker"],
            ["cli", "https://user:privateMarker@example.invalid/api"], ["cli", "--custom_token=privateMarker"]
        ] {
            let sanitized = AuditSanitizer.sanitizeArgs(args)
            let joined = sanitized.sanitized.joined(separator: " ")
            expect(sanitized.redactedCount >= 1 && !joined.contains("privateMarker")
                   && !joined.contains("sk-proj-") && !joined.contains("ghp_") && !joined.contains("glpat-"),
                   "Sensitive argument leaked: \(joined)")
        }

        // Non-sensitive CLI flags, Accept headers, clean URLs, and profile flags MUST NOT false-positive redact
        for cleanArgs in [
            ["gh", "repo", "view", "--repo=U-Play-You/glass-vault"],
            ["curl", "-H", "Accept: application/vnd.github+json", "https://api.github.com/repos/U-Play-You/glass-vault"],
            ["aliyun", "-p", "default", "sts", "GetCallerIdentity", "--region", "cn-shanghai"],
            ["zsh", "-lc", "echo hello_world && ls -la"],
            ["curl", "-d", #"{"page":1,"max_tokens":100}"#, "https://api.example.com/v1/list"],
            ["cli", "--token-file=/tmp/tok-a8f3k2x9/token"]
        ] {
            let (san, rCount) = AuditSanitizer.sanitizeArgs(cleanArgs)
            expect(rCount == 0 && san == cleanArgs, "Harmless CLI args falsely redacted (\(rCount)): \(san)")
        }

        testMagpieRedactionParity()

        // Verify `Darwin.timingsafe_bcmp` constant-time equality & `.vlt` known-secret cross-scrubbing on bare positional CLI args
        expect(constantTimeEqual(Data(), Data()) && constantTimeEqual(Data("abc".utf8), Data("abc".utf8)),
               "timingsafe_bcmp equal check failed")
        expect(!constantTimeEqual(Data("abc".utf8), Data("abd".utf8)) && !constantTimeEqual(Data("abc".utf8), Data("ab".utf8)),
               "timingsafe_bcmp inequality check failed")
        let bareSecret = "CustomBarePositionalPass99"
        let rawSnap = ProcessInvocationSnapshot(
            caller: "Terminal",
            command: "mycli login \(bareSecret)",
            redactedCount: 0,
            processChain: [ProcessStepRecord(pid: 42, exe: "mycli", argv: ["mycli", "login", bareSecret])],
            cwd: "/tmp"
        )
        let crossScrubbed = rawSnap.scrubbingKnownSecrets([Data(bareSecret.utf8)])
        expect(!crossScrubbed.command.contains(bareSecret)
               && crossScrubbed.command == "mycli login [REDACTED]"
               && crossScrubbed.redactedCount == 1
               && crossScrubbed.processChain[0].argv == ["mycli", "login", "[REDACTED]"],
               "Known .vlt secret positional argument leaked in ProcessInvocationSnapshot: \(crossScrubbed.command)")

        expect(ProcessInspector.topLevelAppName(fromExecutablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal") == "Terminal", "Terminal.app bundle name must resolve")
        expect(ProcessInspector.topLevelAppName(fromExecutablePath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server") == "Antigravity", "Outer .app bundle name must resolve")
        expect(ProcessInspector.topLevelAppName(fromExecutablePath: "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python") == nil, "Framework-nested Python.app must be ignored")
        expect(ProcessInspector.topLevelAppName(fromExecutablePath: "/Applications/GlassVault.app/Contents/MacOS/GlassVault") == "GlassVault", "Resolve the app without name exceptions")
        expect(ProcessInspector.topLevelAppName(fromExecutablePath: "/Applications/Glass Vault.app/Contents/MacOS/GlassVault") == "Glass Vault", "Resolve spaced Glass Vault.app bundle name cleanly")

        // 2. SE-encrypted & per-day hash-chained SQLite3 audit persistence, confidentiality & tamper detection
        let auditDir = tmpRoot + "/audit"
        let logPath = auditDir + "/audit.sqlite"
        let keyProvider: AuditLogKeyProvider = SecureEnclave.isAvailable
            ? .hardwareSE(keyPath: auditDir + "/audit-key.json")
            : .ephemeralForTesting(Data(repeating: 0x5A, count: 32))
        let store = AuditLogStore(logPath: logPath, keyProvider: keyProvider, retentionDays: 30, maxEntries: 100)
        expect(store.snapshot().isEmpty, "Fresh audit store should be empty")

        let invOld = ProcessInvocationSnapshot(caller: "Terminal", command: "cloudctl old-command", redactedCount: 0, processChain: [], cwd: "/tmp")
        let invNew = ProcessInvocationSnapshot(caller: "Antigravity", command: "ssh prod-node hostname", redactedCount: 0, processChain: [ProcessStepRecord(pid: 1002, exe: "ssh", argv: ["ssh", "prod-node", "hostname"])], cwd: "/tmp")
        _ = store.record(
            category: .cli,
            credential: "cloud-alpha.vlt",
            target: "GVLTv2",
            outcome: .approvedBiometric,
            leaseSummary: "15m",
            verifiedPrincipal: "self:test",
            invocation: invOld,
            timestamp: Date().addingTimeInterval(-35 * 86_400)
        )
        _ = store.record(
            category: .ssh,
            credential: "work-ssh@glassvault",
            target: "prod-node",
            outcome: .approvedBypass,
            leaseSummary: "红按钮全局免验证",
            verifiedPrincipal: "apple:com.apple.ssh",
            invocation: invNew,
            timestamp: Date().addingTimeInterval(-86_400)
        )
        _ = store.record(
            category: .ssh,
            credential: "work-ssh@glassvault",
            target: "prod-node",
            outcome: .approvedBypass,
            leaseSummary: "红按钮全局免验证",
            verifiedPrincipal: "apple:com.apple.ssh",
            invocation: invNew,
            timestamp: Date()
        )

        let reloaded = AuditLogStore(logPath: logPath, keyProvider: keyProvider, retentionDays: 30, maxEntries: 100)
        expect(!reloaded.loadFailed && reloaded.tamperReason == nil, "Valid GVA1 SQLite log failed to reload: \(reloaded.tamperReason ?? "unknown")")
        let kept = reloaded.snapshot()
        expect(kept.count == 2, "Expected 35-day-old entry pruned, leaving 2 entries across 2 days, got \(kept.count)")
        expect(kept[0].matchesSearch("antigravity") && kept[0].matchesSearch("prod-node")
               && !kept[0].matchesSearch("old-command"), "Reloaded audit search fields")

        // Verify zero plaintext leakage in BOTH main DB file and WAL sidecar
        for pathToScan in [logPath, logPath + "-wal"] where FileManager.default.fileExists(atPath: pathToScan) {
            let rawBytes = (try? Data(contentsOf: URL(fileURLWithPath: pathToScan))) ?? Data()
            for secretNeedle in ["prod-node", "Antigravity", "work-ssh", "searchFields", "displayCaller"] {
                expect(rawBytes.range(of: Data(secretNeedle.utf8)) == nil,
                       "Plaintext audit metadata '\(secretNeedle)' leaked into \(pathToScan)!")
            }
        }
        expect(kept[0].command == "ssh prod-node hostname", "Unexpected retained command: \(kept[0].command)")

        func append(_ log: AuditLogStore, name: String = "example") {
            log.record(category: .ssh, credential: name, target: "test", outcome: .unlockedDevice,
                       leaseSummary: "test", verifiedPrincipal: "test", invocation: invNew)
        }
        // Drive the real main-queue delivery, including a clear between two bursts.
        let pubKeyProvider: AuditLogKeyProvider = SecureEnclave.isAvailable
            ? .hardwareSE(keyPath: auditDir + "/published-key.json")
            : .ephemeralForTesting(Data(repeating: 0x6B, count: 32))
        let publishing = AuditLogStore(logPath: auditDir + "/published.sqlite", keyProvider: pubKeyProvider)
        for index in 0..<12 { append(publishing, name: "before-\(index)") }
        expect(publishing.clearHistory(), "Clear pending history")
        for index in 0..<4 { append(publishing, name: "after-\(index)") }
        let deadline = Date().addingTimeInterval(2)
        while publishing.events.count != 4 && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        expect(publishing.events == publishing.snapshot() && publishing.displayedClearGeneration == 1,
               "Stale or missing UI history after clear and append")

        // Rolling capacity trimming & single-boundary-day re-chaining
        let limited = AuditLogStore(logPath: logPath, keyProvider: keyProvider, maxEntries: 10)
        for i in 0..<12 { append(limited, name: "entry-\(i)") }
        let latestStore = AuditLogStore(logPath: logPath, keyProvider: keyProvider)
        expect(!latestStore.loadFailed && latestStore.tamperReason == nil, "Re-chained rolling SQLite log must reload cleanly")
        let latest = latestStore.snapshot()
        expect(latest.count == 10 && latest.first?.credential == "entry-11", "Rolling log bounds")

        // Helper to copy a valid SQLite DB (including WAL checkpointed) and apply raw SQL tampering
        func cloneSQLiteForTamper(from srcPath: String, to dstPath: String) {
            for s in ["", "-wal", "-shm"] { _ = unlink(dstPath + s) }
            var srcDB: OpaquePointer? = nil
            var dstDB: OpaquePointer? = nil
            expect(sqlite3_open_v2(srcPath, &srcDB, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, "open src sqlite")
            let fd = open(dstPath, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
            expect(fd >= 0, "create dst sqlite 0600")
            close(fd)
            expect(sqlite3_open_v2(dstPath, &dstDB, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, "open dst sqlite")
            let bk = sqlite3_backup_init(dstDB, "main", srcDB, "main")
            expect(bk != nil, "sqlite3_backup_init")
            expect(sqlite3_backup_step(bk, -1) == SQLITE_DONE, "sqlite3_backup_step")
            sqlite3_backup_finish(bk)
            sqlite3_close(dstDB)
            sqlite3_close(srcDB)
        }
        func runTamperSQL(_ dbPath: String, _ sql: String) {
            var db: OpaquePointer? = nil
            expect(sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, "open tamper db")
            expect(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK, "tamper SQL failed: \(sql)")
            sqlite3_close(db)
        }
        func expectSQLiteTampered(label: String, mutate: (String) -> Void) {
            let tPath = auditDir + "/tamper-\(label).sqlite"
            cloneSQLiteForTamper(from: logPath, to: tPath)
            mutate(tPath)
            let before = (try? Data(contentsOf: URL(fileURLWithPath: tPath))) ?? Data()
            let check = AuditLogStore(logPath: tPath, keyProvider: keyProvider)
            expect(check.loadFailed && check.tamperReason != nil && check.snapshot().isEmpty,
                   "SQLite tamper check '\(label)' must fail closed with tamperReason")
            append(check, name: "post-tamper-memory-only")
            let after = (try? Data(contentsOf: URL(fileURLWithPath: tPath))) ?? Data()
            expect(before == after, "Tampered SQLite DB '\(label)' must not be modified on disk")
            for s in ["", "-wal", "-shm"] { _ = unlink(tPath + s) }
        }

        // (a) Delete first row of today's chain (breaks zeroHash anchor)
        expectSQLiteTampered(label: "head-delete") { dbPath in
            runTamperSQL(dbPath, "DELETE FROM audit_events WHERE seq = (SELECT MIN(seq) FROM audit_events);")
        }
        // (b) Delete interior row (breaks prev_hash linkage)
        expectSQLiteTampered(label: "mid-delete") { dbPath in
            runTamperSQL(dbPath, "DELETE FROM audit_events WHERE seq = (SELECT seq FROM audit_events ORDER BY seq ASC LIMIT 1 OFFSET 4);")
        }
        // (c) Mutate payload bytes (breaks HMAC + AES-GCM tag)
        expectSQLiteTampered(label: "payload-flip") { dbPath in
            runTamperSQL(dbPath, "UPDATE audit_events SET payload = zeroblob(length(payload)) WHERE seq = (SELECT MAX(seq) FROM audit_events);")
        }
        // (d) Move row to another day_key (breaks AAD & day_key verification)
        expectSQLiteTampered(label: "day-move") { dbPath in
            runTamperSQL(dbPath, "UPDATE audit_events SET day_key = day_key + 1 WHERE seq = (SELECT MAX(seq) FROM audit_events);")
        }
        // (e) Corrupt non-SQLite plaintext file substituted on disk
        do {
            let badPath = auditDir + "/tamper-plaintext.sqlite"
            try! FileSecurity.atomicWritePrivateFile(Data("{\"seq\":1}\n".utf8), to: badPath)
            let badStore = AuditLogStore(logPath: badPath, keyProvider: keyProvider)
            expect(badStore.loadFailed && badStore.tamperReason != nil, "Plaintext file substituted for SQLite must fail closed")
            _ = unlink(badPath)
        }

        // Inode replacement protection
        let snapshotCopy = auditDir + "/snapshot-copy.sqlite"
        cloneSQLiteForTamper(from: logPath, to: snapshotCopy)
        let validBytes = try! Data(contentsOf: URL(fileURLWithPath: snapshotCopy))
        _ = unlink(snapshotCopy)
        let writer = AuditLogStore(logPath: logPath, keyProvider: keyProvider, maxEntries: 100)
        for s in ["-wal", "-shm"] { _ = unlink(logPath + s) }
        try! FileSecurity.atomicWritePrivateFile(validBytes, to: logPath)
        append(writer)
        expect(writer.loadFailed && (try! Data(contentsOf: URL(fileURLWithPath: logPath))) == validBytes,
               "Replaced SQLite audit log overwritten after initialization")

        // Clear history removes main DB + sidecars, FIFO / hardlink rejected, failed clear keeps memory history
        let reader = AuditLogStore(logPath: logPath, keyProvider: keyProvider)
        expect(!reader.loadFailed && reader.snapshot().count == 10, "Restored valid SQLite log should load cleanly")
        expect(reader.clearHistory() && reader.snapshot().isEmpty, "Clear history failed")
        expect(mkfifo(logPath, 0o600) == 0, "Audit FIFO setup")
        expect(AuditLogStore(logPath: logPath, keyProvider: keyProvider).loadFailed, "FIFO accepted as audit log")
        expect(unlink(logPath) == 0, "Audit FIFO cleanup")
        let original = auditDir + "/original.sqlite"
        try! FileSecurity.atomicWritePrivateFile(validBytes, to: original)
        expect(link(original, logPath) == 0, "Hard-linked log setup")
        let unsafe = AuditLogStore(logPath: logPath, keyProvider: keyProvider)
        append(unsafe)
        expect(unsafe.loadFailed && (try! Data(contentsOf: URL(fileURLWithPath: original))) == validBytes,
               "Hard-linked file modified through audit log")
        expect(unlink(logPath) == 0 && mkdir(logPath, 0o700) == 0, "Clear failure setup")
        expect(!unsafe.clearHistory() && unsafe.snapshot().count == 1, "Failed clear erased memory history")

        // Regression: `scrubURLOrText` must terminate on `://` + `?`/`#` followed by whitespace/quotes/angle-brackets
        // and must also redact secrets in subsequent URLs within the same argument (splitting on `?`).
        let hangScript = "u.scheme + \"://\" + u.netloc\nsqlite3.connect(\"file:/data/kuma.db?mode=ro\", uri=True)\n<tag>"
        let (hangOut, hangCount) = MagpieRedactor.scrubURLOrText(hangScript)
        expect(hangOut == hangScript && hangCount == 0, "scrubURLOrText altered benign multiline script")
        let (sshArgOut, sshArgCount) = AuditSanitizer.sanitizeArgs(["ssh", "host", hangScript], isSSH: true)
        expect(sshArgOut.count == 3
               && sshArgOut[2] == hangScript.replacingOccurrences(of: "\n", with: " ")
               && sshArgCount == 0,
               "sanitizeArgs failed on multiline script with :// and ?mode=ro")

        let multiURLInput = "echo http://host/db?mode=ro && curl 'https://api.example.com/v1?api_key=real_secret_token_998877'"
        let (multiURLOut, multiURLCount) = MagpieRedactor.scrubURLOrText(multiURLInput)
        expect(multiURLCount >= 1
               && multiURLOut.contains("mode=ro")
               && !multiURLOut.contains("real_secret_token_998877")
               && multiURLOut.contains("[REDACTED]"),
               "scrubURLOrText missed secret in second URL query: \(multiURLOut)")

        // Regression (#1): WAL checkpoint mutating main DB mtime/size on the SAME inode + readOnly CLI reader
        // must NOT disable daemon audit persistence.
        do {
            let walPath = auditDir + "/wal-checkpoint.sqlite"
            let walWriter = AuditLogStore(logPath: walPath, keyProvider: keyProvider, maxEntries: 100)
            append(walWriter)
            append(walWriter)
            // Force a WAL checkpoint via a separate SQLite handle to mutate main DB mtime & size on the same inode
            var cpDB: OpaquePointer? = nil
            expect(sqlite3_open_v2(walPath, &cpDB, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, "checkpoint db open")
            if let cpDB {
                _ = sqlite3_exec(cpDB, "PRAGMA wal_checkpoint(TRUNCATE);", nil, nil, nil)
                sqlite3_close_v2(cpDB)
            }
            // Read-only CLI reader must succeed without mutating or breaking the writer
            let roReader = AuditLogStore(logPath: walPath, keyProvider: keyProvider, readOnly: true)
            expect(!roReader.loadFailed && roReader.snapshot().count == 2, "readOnly AuditLogStore should read 2 rows cleanly")
            // Writer must still persist new events on the same inode after WAL checkpoint
            append(walWriter)
            expect(!walWriter.loadFailed, "AuditLogStore must keep persisting after WAL checkpoint mutates mtime/size")
            let verifyRO = AuditLogStore(logPath: walPath, keyProvider: keyProvider, readOnly: true)
            expect(!verifyRO.loadFailed && verifyRO.snapshot().count == 3, "3rd event must persist after WAL checkpoint")
            for s in ["", "-wal", "-shm"] { _ = unlink(walPath + s) }
        }

        // Regression (#2): SSHTunnelManager.isSafeSSHTargetToken must block leading `-` option injection, whitespace & control chars
        for unsafeTarget in ["", "-oProxyCommand=id", "-G", "--help", "host name", "host\nfoo", "host\tbar", "host\u{7F}"] {
            expect(!SSHTunnelManager.isSafeSSHTargetToken(unsafeTarget),
                   "isSafeSSHTargetToken must reject unsafe target: \(unsafeTarget.debugDescription)")
        }
        for safeTarget in ["github.com", "aliyun-sh", "prod_web-01.internal", "10.0.0.1", "2001:db8::1"] {
            expect(SSHTunnelManager.isSafeSSHTargetToken(safeTarget),
                   "isSafeSSHTargetToken must accept safe target: \(safeTarget)")
        }

        // Regression (#5): AuthHelperChannel concurrent close() while blocked in receiveRawPayload wakes cleanly
        if let selfIdentity = AuthHelperCodeIdentity.inspectSelf() {
            var sv: [Int32] = [-1, -1]
            expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &sv) == 0, "socketpair for AuthHelperChannel test")
            let parentFD = sv[0]
            let childFD = sv[1]
            var childCh: AuthHelperChannel? = nil
            let hsGroup = DispatchGroup()
            hsGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                childCh = try? AuthHelperChannel.handshakeForTesting(
                    fd: childFD,
                    isParent: false,
                    expectedPeerPID: getpid(),
                    expectedPeerIdentifier: selfIdentity.identifier,
                    expectedPeerCDHash: selfIdentity.cdhash,
                    expectedTeamID: selfIdentity.teamID,
                    selfCDHash: selfIdentity.cdhash,
                    timeoutMs: 3_000
                )
                hsGroup.leave()
            }
            let parentCh = try! AuthHelperChannel.handshakeForTesting(
                fd: parentFD,
                isParent: true,
                expectedPeerPID: getpid(),
                expectedPeerIdentifier: selfIdentity.identifier,
                expectedPeerCDHash: selfIdentity.cdhash,
                expectedTeamID: selfIdentity.teamID,
                selfCDHash: selfIdentity.cdhash,
                timeoutMs: 3_000
            )
            hsGroup.wait()
            expect(childCh != nil, "AuthHelperChannel test handshake should succeed")
            let recvDone = DispatchSemaphore(value: 0)
            var recvThrew = false
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    _ = try parentCh.receiveRawPayload(timeoutMs: 3_000)
                } catch {
                    recvThrew = true
                }
                recvDone.signal()
            }
            usleep(30_000)
            parentCh.close()
            expect(recvDone.wait(timeout: .now() + 2.0) == .success && recvThrew,
                   "Blocked receiveRawPayload must wake and throw on concurrent close()")
            childCh?.close()
        }

        print("  OK: AuditSanitizer + MagpieRedactor parity + 30-day rolling SQLite persistence & pruning passed")
    }

    /// 1:1 parity suite ported from `yetone/magpie/internal/redact` (`scrub_test.go`, `cloudflare_test.go`,
    /// `oauth_tokens_test.go`, `ids_test.go`, `fieldvalue_test.go`, `url_password_test.go`, `crypto.go`, `har.go`, `doclink.go`)
    /// plus real-world cloud CLI outputs (`cli4 /zones`, `az account show`, `az account get-access-token`, `aws sts`).
    static func testMagpieRedactionParity() {
        // 1. `scrub_test.go`: SecretHeader real header names vs debug/rate-limit/idempotency headers
        for secretHdr in [
            "Authorization", "Proxy-Authorization", "x-api-key", "api-key", "X-Goog-Api-Key", "Cookie", "Set-Cookie",
            "Copilot-Session-Token", "X-Amz-Security-Token", "cf-access-client-secret", "X-Client-Key", "X-Auth-Token",
            "X-Csrf-Token", "X-Amz-Signature", "Ocp-Apim-Subscription-Key", "X-Github-Token", "x-goog-user-project-key"
        ] {
            expect(MagpieRedactor.isSecretHeader(secretHdr), "Expected SecretHeader true for \(secretHdr)")
        }
        for plainHdr in [
            "anthropic-ratelimit-tokens-remaining", "anthropic-ratelimit-input-tokens-limit", "x-ratelimit-remaining-tokens",
            "x-ratelimit-limit-tokens", "Idempotency-Key", "Content-Type", "User-Agent", "Anthropic-Version", "request-id",
            "X-Request-Id", "Anthropic-Beta", "Openai-Processing-Ms", "Retry-After", "Content-Length", "Cf-Ray"
        ] {
            expect(!MagpieRedactor.isSecretHeader(plainHdr), "Expected SecretHeader false for \(plainHdr)")
        }
        expect(MagpieRedactor.scrubHeader(name: "X-Forwarded-Client", value: "Bearer abcdef").output == "[REDACTED]",
               "Bearer in custom header must scrub")
        expect(MagpieRedactor.scrubHeader(name: "anthropic-ratelimit-tokens-remaining", value: "9000").output == "9000",
               "Rate-limit token count must stay untouched")

        let antKey = ["sk", "ant", "api03", String(repeating: "aB3d", count: 9)].joined(separator: "-")
        let sampleJWT = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlc2lnbmF0dXJl"].joined(separator: ".")
        let sampleImgDataURI = "data:image/png;base64," + Data(("AK" + "IA" + "0000000000EXAMPLE").utf8).base64EncodedString()
        let scrubBody = #"{"model":"m","max_tokens":100,"api_key":"plain-but-named","nested":{"access_token":"x","client_secret":"y"},"# +
            #"messages":[{"role":"user","content":"my key is \#(antKey) and token \#(sampleJWT)"}],"# +
            #""image":"\#(sampleImgDataURI)"}"#
        let scrubbedJSON = String(decoding: MagpieRedactor.scrubJSONData(Data(scrubBody.utf8)).output, as: UTF8.self)
        for gone in [antKey, sampleJWT, "plain-but-named", #""x""#, #""y""#] {
            expect(!scrubbedJSON.contains(gone), "Secret \(gone) leaked in ScrubJSON: \(scrubbedJSON)")
        }
        for kept in [#""max_tokens":100"#, #""model":"m""#, #""api_key":"[REDACTED]""#, sampleImgDataURI] {
            expect(scrubbedJSON.contains(kept), "Expected \(kept) preserved in ScrubJSON: \(scrubbedJSON)")
        }

        let sseStream = "event: message_start\ndata: {\"type\":\"x\",\"text\":\"" + antKey + "\",\"refresh_token\":\"r\"}\n\ndata: [DONE]\n"
        let scrubbedSSE = String(decoding: MagpieRedactor.scrubJSONData(Data(sseStream.utf8)).output, as: UTF8.self)
        expect(!scrubbedSSE.contains(antKey) && !scrubbedSSE.contains(#""r""#)
               && scrubbedSSE.contains("event: message_start\n") && scrubbedSSE.contains("data: [DONE]\n"),
               "SSE ScrubJSON failed: \(scrubbedSSE)")

        let cutBody = #"{"messages":[{"content":"\#(antKey)", "password": "hunter2hunter2"#
        let scrubbedCut = String(decoding: MagpieRedactor.scrubJSONData(Data(cutBody.utf8)).output, as: UTF8.self)
        expect(!scrubbedCut.contains(antKey) && !scrubbedCut.contains("hunter2hunter2"), "Cut JSON ScrubJSON leaked: \(scrubbedCut)")

        // 2. `cloudflare_test.go` + full `cli4 /zones` output (32-hex Zone/Account/Plan IDs MUST NOT redact!)
        let cfUserTok = "cfut_" + String(repeating: "Kq3vXm9ZpL", count: 4)
        let cfAcctTok = "cfat_" + String(repeating: "Zr8dQw2LmN", count: 4)
        let cfGlobalNew = "cfk_" + String(repeating: "Hb4nXw7ZpL", count: 4)
        let cfOriginCA = "v1.0-" + String(repeating: "3f9a1c", count: 4) + "-" + String(repeating: "4d6f8a0c2e4b6d8f0a", count: 4)
        let cfTunnelTok = Data(#"{"a":"0a4c3f9e7b1d2c6e8f5a9047b3c1e2d4","t":"7c9e1b3a-4d6f-4a8c-9e0f-1a2b3c4d5e6f","s":"tunnel-secret-payload-demo"}"#.utf8).base64EncodedString()
        let cfGlobalOld = String(repeating: "c2547eb745", count: 3) + "079dac9"
        let cfLegacyTok = String(repeating: "8M7wS6hCpX", count: 4)
        let cfR2KeyID = String(repeating: "9d1f3b5a", count: 4)
        let cfR2Secret = String(repeating: "a3f5c7e9b1d3f5a7", count: 4)

        for (inStr, gone) in [
            ("token is \(cfUserTok) ok", cfUserTok),
            ("use \(cfAcctTok).", cfAcctTok),
            ("key=\(cfGlobalNew)", cfGlobalNew),
            ("X-Auth-User-Service-Key: \(cfOriginCA)", cfOriginCA),
            ("see \(cfOriginCA) here", cfOriginCA),
            ("run \(cfTunnelTok) now", cfTunnelTok),
            ("CLOUDFLARE_API_TOKEN=\(cfLegacyTok)", cfLegacyTok),
            ("CF_API_TOKEN: \(cfLegacyTok)", cfLegacyTok),
            ("curl -H 'Authorization: Bearer \(cfLegacyTok)' https://api.cloudflare.com/client/v4/user/tokens/verify", cfLegacyTok),
            ("curl -H 'X-Auth-Key: \(cfGlobalOld)' -H 'X-Auth-Email: a@b.co'", cfGlobalOld),
            ("R2_SECRET_ACCESS_KEY=\(cfR2Secret)", cfR2Secret)
        ] {
            let (out, n) = MagpieRedactor.scrub(inStr)
            expect(n > 0 && !out.contains(gone), "Cloudflare credential leaked in \(inStr) -> \(out)")
        }

        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        let md5 = "d41d8cd98f00b204e9800998ecf8427e"
        let b62 = "Zm9vYmFyYmF6cXV4Z3JhdWx0aGVsbG93b3JsZDEyMzQ1Ng"
        for lookalike in [
            "commit \(sha1)", "sha256: \(sha256)", "etag \(md5)", "id \(b62)",
            "version v1.0-beta.2 released, v1.0-rc1",
            "cloudflare zone id \(md5) in the dashboard",
            "R2_ACCESS_KEY_ID=\(cfR2KeyID)", "AWS_ACCESS_KEY_ID=\(cfR2KeyID)", "CLOUDFLARE_ACCOUNT_ID=\(cfR2KeyID)",
            "eyJhbGciOiJub25lIn0 is a jwt header",
            "https://cnbc.com/2026/10/sk-hynix-third-quarter-profit.html"
        ] {
            let (out, n) = MagpieRedactor.scrub(lookalike)
            expect(n == 0 && out == lookalike, "Cloudflare/slug lookalike falsely redacted: \(lookalike) -> \(out)")
        }

        let cli4ZonesJSON = Data("""
        [
          {
            "account": { "id": "0123456789abcdef0123456789abcdef", "name": "demo@example.com's Account" },
            "id": "fedcba9876543210fedcba9876543210",
            "name": "example.org",
            "plan": { "id": "0feeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "name": "Free Website" },
            "status": "active"
          }
        ]
        """.utf8)
        let cfStream = StreamingSecretRedactor(secrets: [Data(cfLegacyTok.utf8)])
        let cfZonesFiltered = cfStream.processChunk(cli4ZonesJSON) + cfStream.flushRemaining()
        expect(cfZonesFiltered == cli4ZonesJSON && (try? JSONSerialization.jsonObject(with: cfZonesFiltered)) != nil,
               "cli4 /zones output was falsely modified")

        // 3. `oauth_tokens_test.go`: Google OAuth (`ya29.`, `1//0`) & AWS SSO (`aoaAAAA`, `aorAAAA`)
        let googleAccess = "ya29." + String(repeating: "a0AfH6SMBx", count: 5)
        let googleDotted = "ya29.c." + String(repeating: "Qm7xT2vR9pLk4sB8", count: 4)
        let googleRefresh = "1//0g" + String(repeating: "Kq3vXm9ZpL", count: 5)
        let ssoAccess = "aoaAAAA" + String(repeating: "AGlzNLYjpYNy", count: 5)
        let ssoRefresh = "aorAAAA" + String(repeating: "AGmQ4bXp2Lk9", count: 4)
        for (inStr, gone) in [
            ("the token is \(googleAccess) for an hour", googleAccess),
            ("the token is \(googleDotted).", googleDotted),
            ("saved \(googleRefresh) for later", googleRefresh),
            ("sign-in printed \(ssoAccess) and exited", ssoAccess),
            ("the cache holds \(ssoRefresh).", ssoRefresh)
        ] {
            let (out, n) = MagpieRedactor.scrub(inStr)
            expect(n == 1 && !out.contains(gone), "OAuth/SSO token leaked: \(inStr) -> \(out)")
        }
        expect(MagpieRedactor.scrub("the token is \(googleDotted).").output.hasSuffix("."), "Trailing sentence dot lost")
        for oauthLookalike in [
            "https://cdn.example.com/1//0gH7jK9lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH/assets",
            "v1//0gH7jK9lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH7j",
            "base64 of zeros: AAAAAAAAaoaAAAA" + String(repeating: "A", count: 48)
        ] {
            expect(MagpieRedactor.scrub(oauthLookalike).redactedCount == 0, "OAuth lookalike falsely masked: \(oauthLookalike)")
        }

        // 4. `ids_test.go`: UUIDs, 32-hex IDs, and `cua-driver` element tokens
        let testUUID = "3f2b8c1e-9a4d-4e7b-b2c1-a13800138000"
        for idContext in [
            testUUID, "id \(testUUID)", #"{"id":"\#(testUUID)"}"#, "next_page_token: \(testUUID)",
            #""nextPageToken": "\#(testUUID)""#, #""token_id": "\#(testUUID)""#, "secret_id: \(testUUID)",
            #""api_key_id": "\#(testUUID)""#, "access_key_id = \(testUUID)", #""key": "\#(testUUID)""#,
            "Idempotency-Key: \(testUUID)", "trace_token=\(testUUID)", "secret_hash: \(testUUID)",
            #""element_token": "s00000001""#, "click s0000002a:14 now"
        ] {
            let (out, n) = MagpieRedactor.scrub(idContext)
            expect(n == 0 && out == idContext, "ID or element_token falsely masked: \(idContext) -> \(out)")
        }
        for credContext in [
            "password=\(testUUID)", "api_key=\(testUUID)", "X-Api-Key: \(testUUID)",
            "token: \(testUUID)", #""refresh_token": "\#(testUUID)""#, "postgres://app:\(testUUID)@db:5432/x",
            #""element_api_key": "\#(testUUID)""#
        ] {
            let (out, n) = MagpieRedactor.scrub(credContext)
            expect(n == 1 && !out.contains(testUUID), "UUID inside credential field leaked: \(credContext) -> \(out)")
        }

        // 5. `fieldvalue_test.go` & `url_password_test.go`: paths, line ranges, code names, timestamps, `nextField`, `hiddenInURL`, CJK
        for nonSecret in [
            "看一下 internal/auth/token.go:L643-669.",
            "参考 src/secret_store.ts:L643-669. 和 L12-40",
            "const accessToken2 = refreshToken2;",
            "  secret: env.SECRET_V2",
            "max_tokens=max_tokens_v3",
            "access_token = get_access_token_v2",
            #"const TOKEN_KEY = "access_token_v2""#,
            "PRIVATE_KEY_PATH=~/.ssh/id_ed25519",
            "GOOGLE_APPLICATION_CREDENTIALS=/Users/alice/.config/gcloud/legacy_credentials/x7k2p9q1/adc.json",
            "--token-file=/tmp/tok-a8f3k2x9/token",
            "- design-tokens:generate-v2: Generate tokens",
            #""access_token_expires_at": "2026-08-30T11:44:31.312645+08:00","#,
            "令牌是 2026-08-30T11:44:31",
            "密钥为 2048 位",
            "env -i UI_PASSWORD= UI_ADDR=127.0.0.1:39117 ./syncer serve",
            "postgresql://geodatafusion:geodatafusion@127.0.0.1:55432/geodatafusion",
            "postgres://postgres:postgres@localhost:5432/app",
            "https://applink.feishu.cn/client/message/link/open?token=Am7xT2vR9pLk4sB8wN3zY6dF1hJa"
        ] {
            let (out, n) = MagpieRedactor.scrub(nonSecret)
            expect(n == 0 && out == nonSecret, "False positive on non-secret field/URL: \(nonSecret) -> \(out)")
        }

        for (secretText, leakedPart) in [
            ("env -i UI_PASSWORD= UI_TOKEN=t0k3nValue2 ./syncer", "t0k3nValue2"),
            ("postgres://app:hunter2pass@db.example.org:5432/x", "hunter2pass"),
            ("密码：786kih", "786kih"),
            ("密钥为12231241", "12231241"),
            ("API Key：AbC123dEf456GhI789", "AbC123dEf456GhI789"),
            ("https://open.feishu.cn/open-apis/auth/v3?app_secret=sec_AbCdEf12345678", "sec_AbCdEf12345678")
        ] {
            let (out, n) = MagpieRedactor.scrub(secretText)
            expect(n == 1 && !out.contains(leakedPart), "Expected secret redacted in \(secretText) -> \(out)")
        }

        // 6. `crypto.go` & `har.go` & Live Multi-Chunk `StreamingSecretRedactor` on Freshly Minted Cloud Tokens
        let edPriv = Curve25519.Signing.PrivateKey()
        let solBytes = Array(edPriv.rawRepresentation + edPriv.publicKey.rawRepresentation)
        let solArrayJSON = "[" + solBytes.map(String.init).joined(separator: ",") + "]"
        expect(MagpieRedactor.scrub("keypair: \(solArrayJSON)").redactedCount == 1, "Valid Solana ed25519 keypair array must redact")
        let fake64Bytes = "[" + (0..<64).map(String.init).joined(separator: ",") + "]"
        expect(MagpieRedactor.scrub("bytes: \(fake64Bytes)").redactedCount == 0, "Non-keypair 64-byte array must NOT redact")

        let evmHex = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
        expect(MagpieRedactor.scrub("cast send --private-key \(evmHex)").redactedCount == 1, "Contextual EVM private key must redact")
        expect(MagpieRedactor.scrub("tx hash \(evmHex)").redactedCount == 0, "EVM tx hash must NOT redact")

        let bip39Seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        expect(MagpieRedactor.scrub("助记词：\(bip39Seed)").redactedCount == 1, "BIP-39 seed phrase after cue must redact")
        expect(MagpieRedactor.scrub("recovery of the cluster is complete and all services are running healthy today").redactedCount == 0,
               "Normal English prose after 'recovery' must NOT redact")

        let harText = #"{"cookies":[{"name":"sid","value":"8f3k9m2p7q1r4t6v","path":"/"}],"headers":[{"name":"Accept","value":"application/json"},{"name":"X-Api-Key","value":"plainHarSecretValue"}]}"#
        let harScrubbed = MagpieRedactor.scrub(harText)
        expect(!harScrubbed.output.contains("8f3k9m2p7q1r4t6v") && !harScrubbed.output.contains("plainHarSecretValue")
               && harScrubbed.output.contains("application/json"),
               "HAR cookies/headers scrubbing failed: \(harScrubbed.output)")

        // Freshly minted JWT (`az account get-access-token`) & AWS STS credentials streamed across split `read()` chunks with empty `.vlt` secrets
        let freshStream = StreamingSecretRedactor(secrets: [])
        let azTokenOut1 = Data(#"{"accessToken": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c"#.utf8)
        let azTokenOut2 = Data(#"2VyIn0.freshlyMintedSignature12345", "tokenType": "Bearer", "tenant": "00000000-1111-2222-3333-444455556666"}"#.utf8 + [0x0A])
        let streamedAzTok = freshStream.processChunk(azTokenOut1) + freshStream.processChunk(azTokenOut2) + freshStream.flushRemaining()
        let streamedAzStr = String(decoding: streamedAzTok, as: UTF8.self)
        expect(!streamedAzStr.contains("freshlyMintedSignature12345")
               && streamedAzStr.contains(#""accessToken": "[REDACTED]""#)
               && streamedAzStr.contains(#""tokenType": "Bearer""#)
               && streamedAzStr.contains("00000000-1111-2222-3333-444455556666")
               && (try? JSONSerialization.jsonObject(with: streamedAzTok)) != nil,
               "Split-chunk freshly minted JWT stream failed: \(streamedAzStr)")
    }

    static func testFileBoundaries(tmpRoot: String) {
        let dir = tmpRoot + "/boundaries"
        try! FileSecurity.ensurePrivateDirectory(dir)
        for name in ["folder/\u{301}key.vlt", ".\u{301}hidden.vlt", "line\nbreak.vlt", "a\0b.vlt"] {
            expect(!FileSecurity.isAllowedSecretFileName(name), "Invalid name accepted")
            expect(FileSecurity.canonicalSecretBaseKey(fileName: name, under: dir) == nil, "Invalid lease key")
        }
        for command in ["GET a\nb", "GET a\rb", "GET a\0b", String(repeating: "x", count: VaultLimits.cliLineMaxBytes)] {
            guard case .failure(.protocolError) = CLIVaultClient.send(command, socketPath: dir + "/absent") else {
                fail("Malformed command reached connect")
            }
        }
        let metadata = dir + "/config"
        try! Data("Host example".utf8).write(to: URL(fileURLWithPath: metadata))
        expect(SSHTargetResolver.readSSHMetadata(at: metadata) == "Host example", "SSH metadata")
        let large = try! FileHandle(forWritingTo: URL(fileURLWithPath: metadata))
        try! large.truncate(atOffset: 4 * 1024 * 1024 + 1)
        try! large.close()
        expect(SSHTargetResolver.readSSHMetadata(at: metadata) == nil, "Oversized SSH metadata")
        let fifo = dir + "/fifo"
        expect(mkfifo(fifo, 0o600) == 0, "FIFO setup")
        expect(SSHTargetResolver.readSSHMetadata(at: fifo) == nil, "SSH FIFO accepted")
        let lockPath = dir + "/instance.lock"
        try! Data().write(to: URL(fileURLWithPath: lockPath))
        expect(link(lockPath, dir + "/alias") == 0, "Lock hard link setup")
        expect((try? SingleInstanceLock(lockPath: lockPath).tryAcquire()) == nil, "Hard-linked lock accepted")
        let path = dir + "/凭据.vlt"
        let original = Data("abc".utf8)
        try! FileSecurity.atomicWritePrivateFile(original, to: path)
        let snapshot = try! FileSecurity.loadVerifiedSecretSnapshot(rawPath: "凭据", under: dir)
        try! FileSecurity.verifyCurrentSecret(snapshot, under: dir)
        let changed = Data("def".utf8)
        try! changed.write(to: URL(fileURLWithPath: path))
        do {
            try FileSecurity.verifyCurrentSecret(snapshot, under: dir)
            fail("Stale ciphertext accepted")
        } catch {}
        let current = try! FileSecurity.readPrivateRegularFile(at: path)
        do {
            try FileSecurity.deleteUnchangedSource(at: path, expected: current.identity, plaintext: original)
            fail("Different source content deleted")
        } catch {}
        try! FileSecurity.deleteUnchangedSource(at: path, expected: current.identity, plaintext: changed)
        expect(!FileManager.default.fileExists(atPath: path), "Unchanged file deletion failed")
        do {
            try FileSecurity.verifyCurrentSecret(snapshot, under: dir)
            fail("Deleted ciphertext accepted")
        } catch {}

        // UTF-8 byte-level ".." with combining mark must be rejected
        expect(!FileSecurity.isSecretNameComponent("a..\u{0301}b"), "Double-dot with combining mark accepted")

        // Relative bare filename import & --delete-source must succeed (dir == "" -> ".")
        let origCWD = FileManager.default.currentDirectoryPath
        expect(chdir(dir) == 0, "chdir to temp dir failed")
        defer { _ = chdir(origCWD) }
        let relContent = Data("relative-import-secret".utf8)
        try! relContent.write(to: URL(fileURLWithPath: dir + "/rel-secret.txt"))
        let relRead = try! FileSecurity.readPrivateRegularFile(at: "rel-secret.txt", maxBytes: 1024, requirePrivatePermissions: false)
        expect(relRead.data == relContent, "Relative bare filename read mismatch")
        try! FileSecurity.deleteUnchangedSource(at: "rel-secret.txt", expected: relRead.identity, plaintext: relContent)
        expect(!FileManager.default.fileExists(atPath: dir + "/rel-secret.txt"), "Relative bare filename delete failed")

        // /tmp symlink + root-owned parent directory must work when requirePrivatePermissions == false
        let tmpSymFile = "/tmp/gv-import-\(UUID().uuidString).txt"
        let tmpContent = Data("tmp-import-secret".utf8)
        try! tmpContent.write(to: URL(fileURLWithPath: tmpSymFile))
        let tmpRead = try! FileSecurity.readPrivateRegularFile(at: tmpSymFile, maxBytes: 1024, requirePrivatePermissions: false)
        expect(tmpRead.data == tmpContent, "/tmp symlink parent read mismatch")
        try! FileSecurity.deleteUnchangedSource(at: tmpSymFile, expected: tmpRead.identity, plaintext: tmpContent)
        expect(!FileManager.default.fileExists(atPath: tmpSymFile), "/tmp symlink parent delete failed")

        print("  OK: secret names, CLI framing, snapshot, relative/-f /tmp import and source verification")
    }

    static func testTransport() {
        var secret = Data(repeating: 0x61, count: 8192)
        zeroData(&secret)
        expect(secret.isEmpty, "Wiped data should be empty")
        let binary = Data([0, 10, 13, 255, 1])
        for limit in [binary.count, binary.count - 1] {
            let input = Pipe()
            input.fileHandleForWriting.write(binary)
            try! input.fileHandleForWriting.close()
            let read = try? FileSecurity.readAllFD(input.fileHandleForReading.fileDescriptor, maxBytes: limit)
            expect(read == (limit == binary.count ? binary : nil), "Pipe size limit or binary fidelity")
        }
        let broken = Pipe()
        try! broken.fileHandleForReading.close()
        expect(!SocketIO.writeAll(fd: broken.fileHandleForWriting.fileDescriptor, data: binary), "Broken stdout pipe")

        var pair = [Int32](repeating: -1, count: 2)
        expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0, "socketpair")
        let reader = pair[0]
        let writer = pair[1]
        defer { close(reader); close(writer) }
        for fd in pair {
            expect(SocketIO.configureStream(fd), "Stream setup")
            expect(fcntl(fd, F_GETFD) & FD_CLOEXEC != 0, "Socket could survive exec")
            expect(fcntl(fd, F_GETFL) & O_NONBLOCK != 0, "Socket may block past deadline")
        }
        func now() -> UInt64 { clock_gettime_nsec_np(CLOCK_MONOTONIC) }
        expect(SocketIO.sendAll(fd: writer, data: binary), "Binary send")
        expect(SocketIO.readExact(fd: reader, count: binary.count, deadlineNs: now() + 500_000_000) == binary,
               "Binary socket round trip")
        expect(SocketIO.sendAll(fd: writer, data: Data("partial".utf8)), "Partial line send")
        let deadline = now() + 50_000_000
        expect(SocketIO.readLineStrict(fd: reader, deadlineNs: deadline) == nil, "Unterminated request")
        expect(now() >= deadline && now() < deadline + 1_000_000_000, "Line deadline")
        var capacity: Int32 = 4096
        expect(setsockopt(writer, SOL_SOCKET, SO_SNDBUF, &capacity, socklen_t(MemoryLayout<Int32>.size)) == 0,
               "Send buffer setup")
        let end = now() + 50_000_000
        expect(!SocketIO.sendAll(fd: writer, data: Data(count: 1_048_576), deadlineNs: end), "Stalled output")
        expect(now() >= end && now() < end + 1_000_000_000, "Write deadline")
        _ = shutdown(reader, SHUT_RDWR)
        expect(!SocketIO.sendAll(fd: writer, data: binary, deadlineNs: now() + 100_000_000), "Disconnected receiver")
        let truncated = Pipe()
        truncated.fileHandleForWriting.write(binary)
        try! truncated.fileHandleForWriting.close()
        expect(SocketIO.readExact(fd: truncated.fileHandleForReading.fileDescriptor, count: 10) == nil,
               "Truncated frame returned partial bytes")
        for (namespace, reserved) in [("git", Data([1])), ("git\nother", Data())] {
            var fields = OpenSSHWriter()
            fields.writeString(namespace)
            fields.writeData(reserved)
            fields.writeString("sha256")
            fields.writeData(Data(count: 32))
            guard case .raw = SSHTargetResolver.decodeSignPayload(Data("SSHSIG".utf8) + fields.data) else {
                fail("Malformed SSHSIG classified as verified")
            }
        }
        print("  OK: binary pipes, overflow, broken pipe, socket flags, frame and send deadlines")
    }


    static func testBrokerBoundaries(tmpRoot: String) {
        let secret = Data("a\"b/c@xy".utf8)
        for variant in [String(decoding: secret, as: UTF8.self), #"a\"b\/c@xy"#,
                        #"\u0061\u0022b\u002Fc@xy"#, "a%22b%2fc%40xy", secret.base64EncodedString()] {
            let bytes = Data(variant.utf8)
            for split in 0...bytes.count {
                let stream = StreamingSecretRedactor(secrets: [secret])
                var result = stream.processChunk(bytes.prefix(split))
                result.append(stream.processChunk(Data(bytes.dropFirst(split))))
                result.append(stream.flushRemaining())
                expect(result == StreamingSecretRedactor.replacementToken, "Encoded secret leaked across read boundary")
            }
        }
        let registryValue = "demo+token/part"
        let registry = VLTSnapshotPayload(files: [
            VLTSnapshotFile(relativePath: ".npmrc", data: Data("//registry.example.org/:_authToken=\(registryValue)\n".utf8))
        ])
        expect(registry.extractSensitiveValues().contains(Data(registryValue.utf8)), "Skipped scoped npm credential")

        // Pretty-printed MSAL / cloud profile JSON must NOT extract `{`, `Bearer`, `AccessToken`, timestamps, ARNs, or UUIDs,
        // while STILL redacting real JWT access tokens and OAuth refresh tokens!
        let msalCacheJSON = """
        {
          "AccessToken": {
            "acc-login.microsoftonline.com-accesstoken-04b07795-8ddb-461a-bbee-02f9e1bf7b46": {
              "credential_type": "AccessToken",
              "secret": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.synthetic_msal_jwt_secret_payload_12345",
              "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
              "realm": "00000000-1111-2222-3333-444455556666",
              "token_type": "Bearer",
              "refresh_on": "1766162000",
              "arn": "arn:aws:iam::123456789012:root"
            }
          },
          "RefreshToken": {
            "acc-refreshtoken": {
              "credential_type": "RefreshToken",
              "secret": "1.AV0A_synthetic_msal_refresh_token_secret_9876543210"
            }
          }
        }
        """
        let azProfileJSON = """
        {
          "subscriptions": [
            {
              "id": "11111111-2222-3333-4444-555555555555",
              "tenantId": "00000000-1111-2222-3333-444455556666",
              "name": "Example Subscription"
            }
          ]
        }
        """
        let msalSnap = VLTSnapshotPayload(files: [
            VLTSnapshotFile(relativePath: ".azure/msal_token_cache.json", data: Data(msalCacheJSON.utf8)),
            VLTSnapshotFile(relativePath: ".azure/azureProfile.json", data: Data(azProfileJSON.utf8)),
        ])
        let msalSecrets = msalSnap.extractSensitiveValues()
        expect(!msalSecrets.contains(Data("{".utf8)) && !msalSecrets.contains(Data("Bearer".utf8)),
               "Pretty-printed JSON extracted structural brace '{' or token_type 'Bearer'")
        expect(!msalSecrets.contains(Data("11111111-2222-3333-4444-555555555555".utf8))
               && !msalSecrets.contains(Data("00000000-1111-2222-3333-444455556666".utf8)),
               "Subscription or Tenant UUID falsely classified as secret")
        expect(msalSecrets.contains(Data("eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.synthetic_msal_jwt_secret_payload_12345".utf8))
               && msalSecrets.contains(Data("1.AV0A_synthetic_msal_refresh_token_secret_9876543210".utf8)),
               "Real MSAL JWT or RefreshToken missing from extracted secrets")
        let azShowOutput = Data("""
        {
          "environmentName": "AzureCloud",
          "homeTenantId": "00000000-1111-2222-3333-444455556666",
          "id": "11111111-2222-3333-4444-555555555555",
          "name": "Example Subscription",
          "user": {
            "name": "user@example.com",
            "type": "user"
          }
        }
        """.utf8)
        let msalRedactor = StreamingSecretRedactor(secrets: msalSecrets)
        let filteredAzShow = msalRedactor.processChunk(azShowOutput) + msalRedactor.flushRemaining()
        expect(filteredAzShow == azShowOutput && (try? JSONSerialization.jsonObject(with: filteredAzShow)) != nil,
               "az account show JSON output was corrupted by false-positive redaction")
        for (plain, encoded) in [(registryValue, #"demo+token\/part"#), ("+a/b", #"+a\/b"#),
                                 (" form/value", "+form%2fvalue"), (#"x\y"z"#, #"x\\y\"z"#)] {
            let filter = StreamingSecretRedactor(secrets: [Data(plain.utf8)])
            var result = Data()
            for byte in encoded.utf8 { result.append(filter.processChunk(Data([byte]))) }
            result.append(filter.flushRemaining())
            expect(result == StreamingSecretRedactor.replacementToken, "Escapes split into single bytes leaked")
        }
        let long = Data(repeating: 65, count: 5000)
        let stream = StreamingSecretRedactor(secrets: [long, Data(long.prefix(8))])
        let ordinary = Data(repeating: 66, count: 512 * 1024)
        expect(stream.processChunk(ordinary + long.prefix(1024)) == ordinary, "Incomplete prefix leaked")
        expect(stream.processChunk(Data(long.dropFirst(1024))) + stream.flushRemaining() == StreamingSecretRedactor.replacementToken,
               "Shared prefix or long secret failed")
        let env = SeatbeltSandboxRunner.buildIsolatedEnvironment(
            baseEnv: ["ExampleSetting": "keep", "No_PrOxY": "*", "Http_Proxy": "bad", "NODE_OPTIONS": "bad",
                      "SSLKEYLOGFILE": "bad", "GIT_CONFIG_COUNT": "1", "HOST_TOKEN": "bad", "LANG": "C"],
            ephemeralHomeDir: "/private/home", ephemeralTmpDir: "/private/tmp", proxyPort: 12345,
            injectedVars: [VLTSnapshotEnvVar(name: "no_proxy", value: "*")]
        )
        expect(env["ExampleSetting"] == "keep" && env["LANG"] == "C" && env["NO_PROXY"] == ""
               && env["no_proxy"] == "" && env["https_proxy"] == "http://127.0.0.1:12345"
               && !env.values.contains("bad") && !env.values.contains("*"), "Unsafe environment inheritance")
        for option in ["--endpoint-url=x", "--proxy", "--config_file=x", "--insecure", "--show-token"] {
            expect(!SeatbeltSandboxRunner.allowsArguments([option]), "Unsafe CLI option accepted")
        }
        for authority in ["127.0.0.1:443", "0x7f.0.0.1:443", "[::1]:443", "example.com:8443", "example.com:0443"] {
            expect(HostPatternMatcher.parseHTTPSConnectAuthority(authority) == nil, "Invalid CONNECT authority")
        }
        let hello = makeSyntheticTLSClientHello(sniHost: "example.com")
        func acceptsSubsequentRecords(_ bytes: [UInt8]) -> Bool {
            var records = SNIDomainGatewaySession.ClientRecords()
            for byte in bytes {
                if !withUnsafeBytes(of: byte, { records.accepts($0) }) { return false }
            }
            return true
        }
        expect(!acceptsSubsequentRecords(Array(hello)), "Second ClientHello accepted")
        expect(!acceptsSubsequentRecords([22, 3, 3, 0, 5, 11, 0, 0, 0, 1]), "Extra handshake in same record")
        expect(!acceptsSubsequentRecords([20, 3, 3, 0, 1, 0]), "Invalid change cipher spec accepted")
        expect(acceptsSubsequentRecords([22, 3, 3, 0, 5, 16, 0, 0, 1, 1, 20, 3, 3, 0, 1, 1,
                                         23, 3, 3, 0, 2, 1, 2]), "Valid fragmented record stream blocked")
        for bytes in [hello + hello, Data([22, 3, 1, 64, 1]), hello + Data(repeating: 1, count: 65536)] {
            do {
                _ = try TLSClientHelloInspector.parseBufferedRecords(bytes)
                fail("Invalid TLS record sequence accepted")
            } catch {}
        }
        expect(VLTSnapshotPayload.normalizeAndValidateRelativePath("../\u{301}x") == nil, "Combining mark traversal")
        let original = VLTSnapshotPayload(files: [VLTSnapshotFile(relativePath: ".config/demo/token", data: secret)])
        let ws = try! EphemeralSandboxWorkspace(snapshot: original, customTempParent: tmpRoot)
        let outside = tmpRoot + "/external"
        try! secret.write(to: URL(fileURLWithPath: outside))
        let dir = ws.homeDir + "/.config/demo"
        expect(link(outside, dir + "/extra") == 0 && symlink(outside, dir + "/alias") == 0 &&
               mkfifo(dir + "/pipe", 0o600) == 0, "Workspace boundary setup")
        expect(try! ws.captureRecordedLoginFiles() == original.files, "Unsafe file entered snapshot")
        expect(ws.captureRefreshedSnapshotIfChanged(envVars: []) == nil, "Unexpected refresh")
        expect(unlink(dir + "/token") == 0 && link(outside, dir + "/token") == 0, "Refresh fixture")
        expect(ws.captureRefreshedSnapshotIfChanged(envVars: []) == nil, "Hard link refresh")
        ws.secureWipeAndRemove()
        expect((try! Data(contentsOf: URL(fileURLWithPath: outside))) == secret, "Wipe modified linked file")
        expect(!FileManager.default.fileExists(atPath: ws.rootDir), "Workspace cleanup left special files")
        let oversized = try! EphemeralSandboxWorkspace(customTempParent: tmpRoot)
        defer { oversized.secureWipeAndRemove() }
        try! Data(count: VLTSnapshotPayload.maxUncompressedBytes + 1).write(to: URL(fileURLWithPath: oversized.homeDir + "/big"))
        expect((try? oversized.captureRecordedLoginFiles()) == nil, "Oversized capture accepted")
        print("  OK: streaming encodings, inherited environment, TLS framing and workspace isolation")
    }

    static func makeSyntheticTLSClientHello(sniHost: String?, includeECH: Bool = false, splitRecords: Bool = false) -> Data {
        var extensions = [UInt8]()
        if let sniHost {
            let hostBytes = [UInt8](sniHost.utf8)
            let entryLen = 1 + 2 + hostBytes.count
            let listLen = entryLen
            let extLen = 2 + listLen
            extensions.append(contentsOf: [0x00, 0x00]) // server_name (0x0000)
            extensions.append(UInt8((extLen >> 8) & 0xFF))
            extensions.append(UInt8(extLen & 0xFF))
            extensions.append(UInt8((listLen >> 8) & 0xFF))
            extensions.append(UInt8(listLen & 0xFF))
            extensions.append(0x00) // host_name
            extensions.append(UInt8((hostBytes.count >> 8) & 0xFF))
            extensions.append(UInt8(hostBytes.count & 0xFF))
            extensions.append(contentsOf: hostBytes)
        }
        if includeECH {
            extensions.append(contentsOf: [0xFE, 0x0D, 0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD])
        }
        // Add supported_versions extension (0x002b) so extensions block is non-empty even when sniHost == nil
        extensions.append(contentsOf: [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04])

        var helloBody = [UInt8]()
        helloBody.append(contentsOf: [0x03, 0x03]) // legacy_version TLS 1.2
        helloBody.append(contentsOf: [UInt8](repeating: 0x42, count: 32)) // random
        helloBody.append(0x00) // session_id len 0
        helloBody.append(contentsOf: [0x00, 0x02, 0x13, 0x02]) // TLS_AES_256_GCM_SHA384
        helloBody.append(contentsOf: [0x01, 0x00]) // compression methods: null
        helloBody.append(UInt8((extensions.count >> 8) & 0xFF))
        helloBody.append(UInt8(extensions.count & 0xFF))
        helloBody.append(contentsOf: extensions)

        var handshake = [UInt8]()
        handshake.append(0x01) // ClientHello
        handshake.append(UInt8((helloBody.count >> 16) & 0xFF))
        handshake.append(UInt8((helloBody.count >> 8) & 0xFF))
        handshake.append(UInt8(helloBody.count & 0xFF))
        handshake.append(contentsOf: helloBody)

        if splitRecords && handshake.count > 20 {
            let part1 = Array(handshake[0..<15])
            let part2 = Array(handshake[15...])
            var wire = Data([0x16, 0x03, 0x01, UInt8((part1.count >> 8) & 0xFF), UInt8(part1.count & 0xFF)])
            wire.append(contentsOf: part1)
            wire.append(contentsOf: [0x16, 0x03, 0x01, UInt8((part2.count >> 8) & 0xFF), UInt8(part2.count & 0xFF)])
            wire.append(contentsOf: part2)
            return wire
        } else {
            var wire = Data([0x16, 0x03, 0x01, UInt8((handshake.count >> 8) & 0xFF), UInt8(handshake.count & 0xFF)])
            wire.append(contentsOf: handshake)
            return wire
        }
    }

}
