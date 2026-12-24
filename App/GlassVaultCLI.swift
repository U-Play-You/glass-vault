import Darwin
import Foundation
import LocalAuthentication

// MARK: - Async-Signal-Safe TTY Echo Restore Helper (R4-M03)

private var gSavedTermios = termios()
private var gHasSavedTermios: sig_atomic_t = 0

private func handleTTYInterruptSignal(_ sig: Int32) {
    if gHasSavedTermios != 0 {
        var restored = gSavedTermios
        _ = tcsetattr(STDIN_FILENO, TCSANOW, &restored)
        gHasSavedTermios = 0
        var nl: UInt8 = 0x0A
        _ = Darwin.write(STDERR_FILENO, &nl, 1)
    }
    Darwin.signal(sig, SIG_DFL)
    Darwin.raise(sig)
}


extension GlassVaultMain {
    // MARK: - CLI Dispatcher & Subcommands

    static func dispatchCLI(cmd: String, subArgs: [String]) -> Int32 {
        switch cmd {
        case "help", "--help", "-h":
            printUsage()
            return 0

        case "set", "--set":
            return runSetCommand(subArgs)

        case "record", "--record":
            return runRecordCommand(subArgs)

        case "get", "--get":
            fputs("glassvault: plaintext credential export ('get') is permanently disabled for all secrets.\n", stderr)
            fputs("glassvault: execute authorized CLI tools via 'glassvault run <cli> [args...]'.\n", stderr)
            return 1

        case "run", "--run", "exec", "--exec":
            return runManagedCLICommand(subArgs)

        case "list", "--list":
            guard subArgs.isEmpty else {
                fputs("glassvault: usage: glassvault list\n", stderr)
                return 2
            }
            return runListSecretsCommand()

        case "rm", "--rm":
            guard subArgs.count == 1 else {
                fputs("glassvault: usage: glassvault rm <name>\n", stderr)
                return 2
            }
            return runRemoveSecretCommand(subArgs[0])

        case "recipient", "--recipient":
            guard subArgs.isEmpty else {
                fputs("glassvault: usage: glassvault recipient\n", stderr)
                return 2
            }
            return runRecipientCommand()

        case "sync-shims", "--sync-shims":
            guard subArgs.isEmpty else {
                fputs("glassvault: usage: glassvault sync-shims\n", stderr)
                return 2
            }
            let synced = VLTSymlinkShimManager.syncShims()
            print("glassvault: synced ~/.local/bin shims: \(synced.sorted().joined(separator: ", "))")
            return 0

        case "ssh-ensure":
            return runSSHEnsureCommand(subArgs)

        case "install-bundle":
            guard subArgs.count == 2 else {
                SafeLog.stderr("glassvault: usage: glassvault install-bundle <staging.app> <dest.app>")
                return 2
            }
            let rc = Darwin.renamex_np(subArgs[0], subArgs[1], UInt32(RENAME_SWAP))
            if rc != 0 {
                let err = errno
                SafeLog.stderr("glassvault install-bundle: renamex_np(RENAME_SWAP) failed: \(String(cString: strerror(err)))")
                return 1
            }
            return 0

        case "login-item":
            let action = subArgs.first ?? "status"
            switch action {
            case "status":
                switch LaunchAtLoginManager.status {
                case .enabled: print("enabled")
                case .requiresApproval: print("requires-approval")
                case .notRegistered: print("not-registered")
                case .notFound: print("not-found")
                @unknown default: print("unknown")
                }
                return 0
            case "enable":
                do {
                    try LaunchAtLoginManager.setEnabled(true)
                    print("enabled")
                    return 0
                } catch {
                    SafeLog.stderr("glassvault login-item: \(error.localizedDescription)")
                    return 1
                }
            case "disable":
                do {
                    try LaunchAtLoginManager.setEnabled(false)
                    print("disabled")
                    return 0
                } catch {
                    SafeLog.stderr("glassvault login-item: \(error.localizedDescription)")
                    return 1
                }
            default:
                SafeLog.stderr("glassvault: usage: glassvault login-item [status|enable|disable]")
                return 2
            }

        case "lock", "--lock":
            guard subArgs.isEmpty else {
                fputs("glassvault: usage: glassvault lock\n", stderr)
                return 2
            }
            switch CLIVaultClient.send("LOCK", readTimeoutSec: 5) {
            case .success:
                print("glassvault: locked (all LAContext leases and active sandboxes invalidated)")
                return 0
            case .failure(.daemonNotRunning):
                print("glassvault: daemon not running (no active leases)")
                return 0
            case .failure(.daemonAuthFailed):
                fputs("glassvault: daemon peer authentication failed (LOCK not confirmed)\n", stderr)
                return 1
            case .failure(.communicationError(let msg)):
                fputs("glassvault: communication error (LOCK not confirmed): \(msg)\n", stderr)
                return 1
            case .failure(.protocolError(let msg)):
                fputs("glassvault: \(msg)\n", stderr)
                return 1
            }

        case "status", "--status":
            guard subArgs.isEmpty else {
                fputs("glassvault: usage: glassvault status\n", stderr)
                return 2
            }
            switch CLIVaultClient.send("STATUS", readTimeoutSec: 5) {
            case .success(let data):
                if let str = String(data: data, encoding: .utf8) {
                    print(str, terminator: "")
                }
                return 0
            case .failure(.daemonNotRunning):
                print("glassvault: daemon not running")
                return 1
            case .failure(.daemonAuthFailed):
                fputs("glassvault: daemon peer authentication failed\n", stderr)
                return 1
            case .failure(.communicationError(let msg)):
                fputs("glassvault: communication error: \(msg)\n", stderr)
                return 1
            case .failure(.protocolError(let msg)):
                fputs("glassvault: \(msg)\n", stderr)
                return 1
            }

        case "history", "--history":
            return runHistoryCommand(subArgs)

        case "list-keys", "--list-keys":
            guard subArgs.isEmpty else {
                fputs("glassvault: usage: glassvault list-keys\n", stderr)
                return 2
            }
            let store = VaultKeyStore(syncPublicKeyFilesOnLoad: false)
            if case .loadFailed(let reason) = store.loadState {
                fputs("glassvault list-keys: failed to load vault: \(reason)\n", stderr)
                return 1
            }
            for k in store.allKeys() {
                print("\(k.name)\t\(k.algorithm.shortBadge)\t\(k.sha256Fingerprint)\texposed=\(k.exposedToSSHAgent)")
            }
            return 0

        case "pubkey", "--pubkey":
            guard subArgs.count == 1 else {
                fputs("glassvault: usage: glassvault pubkey <key-name>\n", stderr)
                return 2
            }
            let store = VaultKeyStore(syncPublicKeyFilesOnLoad: false)
            if case .loadFailed(let reason) = store.loadState {
                fputs("glassvault pubkey: failed to load vault: \(reason)\n", stderr)
                return 1
            }
            guard let k = store.key(named: subArgs[0]) else {
                fputs("glassvault: key not found\n", stderr)
                return 1
            }
            print(k.openSSHPublicKeyLine)
            return 0

        default:
            fputs("glassvault: unknown command (run 'glassvault help' for usage)\n", stderr)
            return 2
        }
    }

    static func printUsage() {
        let usage = """
        GlassVault — Hardware Secure Enclave SSH Agent & Seatbelt-Sandboxed .vlt Snapshot Vault (ML-KEM-1024 + P-384 · 256-bit)

        Usage:
          glassvault record <name> --cli <cmd> [--domains <d1,d2>] \\
                                   [--account <tag>] [--label <text>] [--protection <touchid|biometry|unlocked>] [--force] [-- <login-args...>]
                                    Run an interactive CLI login inside an isolated Seatbelt sandbox (Keychain blocked),
                                    using the CLI installed in GlassVault's Managed Brew Store (/opt/vbrew),
                                    auto-discover accessed HTTPS domains, diff S1 - S0 files, and seal into <name>.vlt
          glassvault set <name> --cli <cmd> --domains <d1,d2> \\
                                [--account <tag>] [--label <text>] [--protection <touchid|biometry|unlocked>] \\
                                [--env-name <VAR>] [--env <VAR=VAL>] [--snapshot-file <relPath=localFile>] [-f <file>] [--force] [--delete-source]
                                    Encrypt environment variables or snapshot files + dual-locked allowed domains into
                                    ~/.local/share/glassvault/secrets/<name>.vlt (CLI must reside in /opt/vbrew)
          glassvault run [--vlt <file.vlt>] [--account <tag>] <cli> [args...]
                                    Execute a CLI tool inside an ephemeral 0700 Seatbelt sandbox routed exclusively
                                    through GlassVault's cert-free HTTP CONNECT + TLS SNI domain gateway with live redaction
          glassvault list           List self-contained .vlt accounts, seal status, and allowed domains
          glassvault sync-shims     Reconcile automatic ~/.local/bin/<cli> symlinks
          glassvault rm <name>      Delete .vlt secret and immediately revoke its active leases
          glassvault recipient      Print verified hardware SE ML-KEM-1024+P384 public recipient
          glassvault lock           Immediately invalidate all active LAContext leases and sandbox sessions
          glassvault status         Show active LAContext leases and remaining TTL
          glassvault history [-n 30] [--type cli|ssh|git] [--cred NAME] [--json]
                                    Show local credential usage history
          glassvault list-keys      List hardware SE SSH keys
          glassvault pubkey <name>  Print OpenSSH public key line for an SSH key
        """
        print(usage)
    }

    private static func normalizeNewVLTName(_ raw: String) -> (name: String?, error: String?) {
        let clean = SSHWireCodec.sanitizeSingleLineText(raw)
        guard clean == raw else {
            return (nil, "secret name contains disallowed control or whitespace characters")
        }
        guard FileSecurity.isSecretNameComponent(clean) else {
            return (nil, "invalid secret name")
        }
        if clean.hasSuffix(".age") || clean.hasSuffix(".gvlt") {
            return (nil, "creates self-contained .vlt files only; omit .age/.gvlt or use .vlt")
        }
        if clean.hasSuffix(VaultPaths.secretFileExtension) {
            return (clean, nil)
        }
        return (clean + VaultPaths.secretFileExtension, nil)
    }

    private static func parseProtectionFlag(_ raw: String) -> KeyProtectionLevel? {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "user_presence", "touchid", "presence":
            return .userPresence
        case "biometry_current_set", "biometry", "strict":
            return .biometryCurrentSet
        case "unlocked_device", "unlocked", "none":
            return .unlockedDevice
        default:
            return nil
        }
    }

    private static func buildPolicyFromCLIFlags(
        cliName: String?,
        profileName: String?,
        accountLabel: String?,
        domains: [String],
        protection: KeyProtectionLevel = .userPresence
    ) -> (policy: VLTPolicy?, error: String?) {
        guard let c = cliName, !c.isEmpty, !domains.isEmpty else {
            return (nil, "specify --cli <cmd> and --domains <d1,d2>")
        }
        guard let bin = VLTPolicy.resolveManagedExecutablePath(forCLI: c) else {
            return (nil, "CLI '\(c)' is not installed in GlassVault's Managed Brew Store (\(ManagedBrewStore.defaultPrefix)); install it via Glass Vault -> 托管 CLI 仓库")
        }
        let policy = VLTPolicy(
            cli: c,
            executablePath: bin,
            profile: profileName,
            accountLabel: accountLabel,
            allowedHosts: domains,
            protection: protection
        )
        do {
            let exeSnap = try policy.validateExecutableSnapshotOnDisk(
                enforceBoundIdentity: false,
                requireManagedStore: true
            )
            return (policy.withExecutableIdentity(exeSnap.identity), nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    private static func sealAndWriteVLT(
        payload: VLTSnapshotPayload,
        policy: VLTPolicy,
        finalName: String,
        forceOverwrite: Bool
    ) throws -> Int {
        let request = VaultAccountService.SaveRequest(
            finalName: finalName,
            policy: policy,
            newPayload: payload,
            authReason: "封签并保存 \(finalName) 的硬件封条",
            forceOverwrite: forceOverwrite
        )
        let saved = try VaultAccountService.saveAccount(request)
        if forceOverwrite {
            _ = CLIVaultClient.send("LOCK_SECRET \(finalName)", readTimeoutSec: 3)
        }
        return saved.encryptedBytes
    }

    // MARK: `glassvault record` (Interactive Seatbelt Login Snapshot Recorder)

    private static func runRecordCommand(_ subArgs: [String]) -> Int32 {
        if ProcessInspector.classifyCallerTrust(fromStartPID: getpid()) == .agent {
            fputs("glassvault record: recording .vlt accounts is forbidden from Agent session\n", stderr)
            return 1
        }
        guard isatty(STDIN_FILENO) != 0 else {
            fputs("glassvault record: requires an interactive terminal TTY\n", stderr)
            return 1
        }

        var nameArg: String? = nil
        var cliName: String? = nil
        var profileName: String? = nil
        var accountLabel: String? = nil
        var protection: KeyProtectionLevel = .userPresence
        var domains: [String] = []
        var forceOverwrite = false
        var explicitLoginArgs: [String] = []

        var i = 0
        while i < subArgs.count {
            let a = subArgs[i]
            if a == "--" {
                explicitLoginArgs = Array(subArgs.dropFirst(i + 1))
                break
            }
            switch a {
            case "--force":
                forceOverwrite = true
                i += 1
            case "--cli":
                guard i + 1 < subArgs.count else { fputs("glassvault record: missing value for --cli\n", stderr); return 2 }
                cliName = subArgs[i + 1]
                i += 2
            case "--profile", "--account":
                guard i + 1 < subArgs.count else { fputs("glassvault record: missing value for --profile\n", stderr); return 2 }
                profileName = subArgs[i + 1]
                i += 2
            case "--label":
                guard i + 1 < subArgs.count else { fputs("glassvault record: missing value for --label\n", stderr); return 2 }
                accountLabel = subArgs[i + 1]
                i += 2
            case "--protection":
                guard i + 1 < subArgs.count, let parsed = parseProtectionFlag(subArgs[i + 1]) else {
                    fputs("glassvault record: invalid --protection (use touchid, biometry, or unlocked)\n", stderr)
                    return 2
                }
                protection = parsed
                i += 2
            case "--domains":
                guard i + 1 < subArgs.count else { fputs("glassvault record: missing value for --domains\n", stderr); return 2 }
                domains = subArgs[i + 1]
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                    .filter { !$0.isEmpty }
                i += 2
            default:
                if a.hasPrefix("-") {
                    fputs("glassvault record: unknown option '\(a)' (place CLI login flags after '--')\n", stderr)
                    return 2
                }
                if nameArg == nil {
                    nameArg = a
                } else {
                    fputs("glassvault record: unexpected extra argument '\(a)'\n", stderr)
                    return 2
                }
                i += 1
            }
        }

        guard let rawName = nameArg, let cName = cliName, !cName.isEmpty else {
            fputs("glassvault record: usage: glassvault record <name> --cli <cmd> [--domains <d1,d2>] [--force] [-- <login-args...>]\n", stderr)
            return 2
        }
        let normResult = normalizeNewVLTName(rawName)
        guard let finalName = normResult.name else {
            fputs("glassvault record: \(normResult.error ?? "invalid secret name")\n", stderr)
            return 2
        }
        guard let resolvedBin = VLTPolicy.resolveManagedExecutablePath(forCLI: cName) else {
            fputs("glassvault record: CLI '\(cName)' is not installed in GlassVault's Managed Brew Store (\(ManagedBrewStore.defaultPrefix)); install it via Glass Vault -> 托管 CLI 仓库\n", stderr)
            return 2
        }

        let loginArgs = explicitLoginArgs.isEmpty ? ["login"] : explicitLoginArgs

        do {
            let recRes = try SandboxLoginRecorder.recordInteractiveInCurrentTTY(
                cli: cName,
                executablePath: resolvedBin,
                profile: profileName,
                loginArgs: loginArgs,
                requireManagedStore: true
            )
            guard !recRes.files.isEmpty else {
                fputs("glassvault record: sandbox login exited with code \(recRes.exitCode) without writing any credential files\n", stderr)
                return 1
            }
            var mergedDomains = domains
            for host in recRes.observedDomains where HostPatternMatcher.isValidHostPattern(host) {
                if HostPatternMatcher.matchesAllowedHosts(host, allowedPatterns: mergedDomains) == nil {
                    mergedDomains.append(host)
                }
            }
            guard !mergedDomains.isEmpty else {
                fputs("glassvault record: no HTTPS domains were accessed during recording; pass --domains <d1,d2> explicitly\n", stderr)
                return 2
            }
            let polRes = buildPolicyFromCLIFlags(
                cliName: cName,
                profileName: profileName,
                accountLabel: accountLabel,
                domains: mergedDomains,
                protection: protection
            )
            guard let policy = polRes.policy else {
                fputs("glassvault record: \(polRes.error ?? "invalid policy")\n", stderr)
                return 2
            }

            let snapshotPayload = VLTSnapshotPayload(envVars: [], files: recRes.files)
            let writtenBytes = try sealAndWriteVLT(
                payload: snapshotPayload,
                policy: policy,
                finalName: finalName,
                forceOverwrite: forceOverwrite
            )
            let relList = recRes.files.map(\.relativePath).joined(separator: ", ")
            fputs("glassvault: recorded & sealed \(finalName) (\(recRes.files.count) snapshot files: \(relList) · \(policy.accountDisplayLabel) -> \(policy.pinnedDomainsDisplay), \(writtenBytes) B)\n", stderr)
            return 0
        } catch {
            fputs("glassvault record: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    // MARK: `glassvault set` (Encrypt Env Vars or Snapshot Files into `.vlt`)

    private static func runSetCommand(_ subArgs: [String]) -> Int32 {
        if ProcessInspector.classifyCallerTrust(fromStartPID: getpid()) == .agent {
            fputs("glassvault set: creating or modifying .vlt accounts is forbidden from Agent session\n", stderr)
            return 1
        }

        var nameArg: String?
        var filePath: String?
        var forceOverwrite = false
        var deleteSource = false

        var cliName: String?
        var profileName: String?
        var accountLabel: String?
        var protection: KeyProtectionLevel = .userPresence
        var domains: [String] = []
        var explicitEnvName: String? = nil
        var explicitEnvPairs: [VLTSnapshotEnvVar] = []
        var explicitSnapshotSpecs: [(relPath: String, localPath: String)] = []

        var i = 0
        while i < subArgs.count {
            let a = subArgs[i]
            switch a {
            case "-f", "--file":
                guard filePath == nil, i + 1 < subArgs.count, !subArgs[i + 1].isEmpty else {
                    fputs("glassvault set: expected exactly one file path\n", stderr)
                    return 2
                }
                filePath = subArgs[i + 1]
                i += 2
            case "--force":
                forceOverwrite = true
                i += 1
            case "--delete-source":
                deleteSource = true
                i += 1
            case "--cli":
                guard i + 1 < subArgs.count else { fputs("glassvault set: missing value for --cli\n", stderr); return 2 }
                cliName = subArgs[i + 1]
                i += 2
            case "--profile", "--account":
                guard i + 1 < subArgs.count else { fputs("glassvault set: missing value for --profile\n", stderr); return 2 }
                profileName = subArgs[i + 1]
                i += 2
            case "--label":
                guard i + 1 < subArgs.count else { fputs("glassvault set: missing value for --label\n", stderr); return 2 }
                accountLabel = subArgs[i + 1]
                i += 2
            case "--protection":
                guard i + 1 < subArgs.count, let parsed = parseProtectionFlag(subArgs[i + 1]) else {
                    fputs("glassvault set: invalid --protection (use touchid, biometry, or unlocked)\n", stderr)
                    return 2
                }
                protection = parsed
                i += 2
            case "--domains":
                guard i + 1 < subArgs.count else { fputs("glassvault set: missing value for --domains\n", stderr); return 2 }
                domains = subArgs[i + 1]
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                    .filter { !$0.isEmpty }
                i += 2
            case "--env-name":
                guard i + 1 < subArgs.count else { fputs("glassvault set: missing value for --env-name\n", stderr); return 2 }
                explicitEnvName = subArgs[i + 1].trimmingCharacters(in: .whitespaces)
                i += 2
            case "--env":
                guard i + 1 < subArgs.count, let eq = subArgs[i + 1].firstIndex(of: "=") else {
                    fputs("glassvault set: --env expects KEY=VALUE\n", stderr)
                    return 2
                }
                let rawPair = subArgs[i + 1]
                let k = String(rawPair[..<eq]).trimmingCharacters(in: .whitespaces)
                let v = String(rawPair[rawPair.index(after: eq)...])
                explicitEnvPairs.append(VLTSnapshotEnvVar(name: k, value: v))
                i += 2
            case "--snapshot-file":
                guard i + 1 < subArgs.count, let eq = subArgs[i + 1].firstIndex(of: "=") else {
                    fputs("glassvault set: --snapshot-file expects <relPath>=<localPath>\n", stderr)
                    return 2
                }
                let rawSpec = subArgs[i + 1]
                let rel = String(rawSpec[..<eq]).trimmingCharacters(in: .whitespaces)
                let loc = String(rawSpec[rawSpec.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                explicitSnapshotSpecs.append((rel, loc))
                i += 2
            default:
                if a.hasPrefix("-") {
                    fputs("glassvault set: unknown option '\(a)'\n", stderr)
                    return 2
                }
                if nameArg == nil {
                    nameArg = a
                } else {
                    fputs("glassvault set: unexpected extra argument '\(a)'\n", stderr)
                    return 2
                }
                i += 1
            }
        }

        guard !deleteSource || filePath != nil else {
            fputs("glassvault set: --delete-source requires --file\n", stderr)
            return 2
        }
        guard let rawName = nameArg else {
            fputs("glassvault set: usage: glassvault set <name> --cli <cmd> --domains <d1,d2> [--env-name <VAR>] [--env <VAR=VAL>] [-f <file>]\n", stderr)
            return 2
        }
        let normResult = normalizeNewVLTName(rawName)
        guard let finalName = normResult.name else {
            fputs("glassvault set: \(normResult.error ?? "invalid secret name")\n", stderr)
            return 2
        }

        let polRes = buildPolicyFromCLIFlags(
            cliName: cliName,
            profileName: profileName,
            accountLabel: accountLabel,
            domains: domains,
            protection: protection
        )
        guard let vltPolicy = polRes.policy else {
            fputs("glassvault set: \(polRes.error ?? "invalid policy")\n", stderr)
            return 2
        }

        let maxPlainBytes = VLTSnapshotPayload.maxUncompressedBytes
        var importedSnapshotFiles: [VLTSnapshotFile] = []
        for spec in explicitSnapshotSpecs {
            guard let validRel = VLTSnapshotPayload.normalizeAndValidateRelativePath(spec.relPath) else {
                fputs("glassvault set: invalid relative path '\(spec.relPath)'\n", stderr)
                return 2
            }
            do {
                let (fileBytes, _) = try FileSecurity.readPrivateRegularFile(
                    at: spec.localPath,
                    maxBytes: Int64(maxPlainBytes),
                    requirePrivatePermissions: false
                )
                importedSnapshotFiles.append(VLTSnapshotFile(relativePath: validRel, data: fileBytes, mode: 0o600))
            } catch {
                fputs("glassvault set: failed to read '\(spec.localPath)': \(error.localizedDescription)\n", stderr)
                return 1
            }
        }

        var plaintext = Data()
        defer { zeroData(&plaintext) }
        var sourceIdentity: FileIdentity? = nil
        var canonicalSourcePath: String? = nil

        let needsSingleSecretInput = (explicitEnvPairs.isEmpty && importedSnapshotFiles.isEmpty) || filePath != nil || explicitEnvName != nil
        if needsSingleSecretInput {
            if let srcPath = filePath {
                do {
                    let (data, ident) = try FileSecurity.readPrivateRegularFile(
                        at: srcPath,
                        maxBytes: Int64(maxPlainBytes),
                        requirePrivatePermissions: false
                    )
                    plaintext = data
                    sourceIdentity = ident
                    if let ptr = realpath(srcPath, nil) {
                        canonicalSourcePath = String(cString: ptr)
                        free(ptr)
                    }
                } catch {
                    fputs("glassvault set: failed to read '\(srcPath)': \(error.localizedDescription)\n", stderr)
                    return 1
                }
            } else if isatty(STDIN_FILENO) == 0 {
                guard let data = try? FileSecurity.readAllFD(STDIN_FILENO, maxBytes: maxPlainBytes) else {
                    fputs("glassvault set: failed to read stdin (or input exceeds \(maxPlainBytes) bytes)\n", stderr)
                    return 1
                }
                plaintext = data
            } else {
                let secureKeyboard = SecureKeyboardGuard()
                defer { secureKeyboard.disable() }
                let targetVar = explicitEnvName ?? "API_TOKEN"
                var oldTerm = termios()
                guard tcgetattr(STDIN_FILENO, &oldTerm) == 0 else {
                    fputs("glassvault set: failed to query terminal attributes (refusing to read secret with echo enabled)\n", stderr)
                    return 1
                }
                var noEcho = oldTerm
                noEcho.c_lflag &= ~UInt(ECHO | ECHONL)
                gSavedTermios = oldTerm
                gHasSavedTermios = 1
                let prevInt = Darwin.signal(SIGINT, handleTTYInterruptSignal)
                let prevTerm = Darwin.signal(SIGTERM, handleTTYInterruptSignal)
                let prevHup = Darwin.signal(SIGHUP, handleTTYInterruptSignal)
                let prevQuit = Darwin.signal(SIGQUIT, handleTTYInterruptSignal)
                let prevTstp = Darwin.signal(SIGTSTP, SIG_IGN)
                defer {
                    if gHasSavedTermios != 0 {
                        var restored = gSavedTermios
                        _ = tcsetattr(STDIN_FILENO, TCSANOW, &restored)
                        gHasSavedTermios = 0
                        fputs("\n", stderr)
                    }
                    Darwin.signal(SIGINT, prevInt)
                    Darwin.signal(SIGTERM, prevTerm)
                    Darwin.signal(SIGHUP, prevHup)
                    Darwin.signal(SIGQUIT, prevQuit)
                    Darwin.signal(SIGTSTP, prevTstp)
                }
                guard tcsetattr(STDIN_FILENO, TCSANOW, &noEcho) == 0 else {
                    fputs("glassvault set: failed to disable terminal echo (refusing to read secret)\n", stderr)
                    return 1
                }
                fputs("glassvault: 输入 \(targetVar) 密钥内容，不回显，完成后按 Ctrl-D：\n", stderr)
                fflush(stderr)
                guard let data = try? FileSecurity.readAllFD(STDIN_FILENO, maxBytes: maxPlainBytes) else {
                    fputs("glassvault set: failed to read input (or input exceeds \(maxPlainBytes) bytes)\n", stderr)
                    return 1
                }
                plaintext = data
            }

            guard !plaintext.isEmpty else {
                fputs("glassvault set: refusing empty secret input\n", stderr)
                return 1
            }

            if let decodedExistingSnapshot = try? JSONDecoder().decode(VLTSnapshotPayload.self, from: plaintext),
               explicitEnvName == nil {
                explicitEnvPairs.append(contentsOf: decodedExistingSnapshot.envVars)
                importedSnapshotFiles.append(contentsOf: decodedExistingSnapshot.files)
            } else {
                guard let secretStr = String(data: plaintext, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines),
                      !secretStr.isEmpty else {
                    fputs("glassvault set: secret value must be non-empty UTF-8 text\n", stderr)
                    return 1
                }
                let varName = explicitEnvName ?? "API_TOKEN"
                explicitEnvPairs.append(VLTSnapshotEnvVar(name: varName, value: secretStr))
            }
        }

        let dest = VaultPaths.secretsDir + "/" + finalName
        if deleteSource {
            if let secretsRealPtr = realpath(VaultPaths.secretsDir, nil) {
                defer { free(secretsRealPtr) }
                let canonicalDest = String(cString: secretsRealPtr) + "/" + finalName
                if let cSrc = canonicalSourcePath, cSrc == canonicalDest {
                    fputs("glassvault set: refusing --delete-source because source and destination are the same path\n", stderr)
                    return 2
                }
            }
            var destSt = stat()
            if let srcId = sourceIdentity, lstat(dest, &destSt) == 0,
               destSt.st_dev == srcId.dev && UInt64(destSt.st_ino) == srcId.inode {
                fputs("glassvault set: refusing --delete-source because source and destination refer to the same file\n", stderr)
                return 2
            }
        }

        do {
            let snapshotPayload = VLTSnapshotPayload(envVars: explicitEnvPairs, files: importedSnapshotFiles)
            let encryptedCount = try sealAndWriteVLT(
                payload: snapshotPayload,
                policy: vltPolicy,
                finalName: finalName,
                forceOverwrite: forceOverwrite
            )

            if deleteSource, let srcPath = filePath, let expectedId = sourceIdentity {
                do {
                    try FileSecurity.deleteUnchangedSource(at: srcPath, expected: expectedId, plaintext: plaintext)
                } catch {
                    fputs("glassvault set: saved \(finalName), but source verification or deletion failed: \(error.localizedDescription)\n", stderr)
                    return 3
                }
            }

            fputs("glassvault: saved \(finalName) (\(vltPolicy.accountDisplayLabel) -> \(vltPolicy.pinnedDomainsDisplay), VLT v2 · Seatbelt 加密快照已封签, \(encryptedCount) B)\n", stderr)
            return 0
        } catch {
            fputs("glassvault set: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    private static func runListSecretsCommand() -> Int32 {
        var dirSt = stat()
        if lstat(VaultPaths.secretsDir, &dirSt) != 0 {
            if errno == ENOENT {
                return 0
            }
            fputs("glassvault list: failed to access secrets directory (errno \(errno))\n", stderr)
            return 1
        }
        let items: [String]
        do {
            items = try FileManager.default.contentsOfDirectory(atPath: VaultPaths.secretsDir)
        } catch {
            fputs("glassvault list: \(error.localizedDescription)\n", stderr)
            return 1
        }
        for name in items.filter({ FileSecurity.isAllowedSecretFileName($0) }).sorted() {
            let full = VaultPaths.secretsDir + "/" + name
            if let summary = VLTContainerEngine.inspectFile(at: full) {
                if let pol = summary.vltPolicy {
                    let protLabel = pol.effectiveProtection.shortLabel
                    print("\(name)\t\(summary.fileSize) B\t\(summary.sidebarBadge)\t\(protLabel)\t\(pol.subtitleLabel)\t\(pol.pinnedDomainsDisplay)")
                } else {
                    print("\(name)\t\(summary.fileSize) B\t\(summary.sidebarBadge)")
                }
            }
        }
        return 0
    }

    private static func runRemoveSecretCommand(_ rawName: String) -> Int32 {
        if ProcessInspector.classifyCallerTrust(fromStartPID: getpid()) == .agent {
            fputs("glassvault rm: deleting .vlt accounts is forbidden from Agent session\n", stderr)
            return 1
        }

        let clean = SSHWireCodec.sanitizeSingleLineText(rawName)
        guard clean == rawName, FileSecurity.isSecretNameComponent(clean) else {
            fputs("glassvault rm: invalid secret name\n", stderr)
            return 2
        }

        let targetName = clean.hasSuffix(VaultPaths.secretFileExtension)
            ? clean
            : (clean + VaultPaths.secretFileExtension)
        guard FileSecurity.isAllowedSecretFileName(targetName) else {
            fputs("glassvault rm: invalid .vlt secret name '\(clean)'\n", stderr)
            return 2
        }

        switch CLIVaultClient.send("DELETE_SECRET \(targetName)", readTimeoutSec: 5) {
        case .success:
            VLTSymlinkShimManager.syncShims()
            print("glassvault: removed \(targetName)")
            return 0
        case .failure(.daemonNotRunning):
            do {
                let instanceLock = SingleInstanceLock()
                guard try instanceLock.tryAcquire() else {
                    fputs("glassvault rm: daemon is active but unreachable, refusing offline deletion\n", stderr)
                    return 1
                }
                defer { instanceLock.release() }
                let dirFD = try FileSecurity.openVerifiedPrivateDirectory(VaultPaths.secretsDir, mode: 0o700)
                defer { close(dirFD) }
                guard unlinkat(dirFD, targetName, 0) == 0 else {
                    fputs("glassvault rm: failed to delete '\(targetName)' (errno \(errno))\n", stderr)
                    return 1
                }
                VLTSymlinkShimManager.syncShims()
                print("glassvault: removed \(targetName) (daemon not running; no active leases)")
                return 0
            } catch {
                fputs("glassvault rm: \(error.localizedDescription)\n", stderr)
                return 1
            }
        case .failure(.daemonAuthFailed):
            fputs("glassvault rm: daemon peer authentication failed (refusing delete; lease revocation cannot be confirmed)\n", stderr)
            return 1
        case .failure(.communicationError(let msg)):
            fputs("glassvault rm: daemon communication error (refusing unconfirmed delete): \(msg)\n", stderr)
            return 1
        case .failure(.protocolError(let msg)):
            fputs("glassvault rm: \(msg)\n", stderr)
            return 1
        }
    }

    private static func runSSHEnsureCommand(_ subArgs: [String]) -> Int32 {
        if ProcessInfo.processInfo.environment["VAULT_SSH_MANAGED_MASTER"] == "1" {
            return 1
        }
        var host = ""
        var port = 22
        var user = NSUserName()
        var alias = ""
        var i = 0
        while i < subArgs.count {
            let a = subArgs[i]
            switch a {
            case "--host":
                if i + 1 < subArgs.count { host = subArgs[i + 1]; i += 2 } else { return 1 }
            case "--port":
                if i + 1 < subArgs.count { port = Int(subArgs[i + 1]) ?? 22; i += 2 } else { return 1 }
            case "--user":
                if i + 1 < subArgs.count { user = subArgs[i + 1]; i += 2 } else { return 1 }
            case "--alias":
                if i + 1 < subArgs.count { alias = subArgs[i + 1]; i += 2 } else { return 1 }
            default:
                i += 1
            }
        }
        guard SSHTunnelManager.isSafeSSHTargetToken(host),
              alias.isEmpty || SSHTunnelManager.isSafeSSHTargetToken(alias) else {
            return 1
        }
        guard let outer = ProcessInspector.findOuterSSHProcess(fromStartPID: getppid()) else {
            return 1
        }
        // Never intercept config query / version / control commands
        let sshValueOptions: Set<String> = [
            "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L",
            "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"
        ]
        var idx = 1
        while idx < outer.argv.count {
            let arg = outer.argv[idx]
            if arg == "--" { break }
            if arg == "-G" || arg == "-V" || arg == "-O" || arg.hasPrefix("-O") {
                return 1
            }
            if sshValueOptions.contains(arg) {
                idx += 2
                continue
            }
            if arg.hasPrefix("-") {
                // Handle bundled short flags like `-iPATH` or `-p2222` (only skip 1 token), or `-tG` / `-vV`
                if arg.count > 2, !arg.hasPrefix("--") {
                    let prefix2 = String(arg.prefix(2))
                    if !sshValueOptions.contains(prefix2) && (arg.dropFirst().contains("G") || arg.dropFirst().contains("V")) {
                        return 1
                    }
                }
                idx += 1
                continue
            }
            break
        }
        let req = SSHEnsureRequest(
            host: host,
            port: port,
            user: user,
            alias: alias.isEmpty ? host : alias,
            sshPID: Int32(outer.pid),
            sshStartMicros: outer.startMicros
        )
        guard let reqData = try? JSONEncoder().encode(req) else { return 1 }
        switch CLIVaultClient.send("SSH_ENSURE \(reqData.base64EncodedString())", readTimeoutSec: 70) {
        case .success(let data):
            guard let resp = try? JSONDecoder().decode(SSHEnsureResponse.self, from: data) else {
                return 1
            }
            switch resp.outcome {
            case .ready:
                return 0
            case .fallbackDirect:
                return 1
            case .denied:
                if let msg = resp.message, !msg.isEmpty {
                    fputs("glassvault: \(msg)\n", stderr)
                }
                // Return 0 so OpenSSH enters `~/.local/run/glassvault/mux` where `deniedRoutes` immediately terminates the connection
                // instead of silently bypassing the blacklist/denial via direct connection.
                return 0
            }
        case .failure:
            return 1
        }
    }

    private static func runHistoryCommand(_ args: [String]) -> Int32 {
        var limit = 30
        var category: AuditCategory? = nil
        var credential: String? = nil
        var asJSON = false
        var i = 0
        while i < args.count {
            let a = args[i]
            switch a {
            case "-n", "--limit":
                guard i + 1 < args.count, let n = Int(args[i + 1]), n > 0 else {
                    fputs("glassvault history: invalid limit\n", stderr)
                    return 2
                }
                limit = min(n, 2000)
                i += 2
            case "--type", "-t":
                guard i + 1 < args.count, let cat = AuditCategory.fromCLI(args[i + 1]) else {
                    fputs("glassvault history: --type must be cli, ssh, or git\n", stderr)
                    return 2
                }
                category = cat
                i += 2
            case "--cred", "-c":
                guard i + 1 < args.count else {
                    fputs("glassvault history: missing value for --cred\n", stderr)
                    return 2
                }
                credential = args[i + 1]
                i += 2
            case "--json":
                asJSON = true
                i += 1
            default:
                fputs("glassvault history: unknown option\n", stderr)
                fputs("usage: glassvault history [-n 30] [--type cli|ssh|git] [--cred NAME] [--json]\n", stderr)
                return 2
            }
        }

        let store = AuditLogStore(readOnly: true)
        guard !store.loadFailed else {
            fputs("glassvault history: cannot safely read audit log\n", stderr)
            return 1
        }
        let out = store.formatCLIHistory(limit: limit, category: category, credential: credential, asJSON: asJSON)
        print(out, terminator: "")
        return 0
    }

    private static func runRecipientCommand() -> Int32 {
        do {
            _ = try VLTIdentityData.ensureHardwarePQIdentity(
                at: VaultPaths.defaultVLTIdentityPath,
                protection: .userPresence
            )
            let (ids, _) = try VLTIdentityData.parseFile(at: VaultPaths.defaultVLTIdentityPath)
            let recipient = try VLTIdentityData.deriveVerifiedNativeL5Recipient(from: ids)
            print(recipient)
            return 0
        } catch {
            fputs("glassvault recipient: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    // MARK: - Seatbelt + `.vlt` Encrypted Snapshot Executor (`glassvault run [--vlt <f.vlt>] [--account <p>] <cli> [args...]`)

    static func runManagedCLICommand(_ rawArgs: [String], allowLeadingVaultFlags: Bool = true) -> Int32 {
        var explicitVLT: String? = nil
        var explicitAccount: String? = nil
        var idx = 0
        if allowLeadingVaultFlags {
            while idx < rawArgs.count {
                let tok = rawArgs[idx]
                if tok == "--" {
                    idx += 1
                    break
                } else if tok == "--vlt" {
                    guard idx + 1 < rawArgs.count, !rawArgs[idx + 1].isEmpty else {
                        fputs("glassvault run: missing value for --vlt\n", stderr)
                        return 2
                    }
                    explicitVLT = rawArgs[idx + 1]
                    idx += 2
                } else if tok.hasPrefix("--vlt=") {
                    explicitVLT = String(tok.dropFirst("--vlt=".count))
                    idx += 1
                } else if tok == "--account" || tok == "-a" {
                    guard idx + 1 < rawArgs.count, !rawArgs[idx + 1].isEmpty else {
                        fputs("glassvault run: missing value for \(tok)\n", stderr)
                        return 2
                    }
                    explicitAccount = rawArgs[idx + 1]
                    idx += 2
                } else if tok.hasPrefix("--account=") {
                    explicitAccount = String(tok.dropFirst("--account=".count))
                    idx += 1
                } else if tok.hasPrefix("-") {
                    fputs("glassvault run: unknown option '\(tok)' (place CLI flags after <cli>)\n", stderr)
                    return 2
                } else {
                    break
                }
            }
        }

        guard idx < rawArgs.count, !rawArgs[idx].isEmpty else {
            fputs("glassvault run: usage: glassvault run [--vlt <file.vlt>] [--account <tag>] <cli> [args...]\n", stderr)
            return 2
        }
        let cliName = rawArgs[idx]
        let toolArgs = Array(rawArgs.dropFirst(idx + 1))

        guard SeatbeltSandboxRunner.allowsArguments(toolArgs) else {
            fputs("glassvault run: 沙盒拒绝覆盖网络、配置或调试选项\n", stderr)
            return 2
        }
        let profileHint = explicitAccount ?? VLTPolicy.extractAccountHint(fromArgs: toolArgs)
        let strippedPreviewArgs: [String] = {
            if let hint = profileHint, !hint.isEmpty {
                return VLTPolicy.stripMatchingAccountProfileArgs(toolArgs, accountTag: hint)
            }
            return toolArgs
        }()

        // Fast local pass-through for pure help/version queries (verifies .vlt hardware SE seal, touches zero secrets)
        let helpOrVersionFlags: Set<String> = ["--help", "-h", "help", "--version", "-v", "-V", "version"]
        if strippedPreviewArgs.isEmpty || (strippedPreviewArgs.count == 1 && helpOrVersionFlags.contains(strippedPreviewArgs[0])) {
            if let localAcc = try? VLTVaultResolver.resolve(
                cliName: cliName,
                profileHint: profileHint,
                explicitVLT: explicitVLT,
                secretsDir: VaultPaths.secretsDir,
                sealKeyPath: VaultPaths.sealKeyPath
            ), let resolvedExe = try? localAcc.policy.validateExecutableOnDisk(),
               let tmpWS = try? EphemeralSandboxWorkspace(snapshot: nil, allowAutoMountRAMDisk: false) {
                defer { tmpWS.secureWipeAndRemove() }
                return SeatbeltSandboxRunner.executeSandboxed(
                    resolvedExecutablePath: resolvedExe, args: strippedPreviewArgs,
                    ephemeralHomeDir: tmpWS.homeDir, ephemeralTmpDir: tmpWS.tmpDir,
                    proxyPort: 0, envVars: [], redactSecrets: []
                )
            }
        }

        switch CLIVaultClient.executeInSandbox(
            cliName: cliName,
            profileHint: profileHint,
            explicitVLT: explicitVLT,
            args: toolArgs,
            callerCwd: FileManager.default.currentDirectoryPath,
            callerEnv: SeatbeltSandboxRunner.extractSafeCallerEnvironment(),
            stdinFD: STDIN_FILENO,
            stdoutFD: STDOUT_FILENO,
            stderrFD: STDERR_FILENO,
            interceptSignals: true
        ) {
        case .success(let exitCode):
            return exitCode
        case .failure(.daemonNotRunning):
            fputs("glassvault run: daemon not running (start GlassVault first)\n", stderr)
            return 1
        case .failure(.daemonAuthFailed):
            fputs("glassvault run: daemon code-signature authentication failed (refusing untrusted socket)\n", stderr)
            return 1
        case .failure(.communicationError(let msg)):
            fputs("glassvault run: communication error: \(msg)\n", stderr)
            return 1
        case .failure(.protocolError(let msg)):
            fputs("glassvault run: \(msg)\n", stderr)
            return 1
        }
    }

}
