import AppKit
import Darwin
import Foundation

// MARK: - Interactive Sandbox Login Recorder (CLI + GUI Terminal Bridge)

enum SandboxLoginRecorder {
    struct RecordingResult: Sendable {
        let files: [VLTSnapshotFile]
        let observedDomains: [String]
        let exitCode: String
    }

    struct RecordWorkerHandshake: Codable, Sendable {
        let resolvedExecutablePath: String
        let loginArgs: [String]
        let ephemeralHomeDir: String
        let ephemeralTmpDir: String
        let proxyPort: UInt16
        let cliDisplayName: String
        let isolatedReadOnlyPrefix: String?
    }

    /// Parses a simple whitespace-separated subcommand line (supporting single/double quotes) into `[String]`.
    static func parseLoginSubcommandArgs(_ raw: String) -> [String] {
        var args: [String] = []
        var current = ""
        var quote: Character? = nil
        var iterator = raw.makeIterator()
        while let ch = iterator.next() {
            if let q = quote {
                if ch == q {
                    quote = nil
                } else if ch == "\\" && q == "\"", let escaped = iterator.next() {
                    current.append(escaped)
                } else {
                    current.append(ch)
                }
            } else {
                if ch == "'" || ch == "\"" {
                    quote = ch
                } else if ch.isWhitespace {
                    if !current.isEmpty {
                        args.append(current)
                        current = ""
                    }
                } else {
                    current.append(ch)
                }
            }
        }
        if !current.isEmpty {
            args.append(current)
        }
        return args
    }

    /// Runs an interactive login session directly in the current TTY (`glassvault record`),
    /// automatically allowing and recording all accessed HTTPS domains.
    static func recordInteractiveInCurrentTTY(
        cli: String,
        executablePath: String,
        profile: String?,
        loginArgs: [String],
        requireManagedStore: Bool = false
    ) throws -> RecordingResult {
        let exeSnap = try VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            allowedHosts: ["probe.example.com"]
        ).validateExecutableSnapshotOnDisk(
            enforceBoundIdentity: false,
            requireManagedStore: requireManagedStore
        )
        let resolvedExe = exeSnap.resolvedPath
        let daemonRAMAlreadyMounted = HiddenRAMDiskManager.shared.isMounted
        let workspace = try EphemeralSandboxWorkspace(snapshot: nil)
        defer {
            workspace.secureWipeAndRemove()
            // If `glassvault record` ran standalone without the background daemon, detach its temporary RAM disk on exit
            if !daemonRAMAlreadyMounted {
                _ = HiddenRAMDiskManager.shared.forceDetachAndReclaim(waitIfPinnedMs: 500)
            }
        }

        let gateway = try SNIDomainGatewaySession(
            vltFileName: "\(cli).record",
            allowedHosts: [],
            discoveryMode: true,
            isStillAuthorized: { true },
            onPolicyBlocked: { badTarget in
                SafeLog.stderr("\n[GlassVault] 沙盒录制拦截非法或明文请求：\(badTarget)")
            },
            requireChildPIDBinding: true
        )
        defer { gateway.stop() }

        let secureKeyboard = SecureKeyboardGuard()
        defer { secureKeyboard.disable() }

        let effectiveLoginArgs: [String] = {
            if let prof = profile, !prof.isEmpty {
                return VLTPolicy.stripMatchingAccountProfileArgs(loginArgs, accountTag: prof)
            }
            return loginArgs
        }()
        let displayLabel = (profile?.isEmpty == false) ? "\(cli) · \(profile!)" : cli
        SafeLog.stderr("[GlassVault] 已启动隔离 Seatbelt 沙盒录制 · \(displayLabel) · 按默认账号登录即可 · 已开启安全键盘输入")
        let exitCode = SeatbeltSandboxRunner.executeSandboxed(
            resolvedExecutablePath: resolvedExe,
            args: effectiveLoginArgs,
            ephemeralHomeDir: workspace.homeDir,
            ephemeralTmpDir: workspace.tmpDir,
            proxyPort: gateway.proxyPort,
            envVars: [],
            redactSecrets: [],
            callerCwd: workspace.homeDir,
            passthroughInteractiveTTY: true,
            isolatedReadOnlyPrefix: exeSnap.isolatedReadOnlyPrefix,
            onChildSpawned: { pid in
                gateway.setAllowedChildTreeRootPID(pid)
            }
        )
        let captured = try workspace.captureRecordedLoginFiles()
        let domains = gateway.recordedDomains()
        return RecordingResult(files: captured, observedDomains: domains, exitCode: String(exitCode))
    }

    /// Launches a native `Terminal.app` window (via `0700` LaunchServices `.command`, zero TCC Automation prompt)
    /// connected to a private `0600` self-binary-verified UNIX socket so GUI users can complete interactive CLI login/OAuth
    /// inside Seatbelt while automatically allowing & recording every accessed HTTPS domain.
    static func recordViaTerminalWindow(
        cli: String,
        executablePath: String,
        profile: String?,
        loginArgs: [String],
        requireManagedStore: Bool = true,
        isCancelled: @escaping @Sendable () -> Bool
    ) throws -> RecordingResult {
        let exeSnap = try VLTPolicy(
            cli: cli,
            executablePath: executablePath,
            allowedHosts: ["probe.example.com"]
        ).validateExecutableSnapshotOnDisk(
            enforceBoundIdentity: false,
            requireManagedStore: requireManagedStore
        )
        let resolvedExe = exeSnap.resolvedPath
        let workspace = try EphemeralSandboxWorkspace(snapshot: nil)
        defer { workspace.secureWipeAndRemove() }

        let gateway = try SNIDomainGatewaySession(
            vltFileName: "\(cli).record",
            allowedHosts: [],
            discoveryMode: true,
            isStillAuthorized: { !isCancelled() },
            onPolicyBlocked: { _ in },
            requireChildPIDBinding: true
        )
        defer { gateway.stop() }

        let secureKeyboard = SecureKeyboardGuard()
        defer { secureKeyboard.disable() }

        try FileSecurity.ensurePrivateDirectory(VaultPaths.runtimeDir, mode: 0o700)
        let token = UUID().uuidString.prefix(12).lowercased()
        let sockPath = "\(VaultPaths.runtimeDir)/rec-\(token).sock"
        let cmdScriptPath = "\(VaultPaths.runtimeDir)/GlassVault-Login-\(token).command"

        let bound = try SocketIO.bindPrivateUnixSocket(path: sockPath, backlog: 2)
        defer {
            _ = Darwin.shutdown(bound.fd, SHUT_RDWR)
            close(bound.fd)
            SocketIO.safeUnlinkBoundSocket(bound)
            _ = Darwin.unlink(cmdScriptPath)
        }

        let selfBin = VLTSymlinkShimManager.preferredTargetBinaryPath()
        let scriptText = """
        #!/bin/zsh
        clear
        "\(selfBin)" _record-worker "\(sockPath)"
        rc=$?
        exit $rc
        """
        try FileSecurity.atomicWritePrivateFile(
            Data(scriptText.utf8),
            to: cmdScriptPath,
            mode: 0o700,
            dirMode: 0o700,
            exclusiveCreate: true
        )

        // Cooperatively yield foreground activation from GlassVault to Terminal.app (macOS 14+ focus rules)
        var launchError: Error?
        let launchSem = DispatchSemaphore(value: 0)
        DispatchQueue.main.async {
            if let app = NSApp {
                app.yieldActivation(toApplicationWithBundleIdentifier: "com.apple.Terminal")
            }
            if let termURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") {
                let cfg = NSWorkspace.OpenConfiguration()
                cfg.activates = true
                NSWorkspace.shared.open([URL(fileURLWithPath: cmdScriptPath)], withApplicationAt: termURL, configuration: cfg) { runningApp, err in
                    if let err {
                        launchError = err
                    } else if let runningApp {
                        DispatchQueue.main.async {
                            runningApp.activate()
                        }
                    }
                    launchSem.signal()
                }
            } else {
                launchError = BrokerError.sandboxWorkspaceFailed("未找到系统终端应用 (Terminal.app)")
                launchSem.signal()
            }
        }
        if launchSem.wait(timeout: .now() + .seconds(10)) == .timedOut {
            throw BrokerError.sandboxWorkspaceFailed("打开终端窗口超时")
        }
        if let launchError {
            throw BrokerError.sandboxWorkspaceFailed("无法打开终端窗口执行沙盒录制: \(launchError.localizedDescription)")
        }

        let effectiveLoginArgs: [String] = {
            if let prof = profile, !prof.isEmpty {
                return VLTPolicy.stripMatchingAccountProfileArgs(loginArgs, accountTag: prof)
            }
            return loginArgs
        }()
        let displayLabel = (profile?.isEmpty == false) ? "\(cli) · \(profile!)" : cli
        let handshake = RecordWorkerHandshake(
            resolvedExecutablePath: resolvedExe,
            loginArgs: effectiveLoginArgs,
            ephemeralHomeDir: workspace.homeDir,
            ephemeralTmpDir: workspace.tmpDir,
            proxyPort: gateway.proxyPort,
            cliDisplayName: displayLabel,
            isolatedReadOnlyPrefix: exeSnap.isolatedReadOnlyPrefix
        )
        var hsBytes = try JSONEncoder().encode(handshake)
        defer { zeroData(&hsBytes) }

        let acceptDeadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 30_000_000_000
        var workerFD: Int32 = -1
        while clock_gettime_nsec_np(CLOCK_MONOTONIC) < acceptDeadline {
            if isCancelled() {
                throw BrokerError.malformedCredential("已取消沙盒录制")
            }
            var pfd = pollfd(fd: bound.fd, events: Int16(POLLIN), revents: 0)
            let prc = Darwin.poll(&pfd, 1, 200)
            if prc > 0 {
                let cfd = Darwin.accept(bound.fd, nil, nil)
                if cfd >= 0 {
                    if SocketIO.configureStream(cfd),
                       SocketIO.verifySameUIDPeer(fd: cfd),
                       ProcessInspector.verifyPeerMatchesSelfBinary(fd: cfd),
                       let workerPID = ProcessInspector.resolvePeerPID(fd: cfd),
                       ProcessInspector.classifyCallerTrust(fromStartPID: workerPID) == .terminal {
                        gateway.setAllowedChildTreeRootPID(workerPID)
                        workerFD = cfd
                        break
                    }
                    close(cfd)
                }
            }
        }
        guard workerFD >= 0 else {
            throw BrokerError.sandboxWorkspaceFailed("等待终端沙盒录制连接超时")
        }
        defer { close(workerFD) }

        let sendDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 10_000_000_000
        guard SocketIO.sendAll(fd: workerFD, data: Data("OK \(hsBytes.count)\n".utf8), deadlineNs: sendDL),
              SocketIO.sendAll(fd: workerFD, data: hsBytes, deadlineNs: sendDL) else {
            throw BrokerError.sandboxWorkspaceFailed("发送沙盒录制参数失败")
        }
        zeroData(&hsBytes)

        let finishDeadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 600_000_000_000
        var exitCodeStr = "1"
        while clock_gettime_nsec_np(CLOCK_MONOTONIC) < finishDeadline {
            if isCancelled() {
                throw BrokerError.malformedCredential("已取消沙盒录制")
            }
            var pfd = pollfd(fd: workerFD, events: Int16(POLLIN | POLLHUP), revents: 0)
            let prc = Darwin.poll(&pfd, 1, 250)
            if prc > 0 {
                let lineDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 2_000_000_000
                if let line = SocketIO.readLineStrict(fd: workerFD, maxBytes: 128, deadlineNs: lineDL),
                   line.hasPrefix("EXIT ") {
                    exitCodeStr = String(line.dropFirst(5))
                }
                break
            }
        }

        let captured = try workspace.captureRecordedLoginFiles()
        let domains = gateway.recordedDomains()
        return RecordingResult(files: captured, observedDomains: domains, exitCode: exitCodeStr)
    }

    static func sweepStaleLoginArtifacts(inRuntimeDir runtimeDir: String) {
        var st = stat()
        guard lstat(runtimeDir, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == getuid(),
              let entries = try? FileManager.default.contentsOfDirectory(atPath: runtimeDir) else {
            return
        }
        for name in entries {
            if (name.hasPrefix("GlassVault-Login-") && name.hasSuffix(".command"))
                || (name.hasPrefix("rec-") && name.hasSuffix(".sock")) {
                _ = Darwin.unlink(runtimeDir + "/" + name)
            }
        }
    }

    /// Invoked inside the Terminal.app window via `GlassVault _record-worker <sockPath>`.
    static func runRecordWorkerMain(socketPath: String) -> Int32 {
        guard ProcessInspector.classifyCallerTrust(fromStartPID: getpid()) == .terminal,
              isatty(STDIN_FILENO) != 0 else { return 1 }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return 1 }
        defer { close(fd) }
        guard SocketIO.configureStream(fd),
              let (addrVal, addrLen) = SocketIO.makeUnixAddr(path: socketPath) else {
            SafeLog.stderr("GlassVault: 无法连接录制控制通道")
            return 1
        }
        var addr = addrVal
        let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 10_000_000_000
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, addrLen)
            }
        }
        if rc != 0 && errno != EINPROGRESS {
            SafeLog.stderr("GlassVault: 录制控制通道连接失败")
            return 1
        }
        if rc != 0 {
            _ = SocketIO.waitForIO(fd: fd, events: POLLOUT, deadlineNs: dl)
        }
        guard ProcessInspector.verifyPeerMatchesSelfBinary(fd: fd),
              let hdr = SocketIO.readLineStrict(fd: fd, maxBytes: 256, deadlineNs: dl),
              hdr.hasPrefix("OK "),
              let len = Int(hdr.dropFirst(3)), len > 0, len <= 65_536,
              var body = SocketIO.readExact(fd: fd, count: len, deadlineNs: dl) else {
            SafeLog.stderr("GlassVault: 录制控制握手校验失败")
            return 1
        }
        let handshake = try? JSONDecoder().decode(RecordWorkerHandshake.self, from: body)
        zeroData(&body)
        guard let hs = handshake else {
            SafeLog.stderr("GlassVault: 录制控制握手校验失败")
            return 1
        }

        let secureKeyboard = SecureKeyboardGuard()
        defer { secureKeyboard.disable() }

        print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(" GlassVault 沙盒录制 · \(hs.cliDisplayName)")
        print(" 录制期间自动放行并记录访问的 HTTPS 域名，完成后自动回填至域名列表")
        print(" 已开启 macOS 安全键盘输入 · 屏蔽系统钥匙串、其他终端标签页与宿主机目录")
        print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n")

        let exitCode = SeatbeltSandboxRunner.executeSandboxed(
            resolvedExecutablePath: hs.resolvedExecutablePath,
            args: hs.loginArgs,
            ephemeralHomeDir: hs.ephemeralHomeDir,
            ephemeralTmpDir: hs.ephemeralTmpDir,
            proxyPort: hs.proxyPort,
            envVars: [],
            redactSecrets: [],
            callerCwd: hs.ephemeralHomeDir,
            passthroughInteractiveTTY: true,
            controlFD: fd,
            isolatedReadOnlyPrefix: hs.isolatedReadOnlyPrefix
        )

        let writeDL = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
        _ = SocketIO.sendAll(fd: fd, data: Data("EXIT \(exitCode)\n".utf8), deadlineNs: writeDL)
        print("\n[GlassVault] 沙盒录制与访问域名已回传至主窗口，可关闭此终端窗口并点击 Touch ID 封签保存。")
        return exitCode
    }
}
