import Darwin
import Foundation

// MARK: - Zero-Secret Thin Foreground CLI Plug (Private `0600` Unix Socket + `LOCAL_PEERTOKEN` + `SCM_RIGHTS`)

enum CLIVaultClient {
    enum ClientError: Error {
        case daemonNotRunning
        case daemonAuthFailed
        case communicationError(String)
        case protocolError(String)
    }

    static func send(
        _ command: String,
        socketPath: String = VaultPaths.cliVaultSocketPath,
        readTimeoutSec: Int = 65
    ) -> Result<Data, ClientError> {
        guard SocketIO.isValidLineContent(command), command.utf8.count < VaultLimits.cliLineMaxBytes else {
            return .failure(.protocolError("invalid request line"))
        }

        switch sendIPC(
            VaultIPCRequest(kind: .command, command: command),
            attachedFDs: [],
            socketPath: socketPath,
            readTimeoutSec: readTimeoutSec
        ) {
        case .success(let resp):
            return .success(resp.payload ?? Data())
        case .failure(let err):
            return .failure(err)
        }
    }

    private static func queryWindowSize(fd: Int32) -> (rows: UInt16, cols: UInt16) {
        var ws = winsize()
        if fd >= 0, ioctl(fd, TIOCGWINSZ, &ws) == 0, ws.ws_row > 0, ws.ws_col > 0 {
            return (ws.ws_row, ws.ws_col)
        }
        return (24, 80)
    }

    /// Executes `<cliName> <args...>` completely inside the background `Glass Vault.app` daemon.
    /// Zero bytes of plaintext secrets, redaction tables, or ephemeral workspace paths ever enter this process.
    static func executeInSandbox(
        cliName: String,
        profileHint: String?,
        explicitVLT: String?,
        args: [String],
        callerCwd: String = FileManager.default.currentDirectoryPath,
        callerEnv: [String: String] = SeatbeltSandboxRunner.extractSafeCallerEnvironment(),
        stdinFD: Int32 = STDIN_FILENO,
        stdoutFD: Int32 = STDOUT_FILENO,
        stderrFD: Int32 = STDERR_FILENO,
        externalAbortFD: Int32? = nil,
        interceptSignals: Bool = true,
        socketPath: String = VaultPaths.cliVaultSocketPath,
        executionTimeoutSec: Int = 370
    ) -> Result<Int32, ClientError> {
        let fields = [cliName, profileHint ?? "", explicitVLT ?? ""]
        guard !cliName.isEmpty,
              fields.allSatisfy({ !$0.utf8.contains(124) && ($0.isEmpty || SocketIO.isValidLineContent($0)) }) else {
            return .failure(.protocolError("invalid account selector"))
        }

        let isForegroundTTY: Bool = {
            guard stdinFD == STDIN_FILENO,
                  stdoutFD == STDOUT_FILENO,
                  isatty(STDIN_FILENO) != 0,
                  isatty(STDOUT_FILENO) != 0 else { return false }
            let myPgrp = getpgrp()
            return myPgrp > 0 && tcgetpgrp(STDIN_FILENO) == myPgrp
        }()
        let (initRows, initCols) = isForegroundTTY ? queryWindowSize(fd: STDOUT_FILENO) : (24, 80)

        let req = SandboxExecutionRequest(
            cliName: cliName,
            profileHint: profileHint,
            explicitVLT: explicitVLT,
            args: args,
            callerCwd: callerCwd,
            callerEnv: callerEnv,
            isInteractiveTTY: isForegroundTTY,
            windowRows: initRows,
            windowCols: initCols
        )

        var lifePair: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &lifePair) == 0 else {
            return .failure(.communicationError("socketpair() failed (errno \(errno))"))
        }
        _ = fcntl(lifePair[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(lifePair[1], F_SETFD, FD_CLOEXEC)
        _ = SocketIO.configureStream(lifePair[0])
        _ = SocketIO.configureStream(lifePair[1])
        let clientLifeFD = lifePair[0]
        var serverLifeFD = lifePair[1]
        defer {
            close(clientLifeFD)
            if serverLifeFD >= 0 { close(serverLifeFD) }
        }

        // Enter pass-through cbreak mode (`cfmakeraw` + `ISIG` + `c_oflag` preserved) when relaying an interactive human Terminal
        // so the daemon's disposable `openpty()` owns line editing/echo/arrow-keys with zero double-echo while `Ctrl+C` raises `SIGINT`.
        var savedTermios = termios()
        var didEnterRawMode = false
        if isForegroundTTY && interceptSignals && tcgetattr(STDIN_FILENO, &savedTermios) == 0 {
            var cbreakTerm = savedTermios
            cfmakeraw(&cbreakTerm)
            cbreakTerm.c_lflag |= tcflag_t(ISIG)
            cbreakTerm.c_oflag = savedTermios.c_oflag
            let oldTTOU = Darwin.signal(SIGTTOU, SIG_IGN)
            if tcsetattr(STDIN_FILENO, TCSANOW, &cbreakTerm) == 0 {
                didEnterRawMode = true
            }
            Darwin.signal(SIGTTOU, oldTTOU)
        }
        defer {
            if didEnterRawMode {
                var restored = savedTermios
                let oldTTOU = Darwin.signal(SIGTTOU, SIG_IGN)
                _ = tcsetattr(STDIN_FILENO, TCSADRAIN, &restored)
                Darwin.signal(SIGTTOU, oldTTOU)
            }
        }

        let relayQueue = DispatchQueue(label: "com.uplayyou.glassvault.cli.plug.sig")
        var sigIntSrc: DispatchSourceSignal? = nil
        var sigTermSrc: DispatchSourceSignal? = nil
        var sigWinchSrc: DispatchSourceSignal? = nil
        var extAbortSrc: DispatchSourceRead? = nil
        let prevInt = interceptSignals ? Darwin.signal(SIGINT, SIG_IGN) : nil
        let prevTerm = interceptSignals ? Darwin.signal(SIGTERM, SIG_IGN) : nil

        if interceptSignals {
            let iSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: relayQueue)
            iSrc.setEventHandler {
                var op = SandboxControlOpcode.sigInt
                _ = Darwin.send(clientLifeFD, &op, 1, MSG_DONTWAIT)
            }
            iSrc.resume()
            sigIntSrc = iSrc

            let tSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: relayQueue)
            tSrc.setEventHandler {
                var op = SandboxControlOpcode.sigTerm
                _ = Darwin.send(clientLifeFD, &op, 1, MSG_DONTWAIT)
            }
            tSrc.resume()
            sigTermSrc = tSrc

            if isForegroundTTY {
                let wSrc = DispatchSource.makeSignalSource(signal: SIGWINCH, queue: relayQueue)
                wSrc.setEventHandler {
                    let (r, c) = Self.queryWindowSize(fd: STDOUT_FILENO)
                    let frame: [UInt8] = [
                        SandboxControlOpcode.windowResize,
                        UInt8((r >> 8) & 0xff), UInt8(r & 0xff),
                        UInt8((c >> 8) & 0xff), UInt8(c & 0xff)
                    ]
                    _ = frame.withUnsafeBytes { raw in
                        Darwin.send(clientLifeFD, raw.baseAddress!, raw.count, MSG_DONTWAIT)
                    }
                }
                wSrc.resume()
                sigWinchSrc = wSrc
            }
        }

        if let abortFD = externalAbortFD, abortFD >= 0 {
            let aSrc = DispatchSource.makeReadSource(fileDescriptor: abortFD, queue: relayQueue)
            aSrc.setEventHandler {
                var op = SandboxControlOpcode.revokeKill
                _ = Darwin.send(clientLifeFD, &op, 1, MSG_DONTWAIT)
                _ = Darwin.shutdown(clientLifeFD, SHUT_RDWR)
            }
            aSrc.resume()
            extAbortSrc = aSrc
        }

        defer {
            extAbortSrc?.cancel()
            sigWinchSrc?.cancel()
            sigIntSrc?.cancel()
            sigTermSrc?.cancel()
            relayQueue.sync {}
            if interceptSignals {
                Darwin.signal(SIGINT, prevInt)
                Darwin.signal(SIGTERM, prevTerm)
            }
        }

        let dupIn = duplicateOrOpenDevNull(stdinFD, forWrite: false)
        let dupOut = duplicateOrOpenDevNull(stdoutFD, forWrite: true)
        let dupErr = duplicateOrOpenDevNull(stderrFD, forWrite: true)
        guard dupIn >= 0, dupOut >= 0, dupErr >= 0, serverLifeFD >= 0 else {
            for fd in [dupIn, dupOut, dupErr] where fd >= 0 { close(fd) }
            return .failure(.communicationError("failed to duplicate stdio descriptors"))
        }
        defer {
            close(dupIn)
            close(dupOut)
            close(dupErr)
        }

        let attached = [dupIn, dupOut, dupErr, serverLifeFD]
        let ipcResult = sendIPC(
            VaultIPCRequest(kind: .executeInSandbox, sandboxRequest: req),
            attachedFDs: attached,
            closeLastAttachedAfterSend: &serverLifeFD,
            socketPath: socketPath,
            readTimeoutSec: executionTimeoutSec
        )
        switch ipcResult {
        case .success(let resp):
            return .success(resp.exitCode ?? 1)
        case .failure(let err):
            return .failure(err)
        }
    }

    private static func sendIPC(
        _ request: VaultIPCRequest,
        attachedFDs: [Int32],
        closeLastAttachedAfterSend: UnsafeMutablePointer<Int32>? = nil,
        socketPath: String,
        readTimeoutSec: Int
    ) -> Result<VaultIPCResponse, ClientError> {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return .failure(.communicationError("socket() failed (errno \(errno))")) }
        defer { close(fd) }

        guard readTimeoutSec > 0, readTimeoutSec <= Int(Int32.max),
              SocketIO.configureStream(fd) else {
            return .failure(.communicationError("invalid timeout or socket configuration"))
        }
        let deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + UInt64(readTimeoutSec) * 1_000_000_000
        guard let (addrVal, addrLen) = SocketIO.makeUnixAddr(path: socketPath) else {
            return .failure(.communicationError("invalid socket path"))
        }
        var addr = addrVal
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, addrLen)
            }
        }
        if rc != 0 {
            var err = errno
            if err == EINPROGRESS {
                var size = socklen_t(MemoryLayout<Int32>.size)
                guard SocketIO.waitForIO(fd: fd, events: POLLOUT, deadlineNs: deadline),
                      getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &size) == 0 else {
                    return .failure(.communicationError("connect timed out or failed"))
                }
            }
            if err == ENOENT || err == ECONNREFUSED {
                return .failure(.daemonNotRunning)
            }
            if err != 0 { return .failure(.communicationError("connect failed (errno \(err))")) }
        }

        guard ProcessInspector.verifyPeerMatchesSelfBinary(fd: fd) else {
            return .failure(.daemonAuthFailed)
        }
        guard let reqBytes = try? JSONEncoder().encode(request),
              UnixDescriptorTransfer.sendFrame(sockFD: fd, payload: reqBytes, attachedFDs: attachedFDs, deadlineNs: deadline) else {
            return .failure(.communicationError("write failed"))
        }
        if let closePtr = closeLastAttachedAfterSend, closePtr.pointee >= 0 {
            close(closePtr.pointee)
            closePtr.pointee = -1
        }

        let maxResp = Int(VaultLimits.maxEncryptedCredentialBytes) * 2
        guard let (respBytes, extraFDs) = UnixDescriptorTransfer.receiveFrame(
            sockFD: fd,
            maxBytes: maxResp,
            deadlineNs: deadline
        ) else {
            return .failure(.communicationError("no response from daemon"))
        }
        for efd in extraFDs where efd >= 0 { close(efd) }

        guard let decoded = try? JSONDecoder().decode(VaultIPCResponse.self, from: respBytes) else {
            return .failure(.protocolError("malformed response"))
        }
        if decoded.ok {
            return .success(decoded)
        } else {
            return .failure(.protocolError(decoded.errorMessage ?? "daemon error"))
        }
    }
}
