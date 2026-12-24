import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Network
import Security
import os

func fail(_ msg: String) -> Never {
    fputs("FAIL: \(msg)\n", stderr)
    fflush(stderr)
    exit(1)
}

func expect(_ cond: Bool, _ msg: String) {
    if !cond { fail(msg) }
}

func runShell(_ executable: String, _ args: [String], env: [String: String] = [:], stdinData: Data? = nil) -> (code: Int32, out: Data, err: Data) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = args
    var fullEnv = ProcessInfo.processInfo.environment
    fullEnv["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    for (k, v) in env { fullEnv[k] = v }
    proc.environment = fullEnv

    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe

    if let stdinData {
        let inPipe = Pipe()
        proc.standardInput = inPipe
        do { try proc.run() } catch { fail("Failed to launch \(executable): \(error)") }
        inPipe.fileHandleForWriting.write(stdinData)
        try? inPipe.fileHandleForWriting.close()
    } else {
        proc.standardInput = FileHandle.nullDevice
        do { try proc.run() } catch { fail("Failed to launch \(executable): \(error)") }
    }

    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    proc.waitUntilExit()
    return (proc.terminationStatus, outData, errData)
}

@main
enum GlassVaultTestsMain {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        if CommandLine.arguments.count == 5, CommandLine.arguments[1] == "--test-tty-child" {
            let ephHome = CommandLine.arguments[2]
            let ephTmp = CommandLine.arguments[3]
            let port = UInt16(CommandLine.arguments[4]) ?? 1
            guard let ownTTY = SeatbeltSandboxProfile.resolveAllowedControllingTTYPath(passthroughInteractiveTTY: true) else {
                exit(91)
            }
            // 1. Own controlling PTY raw-mode (`tcsetattr` / `TIOCSETA`) must succeed without SIGTTOU
            let rawRC = SeatbeltSandboxRunner.executeSandboxed(
                resolvedExecutablePath: "/bin/stty",
                args: ["raw", "-echo"],
                ephemeralHomeDir: ephHome,
                ephemeralTmpDir: ephTmp,
                proxyPort: port,
                envVars: [],
                redactSecrets: [],
                callerCwd: ephHome,
                passthroughInteractiveTTY: true
            )
            if rawRC != 0 { exit(rawRC) }

            // 2. Sibling Terminal tab spoofing/snooping (`allowedTTYOverride: "/dev/ttys999"` vs real `ownTTY`) MUST fail with EPERM!
            let crossTabRC = SeatbeltSandboxRunner.executeSandboxed(
                resolvedExecutablePath: "/bin/dd",
                args: ["if=/dev/null", "of=\(ownTTY)", "count=0"],
                ephemeralHomeDir: ephHome,
                ephemeralTmpDir: ephTmp,
                proxyPort: port,
                envVars: [],
                redactSecrets: [],
                callerCwd: ephHome,
                passthroughInteractiveTTY: false,
                allowedTTYOverride: .some("/dev/ttys999")
            )
            if crossTabRC == 0 { exit(92) }

            // 3. Agent background call (`allowedTTYOverride: .some(nil)`) opening `ownTTY` or `/dev/tty` MUST fail with EPERM!
            let agentTTYRC = SeatbeltSandboxRunner.executeSandboxed(
                resolvedExecutablePath: "/bin/dd",
                args: ["if=/dev/null", "of=\(ownTTY)", "count=0"],
                ephemeralHomeDir: ephHome,
                ephemeralTmpDir: ephTmp,
                proxyPort: port,
                envVars: [],
                redactSecrets: [],
                callerCwd: ephHome,
                passthroughInteractiveTTY: false,
                allowedTTYOverride: .some(nil)
            )
            if agentTTYRC == 0 { exit(93) }
            exit(0)
        }
        if CommandLine.arguments.count >= 3, CommandLine.arguments[1] == "--mock-cli-child" {
            exit(runMockCLIChild(Array(CommandLine.arguments.dropFirst(2))))
        }
        let tmpRoot = "/tmp/gv-test-\(UUID().uuidString.prefix(8))"
        let fm = FileManager.default
        do { try fm.createDirectory(atPath: tmpRoot, withIntermediateDirectories: true) } catch {
            fail("Cannot create temp dir \(tmpRoot): \(error)")
        }

        let cliArgs = Array(CommandLine.arguments.dropFirst())
        if cliArgs.contains("--list") {
            let suites = ["file", "transport", "bypass", "caller", "broker", "service", "audit", "magpie", "crypto", "se-alg", "ssh", "server", "regression1", "regression2"]
            print("Available test suites: " + suites.joined(separator: ", "))
            return
        }
        var filterTerm: String? = nil
        if let idx = cliArgs.firstIndex(of: "--filter"), idx + 1 < cliArgs.count {
            filterTerm = cliArgs[idx + 1].lowercased()
        } else if let eqArg = cliArgs.first(where: { $0.hasPrefix("--filter=") }) {
            filterTerm = String(eqArg.dropFirst("--filter=".count)).lowercased()
        }
        func matches(_ names: String...) -> Bool {
            guard let filterTerm, !filterTerm.isEmpty else { return true }
            return names.contains { $0.lowercased().contains(filterTerm) }
        }

        if matches("file", "core") { testFileBoundaries(tmpRoot: tmpRoot) }
        if matches("transport", "core") { testTransport() }
        if matches("bypass", "auth", "core") { testBypassPolicy() }
        if matches("caller", "core") { testCallerDescription() }
        if matches("broker", "core") { testBrokerBoundaries(tmpRoot: tmpRoot) }
        if matches("service", "auth", "core") { testServicesAndBiometricAuth(tmpRoot: tmpRoot) }
        if matches("magpie", "core") { testMagpieRedactionParity() }

        if cliArgs.elementsEqual(["--file-tests"]) {
            testAuditLogAndSanitizer(tmpRoot: tmpRoot)
            return
        }

        let needsSE = matches("crypto", "gvlt", "age", "se-alg", "ssh", "server", "regression1", "regression2")
        if needsSE {
            expect(SecureEnclave.isAvailable, "SecureEnclave.isAvailable must be true (run tests outside sandbox)")
        }

        var identityPath: String? = nil
        var recipientPQ: String? = nil
        if matches("crypto", "gvlt", "age", "server", "regression1", "regression2") {
            print("=== [1/7] Hardware Recipient Derivation & GVLT v2 Container Interop ===")
            let res = testVLTContainerInterop(tmpRoot: tmpRoot)
            identityPath = res.identityPath
            recipientPQ = res.recipientPQ
        }

        var seFixtures: (VaultKeyStore, VaultKeyRecord, VaultKeyRecord, VaultKeyRecord)? = nil
        if matches("se-alg", "ssh") {
            print("=== [2/7] All 5 Pure Hardware SE Algorithms (incl. RFC 10073 ssh-mldsa87-p384 SHA-384) ===")
            seFixtures = testAllFiveHardwareSEAlgorithms(tmpRoot: tmpRoot)
        }

        if matches("ssh"), let (store, p384Key, p256Key, mldsa87P384Key) = seFixtures {
            print("=== [3/7] Live OpenSSH Agent Interop (ssh-add + ssh-keygen -Y) ===")
            testOpenSSHAgentInterop(tmpRoot: tmpRoot, store: store, p384Key: p384Key, p256Key: p256Key, mldsa87P384Key: mldsa87P384Key)
        }

        if matches("server"), let idPath = identityPath, let recPQ = recipientPQ {
            print("=== [4/7] CLIVaultServer & Path/Permission Hardening Tests ===")
            testCLIVaultServer(tmpRoot: tmpRoot, identityPath: idPath, recipientPQ: recPQ)
        }

        if matches("regression1"), let idPath = identityPath {
            print("=== [5/7] Codex Round 1 Audit Regression Tests (H-06..09, M-01, M-07..09, L-01, L-03, L-09) ===")
            testAuditRegressions(tmpRoot: tmpRoot, identityPath: idPath)
        }

        if matches("regression2"), let idPath = identityPath, let recPQ = recipientPQ {
            print("=== [6/7] Codex Round 2 Audit Regression Tests (R2-H01..H05, R2-M01..M09, R2-M13, R2-L03) ===")
            testRound2Regressions(tmpRoot: tmpRoot, identityPath: idPath, recipientPQ: recPQ)
        }

        if matches("audit", "core") {
            print("=== [7/7] AuditSanitizer + 30-Day Rolling SQLite AuditLogStore ===")
            testAuditLogAndSanitizer(tmpRoot: tmpRoot)
        }

        print("ALL GLASSVAULT TESTS PASSED!")
    }

    static func runMockCLIChild(_ args: [String]) -> Int32 {
        guard let action = args.first else { return 2 }
        let env = ProcessInfo.processInfo.environment
        let home = env["HOME"] ?? ""

        func parseProxyPort() -> UInt16? {
            guard let raw = env["HTTPS_PROXY"] ?? env["HTTP_PROXY"],
                  let colon = raw.lastIndex(of: ":") else { return nil }
            return UInt16(raw[raw.index(after: colon)...])
        }

        func connectGateway(_ port: UInt16) -> Int32 {
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return -1 }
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
            guard rc == 0 else { close(fd); return -1 }
            _ = SocketIO.configureStream(fd)
            return fd
        }

        func readUntilEOF(_ fd: Int32) -> Data {
            let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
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

        switch action {
        case "inspect-and-rotate":
            let hostsPath = home + "/.config/gitctl/hosts.yml"
            var hSt = stat(), fSt = stat()
            guard lstat(home, &hSt) == 0, (hSt.st_mode & 0o777) == 0o700,
                  lstat(hostsPath, &fSt) == 0, (fSt.st_mode & 0o777) == 0o600,
                  let hostsText = try? String(contentsOfFile: hostsPath, encoding: .utf8),
                  let port = parseProxyPort() else {
                return 11
            }
            print("HOME=\(home)")
            print("HOSTS=\(hostsText)")
            fputs("STDERR_HOSTS=\(hostsText)\n", stderr)
            fflush(stdout)
            fflush(stderr)

            // Reject malformed headers
            for badReq in [
                "CONNECT api.git.example.com:443 HTTP/1.1\r\nHost: other.example.com",
                "CONNECT api.git.example.com:443 HTTP/1.1\r\nHost: api.git.example.com\r\nHost: api.git.example.com",
                "GET /privateMarker HTTP/1.1\r\nHost: api.git.example.com"
            ] {
                let fd = connectGateway(port)
                guard fd >= 0 else { return 12 }
                _ = SocketIO.sendAll(fd: fd, data: Data((badReq + "\r\n\r\n").utf8))
                let resp = readUntilEOF(fd)
                close(fd)
                guard resp.starts(with: Data("HTTP/1.1 403".utf8)) else { return 13 }
            }

            // (a) Allowed CONNECT + matching split TLS ClientHello SNI
            do {
                let fd = connectGateway(port)
                guard fd >= 0 else { return 14 }
                defer { close(fd) }
                let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
                guard SocketIO.sendAll(fd: fd, data: Data("CONNECT api.git.example.com:443 HTTP/1.1\r\nHost: api.git.example.com:443\r\n\r\n".utf8), deadlineNs: dl),
                      SystemProxyUpstreamDialer.readHTTPHeader(fd: fd, maxBytes: 4096, deadlineNs: dl)?.header.hasPrefix("HTTP/1.1 200") == true,
                      SocketIO.sendAll(fd: fd, data: makeSyntheticTLSClientHello(sniHost: "api.git.example.com", splitRecords: true), deadlineNs: dl) else {
                    return 15
                }
                let reply = String(decoding: readUntilEOF(fd), as: UTF8.self)
                guard reply == "MOCK-TLS-UPSTREAM-OK:api.git.example.com\n" else { return 16 }
            }

            // (b) Unallowed CONNECT domain -> 403
            do {
                let fd = connectGateway(port)
                guard fd >= 0 else { return 17 }
                defer { close(fd) }
                _ = SocketIO.sendAll(fd: fd, data: Data("CONNECT attacker.example.com:443 HTTP/1.1\r\nHost: attacker.example.com:443\r\n\r\n".utf8))
                guard readUntilEOF(fd).starts(with: Data("HTTP/1.1 403".utf8)) else { return 18 }
            }

            // (c) Cleartext HTTP GET -> 403
            do {
                let fd = connectGateway(port)
                guard fd >= 0 else { return 19 }
                defer { close(fd) }
                _ = SocketIO.sendAll(fd: fd, data: Data("GET http://api.git.example.com/user HTTP/1.1\r\nHost: api.git.example.com\r\n\r\n".utf8))
                guard readUntilEOF(fd).starts(with: Data("HTTP/1.1 403".utf8)) else { return 20 }
            }

            // (d) Domain-fronting SNI mismatch -> severed empty
            do {
                let fd = connectGateway(port)
                guard fd >= 0 else { return 21 }
                defer { close(fd) }
                let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
                _ = SocketIO.sendAll(fd: fd, data: Data("CONNECT api.git.example.com:443 HTTP/1.1\r\nHost: api.git.example.com:443\r\n\r\n".utf8), deadlineNs: dl)
                _ = SystemProxyUpstreamDialer.readHTTPHeader(fd: fd, maxBytes: 4096, deadlineNs: dl)
                _ = SocketIO.sendAll(fd: fd, data: makeSyntheticTLSClientHello(sniHost: "evil.attacker.com"), deadlineNs: dl)
                guard readUntilEOF(fd).isEmpty else { return 22 }
            }

            // Rotate OAuth token in ephemeral `$HOME` so daemon auto-persists & re-seals `gitctl.vlt`
            let rotated = hostsText.replacingOccurrences(
                of: "gho_RealSecretOAuthToken9876543210ABCDEF",
                with: "gho_RotatedOAuthToken1111222233334444"
            )
            do {
                try Data(rotated.utf8).write(to: URL(fileURLWithPath: hostsPath))
            } catch {
                return 23
            }
            return 0

        case "check-agent":
            if isatty(STDIN_FILENO) != 0 { return 31 }
            let ptmx = Darwin.open("/dev/ptmx", O_RDWR)
            if ptmx >= 0 { close(ptmx); return 32 }
            let devtty = Darwin.open("/dev/tty", O_RDWR)
            if devtty >= 0 { close(devtty); return 33 }
            print("AGENT_OK")
            fflush(stdout)
            return 0

        case "check-openpty":
            let secret = args.count >= 2 ? args[1] : ""
            guard isatty(STDIN_FILENO) != 0, isatty(STDOUT_FILENO) != 0 else { return 41 }
            var t = termios()
            guard tcgetattr(STDIN_FILENO, &t) == 0 else { return 42 }
            var raw = t
            cfmakeraw(&raw)
            guard tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0 else { return 43 }
            _ = tcsetattr(STDIN_FILENO, TCSANOW, &t)
            if Darwin.open("/dev/tty", O_RDWR) >= 0 { return 44 }
            if Darwin.open("/dev/ptmx", O_RDWR) >= 0 { return 45 }
            var ws = winsize()
            guard ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 else { return 46 }
            print("WINSZ=\(ws.ws_row)x\(ws.ws_col)")
            fflush(stdout)
            // Write interactive prompt WITHOUT trailing newline and pause 60ms to test 25ms idle-flush + redaction!
            let promptBytes = Array("OPENPTY_PROMPT=\(secret)".utf8)
            _ = promptBytes.withUnsafeBytes { Darwin.write(STDOUT_FILENO, $0.baseAddress!, $0.count) }
            usleep(60_000)
            return 0

        case "check-cloud":
            guard let port = parseProxyPort() else { return 51 }
            // `凭证覆写` (`files.isEmpty`) MUST materialize ZERO files in ephemeral `$HOME` (pure in-memory `envp` injection only)
            if let homeEntries = try? FileManager.default.contentsOfDirectory(atPath: home), !homeEntries.isEmpty {
                return 56
            }
            let ak = env["CLOUD_ACCESS_KEY_ID"] ?? ""
            let sk = env["CLOUD_ACCESS_KEY_SECRET"] ?? ""
            print("AK=\(ak) SK=\(sk)")
            fflush(stdout)

            // Wildcard `*.cloud.example.com` allowed
            do {
                let fd = connectGateway(port)
                guard fd >= 0 else { return 52 }
                defer { close(fd) }
                let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
                guard SocketIO.sendAll(fd: fd, data: Data("CONNECT sts.region1.cloud.example.com:443 HTTP/1.1\r\nHost: sts.region1.cloud.example.com:443\r\n\r\n".utf8), deadlineNs: dl),
                      SystemProxyUpstreamDialer.readHTTPHeader(fd: fd, maxBytes: 4096, deadlineNs: dl)?.header.hasPrefix("HTTP/1.1 200") == true,
                      SocketIO.sendAll(fd: fd, data: makeSyntheticTLSClientHello(sniHost: "sts.region1.cloud.example.com"), deadlineNs: dl),
                      String(decoding: readUntilEOF(fd), as: UTF8.self) == "MOCK-TLS-UPSTREAM-OK:sts.region1.cloud.example.com\n" else {
                    return 53
                }
            }
            // Lookalike `cloud.example.com.evil.org` -> 403
            do {
                let fd = connectGateway(port)
                guard fd >= 0 else { return 54 }
                defer { close(fd) }
                _ = SocketIO.sendAll(fd: fd, data: Data("CONNECT cloud.example.com.evil.org:443 HTTP/1.1\r\nHost: cloud.example.com.evil.org:443\r\n\r\n".utf8))
                guard readUntilEOF(fd).starts(with: Data("HTTP/1.1 403".utf8)) else { return 55 }
            }
            return 0

        case "hold-connect":
            guard let port = parseProxyPort() else { return 61 }
            let fd = connectGateway(port)
            guard fd >= 0 else { return 62 }
            let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 3_000_000_000
            guard SocketIO.sendAll(fd: fd, data: Data("CONNECT api.git.example.com:443 HTTP/1.1\r\nHost: api.git.example.com:443\r\n\r\n".utf8), deadlineNs: dl),
                  SystemProxyUpstreamDialer.readHTTPHeader(fd: fd, maxBytes: 1024, deadlineNs: dl) != nil else {
                close(fd)
                return 63
            }
            print("READY:\(home)")
            fflush(stdout)
            sleep(15)
            close(fd)
            return 0

        default:
            return 2
        }
    }
}
