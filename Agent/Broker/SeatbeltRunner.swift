import Darwin
import Foundation
import os

// MARK: - Layer 2: macOS Native `Seatbelt` (`/usr/bin/sandbox-exec`) Kernel Lock

enum SeatbeltSandboxProfile {
    static let sandboxExecBinary = "/usr/bin/sandbox-exec"

    /// Escapes a path literal for Apple SBPL string syntax (`"..."`).
    static func escapeSBPLString(_ raw: String) -> String {
        raw.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    }

    private static func ancestorDirectories(of canonicalPath: String) -> [String] {
        var result: [String] = []
        var current = (canonicalPath as NSString).deletingLastPathComponent
        while !current.isEmpty && current != "/" {
            result.append(current)
            let next = (current as NSString).deletingLastPathComponent
            if next == current { break }
            current = next
        }
        return result.reversed()
    }

    /// Determines whether the caller's `cwd` is a safe project directory (never `$HOME` root or any sensitive credential dir).
    static func resolveApprovedProjectCwd(rawCwd: String, realHomeDir: String) -> String? {
        guard let ptr = realpath(rawCwd, nil) else { return nil }
        defer { free(ptr) }
        let canon = String(cString: ptr)

        let canonHome: String
        if let hPtr = realpath(realHomeDir, nil) {
            canonHome = String(cString: hPtr)
            free(hPtr)
        } else {
            canonHome = realHomeDir
        }

        guard SocketIO.isValidLineContent(canon),
              canon.utf8.starts(with: (canonHome + "/").utf8) || canon.hasPrefix("/Volumes/"),
              !canon.split(separator: "/").contains(where: { $0.hasPrefix(".") }) else { return nil }

        let forbiddenRoots = [
            canonHome + "/.ssh",
            canonHome + "/.gnupg",
            canonHome + "/.aws",
            canonHome + "/.aliyun",
            canonHome + "/.kube",
            canonHome + "/.docker",
            canonHome + "/.config",
            canonHome + "/.local",
            canonHome + "/Library",
        ]
        for bad in forbiddenRoots {
            if canon == bad || canon.hasPrefix(bad + "/") {
                return nil
            }
        }
        return canon
    }

    /// Resolves the single verified controlling TTY character device path (`/dev/ttysNNN`) of `STDIN_FILENO`
    /// ONLY when running in interactive `沙盒录制` or a human `常规终端` session (`CallerTrustPosture.terminal`).
    /// Returns `nil` unconditionally for all `Agent` invocations and non-TTY pipes so background/Agent CLIs
    /// cannot open `/dev/tty` or snoop/spoof any `/dev/ttys*` terminal tabs.
    static func resolveAllowedControllingTTYPath(passthroughInteractiveTTY: Bool) -> String? {
        if !passthroughInteractiveTTY && ProcessInspector.classifyCallerTrust(fromStartPID: getpid()) == .agent {
            return nil
        }
        guard isatty(STDIN_FILENO) != 0 else { return nil }
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        guard ttyname_r(STDIN_FILENO, &buf, Int(PATH_MAX)) == 0 else { return nil }
        let rawPath = String(cString: buf)
        guard let canonPtr = realpath(rawPath, nil) else { return nil }
        defer { free(canonPtr) }
        let canon = String(cString: canonPtr)

        guard canon.hasPrefix("/dev/tty"),
              canon != "/dev/tty",
              canon.dropFirst("/dev/tty".count).allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            return nil
        }
        var st = stat(), input = stat()
        guard lstat(canon, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFCHR,
              fstat(STDIN_FILENO, &input) == 0, input.st_rdev == st.st_rdev,
              st.st_uid == getuid() else {
            return nil
        }
        return canon
    }

    static func generate(
        realHomeDir: String = VaultPaths.homeDir,
        ephemeralHomeDir: String,
        ephemeralTmpDir: String,
        resolvedExecutablePath: String,
        approvedProjectCwd: String?,
        proxyPort: UInt16,
        allowLocalhostOAuthCallbackBind: Bool = false,
        allowedControllingTTYPath: String? = nil,
        allowProjectCwdWrite: Bool = false,
        additionalReadOnlyPrefixes: [String] = []
    ) -> String {
        let canonHome: String = {
            if let p = realpath(realHomeDir, nil) {
                defer { free(p) }
                return String(cString: p)
            }
            return realHomeDir
        }()

        var metadataAncestors = Set<String>(["/Users", canonHome])
        for a in ancestorDirectories(of: ephemeralHomeDir) { metadataAncestors.insert(a) }
        for a in ancestorDirectories(of: ephemeralTmpDir) { metadataAncestors.insert(a) }
        for a in ancestorDirectories(of: resolvedExecutablePath) { metadataAncestors.insert(a) }
        if let cwd = approvedProjectCwd {
            for a in ancestorDirectories(of: cwd) { metadataAncestors.insert(a) }
        }

        let escHome = escapeSBPLString(canonHome)
        let escEphHome = escapeSBPLString(ephemeralHomeDir)
        let escEphTmp = escapeSBPLString(ephemeralTmpDir)
        let escExe = escapeSBPLString(resolvedExecutablePath)
        var extraReadLines: [String] = []
        for rawPref in additionalReadOnlyPrefixes {
            let trimmed = rawPref.hasSuffix("/") && rawPref.count > 1 ? String(rawPref.dropLast()) : rawPref
            guard trimmed.hasPrefix("/"), trimmed != "/", !trimmed.contains("..") else { continue }
            extraReadLines.append("    (subpath \"\(escapeSBPLString(trimmed))\")")
        }

        var lines: [String] = [
            "(version 1)",
            "(allow default)",
            "",
            ";; 1. Block macOS Keychain persistence so secrets stay strictly inside encrypted .vlt snapshots",
            ";;    (Keep com.apple.SecurityServer reachable for in-memory Security.framework / aws-crt crypto,",
            ";;     while blocking secd, securityd.xpc, /usr/bin/security, and ~/Library/Keychains file access.)",
            "(deny process-exec (literal \"/usr/bin/security\"))",
            "(deny mach-lookup",
            "    (global-name \"com.apple.securityd.xpc\")",
            "    (global-name \"com.apple.secd\"))",
            "",
            ";; 2. Only macOS system/toolchain read-only paths, the private workspace, and approved project",
            ";;    accept reads; only the private workspace and null/zero devices accept writes.",
            "(deny file-read-data file-write*)",
            "(allow file-read-data",
            "    (literal \"/\")",
            "    (subpath \"/System\") (subpath \"/Library/Apple\")",
            "    (subpath \"/Library/Frameworks\") (subpath \"/Library/Preferences\")",
            "    (subpath \"/Library/Keychains\") (subpath \"/private/var/db/mds\")",
            "    (subpath \"/usr/bin\") (subpath \"/usr/lib\") (subpath \"/usr/libexec\")",
            "    (subpath \"/usr/share\") (subpath \"/bin\") (subpath \"/sbin\")",
            "    (subpath \"/opt/homebrew\") (subpath \"/usr/local\")",
        ]
        lines.append(contentsOf: extraReadLines)
        lines.append(contentsOf: [
            "    (subpath \"/private/etc/ssl\") (subpath \"/private/var/db/timezone\")",
            "    (literal \"/private/etc/localtime\") (literal \"/private/etc/hosts\")",
            "    (literal \"/private/etc/resolv.conf\") (literal \"/dev/null\")",
            "    (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\")",
            "    (literal \"\(escExe)\"))",
            "(allow file-write*",
            "    (subpath \"\(escEphHome)\")",
            "    (subpath \"\(escEphTmp)\")",
            "    (literal \"/dev/null\")",
            "    (literal \"/dev/zero\")",
            "    (literal \"/dev/dtracehelper\"))",
            "",
            ";; 2b. Terminal & PTY device isolation: deny all /dev/tty, /dev/ttys*, /dev/pty*, /dev/ptmx globally,",
            ";;     then re-open ONLY the single verified controlling TTY literal when in a human interactive terminal",
            "(deny file-read* file-write* file-ioctl",
            "    (literal \"/dev/tty\")",
            "    (literal \"/dev/ptmx\")",
            "    (regex #\"^/dev/tty\")",
            "    (regex #\"^/dev/pty\"))",
        ])

        if let ttyPath = allowedControllingTTYPath {
            let escTTY = escapeSBPLString(ttyPath)
            lines.append(contentsOf: [
                "(allow file-read* file-read-data file-write* file-ioctl",
                "    (literal \"\(escTTY)\"))",
            ])
        }

        lines.append(contentsOf: [
            "",
            ";; 3. Isolate host $HOME so prompt-injected CLIs cannot steal ~/.ssh, Desktop, Documents, or host configs",
            "(deny file-read* file-write* (subpath \"\(escHome)\"))",
            "(allow file-read-metadata",
        ])

        for anc in metadataAncestors.sorted() {
            lines.append("    (literal \"\(escapeSBPLString(anc))\")")
        }
        lines.append(")")

        lines.append("(allow file-read* file-read-data (literal \"\(escExe)\"))")
        lines.append("(deny file-ioctl (ioctl-command 2147578994))") // Darwin TIOCSTI
        if let cwd = approvedProjectCwd {
            let escCwd = escapeSBPLString(cwd)
            if allowProjectCwdWrite {
                lines.append("(allow file-read* file-read-data file-write* (subpath \"\(escCwd)\"))")
            } else {
                lines.append("(allow file-read* file-read-data (subpath \"\(escCwd)\"))")
            }
            for config in [".env", ".env.local", ".npmrc", ".netrc", ".curlrc", ".config", ".aws", ".aliyun", ".azure", ".git/hooks"] {
                lines.append("(deny file-read* file-read-data file-write* (subpath \"\(escCwd)/\(config)\"))")
            }
        }

        lines.append(contentsOf: [
            "(allow file-read* file-read-data file-write*",
            "    (subpath \"\(escEphHome)\")",
            "    (subpath \"\(escEphTmp)\"))",
            "",
            ";; 4. Re-assert unconditional deny on critical host credential, browser & GlassVault directories",
            "(deny file-read* file-read-data file-write*",
            "    (subpath \"\(escHome)/.ssh\")",
            "    (subpath \"\(escHome)/.gnupg\")",
            "    (subpath \"\(escHome)/.aws\")",
            "    (subpath \"\(escHome)/.aliyun\")",
            "    (subpath \"\(escHome)/.azure\")",
            "    (subpath \"\(escHome)/.cloudflare\")",
            "    (subpath \"\(escHome)/.kube\")",
            "    (subpath \"\(escHome)/.docker\")",
            "    (subpath \"\(escHome)/.config\")",
            "    (subpath \"\(escHome)/.local/share/glassvault\")",
            "    (subpath \"\(escHome)/.local/run/glassvault\")",
            "    (subpath \"\(escHome)/Library/Keychains\")",
            "    (subpath \"\(escHome)/Library/Safari\")",
            "    (subpath \"\(escHome)/Library/Cookies\")",
            "    (subpath \"\(escHome)/Library/Application Support/Google/Chrome\")",
            "    (subpath \"\(escHome)/Library/Application Support/Arc\")",
            "    (subpath \"\(escHome)/Library/Application Support/BraveSoftware\")",
            "    (subpath \"\(escHome)/Library/Application Support/Firefox\")",
            "    (literal \"\(escHome)/.netrc\")",
            "    (literal \"\(escHome)/.npmrc\")",
            "    (literal \"\(escHome)/.pypirc\"))",
            "",
            ";; 5. Kernel network lock: deny all direct public outbound traffic; allow ONLY GlassVault's SNI gateway",
            "(deny network-inbound)",
            "(deny network-bind)",
        ])

        if allowLocalhostOAuthCallbackBind {
            lines.append("(allow network-bind (local ip \"localhost:*\"))")
            lines.append("(allow network-inbound (local ip \"localhost:*\"))")
        }

        lines.append("(deny network-outbound)")
        if proxyPort > 0 {
            lines.append("(allow network-outbound (remote tcp \"localhost:\(proxyPort)\"))")
        }

        return lines.joined(separator: "\n") + "\n"
    }
}

// MARK: - Layer 4: Zero-Lag Rolling `stdout` / `stderr` Secret Redactor

final class StreamingSecretRedactor {
    static let replacementToken = Data(MagpieRedactor.replacement.utf8)
    private static let maxLookbehindBytes = 128
    private var patterns: [[UInt8]] = []
    private var indices = [[Int]](repeating: [], count: 256)
    private var pending = Data()
    private var patternPending = [UInt8]()
    private var lookbehind = [UInt8]()
    private let enablePatternScrub: Bool

    init(secrets: [Data], enablePatternScrub: Bool = true) {
        self.enablePatternScrub = enablePatternScrub
        var unique = Set<Data>()
        for secret in secrets where !secret.isEmpty && secret.count <= VLTSnapshotPayload.maxUncompressedBytes {
            unique.insert(secret)
            let encoded = secret.base64EncodedData()
            let url = Data(encoded.map { $0 == 43 ? 45 : ($0 == 47 ? 95 : $0) })
            for variant in [encoded, url] {
                unique.insert(variant)
                unique.insert(Data(variant.prefix { $0 != 61 }))
            }
        }
        for value in unique.sorted(by: { $0.count > $1.count }) {
            indices[Int(value.first!)].append(patterns.count)
            patterns.append(Array(value))
        }
    }

    deinit {
        zeroData(&pending)
        zeroBytes(&patternPending)
        zeroBytes(&lookbehind)
        for index in patterns.indices { zeroBytes(&patterns[index]) }
    }

    var hasPatterns: Bool { !patterns.isEmpty }

    func processChunk(_ chunk: Data) -> Data {
        let stage1: Data
        if !hasPatterns {
            stage1 = chunk
        } else if pending.isEmpty {
            stage1 = chunk.withUnsafeBytes { process($0, final: false) } ?? chunk
        } else {
            pending.append(chunk)
            stage1 = drain(final: false)
        }
        return processPatternStage(stage1, final: false)
    }

    var hasBufferedBytes: Bool {
        !pending.isEmpty || !patternPending.isEmpty
    }

    func flushRemaining() -> Data {
        var stage1 = hasPatterns ? drain(final: true) : Data()
        defer { zeroData(&stage1) }
        return processPatternStage(stage1, final: true, retainLookbehind: false)
    }

    /// Flushes buffered interactive PTY bytes after a short idle pause (e.g. ANSI TUI prompts without trailing `\n`)
    /// while STILL running full Stage-1 + Stage-2 redaction and retaining `lookbehind` context for subsequent output.
    func flushInteractiveIdle(to fd: Int32) -> Bool {
        guard hasBufferedBytes else { return true }
        var stage1 = hasPatterns ? drain(final: true) : Data()
        defer { zeroData(&stage1) }
        var flushed = processPatternStage(stage1, final: true, retainLookbehind: true)
        defer { zeroData(&flushed) }
        if flushed.isEmpty { return true }
        return SocketIO.writeAll(fd: fd, data: flushed)
    }

    private func processPatternStage(_ stage1Data: Data, final: Bool, retainLookbehind: Bool = false) -> Data {
        guard enablePatternScrub else { return stage1Data }
        if patternPending.isEmpty && stage1Data.isEmpty {
            if final && !retainLookbehind {
                zeroBytes(&lookbehind)
                lookbehind.removeAll(keepingCapacity: false)
            }
            return stage1Data
        }

        var work: [UInt8]
        let hadBufferedPrefix = !patternPending.isEmpty
        if hadBufferedPrefix {
            work = patternPending
            work.append(contentsOf: stage1Data)
            zeroBytes(&patternPending)
            patternPending.removeAll(keepingCapacity: true)
        } else {
            work = Array(stage1Data)
        }
        defer { zeroBytes(&work) }

        let flushEnd = final ? work.count : MagpieRedactor.streamingSafeFlushEnd(in: work, lookbehind: lookbehind)
        if flushEnd < work.count {
            patternPending = Array(work[flushEnd..<work.count])
        }
        if flushEnd == 0 {
            return Data()
        }

        let ready = (flushEnd == work.count) ? work : Array(work[0..<flushEnd])
        let scrubbed = MagpieRedactor.scrubWithLookbehind(lookbehind: lookbehind, input: ready)
        let emittedBytes = scrubbed ?? ready

        zeroBytes(&lookbehind)
        if final && !retainLookbehind {
            lookbehind.removeAll(keepingCapacity: false)
        } else {
            // Retain at most the last 128 bytes (across at most 1 newline for `SEED_PHRASE`) of already-redacted context
            var lbStart = max(0, emittedBytes.count - Self.maxLookbehindBytes)
            var nlSeen = 0
            var idx = emittedBytes.count
            while idx > lbStart {
                idx -= 1
                if emittedBytes[idx] == UInt8(ascii: "\n") {
                    nlSeen += 1
                    if nlSeen >= 2 {
                        lbStart = idx + 1
                        break
                    }
                }
            }
            lookbehind = Array(emittedBytes[lbStart..<emittedBytes.count])
        }

        if scrubbed == nil && !hadBufferedPrefix && flushEnd == stage1Data.count {
            return stage1Data
        }
        return Data(emittedBytes)
    }

    private func drain(final: Bool) -> Data {
        var input = Data()
        swap(&input, &pending)
        guard let output = input.withUnsafeBytes({ process($0, final: final) }) else { return input }
        zeroData(&input)
        return output
    }

    private static func hex(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57: return byte - 48
        case 65...70: return byte - 55
        case 97...102: return byte - 87
        default: return nil
        }
    }

    // Keep original offsets so escaped bytes outside a match pass through verbatim.
    private static func decode(_ bytes: UnsafeRawBufferPointer, at i: Int) -> (byte: UInt8, width: Int)? {
        let first = bytes[i]
        guard first == 37 || first == 92 else { return (first, 1) }
        guard i + 1 < bytes.count else { return nil }
        let next = bytes[i + 1]
        if first == 92 {
            switch next {
            case 34, 47, 92: return (next, 2)
            case 98: return (8, 2)
            case 102: return (12, 2)
            case 110: return (10, 2)
            case 114: return (13, 2)
            case 116: return (9, 2)
            case 117:
                guard i + 5 < bytes.count else { return nil }
                guard bytes[i + 2] == 48 && bytes[i + 3] == 48 else { return (first, 1) }
            default: return (first, 1)
            }
        }
        let digit = i + (first == 37 ? 1 : 4)
        guard let hi = hex(bytes[digit]) else { return (first, 1) }
        guard digit + 1 < bytes.count else { return nil }
        guard let lo = hex(bytes[digit + 1]) else { return (first, 1) }
        return (hi << 4 | lo, digit + 2 - i)
    }

    // nil means the caller can forward its original buffer without allocating output.
    private func process(_ bytes: UnsafeRawBufferPointer, final: Bool) -> Data? {
        guard let base = bytes.baseAddress, !bytes.isEmpty else { return nil }
        var output = Data()
        var start = 0
        var i = 0
        let escaped = memchr(base, 92, bytes.count) != nil || memchr(base, 37, bytes.count) != nil
            || memchr(base, 43, bytes.count) != nil
        while i < bytes.count {
            var end = i
            var incomplete = false
            let available = bytes.count - i
            for index in indices[Int(bytes[i])] {
                let pattern = patterns[index]
                let count = min(available, pattern.count)
                guard pattern.withUnsafeBytes({ memcmp(base + i, $0.baseAddress!, count) == 0 }) else { continue }
                if count < pattern.count { incomplete = true }
                else { end = i + count; break }
            }
            if escaped {
                if let first = Self.decode(bytes, at: i) {
                    // '+' can be a literal in JSON or a form-encoded space.
                    let candidates = bytes[i] == 43 ? indices[43] + indices[32] : indices[Int(first.byte)]
                    for index in candidates {
                        var cursor = i
                        for byte in patterns[index] {
                            guard cursor < bytes.count, let unit = Self.decode(bytes, at: cursor) else {
                                incomplete = true
                                cursor = i
                                break
                            }
                            guard unit.byte == byte || (byte == 32 && bytes[cursor] == 43) else {
                                cursor = i
                                break
                            }
                            cursor += unit.width
                        }
                        end = max(end, cursor)
                    }
                } else {
                    incomplete = true
                }
            }
            if incomplete && !final {
                pending = Data(bytes: base + i, count: bytes.count - i)
                break
            }
            if end == i {
                i += 1
                continue
            }
            output.append(base.advanced(by: start).assumingMemoryBound(to: UInt8.self), count: i - start)
            output.append(Self.replacementToken)
            i = end
            start = i
        }
        if start == 0 && i == bytes.count { return nil }
        output.append(base.advanced(by: start).assumingMemoryBound(to: UInt8.self), count: i - start)
        return output
    }

    func forward(_ bytes: UnsafeRawBufferPointer, to fd: Int32) -> Bool {
        guard let base = bytes.baseAddress, !bytes.isEmpty else { return true }
        var chunk = Data(bytes: base, count: bytes.count)
        defer { zeroData(&chunk) }
        var filtered = processChunk(chunk)
        defer { zeroData(&filtered) }
        if filtered.isEmpty { return true }
        return SocketIO.writeAll(fd: fd, data: filtered)
    }
}

// MARK: - Sandboxed Subprocess Executor (`SeatbeltSandboxRunner`)

enum SeatbeltSandboxRunner {
    private static let scrubbedHostEnvPrefixes: [String] = [
        "DYLD_", "LD_",
        "ALIBABA_CLOUD_", "ALIBABACLOUD_", "ALICLOUD_",
        "AWS_", "CLOUDFLARE_", "CF_", "GH_", "GITHUB_", "VERCEL_", "OPENAI_", "ANTHROPIC_",
    ]

    private static let unsafeOptions: Set<String> = [
        "--endpoint", "--endpoint-url", "--base-url", "--api-url", "--api-endpoint", "--proxy",
        "--proxy-url", "--config", "--config-file", "--config-path", "--config-dir",
        "--ca-bundle", "--insecure", "--no-verify-ssl", "--no-check-certificate", "--debug",
        "--credential-process", "--exec", "--pager", "--plugin-dir", "--show-token",
    ]

    static func allowsArguments(_ args: [String]) -> Bool {
        for arg in args where arg.hasPrefix("--") {
            let flag = arg.prefix { $0 != "=" }.lowercased().replacingOccurrences(of: "_", with: "-")
            if unsafeOptions.contains(flag) { return false }
        }
        return true
    }

    private static let sensitiveEnvFragments = [
        "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY",
        "CREDENTIAL", "PROXY", "ENDPOINT", "BASE_URL", "ASKPASS", "AUTH_SOCK", "AUTHORIZATION",
    ]

    static func buildIsolatedEnvironment(
        baseEnv: [String: String] = ProcessInfo.processInfo.environment,
        ephemeralHomeDir: String,
        ephemeralTmpDir: String,
        proxyPort: UInt16,
        injectedVars: [VLTSnapshotEnvVar],
        ephemeralCACertPath: String? = nil,
        isolatedReadOnlyPrefix: String? = nil
    ) -> [String: String] {
        var env: [String: String] = [:]
        for (k, v) in baseEnv {
            let upper = k.uppercased()
            guard VLTSnapshotPayload.isValidEnvName(k),
                  !scrubbedHostEnvPrefixes.contains(where: { upper.hasPrefix($0) }),
                  !sensitiveEnvFragments.contains(where: { upper.contains($0) }),
                  !upper.hasPrefix("GIT_"), !upper.hasPrefix("NPM_CONFIG_") else { continue }
            env[k] = v
        }

        let proxyURL = "http://127.0.0.1:\(proxyPort)"
        if let isoPrefix = isolatedReadOnlyPrefix, !isoPrefix.isEmpty {
            let cleanPref = isoPrefix.hasSuffix("/") && isoPrefix.count > 1 ? String(isoPrefix.dropLast()) : isoPrefix
            env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:\(cleanPref)/bin:/usr/local/bin"
        } else {
            env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
        }
        env["HOME"] = ephemeralHomeDir
        env["XDG_CONFIG_HOME"] = ephemeralHomeDir + "/.config"
        env["XDG_DATA_HOME"] = ephemeralHomeDir + "/.local/share"
        env["XDG_STATE_HOME"] = ephemeralHomeDir + "/.local/state"
        env["XDG_CACHE_HOME"] = ephemeralTmpDir + "/cache"
        env["GH_CONFIG_DIR"] = ephemeralHomeDir + "/.config/gh"
        env["TMPDIR"] = ephemeralTmpDir
        env["HTTPS_PROXY"] = proxyURL
        env["https_proxy"] = proxyURL
        env["HTTP_PROXY"] = proxyURL
        env["http_proxy"] = proxyURL
        env["ALL_PROXY"] = proxyURL
        env["all_proxy"] = proxyURL
        env["NO_PROXY"] = ""
        env["no_proxy"] = ""
        if let caPath = ephemeralCACertPath, !caPath.isEmpty {
            env["SSL_CERT_FILE"] = caPath
            env["REQUESTS_CA_BUNDLE"] = caPath
            env["CURL_CA_BUNDLE"] = caPath
            env["NODE_EXTRA_CA_CERTS"] = caPath
            env["GIT_SSL_CAINFO"] = caPath
            env["AWS_CA_BUNDLE"] = caPath
            env["ALIBABA_CLOUD_CA_BUNDLE"] = caPath
            env["CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"] = caPath
        }

        for ev in injectedVars where VLTSnapshotPayload.isValidEnvName(ev.name) {
            env[ev.name] = ev.value
        }
        return env
    }

    /// Extracts non-sensitive display/locale variables from the foreground caller (`TERM`, `LANG`, `LC_*`, `COLORTERM`, etc.)
    /// so the thin CLI plug forwards zero host secrets or untrusted loader variables across IPC.
    static func extractSafeCallerEnvironment(_ rawEnv: [String: String] = ProcessInfo.processInfo.environment) -> [String: String] {
        var safe: [String: String] = [:]
        for (k, v) in rawEnv {
            guard safe.count < 64,
                  v.utf8.count <= 1024,
                  !v.contains("\0") else { continue }
            let upper = k.uppercased()
            guard VLTSnapshotPayload.isValidEnvName(k),
                  !scrubbedHostEnvPrefixes.contains(where: { upper.hasPrefix($0) }),
                  !sensitiveEnvFragments.contains(where: { upper.contains($0) }),
                  !upper.hasPrefix("GIT_"), !upper.hasPrefix("NPM_CONFIG_") else { continue }
            safe[k] = v
        }
        return safe
    }

    private static func writeScrubbedLine(to fd: Int32, _ text: String) {
        if fd == STDERR_FILENO {
            SafeLog.stderr(text)
            return
        }
        guard fd >= 0 else { return }
        let clean = MagpieRedactor.scrub(text).output
        let line = clean.hasSuffix("\n") ? clean : (clean + "\n")
        _ = SocketIO.writeAll(fd: fd, data: Data(line.utf8))
    }

    private static func canonicalSlaveTTYPath(rawName: String, slaveFD: Int32) -> String? {
        guard !rawName.isEmpty, let canonPtr = realpath(rawName, nil) else { return nil }
        defer { free(canonPtr) }
        let canon = String(cString: canonPtr)
        guard canon.hasPrefix("/dev/tty"),
              canon != "/dev/tty",
              canon.dropFirst("/dev/tty".count).allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            return nil
        }
        var st = stat(), slSt = stat()
        guard lstat(canon, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFCHR,
              fstat(slaveFD, &slSt) == 0,
              slSt.st_rdev == st.st_rdev else {
            return nil
        }
        return canon
    }

    /// Runs `<resolvedExecutablePath> <args...>` inside macOS `Seatbelt` (`sandbox-exec`) with live output redaction.
    /// Supports three execution modes:
    ///   1. Daemon-side AI Agent / Pipe mode (`useEphemeralPTY == false`): anonymous pipes + `StreamingSecretRedactor`, 100% `/dev/tty*` blocked.
    ///   2. Daemon-side Human Interactive Terminal mode (`useEphemeralPTY == true`): disposable `Darwin.openpty()` (`slaveFD` inside sandbox,
    ///      host `Terminal.app` `/dev/ttys*` 100% blocked, all interactive output scrubbed via `masterFD -> StreamingSecretRedactor`).
    ///   3. Foreground interactive `沙盒录制` (`passthroughInteractiveTTY == true`, used strictly before any `.vlt` secret exists).
    static func executeSandboxed(
        resolvedExecutablePath: String,
        args: [String],
        ephemeralHomeDir: String,
        ephemeralTmpDir: String,
        proxyPort: UInt16,
        envVars: [VLTSnapshotEnvVar],
        redactSecrets: [Data],
        baseEnv: [String: String] = ProcessInfo.processInfo.environment,
        callerCwd: String = FileManager.default.currentDirectoryPath,
        passthroughInteractiveTTY: Bool = false,
        useEphemeralPTY: Bool = false,
        initialWindowRows: UInt16 = 24,
        initialWindowCols: UInt16 = 80,
        allowedTTYOverride: String?? = nil,
        stdinFD: Int32 = STDIN_FILENO,
        stdoutFD: Int32 = STDOUT_FILENO,
        stderrFD: Int32 = STDERR_FILENO,
        controlFD: Int32? = nil,
        isolateProcessGroup: Bool = false,
        interceptProcessSignals: Bool = true,
        ephemeralCACertPath: String? = nil,
        expectedExecutableSnapshot: VerifiedExecutableSnapshot? = nil,
        allowProjectCwdWrite: Bool = false,
        isolatedReadOnlyPrefix: String? = nil,
        onChildSpawned: (@Sendable (pid_t) -> Void)? = nil
    ) -> Int32 {
        guard allowsArguments(args) else {
            writeScrubbedLine(to: stderrFD, "glassvault: 沙盒拒绝覆盖网络、配置或调试选项")
            return 2
        }
        if let expectedSnap = expectedExecutableSnapshot, !expectedSnap.matchesLiveDisk() {
            writeScrubbedLine(to: stderrFD, "glassvault: 检测到受管 CLI 程序在执行前被替换，已阻止启动")
            return 126
        }
        let approvedCwd = SeatbeltSandboxProfile.resolveApprovedProjectCwd(
            rawCwd: callerCwd,
            realHomeDir: VaultPaths.homeDir
        )

        var ptyMasterFD: Int32 = -1
        var ptySlaveFD: Int32 = -1
        var ephemeralSlavePath: String? = nil
        let activeEphemeralPTY = useEphemeralPTY && !passthroughInteractiveTTY
        if activeEphemeralPTY {
            var ws = winsize(
                ws_row: initialWindowRows > 0 ? initialWindowRows : 24,
                ws_col: initialWindowCols > 0 ? initialWindowCols : 80,
                ws_xpixel: 0,
                ws_ypixel: 0
            )
            var nameBuf = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
            guard Darwin.openpty(&ptyMasterFD, &ptySlaveFD, &nameBuf, nil, &ws) == 0,
                  ptyMasterFD >= 0, ptySlaveFD >= 0 else {
                if ptyMasterFD >= 0 { close(ptyMasterFD) }
                if ptySlaveFD >= 0 { close(ptySlaveFD) }
                writeScrubbedLine(to: stderrFD, "glassvault: failed to allocate disposable openpty() terminal")
                return 1
            }
            _ = fcntl(ptyMasterFD, F_SETFD, FD_CLOEXEC)
            _ = fcntl(ptySlaveFD, F_SETFD, FD_CLOEXEC)
            let rawName = String(cString: nameBuf)
            guard let verifiedSlave = canonicalSlaveTTYPath(rawName: rawName, slaveFD: ptySlaveFD) else {
                close(ptyMasterFD)
                close(ptySlaveFD)
                writeScrubbedLine(to: stderrFD, "glassvault: failed to verify disposable PTY slave device")
                return 1
            }
            ephemeralSlavePath = verifiedSlave
        }

        var ptyMasterHandedToPump = false
        defer {
            if ptySlaveFD >= 0 { close(ptySlaveFD) }
            if !ptyMasterHandedToPump && ptyMasterFD >= 0 { close(ptyMasterFD) }
        }

        let allowedTTY: String? = {
            if activeEphemeralPTY {
                // Only the disposable `openpty()` slave is exposed inside Seatbelt; 100% of host `/dev/ttys*` remain blocked!
                return ephemeralSlavePath
            }
            if let overrideVal = allowedTTYOverride {
                return overrideVal
            }
            return SeatbeltSandboxProfile.resolveAllowedControllingTTYPath(
                passthroughInteractiveTTY: passthroughInteractiveTTY
            )
        }()
        let effectiveIsolatedPrefix = isolatedReadOnlyPrefix ?? expectedExecutableSnapshot?.isolatedReadOnlyPrefix
        let profile = SeatbeltSandboxProfile.generate(
            realHomeDir: VaultPaths.homeDir,
            ephemeralHomeDir: ephemeralHomeDir,
            ephemeralTmpDir: ephemeralTmpDir,
            resolvedExecutablePath: resolvedExecutablePath,
            approvedProjectCwd: approvedCwd,
            proxyPort: proxyPort,
            allowLocalhostOAuthCallbackBind: passthroughInteractiveTTY,
            allowedControllingTTYPath: allowedTTY,
            allowProjectCwdWrite: allowProjectCwdWrite,
            additionalReadOnlyPrefixes: effectiveIsolatedPrefix.map { [$0] } ?? []
        )
        let childEnv = buildIsolatedEnvironment(
            baseEnv: baseEnv,
            ephemeralHomeDir: ephemeralHomeDir,
            ephemeralTmpDir: ephemeralTmpDir,
            proxyPort: proxyPort,
            injectedVars: envVars,
            ephemeralCACertPath: ephemeralCACertPath,
            isolatedReadOnlyPrefix: effectiveIsolatedPrefix
        )

        let targetCwd = approvedCwd ?? ephemeralHomeDir
        let stdinIsTTY = (stdinFD >= 0 && isatty(stdinFD) != 0)
        var savedTermios = termios()
        let hasSavedTermios = passthroughInteractiveTTY && (stdinFD == STDIN_FILENO) && stdinIsTTY && (tcgetattr(STDIN_FILENO, &savedTermios) == 0)
        if passthroughInteractiveTTY && (stdinFD == STDIN_FILENO) && stdinIsTTY {
            let myPgrp = getpgrp()
            if myPgrp > 0 && tcgetpgrp(STDIN_FILENO) != myPgrp {
                let oldTTOU = Darwin.signal(SIGTTOU, SIG_IGN)
                _ = tcsetpgrp(STDIN_FILENO, myPgrp)
                Darwin.signal(SIGTTOU, oldTTOU)
            }
        }
        defer {
            if hasSavedTermios {
                var restored = savedTermios
                let oldTTOU = Darwin.signal(SIGTTOU, SIG_IGN)
                _ = tcsetattr(STDIN_FILENO, TCSADRAIN, &restored)
                Darwin.signal(SIGTTOU, oldTTOU)
            }
        }

        var outPipe: [Int32] = [-1, -1]
        var errPipe: [Int32] = [-1, -1]
        if !passthroughInteractiveTTY && !activeEphemeralPTY {
            guard Darwin.pipe(&outPipe) == 0 else {
                writeScrubbedLine(to: stderrFD, "glassvault: failed to allocate stdout pipe")
                return 1
            }
            guard Darwin.pipe(&errPipe) == 0 else {
                close(outPipe[0])
                close(outPipe[1])
                writeScrubbedLine(to: stderrFD, "glassvault: failed to allocate stderr pipe")
                return 1
            }
            for pfd in [outPipe[0], outPipe[1], errPipe[0], errPipe[1]] {
                _ = fcntl(pfd, F_SETFD, FD_CLOEXEC)
            }
        }

        var fileActions: posix_spawn_file_actions_t? = nil
        guard posix_spawn_file_actions_init(&fileActions) == 0 else {
            for pfd in [outPipe[0], outPipe[1], errPipe[0], errPipe[1]] where pfd >= 0 { close(pfd) }
            writeScrubbedLine(to: stderrFD, "glassvault: posix_spawn_file_actions_init failed")
            return 1
        }
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        let ioSetupOK: Bool = {
            guard posix_spawn_file_actions_addchdir(&fileActions, targetCwd) == 0 else { return false }
            if activeEphemeralPTY {
                return posix_spawn_file_actions_adddup2(&fileActions, ptySlaveFD, STDIN_FILENO) == 0
                    && posix_spawn_file_actions_adddup2(&fileActions, ptySlaveFD, STDOUT_FILENO) == 0
                    && posix_spawn_file_actions_adddup2(&fileActions, ptySlaveFD, STDERR_FILENO) == 0
            }
            let inRC: Int32
            if stdinFD < 0 || (stdinIsTTY && allowedTTY == nil) {
                inRC = posix_spawn_file_actions_addopen(&fileActions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
            } else if stdinFD == STDIN_FILENO {
                inRC = posix_spawn_file_actions_addinherit_np(&fileActions, STDIN_FILENO)
            } else {
                inRC = posix_spawn_file_actions_adddup2(&fileActions, stdinFD, STDIN_FILENO)
            }
            guard inRC == 0 else { return false }

            if passthroughInteractiveTTY {
                let outRC = (stdoutFD == STDOUT_FILENO)
                    ? posix_spawn_file_actions_addinherit_np(&fileActions, STDOUT_FILENO)
                    : posix_spawn_file_actions_adddup2(&fileActions, stdoutFD, STDOUT_FILENO)
                let errRC = (stderrFD == STDERR_FILENO)
                    ? posix_spawn_file_actions_addinherit_np(&fileActions, STDERR_FILENO)
                    : posix_spawn_file_actions_adddup2(&fileActions, stderrFD, STDERR_FILENO)
                return outRC == 0 && errRC == 0
            }
            return posix_spawn_file_actions_adddup2(&fileActions, outPipe[1], STDOUT_FILENO) == 0
                && posix_spawn_file_actions_adddup2(&fileActions, errPipe[1], STDERR_FILENO) == 0
        }()
        guard ioSetupOK else {
            for fd in outPipe + errPipe where fd >= 0 { close(fd) }
            return 1
        }

        var spawnAttr: posix_spawnattr_t? = nil
        guard posix_spawnattr_init(&spawnAttr) == 0 else {
            for pfd in [outPipe[0], outPipe[1], errPipe[0], errPipe[1]] where pfd >= 0 { close(pfd) }
            writeScrubbedLine(to: stderrFD, "glassvault: posix_spawnattr_init failed")
            return 1
        }
        defer { posix_spawnattr_destroy(&spawnAttr) }

        var defaultSigs = sigset_t()
        sigemptyset(&defaultSigs)
        sigaddset(&defaultSigs, SIGINT)
        sigaddset(&defaultSigs, SIGTERM)
        sigaddset(&defaultSigs, SIGQUIT)
        sigaddset(&defaultSigs, SIGPIPE)
        sigaddset(&defaultSigs, SIGTTOU)
        sigaddset(&defaultSigs, SIGTTIN)

        var flags = Int16(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_CLOEXEC_DEFAULT)
        if onChildSpawned != nil {
            flags |= Int16(POSIX_SPAWN_START_SUSPENDED)
        }
        if activeEphemeralPTY {
            flags |= Int16(POSIX_SPAWN_SETSID)
        } else if isolateProcessGroup && !passthroughInteractiveTTY {
            flags |= Int16(POSIX_SPAWN_SETPGROUP)
            _ = posix_spawnattr_setpgroup(&spawnAttr, 0)
        }
        guard posix_spawnattr_setsigdefault(&spawnAttr, &defaultSigs) == 0,
              posix_spawnattr_setflags(&spawnAttr, flags) == 0 else {
            for fd in outPipe + errPipe where fd >= 0 { close(fd) }
            return 1
        }

        let argvStrings = [SeatbeltSandboxProfile.sandboxExecBinary, "-p", profile, resolvedExecutablePath] + args
        var cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) } + [nil]
        var cEnvp: [(ptr: UnsafeMutablePointer<CChar>?, len: Int)] = childEnv.map { key, value in
            let dup = strdup("\(key)=\(value)")
            return (dup, dup != nil ? strlen(dup!) : 0)
        }
        var rawEnvp: [UnsafeMutablePointer<CChar>?] = cEnvp.map(\.ptr) + [nil]

        let wipeSpawnBuffers = {
            for ptr in cArgv {
                if let ptr {
                    let length = strlen(ptr)
                    _ = memset_s(ptr, length, 0, length)
                    free(ptr)
                }
            }
            cArgv.removeAll()
            for item in cEnvp {
                if let ptr = item.ptr {
                    if item.len > 0 {
                        _ = memset_s(ptr, item.len, 0, item.len)
                    }
                    free(ptr)
                }
            }
            cEnvp.removeAll()
            rawEnvp.removeAll()
        }

        guard cArgv.dropLast().allSatisfy({ $0 != nil }), cEnvp.allSatisfy({ $0.ptr != nil }) else {
            wipeSpawnBuffers()
            for fd in outPipe + errPipe where fd >= 0 { close(fd) }
            return 1
        }

        let prevInt = interceptProcessSignals ? Darwin.signal(SIGINT, SIG_IGN) : nil
        let prevTerm = interceptProcessSignals ? Darwin.signal(SIGTERM, SIG_IGN) : nil

        var childPID: pid_t = 0
        let spawnRC = Darwin.posix_spawn(
            &childPID,
            SeatbeltSandboxProfile.sandboxExecBinary,
            &fileActions,
            &spawnAttr,
            &cArgv,
            &rawEnvp
        )
        wipeSpawnBuffers()

        if ptySlaveFD >= 0 {
            close(ptySlaveFD)
            ptySlaveFD = -1
        }
        if !passthroughInteractiveTTY && !activeEphemeralPTY {
            if outPipe[1] >= 0 { close(outPipe[1]); outPipe[1] = -1 }
            if errPipe[1] >= 0 { close(errPipe[1]); errPipe[1] = -1 }
        }

        guard spawnRC == 0, childPID > 0 else {
            if interceptProcessSignals {
                Darwin.signal(SIGINT, prevInt)
                Darwin.signal(SIGTERM, prevTerm)
            }
            for fd in [outPipe[0], errPipe[0]] where fd >= 0 { close(fd) }
            let errText = String(cString: strerror(spawnRC))
            writeScrubbedLine(to: stderrFD, "glassvault: failed to launch sandbox-exec: \(errText)")
            return 1
        }
        if let onChildSpawned {
            onChildSpawned(childPID)
            _ = kill(childPID, SIGCONT)
        }

        let sigQueue = DispatchQueue(label: "com.uplayyou.glassvault.sbx.sig")
        let spawnedPID = childPID
        let childInIsolatedGroup = activeEphemeralPTY || (isolateProcessGroup && !passthroughInteractiveTTY)
        @Sendable func signalChild(_ sig: Int32) {
            guard spawnedPID > 1 else { return }
            if childInIsolatedGroup {
                _ = kill(-spawnedPID, sig)
            }
            _ = kill(spawnedPID, sig)
        }

        var intSrc: DispatchSourceSignal? = nil
        var termSrc: DispatchSourceSignal? = nil
        if interceptProcessSignals {
            let iSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
            let tSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
            iSrc.setEventHandler {
                if !stdinIsTTY {
                    signalChild(SIGINT)
                }
            }
            tSrc.setEventHandler {
                signalChild(SIGTERM)
            }
            iSrc.resume()
            tSrc.resume()
            intSrc = iSrc
            termSrc = tSrc
        }
        defer {
            intSrc?.cancel()
            termSrc?.cancel()
            if interceptProcessSignals {
                Darwin.signal(SIGINT, prevInt)
                Darwin.signal(SIGTERM, prevTerm)
            }
        }

        let pumpGroup = DispatchGroup()
        var ptyInputSource: DispatchSourceRead? = nil
        let ptyInputQueue = DispatchQueue(label: "com.uplayyou.glassvault.sbx.pty.in")
        let capturedPTYMaster = ptyMasterFD

        if activeEphemeralPTY {
            ptyMasterHandedToPump = true
            let destOutFD = stdoutFD
            pumpGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer {
                    close(capturedPTYMaster)
                    pumpGroup.leave()
                }
                pumpAndRedactFD(readFD: capturedPTYMaster, writeFD: destOutFD, secrets: redactSecrets, interactiveIdleFlushMs: 25)
            }

            // Forward foreground terminal stdin -> disposable PTY master WITHOUT setting O_NONBLOCK on the caller's shared TTY fileglob!
            if stdinFD >= 0 {
                let srcIn = DispatchSource.makeReadSource(fileDescriptor: stdinFD, queue: ptyInputQueue)
                srcIn.setEventHandler {
                    var pfd = pollfd(fd: stdinFD, events: Int16(POLLIN), revents: 0)
                    guard Darwin.poll(&pfd, 1, 0) > 0, (pfd.revents & Int16(POLLIN | POLLHUP)) != 0 else { return }
                    let avail = max(1, min(4096, Int(srcIn.data)))
                    var inBuf = [UInt8](repeating: 0, count: avail)
                    defer { zeroBytes(&inBuf) }
                    let n = Darwin.read(stdinFD, &inBuf, avail)
                    if n > 0 {
                        _ = inBuf.withUnsafeBytes { raw in
                            SocketIO.writeAll(fd: capturedPTYMaster, bytes: UnsafeRawBufferPointer(rebasing: raw[..<n]))
                        }
                    } else if n == 0 {
                        var eot: UInt8 = 0x04 // Ctrl-D
                        _ = Darwin.write(capturedPTYMaster, &eot, 1)
                        srcIn.cancel()
                    }
                }
                srcIn.resume()
                ptyInputSource = srcIn
            }
        } else if !passthroughInteractiveTTY {
            let outReadFD = outPipe[0]
            let errReadFD = errPipe[0]
            let destOutFD = stdoutFD
            let destErrFD = stderrFD

            pumpGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer {
                    close(outReadFD)
                    pumpGroup.leave()
                }
                pumpAndRedactFD(readFD: outReadFD, writeFD: destOutFD, secrets: redactSecrets)
            }

            pumpGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer {
                    close(errReadFD)
                    pumpGroup.leave()
                }
                pumpAndRedactFD(readFD: errReadFD, writeFD: destErrFD, secrets: redactSecrets)
            }
        }

        if let controlFD {
            let curFlags = fcntl(controlFD, F_GETFL)
            if curFlags >= 0 && (curFlags & O_NONBLOCK) == 0 {
                _ = fcntl(controlFD, F_SETFL, curFlags | O_NONBLOCK)
            }
            let finished = DispatchSemaphore(value: 0)
            let finishedOnce = OSAllocatedUnfairLock(initialState: false)
            @Sendable func markFinished() {
                let shouldSignal = finishedOnce.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if shouldSignal { finished.signal() }
            }

            let exited = DispatchSource.makeProcessSource(identifier: spawnedPID, eventMask: .exit, queue: sigQueue)
            let revoked = DispatchSource.makeReadSource(fileDescriptor: controlFD, queue: sigQueue)
            var controlBuffer: [UInt8] = []

            exited.setEventHandler {
                markFinished()
            }
            revoked.setEventHandler {
                var chunk = [UInt8](repeating: 0, count: 32)
                while true {
                    let n = Darwin.read(controlFD, &chunk, chunk.count)
                    if n > 0 {
                        controlBuffer.append(contentsOf: chunk[0..<n])
                        while let op = controlBuffer.first {
                            if op == SandboxControlOpcode.windowResize {
                                guard controlBuffer.count >= 5 else { break }
                                let rows = (UInt16(controlBuffer[1]) << 8) | UInt16(controlBuffer[2])
                                let cols = (UInt16(controlBuffer[3]) << 8) | UInt16(controlBuffer[4])
                                controlBuffer.removeFirst(5)
                                if activeEphemeralPTY && capturedPTYMaster >= 0 && rows > 0 && cols > 0 {
                                    var ws = winsize(ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0)
                                    _ = ioctl(capturedPTYMaster, TIOCSWINSZ, &ws)
                                    signalChild(SIGWINCH)
                                }
                            } else if op == SandboxControlOpcode.sigInt {
                                controlBuffer.removeFirst()
                                signalChild(SIGINT)
                            } else if op == SandboxControlOpcode.sigTerm {
                                controlBuffer.removeFirst()
                                signalChild(SIGTERM)
                            } else {
                                controlBuffer.removeAll()
                                signalChild(SIGKILL)
                                markFinished()
                                return
                            }
                        }
                    } else if n == 0 {
                        signalChild(SIGKILL)
                        markFinished()
                        return
                    } else {
                        if errno == EINTR { continue }
                        if errno == EAGAIN || errno == EWOULDBLOCK { break }
                        signalChild(SIGKILL)
                        markFinished()
                        return
                    }
                }
            }
            exited.resume()
            revoked.resume()
            finished.wait()
            sigQueue.sync {
                revoked.cancel()
                exited.cancel()
            }
        }

        var waitStatus: Int32 = 0
        while true {
            let wrc = Darwin.waitpid(childPID, &waitStatus, 0)
            if wrc == childPID {
                break
            }
            if wrc < 0 && errno == EINTR {
                continue
            }
            break
        }

        if let ptyInputSource {
            ptyInputSource.cancel()
            ptyInputQueue.sync {}
        }
        if activeEphemeralPTY {
            // Ensure no background grandchild keeps the PTY slave open indefinitely after main process exit
            signalChild(SIGKILL)
        }
        pumpGroup.wait()

        let termSig = waitStatus & 0x7f
        if termSig == 0 {
            return (waitStatus >> 8) & 0xff
        }
        if termSig != 0x7f {
            return 128 + termSig
        }
        return 1
    }

    private static func pumpAndRedactFD(
        readFD: Int32,
        writeFD: Int32,
        secrets: [Data],
        interactiveIdleFlushMs: Int32? = nil
    ) {
        let redactor = StreamingSecretRedactor(secrets: secrets)
        var buf = [UInt8](repeating: 0, count: 16_384)
        defer { zeroBytes(&buf) }
        var pfd = pollfd(fd: readFD, events: Int16(POLLIN), revents: 0)
        while true {
            if let idleMs = interactiveIdleFlushMs, redactor.hasBufferedBytes {
                pfd.revents = 0
                let prc = Darwin.poll(&pfd, 1, idleMs)
                if prc == 0 {
                    if !redactor.flushInteractiveIdle(to: writeFD) { return }
                    continue
                }
                if prc < 0 {
                    if errno == EINTR { continue }
                    break
                }
            }
            let n = Darwin.read(readFD, &buf, buf.count)
            if n > 0 {
                let ok = buf.withUnsafeBytes {
                    redactor.forward(UnsafeRawBufferPointer(rebasing: $0[..<n]), to: writeFD)
                }
                if !ok { return }
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                break
            }
        }
        _ = SocketIO.writeAll(fd: writeFD, data: redactor.flushRemaining())
    }
}

