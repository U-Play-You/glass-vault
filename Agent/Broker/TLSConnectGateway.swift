import CryptoKit
import Darwin
import Foundation
import Network
import os

// MARK: - Domain Whitelist & RFC 8446 TLS `ClientHello` SNI Inspector

enum HostPatternMatcher {
    static func isValidDNSName(_ host: String, minLabels: Int = 2) -> Bool {
        guard !host.isEmpty, host.count <= 253 else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= minLabels else { return false }
        // inet_aton also recognizes shortened, octal and hexadecimal IPv4 spellings.
        var address = in_addr()
        guard inet_aton(host, &address) == 0, labels.last?.contains(where: \.isLetter) == true else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  label.first != "-", label.last != "-" else {
                return false
            }
            for b in label.utf8 {
                let ok = (b >= 0x61 && b <= 0x7A) || (b >= 0x30 && b <= 0x39) || b == 0x2D
                if !ok { return false }
            }
        }
        return true
    }

    static func isValidHostPattern(_ pattern: String) -> Bool {
        let lower = pattern.lowercased()
        guard lower == pattern else { return false }
        if lower.hasPrefix("*.") {
            let suffix = String(lower.dropFirst(2))
            return isValidDNSName(suffix, minLabels: 2)
        }
        return isValidDNSName(lower, minLabels: 2)
    }

    static func matchesAllowedHosts(_ rawHost: String, allowedPatterns: [String]) -> String? {
        var host = rawHost.trimmingCharacters(in: .whitespaces).lowercased()
        if host.hasSuffix(".") {
            host.removeLast()
        }
        guard isValidDNSName(host, minLabels: 2) else {
            return nil
        }
        for pat in allowedPatterns {
            let lp = pat.lowercased()
            if lp.hasPrefix("*.") {
                let dotSuffix = String(lp.dropFirst(1))
                if host.hasSuffix(dotSuffix) && host.count > dotSuffix.count {
                    return host
                }
            } else if host == lp {
                return host
            }
        }
        return nil
    }

    /// Parses `CONNECT <host>:443` authority; strictly requires port 443 and a valid DNS hostname (no raw IP literals).
    static func parseHTTPSConnectAuthority(_ authority: String) -> (host: String, port: UInt16)? {
        let trimmed = authority.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty,
              !trimmed.contains("@"),
              !trimmed.contains("/"),
              !trimmed.contains("\\"),
              !trimmed.hasPrefix("["),
              trimmed.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }),
              let colon = trimmed.lastIndex(of: ":") else {
            return nil
        }
        var hostPart = String(trimmed[..<colon]).lowercased()
        if hostPart.hasSuffix(".") {
            hostPart.removeLast()
        }
        let portPart = String(trimmed[trimmed.index(after: colon)...])
        guard portPart == "443", isValidDNSName(hostPart, minLabels: 2) else {
            return nil
        }
        return (hostPart, 443)
    }
}

enum TLSClientHelloInspector {
    static let maxClientHelloBytes = 64 * 1024

    enum InspectError: Error, Equatable {
        case nonTLSRecord
        case recordTooLarge
        case notClientHello
        case malformedClientHello
        case missingSNI
        case duplicateOrInvalidSNI
        case encryptedClientHelloForbidden
        case readTimeoutOrEOF
    }

    struct InspectedClientHello: Sendable {
        let sniHost: String
        let rawInitialBytes: Data
    }

    /// Pure parser over already-buffered TLS record bytes (used both directly in unit tests and by `readAndInspect`).
    /// Returns `nil` when more bytes are still needed to complete the `ClientHello` handshake message.
    static func parseBufferedRecords(_ rawWire: Data) throws -> String? {
        guard rawWire.count <= maxClientHelloBytes else { throw InspectError.recordTooLarge }
        let bytes = [UInt8](rawWire)
        var wireCursor = 0
        var handshakePayload = [UInt8]()
        handshakePayload.reserveCapacity(min(bytes.count, 4096))

        while wireCursor < bytes.count {
            if bytes.count - wireCursor < 5 {
                break
            }
            let contentType = bytes[wireCursor]
            let majorVer = bytes[wireCursor + 1]
            let minorVer = bytes[wireCursor + 2]
            guard contentType == 0x16, majorVer == 0x03, minorVer <= 0x04 else {
                throw InspectError.nonTLSRecord
            }
            let recLen = (Int(bytes[wireCursor + 3]) << 8) | Int(bytes[wireCursor + 4])
            guard recLen > 0, recLen <= 16_384 else {
                throw InspectError.recordTooLarge
            }
            if handshakePayload.count + recLen > maxClientHelloBytes {
                throw InspectError.recordTooLarge
            }
            if bytes.count - (wireCursor + 5) < recLen {
                break
            }
            handshakePayload.append(contentsOf: bytes[(wireCursor + 5)..<(wireCursor + 5 + recLen)])
            wireCursor += 5 + recLen

            if handshakePayload.count >= 4 {
                guard handshakePayload[0] == 0x01 else {
                    throw InspectError.notClientHello
                }
                let helloLen = (Int(handshakePayload[1]) << 16) | (Int(handshakePayload[2]) << 8) | Int(handshakePayload[3])
                guard helloLen >= 38, helloLen + 4 <= maxClientHelloBytes else {
                    throw InspectError.malformedClientHello
                }
                if handshakePayload.count >= 4 + helloLen {
                    guard handshakePayload.count == 4 + helloLen, wireCursor == bytes.count else {
                        throw InspectError.malformedClientHello
                    }
                    return try extractSNIFromClientHelloBody(Array(handshakePayload[4...]))
                }
            }
        }

        if !handshakePayload.isEmpty && handshakePayload.count >= 1 && handshakePayload[0] != 0x01 {
            throw InspectError.notClientHello
        }
        if bytes.count >= 1 && bytes[0] != 0x16 {
            throw InspectError.nonTLSRecord
        }
        return nil
    }

    private static func extractSNIFromClientHelloBody(_ body: [UInt8]) throws -> String {
        var idx = 0
        // legacy_version (2) + random (32)
        guard body.count >= 34 else { throw InspectError.malformedClientHello }
        idx += 34

        // legacy_session_id
        guard idx < body.count else { throw InspectError.malformedClientHello }
        let sessionIDLen = Int(body[idx])
        idx += 1
        guard sessionIDLen <= 32, idx + sessionIDLen <= body.count else {
            throw InspectError.malformedClientHello
        }
        idx += sessionIDLen

        // cipher_suites
        guard idx + 2 <= body.count else { throw InspectError.malformedClientHello }
        let cipherSuitesLen = (Int(body[idx]) << 8) | Int(body[idx + 1])
        idx += 2
        guard cipherSuitesLen >= 2, cipherSuitesLen % 2 == 0, idx + cipherSuitesLen <= body.count else {
            throw InspectError.malformedClientHello
        }
        idx += cipherSuitesLen

        // legacy_compression_methods
        guard idx < body.count else { throw InspectError.malformedClientHello }
        let compLen = Int(body[idx])
        idx += 1
        guard compLen >= 1, idx + compLen <= body.count else {
            throw InspectError.malformedClientHello
        }
        idx += compLen

        // extensions
        guard idx + 2 <= body.count else {
            throw InspectError.missingSNI
        }
        let extTotalLen = (Int(body[idx]) << 8) | Int(body[idx + 1])
        idx += 2
        guard idx + extTotalLen == body.count else {
            throw InspectError.malformedClientHello
        }

        var foundSNI: String? = nil
        var seenExtensions = Set<UInt16>()
        let endIdx = idx + extTotalLen
        while idx < endIdx {
            guard idx + 4 <= endIdx else { throw InspectError.malformedClientHello }
            let extType = (UInt16(body[idx]) << 8) | UInt16(body[idx + 1])
            let extLen = (Int(body[idx + 2]) << 8) | Int(body[idx + 3])
            idx += 4
            guard seenExtensions.insert(extType).inserted, idx + extLen <= endIdx else {
                throw InspectError.malformedClientHello
            }

            if extType == 0xFE0D {
                // Reject TLS Encrypted Client Hello so an inner SNI can never diverge from the inspected outer SNI
                throw InspectError.encryptedClientHelloForbidden
            }

            if extType == 0x0000 {
                guard foundSNI == nil else {
                    throw InspectError.duplicateOrInvalidSNI
                }
                guard extLen >= 5 else {
                    throw InspectError.duplicateOrInvalidSNI
                }
                let listLen = (Int(body[idx]) << 8) | Int(body[idx + 1])
                guard listLen + 2 == extLen else {
                    throw InspectError.duplicateOrInvalidSNI
                }
                var listCursor = idx + 2
                let listEnd = idx + extLen
                var hostEntry: String? = nil
                while listCursor < listEnd {
                    guard listCursor + 3 <= listEnd else { throw InspectError.duplicateOrInvalidSNI }
                    let nameType = body[listCursor]
                    let nameLen = (Int(body[listCursor + 1]) << 8) | Int(body[listCursor + 2])
                    listCursor += 3
                    guard nameType == 0, nameLen > 0, listCursor + nameLen <= listEnd else {
                        throw InspectError.duplicateOrInvalidSNI
                    }
                    if nameType == 0x00 {
                        guard hostEntry == nil else {
                            throw InspectError.duplicateOrInvalidSNI
                        }
                        let hostBytes = body[listCursor..<(listCursor + nameLen)]
                        guard hostBytes.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }) else {
                            throw InspectError.duplicateOrInvalidSNI
                        }
                        var s = String(decoding: hostBytes, as: UTF8.self).lowercased()
                        if s.hasSuffix(".") { s.removeLast() }
                        guard HostPatternMatcher.isValidDNSName(s, minLabels: 2) else {
                            throw InspectError.duplicateOrInvalidSNI
                        }
                        hostEntry = s
                    }
                    listCursor += nameLen
                }
                guard let validHost = hostEntry else {
                    throw InspectError.missingSNI
                }
                foundSNI = validHost
            }

            idx += extLen
        }

        guard let sni = foundSNI else {
            throw InspectError.missingSNI
        }
        return sni
    }

    static func readAndInspect(fd: Int32, initialBuffer: Data, deadlineNs: UInt64) throws -> InspectedClientHello {
        var wire = initialBuffer
        var cursor = 0
        var payloadCount = 0
        var prefix = [UInt8]()
        func ensureBytes(_ end: Int) throws {
            guard end <= maxClientHelloBytes else { throw InspectError.recordTooLarge }
            if wire.count < end {
                guard let bytes = SocketIO.readExact(fd: fd, count: end - wire.count, deadlineNs: deadlineNs) else {
                    throw InspectError.readTimeoutOrEOF
                }
                wire.append(bytes)
            }
        }
        while true {
            try ensureBytes(cursor + 5)
            guard wire[cursor] == 22, wire[cursor + 1] == 3 else { throw InspectError.nonTLSRecord }
            let length = Int(wire[cursor + 3]) << 8 | Int(wire[cursor + 4])
            guard (1...16384).contains(length) else { throw InspectError.recordTooLarge }
            cursor += 5
            try ensureBytes(cursor + length)
            if prefix.count < 4 {
                prefix.append(contentsOf: wire[cursor..<(cursor + min(length, 4 - prefix.count))])
            }
            cursor += length
            payloadCount += length
            guard prefix.first == 1 else { throw InspectError.notClientHello }
            if prefix.count < 4 { continue }
            let expected = 4 + (Int(prefix[1]) << 16) + (Int(prefix[2]) << 8) + Int(prefix[3])
            guard expected <= maxClientHelloBytes else { throw InspectError.recordTooLarge }
            if payloadCount < expected { continue }
            guard let sni = try parseBufferedRecords(wire) else { throw InspectError.malformedClientHello }
            return InspectedClientHello(sniHost: sni, rawInitialBytes: wire)
        }
    }
}

// MARK: - Inbound Local HTTP Header Reader (`Network.framework` handles all upstream TCP & macOS system proxies)

enum SystemProxyUpstreamDialer {
    static func readHTTPHeader(fd: Int32, maxBytes: Int, deadlineNs: UInt64) -> (header: String, trailing: Data)? {
        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])
        var buf = Data()
        var chunk = [UInt8](repeating: 0, count: 2048)
        while buf.count < maxBytes {
            if let range = buf.range(of: delimiter) {
                let hdrBytes = buf[..<range.lowerBound]
                let trailing = Data(buf[range.upperBound...])
                guard let str = String(data: hdrBytes, encoding: .utf8) ?? String(data: hdrBytes, encoding: .isoLatin1) else {
                    return nil
                }
                return (str, trailing)
            }
            guard SocketIO.waitForIO(fd: fd, events: POLLIN, deadlineNs: deadlineNs) else {
                return nil
            }
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n > 0 {
                buf.append(contentsOf: chunk[0..<n])
            } else if n == 0 {
                return nil
            } else if errno == EINTR || errno == EAGAIN {
                continue
            } else {
                return nil
            }
        }
        return nil
    }
}

// MARK: - Layer 3: Cert-Free `HTTP CONNECT` + TLS `ClientHello` SNI Dual-Domain Gateway (`NWConnection` Upstream)

// MARK: - Kernel Loopback Proxy Socket Ownership Verifier (`proc_pidfdinfo`)

enum ProcessSocketOwnershipVerifier {
    static func isLoopbackClientOwnedByProcessTree(clientFD: Int32, proxyPort: UInt16, rootPID: pid_t) -> Bool {
        guard rootPID > 1 else { return false }
        var peerAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let rc = withUnsafeMutablePointer(to: &peerAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getpeername(clientFD, sa, &addrLen)
            }
        }
        guard rc == 0,
              peerAddr.sin_family == sa_family_t(AF_INET),
              UInt32(bigEndian: peerAddr.sin_addr.s_addr) == INADDR_LOOPBACK else {
            return false
        }
        let peerPort = UInt16(bigEndian: peerAddr.sin_port)
        guard peerPort > 0 else { return false }

        if checkTreeOnce(rootPID: rootPID, peerPort: peerPort, proxyPort: proxyPort) {
            return true
        }
        usleep(2_000)
        return checkTreeOnce(rootPID: rootPID, peerPort: peerPort, proxyPort: proxyPort)
    }

    private static func checkTreeOnce(rootPID: pid_t, peerPort: UInt16, proxyPort: UInt16) -> Bool {
        var queue: [(pid: pid_t, depth: Int)] = [(rootPID, 0)]
        var visited: Set<pid_t> = [rootPID]
        while let item = queue.first, visited.count <= 256 {
            queue.removeFirst()
            if processOwnsTCPLoopbackSocket(pid: item.pid, localPort: peerPort, foreignPort: proxyPort) {
                return true
            }
            if item.depth >= 8 { continue }
            let needed = proc_listchildpids(item.pid, nil, 0)
            let bufCount = min(512, max(64, Int(max(0, needed)) + 16))
            var childBuf = [pid_t](repeating: 0, count: bufCount)
            let count = childBuf.withUnsafeMutableBytes { raw in
                proc_listchildpids(item.pid, raw.baseAddress, Int32(raw.count))
            }
            guard count > 0 else { continue }
            let n = min(Int(count), childBuf.count)
            for i in 0..<n {
                let cpid = childBuf[i]
                if cpid > 1, visited.insert(cpid).inserted {
                    queue.append((cpid, item.depth + 1))
                }
            }
        }
        return false
    }

    private static func isV4MappedLoopback(_ addr: in6_addr) -> Bool {
        withUnsafeBytes(of: addr) { raw in
            guard raw.count == 16 else { return false }
            let expected: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]
            for i in 0..<16 where raw[i] != expected[i] { return false }
            return true
        }
    }

    private static func processOwnsTCPLoopbackSocket(pid: pid_t, localPort: UInt16, foreignPort: UInt16) -> Bool {
        let initialBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard initialBytes > 0 else { return false }
        let stride = MemoryLayout<proc_fdinfo>.stride
        let cap = min(4096, max(32, Int(initialBytes) / stride + 32))
        var fdList = [proc_fdinfo](repeating: proc_fdinfo(), count: cap)
        let gotBytes = fdList.withUnsafeMutableBytes { raw in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, raw.baseAddress, Int32(raw.count))
        }
        guard gotBytes > 0 else { return false }
        let fdCount = Int(gotBytes) / stride
        let siSize = Int32(MemoryLayout<socket_fdinfo>.size)
        for idx in 0..<fdCount {
            let info = fdList[idx]
            guard info.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) else { continue }
            var si = socket_fdinfo()
            let r = proc_pidfdinfo(pid, info.proc_fd, PROC_PIDFDSOCKETINFO, &si, siSize)
            guard r == siSize,
                  si.psi.soi_kind == SOCKINFO_TCP,
                  (si.psi.soi_family == AF_INET || si.psi.soi_family == AF_INET6) else { continue }
            let ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
            let lp = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport))
            let fp = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
            guard lp == localPort && fp == foreignPort else { continue }
            if (ini.insi_vflag & UInt8(INI_IPV4)) != 0 {
                let la = UInt32(bigEndian: ini.insi_laddr.ina_46.i46a_addr4.s_addr)
                let fa = UInt32(bigEndian: ini.insi_faddr.ina_46.i46a_addr4.s_addr)
                if la == INADDR_LOOPBACK && fa == INADDR_LOOPBACK {
                    return true
                }
            } else if si.psi.soi_family == AF_INET6 && (ini.insi_vflag & UInt8(INI_IPV6)) != 0 {
                if isV4MappedLoopback(ini.insi_laddr.ina_6) && isV4MappedLoopback(ini.insi_faddr.ina_6) {
                    return true
                }
            }
        }
        return false
    }
}

final class SNIDomainGatewaySession: @unchecked Sendable {
    let sessionID = UUID()
    let vltFileName: String
    let allowedHosts: [String]
    let discoveryMode: Bool
    let proxyPort: UInt16

    private let listener: DispatchSourceRead
    private let isStillAuthorized: @Sendable () -> Bool
    private let onPolicyBlocked: @Sendable (String) -> Void
    private let customUpstreamDialer: (@Sendable (String, UInt16) throws -> Int32)?
    private let proxyInjector: ProxyInjectionSession?
    private let customUpstreamTrustedCAForTesting: SecCertificate?
    private let customUpstreamHostPortOverrideForTesting: (String, UInt16)?
    private let requireChildPIDBinding: Bool

    private let queue = DispatchQueue(label: "com.uplayyou.glassvault.sni.gateway", attributes: .concurrent)
    private let connSem = DispatchSemaphore(value: 32)
    private let lock = OSAllocatedUnfairLock()
    private var activeFDs: Set<Int32> = []
    private var activeNWConnections: [UUID: NWConnection] = [:]
    private var activeListeners: [UUID: NWListener] = [:]
    private var observedHostsOrdered: [String] = []
    private var observedHostsSet: Set<String> = []
    private var allowedChildTreeRootPID: pid_t? = nil
    private var stopped = false

    func setAllowedChildTreeRootPID(_ pid: pid_t) {
        lock.withLockUnchecked {
            allowedChildTreeRootPID = (pid > 1) ? pid : nil
        }
    }

    init(
        vltFileName: String,
        allowedHosts: [String],
        discoveryMode: Bool = false,
        isStillAuthorized: @escaping @Sendable () -> Bool,
        onPolicyBlocked: @escaping @Sendable (String) -> Void,
        customUpstreamDialer: (@Sendable (String, UInt16) throws -> Int32)? = nil,
        proxyInjector: ProxyInjectionSession? = nil,
        customUpstreamTrustedCAForTesting: SecCertificate? = nil,
        customUpstreamHostPortOverrideForTesting: (String, UInt16)? = nil,
        requireChildPIDBinding: Bool = false
    ) throws {
        self.vltFileName = vltFileName
        self.allowedHosts = allowedHosts
        self.discoveryMode = discoveryMode
        self.isStillAuthorized = isStillAuthorized
        self.onPolicyBlocked = onPolicyBlocked
        self.customUpstreamDialer = customUpstreamDialer
        self.proxyInjector = proxyInjector
        self.customUpstreamTrustedCAForTesting = customUpstreamTrustedCAForTesting
        self.customUpstreamHostPortOverrideForTesting = customUpstreamHostPortOverrideForTesting
        self.requireChildPIDBinding = requireChildPIDBinding

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            throw BrokerError.listenerBindFailed("socket() failed (errno \(errno))")
        }
        guard SocketIO.configureStream(fd) else {
            close(fd)
            throw BrokerError.listenerBindFailed("gateway socket configuration failed")
        }

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = 0
        sin.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRC = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0, Darwin.listen(fd, 32) == 0 else {
            let err = errno
            close(fd)
            throw BrokerError.listenerBindFailed("bind/listen 127.0.0.1:0 failed (errno \(err))")
        }

        var boundAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRC = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &addrLen)
            }
        }
        let assignedPort = UInt16(bigEndian: boundAddr.sin_port)
        guard nameRC == 0, assignedPort > 0 else {
            close(fd)
            throw BrokerError.listenerBindFailed("getsockname failed")
        }

        self.proxyPort = assignedPort
        listener = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        listener.setEventHandler { [weak self] in self?.acceptPending(on: fd) }
        listener.setCancelHandler { close(fd) }
        listener.resume()
    }

    func stop() {
        let (nwConns, listeners): ([NWConnection], [NWListener]) = lock.withLockUnchecked {
            if stopped { return ([], []) }
            stopped = true
            listener.cancel()
            // The worker owns close. Shutdown wakes poll without recycling a descriptor still in use.
            for fd in activeFDs { _ = Darwin.shutdown(fd, SHUT_RDWR) }
            let conns = Array(activeNWConnections.values)
            activeNWConnections.removeAll()
            let lsts = Array(activeListeners.values)
            activeListeners.removeAll()
            return (conns, lsts)
        }
        for l in listeners { l.cancel() }
        for conn in nwConns {
            conn.forceCancel()
        }
    }

    deinit { stop() }

    /// Ordered, deduplicated HTTPS domains verified via `CONNECT` + TLS `ClientHello` SNI during `discoveryMode`.
    func recordedDomains() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return observedHostsOrdered
    }

    private func recordObservedDomain(_ host: String) {
        let lower = host.lowercased()
        lock.lock()
        if observedHostsSet.count < 256, observedHostsSet.insert(lower).inserted {
            observedHostsOrdered.append(lower)
        }
        lock.unlock()
    }

    private func registerActiveFD(_ fd: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if stopped { return false }
        activeFDs.insert(fd)
        return true
    }

    private func unregisterActiveFD(_ fd: Int32) {
        lock.lock()
        let wasPresent = activeFDs.remove(fd) != nil
        lock.unlock()
        if wasPresent {
            close(fd)
        }
    }

    private func acceptPending(on listenFD: Int32) {
        while !listener.isCancelled {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                return
            }
            guard SocketIO.configureStream(clientFD), connSem.wait(timeout: .now()) == .success else {
                close(clientFD)
                continue
            }
            guard registerActiveFD(clientFD) else {
                connSem.signal()
                close(clientFD)
                return
            }

            queue.async { [self] in
                defer {
                    unregisterActiveFD(clientFD)
                    connSem.signal()
                }
                handleTunnelConnection(clientFD: clientFD)
            }
        }
    }

    private func handleTunnelConnection(clientFD: Int32) {
        guard isStillAuthorized() else {
            sendHTTPReject(fd: clientFD, status: "403 Forbidden")
            return
        }
        let boundRootPID = lock.withLockUnchecked { allowedChildTreeRootPID }
        if requireChildPIDBinding || boundRootPID != nil {
            guard let rootPID = boundRootPID,
                  ProcessSocketOwnershipVerifier.isLoopbackClientOwnedByProcessTree(
                      clientFD: clientFD,
                      proxyPort: proxyPort,
                      rootPID: rootPID
                  ) else {
                onPolicyBlocked("非受管子进程尝试连接本地代理端口")
                sendHTTPReject(fd: clientFD, status: "403 Forbidden")
                return
            }
        }

        let handshakeDeadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 12_000_000_000
        guard let (rawHeader, trailingBytes) = SystemProxyUpstreamDialer.readHTTPHeader(
            fd: clientFD,
            maxBytes: 16_384,
            deadlineNs: handshakeDeadline
        ) else {
            return
        }

        let lines = rawHeader.components(separatedBy: "\r\n")
        let parts = lines[0].split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "CONNECT",
              parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0",
              let (connectHost, connectPort) = HostPatternMatcher.parseHTTPSConnectAuthority(String(parts[1])) else {
            onPolicyBlocked("非法 CONNECT 请求")
            sendHTTPReject(fd: clientFD, status: "403 Forbidden")
            return
        }
        var seenHost = false
        for line in lines.dropFirst() {
            guard line.utf8.allSatisfy({ $0 >= 32 && $0 <= 126 }), let separator = line.firstIndex(of: ":") else {
                sendHTTPReject(fd: clientFD, status: "403 Forbidden")
                return
            }
            let key = line[..<separator].lowercased()
            guard !key.isEmpty, !key.contains(" "), key != "content-length", key != "transfer-encoding" else {
                sendHTTPReject(fd: clientFD, status: "403 Forbidden")
                return
            }
            if key == "host" {
                let value = line[line.index(after: separator)...].trimmingCharacters(in: .whitespaces).lowercased()
                guard !seenHost, value == connectHost || value == "\(connectHost):443" else {
                    sendHTTPReject(fd: clientFD, status: "403 Forbidden")
                    return
                }
                seenHost = true
            }
        }
        if !seenHost && parts[2] == "HTTP/1.1" {
            onPolicyBlocked("缺少主机名")
            sendHTTPReject(fd: clientFD, status: "403 Forbidden")
            return
        }

        // First gate: In normal runtime mode, HTTP CONNECT domain must match `.vlt` hardware-sealed `allowedHosts`
        if !discoveryMode {
            guard HostPatternMatcher.matchesAllowedHosts(connectHost, allowedPatterns: allowedHosts) != nil else {
                onPolicyBlocked("域名未获授权")
                sendHTTPReject(fd: clientFD, status: "403 Forbidden")
                return
            }
        }

        // Reply 200 Connection Established so the client sends its first TLS record (`ClientHello`)
        let established = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
        guard SocketIO.sendAll(fd: clientFD, data: established, deadlineNs: handshakeDeadline) else {
            return
        }

        // Second gate: Inspect TLS `ClientHello` SNI BEFORE dialing any upstream socket!
        let inspected: TLSClientHelloInspector.InspectedClientHello
        do {
            inspected = try TLSClientHelloInspector.readAndInspect(
                fd: clientFD,
                initialBuffer: trailingBytes,
                deadlineNs: handshakeDeadline
            )
        } catch TLSClientHelloInspector.InspectError.encryptedClientHelloForbidden {
            onPolicyBlocked("ECH 隐藏 SNI")
            return
        } catch TLSClientHelloInspector.InspectError.missingSNI,
                TLSClientHelloInspector.InspectError.nonTLSRecord,
                TLSClientHelloInspector.InspectError.notClientHello,
                TLSClientHelloInspector.InspectError.duplicateOrInvalidSNI {
            onPolicyBlocked("缺失或非法 TLS SNI")
            return
        } catch {
            return
        }

        guard inspected.sniHost == connectHost else {
            onPolicyBlocked("TLS SNI 不匹配")
            return
        }
        if discoveryMode { recordObservedDomain(connectHost) }

        guard isStillAuthorized() else { return }

        if let injector = proxyInjector, !discoveryMode {
            pumpWithProxyCredentialInjection(
                clientFD: clientFD,
                host: inspected.sniHost,
                port: connectPort,
                initialClientHello: inspected.rawInitialBytes,
                injector: injector
            )
            return
        }

        // Open upstream TCP connection: custom socketpair in offline unit tests, or native `NWConnection` in production
        // (`NWParameters.tcp` automatically honors macOS system HTTP/HTTPS/SOCKS5/PAC proxies and Happy Eyeballs).
        if let customDialer = customUpstreamDialer {
            let upstreamFD: Int32
            do {
                upstreamFD = try customDialer(inspected.sniHost, connectPort)
            } catch {
                return
            }
            guard SocketIO.configureStream(upstreamFD), registerActiveFD(upstreamFD) else {
                close(upstreamFD)
                return
            }
            defer {
                unregisterActiveFD(upstreamFD)
            }
            let forwardDeadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 12_000_000_000
            guard isStillAuthorized(), SocketIO.sendAll(fd: upstreamFD, data: inspected.rawInitialBytes, deadlineNs: forwardDeadline) else {
                return
            }
            pumpBidirectional(fdA: clientFD, fdB: upstreamFD)
        } else {
            pumpBidirectionalWithNWConnection(
                clientFD: clientFD,
                host: inspected.sniHost,
                port: connectPort,
                initialBytes: inspected.rawInitialBytes
            )
        }
    }

    private func sendHTTPReject(fd: Int32, status: String) {
        let deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 2_000_000_000
        let resp = Data("HTTP/1.1 \(status)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
        _ = SocketIO.sendAll(fd: fd, data: resp, deadlineNs: deadline)
    }

    // Inspect record boundaries even when a second plaintext hello arrives in a later read.
    struct ClientRecords {
        private var header: [UInt8] = []
        private var remaining = 0
        private var encrypted = false
        private var plaintextHandshake = false
        private var handshakeHeader: [UInt8] = []
        private var handshakeRemaining = 0

        private mutating func acceptsHandshake(_ bytes: UnsafeRawBufferPointer) -> Bool {
            var cursor = 0
            while cursor < bytes.count {
                if handshakeRemaining == 0 {
                    if handshakeHeader.isEmpty && bytes[cursor] == 1 { return false }
                    while cursor < bytes.count && handshakeHeader.count < 4 {
                        handshakeHeader.append(bytes[cursor])
                        cursor += 1
                    }
                    if handshakeHeader.count < 4 { break }
                    handshakeRemaining = Int(handshakeHeader[1]) << 16
                        | Int(handshakeHeader[2]) << 8 | Int(handshakeHeader[3])
                    handshakeHeader.removeAll(keepingCapacity: true)
                }
                let count = min(handshakeRemaining, bytes.count - cursor)
                handshakeRemaining -= count
                cursor += count
            }
            return true
        }

        mutating func accepts(_ bytes: UnsafeRawBufferPointer) -> Bool {
            var offset = 0
            while offset < bytes.count {
                if remaining == 0 {
                    while offset < bytes.count && header.count < 5 {
                        header.append(bytes[offset])
                        offset += 1
                    }
                    if header.count < 5 { break }
                    let type = header[0]
                    guard (20...23).contains(type), header[1] == 3, header[2] <= 4 else { return false }
                    let length = Int(header[3]) << 8 | Int(header[4])
                    guard length <= 18432 else { return false }
                    if type == 20 {
                        guard !encrypted, length == 1, handshakeHeader.isEmpty, handshakeRemaining == 0 else { return false }
                        guard offset < bytes.count else { break }
                        guard bytes[offset] == 1 else { return false }
                        encrypted = true
                    }
                    plaintextHandshake = type == 22 && !encrypted
                    if plaintextHandshake && length == 0 { return false }
                    header.removeAll(keepingCapacity: true)
                    remaining = length
                }
                let count = min(remaining, bytes.count - offset)
                if plaintextHandshake && !acceptsHandshake(UnsafeRawBufferPointer(rebasing: bytes[offset..<(offset + count)])) {
                    return false
                }
                remaining -= count
                offset += count
            }
            return true
        }
    }

    private func registerNWConnection(_ id: UUID, _ conn: NWConnection) -> Bool {
        lock.withLockUnchecked {
            if stopped { return false }
            activeNWConnections[id] = conn
            return true
        }
    }

    private func unregisterNWConnection(_ id: UUID) {
        _ = lock.withLockUnchecked {
            activeNWConnections.removeValue(forKey: id)
        }
    }

    private func registerListener(_ id: UUID, _ lst: NWListener) -> Bool {
        lock.withLockUnchecked {
            if stopped { return false }
            activeListeners[id] = lst
            return true
        }
    }

    private func unregisterListener(_ id: UUID) {
        _ = lock.withLockUnchecked {
            activeListeners.removeValue(forKey: id)
        }
    }

    private func pumpWithProxyCredentialInjection(
        clientFD: Int32,
        host: String,
        port: UInt16,
        initialClientHello: Data,
        injector: ProxyInjectionSession
    ) {
        guard let leafIdentity = try? injector.authority.leafIdentity(for: host),
              let secIdentity = sec_identity_create(leafIdentity) else {
            SafeLog.warning(category: "mitm", "leaf identity creation failed", detail: host)
            return
        }

        // 1. Start a single-use, port-pinned loopback `NWListener` terminating client TLS with our ephemeral in-memory leaf cert
        let serverTLS = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(serverTLS.securityProtocolOptions, secIdentity)
        sec_protocol_options_add_tls_application_protocol(serverTLS.securityProtocolOptions, "http/1.1")
        let serverParams = NWParameters(tls: serverTLS, tcp: NWProtocolTCP.Options())
        serverParams.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)

        let mitmQueue = DispatchQueue(label: "com.uplayyou.glassvault.mitm.\(UUID().uuidString.prefix(8))")
        let lstID = UUID()
        guard let mitmListener = try? NWListener(using: serverParams) else { return }
        guard registerListener(lstID, mitmListener) else {
            mitmListener.cancel()
            return
        }

        let listenReady = DispatchSemaphore(value: 0)
        let acceptedSem = DispatchSemaphore(value: 0)
        let stateBox = OSAllocatedUnfairLock(initialState: (ready: false, failed: false, clientConn: NWConnection?.none, expectedPort: UInt16(0), listened: false))

        mitmListener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let sig = stateBox.withLock { st -> Bool in
                    guard !st.listened else { return false }
                    st.listened = true
                    st.ready = true
                    return true
                }
                if sig { listenReady.signal() }
            case .failed, .cancelled:
                let sig = stateBox.withLock { st -> Bool in
                    guard !st.listened else { return false }
                    st.listened = true
                    st.failed = true
                    return true
                }
                if sig { listenReady.signal() }
            default:
                break
            }
        }
        mitmListener.newConnectionHandler = { incoming in
            let expPort = stateBox.withLock { $0.expectedPort }
            guard case let .hostPort(_, remotePort) = incoming.endpoint,
                  expPort > 0,
                  remotePort.rawValue == expPort else {
                incoming.forceCancel()
                return
            }
            let accepted = stateBox.withLock { st -> Bool in
                guard st.clientConn == nil else { return false }
                st.clientConn = incoming
                return true
            }
            if accepted {
                acceptedSem.signal()
            } else {
                incoming.forceCancel()
            }
        }
        mitmListener.start(queue: mitmQueue)
        defer {
            unregisterListener(lstID)
            mitmListener.cancel()
        }

        guard listenReady.wait(timeout: .now() + .seconds(5)) == .success,
              stateBox.withLock({ $0.ready }),
              let mitmPort = mitmListener.port?.rawValue,
              isStillAuthorized() else {
            return
        }

        // 2. Dial our own loopback `NWListener` from a fresh TCP socket, recording its ephemeral source port for pinning
        let bridgeFD = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard bridgeFD >= 0, SocketIO.configureStream(bridgeFD), registerActiveFD(bridgeFD) else {
            if bridgeFD >= 0 { close(bridgeFD) }
            return
        }
        defer { unregisterActiveFD(bridgeFD) }

        var localBind = sockaddr_in()
        localBind.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        localBind.sin_family = sa_family_t(AF_INET)
        localBind.sin_port = 0
        localBind.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindRC = withUnsafePointer(to: &localBind) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(bridgeFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        var assignedLocal = sockaddr_in()
        var assignedLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        guard bindRC == 0,
              withUnsafeMutablePointer(to: &assignedLocal, { ptr in
                  ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                      Darwin.getsockname(bridgeFD, $0, &assignedLen)
                  }
              }) == 0 else {
            return
        }
        let clientSrcPort = UInt16(bigEndian: assignedLocal.sin_port)
        stateBox.withLock { $0.expectedPort = clientSrcPort }

        var dstAddr = sockaddr_in()
        dstAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dstAddr.sin_family = sa_family_t(AF_INET)
        dstAddr.sin_port = mitmPort.bigEndian
        dstAddr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let connRC = withUnsafePointer(to: &dstAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(bridgeFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connRC == 0 || errno == EINPROGRESS else { return }
        guard SocketIO.waitForIO(fd: bridgeFD, events: POLLOUT, deadlineNs: clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000) else {
            return
        }
        guard acceptedSem.wait(timeout: .now() + .seconds(5)) == .success,
              let downConn = stateBox.withLock({ $0.clientConn }) else {
            return
        }

        let downID = UUID()
        guard registerNWConnection(downID, downConn) else {
            downConn.forceCancel()
            return
        }
        defer {
            unregisterNWConnection(downID)
            downConn.forceCancel()
        }

        // Start raw TLS ClientHello pump between `clientFD` and `bridgeFD` in background
        let downReady = DispatchSemaphore(value: 0)
        let downState = OSAllocatedUnfairLock(initialState: (signaled: false, ok: false))
        downConn.stateUpdateHandler = { st in
            switch st {
            case .ready:
                let sig = downState.withLock { s -> Bool in guard !s.signaled else { return false }; s.signaled = true; s.ok = true; return true }
                if sig { downReady.signal() }
            case .failed, .cancelled:
                let sig = downState.withLock { s -> Bool in guard !s.signaled else { return false }; s.signaled = true; s.ok = false; return true }
                if sig { downReady.signal() }
            default: break
            }
        }
        downConn.start(queue: mitmQueue)

        let rawRelayGroup = DispatchGroup()
        rawRelayGroup.enter()
        queue.async { [weak self] in
            defer { rawRelayGroup.leave() }
            guard let self else { return }
            let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 5_000_000_000
            guard SocketIO.sendAll(fd: bridgeFD, data: initialClientHello, deadlineNs: dl) else {
                _ = Darwin.shutdown(clientFD, SHUT_RDWR)
                _ = Darwin.shutdown(bridgeFD, SHUT_RDWR)
                return
            }
            self.pumpBidirectional(fdA: clientFD, fdB: bridgeFD)
            _ = Darwin.shutdown(clientFD, SHUT_RDWR)
            _ = Darwin.shutdown(bridgeFD, SHUT_RDWR)
        }

        guard downReady.wait(timeout: .now() + .seconds(8)) == .success,
              downState.withLock({ $0.ok }),
              isStillAuthorized() else {
            _ = Darwin.shutdown(bridgeFD, SHUT_RDWR)
            _ = Darwin.shutdown(clientFD, SHUT_RDWR)
            _ = rawRelayGroup.wait(timeout: .now() + .seconds(2))
            return
        }

        // 3. Connect upstream over real TLS (`http/1.1` ALPN + system trust roots or test CA)
        let (upHost, upPort) = customUpstreamHostPortOverrideForTesting ?? (host, port)
        guard let upNWPort = NWEndpoint.Port(rawValue: upPort) else { return }
        let upTLS = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(upTLS.securityProtocolOptions, host)
        sec_protocol_options_add_tls_application_protocol(upTLS.securityProtocolOptions, "http/1.1")
        if let clientID = injector.upstreamClientIdentity {
            sec_protocol_options_set_local_identity(upTLS.securityProtocolOptions, sec_identity_create(clientID)!)
        }
        if let testCA = customUpstreamTrustedCAForTesting {
            sec_protocol_options_set_verify_block(upTLS.securityProtocolOptions, { _, trust, complete in
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                SecTrustSetAnchorCertificates(secTrust, [testCA] as CFArray)
                SecTrustSetAnchorCertificatesOnly(secTrust, true)
                let ok = SecTrustEvaluateWithError(secTrust, nil)
                complete(ok)
            }, mitmQueue)
        }
        let upParams = NWParameters(tls: upTLS, tcp: NWProtocolTCP.Options())
        let upConn = NWConnection(host: NWEndpoint.Host(upHost), port: upNWPort, using: upParams)
        let upID = UUID()
        guard registerNWConnection(upID, upConn) else {
            upConn.forceCancel()
            return
        }
        defer {
            unregisterNWConnection(upID)
            upConn.forceCancel()
        }

        let upReady = DispatchSemaphore(value: 0)
        let upState = OSAllocatedUnfairLock(initialState: (signaled: false, ok: false))
        upConn.stateUpdateHandler = { st in
            switch st {
            case .ready:
                let sig = upState.withLock { s -> Bool in guard !s.signaled else { return false }; s.signaled = true; s.ok = true; return true }
                if sig { upReady.signal() }
            case .failed, .cancelled:
                let sig = upState.withLock { s -> Bool in guard !s.signaled else { return false }; s.signaled = true; s.ok = false; return true }
                if sig { upReady.signal() }
            default: break
            }
        }
        upConn.start(queue: mitmQueue)

        guard upReady.wait(timeout: .now() + .seconds(12)) == .success,
              upState.withLock({ $0.ok }),
              isStillAuthorized() else {
            _ = Darwin.shutdown(bridgeFD, SHUT_RDWR)
            _ = Darwin.shutdown(clientFD, SHUT_RDWR)
            _ = rawRelayGroup.wait(timeout: .now() + .seconds(2))
            return
        }

        // 4. Synchronous HTTP/1.1 Keep-Alive pump dispatching through the active Protocol Egress Engine
        let reqReader = NWBufferedReader(conn: downConn)
        let respReader = NWBufferedReader(conn: upConn)
        let hdrDelim = Data("\r\n\r\n".utf8)
        let egress = injector.egressEngine

        pumpLoop: while isStillAuthorized() {
            guard let rawReqHdr = reqReader.readUntil(delimiter: hdrDelim, maxBytes: 65_536) else { break }
            let reqMeta = Self.parseHTTPHeaderMeta(rawReqHdr)
            let reqTarget = Self.extractRequestTarget(rawReqHdr)
            let action = egress.handleRequest(rawHeader: rawReqHdr, expectedHost: host)

            switch action {
            case .reject(let status, let reason):
                onPolicyBlocked(reason)
                _ = Self.nwSendSync(conn: downConn, data: Data("HTTP/1.1 \(status)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                downConn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
                usleep(30_000)
                downConn.cancel()
                upConn.cancel()
                _ = Darwin.shutdown(bridgeFD, SHUT_RDWR)
                _ = Darwin.shutdown(clientFD, SHUT_RDWR)
                _ = rawRelayGroup.wait(timeout: .now() + .seconds(2))
                return

            case .forwardStreaming(var rewrittenHdr, let stripAWSChunked):
                defer { zeroData(&rewrittenHdr) }
                guard Self.nwSendSync(conn: upConn, data: rewrittenHdr) else {
                    break pumpLoop
                }
                if stripAWSChunked {
                    if !Self.forwardAWSChunkedBodyDecoded(from: reqReader, to: upConn) { break pumpLoop }
                } else if reqMeta.isChunked {
                    if !Self.forwardChunkedBody(from: reqReader, to: upConn, scrubber: nil) { break pumpLoop }
                } else if reqMeta.contentLength > 0 {
                    if !Self.forwardFixedBody(from: reqReader, to: upConn, length: reqMeta.contentLength, scrubber: nil) { break pumpLoop }
                }

            case .needFullRequestBody(let maxBytes):
                guard let fullBody = Self.readFullBody(from: reqReader, meta: reqMeta, maxBytes: maxBytes) else {
                    _ = Self.nwSendSync(conn: downConn, data: Data("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                    break pumpLoop
                }
                var bodyCopy = fullBody
                defer { zeroData(&bodyCopy) }
                guard var rewritten = egress.rewriteBufferedRequest(rawHeader: rawReqHdr, body: bodyCopy, expectedHost: host) else {
                    onPolicyBlocked("代理请求重签校验失败")
                    _ = Self.nwSendSync(conn: downConn, data: Data("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                    break pumpLoop
                }
                defer {
                    zeroData(&rewritten.header)
                    zeroData(&rewritten.body)
                }
                guard Self.nwSendSync(conn: upConn, data: rewritten.header),
                      Self.nwSendSync(conn: upConn, data: rewritten.body) else { break pumpLoop }
            }

            var rawRespHdrOpt: Data? = nil
            var respMeta = HTTPHeaderMeta()
            var abortedInterim = false
            let shouldBufferResp = egress.needsBufferedResponseBody(forHost: host, requestTarget: reqTarget)
            while true {
                guard let hdr = respReader.readUntil(delimiter: hdrDelim, maxBytes: 65_536) else { break }
                let meta = Self.parseHTTPHeaderMeta(hdr)
                if (100...199).contains(meta.statusCode) && meta.statusCode != 101 {
                    let scrubbedHdr = egress.scrubResponseBytes(hdr)
                    guard Self.nwSendSync(conn: downConn, data: scrubbedHdr) else {
                        abortedInterim = true
                        break
                    }
                    continue
                }
                rawRespHdrOpt = hdr
                respMeta = meta
                break
            }
            guard !abortedInterim, let rawRespHdr = rawRespHdrOpt else { break }

            if shouldBufferResp && !reqMeta.isHEAD && !(100...199).contains(respMeta.statusCode) && respMeta.statusCode != 204 && respMeta.statusCode != 304 {
                guard let respBody = Self.readFullBody(from: respReader, meta: respMeta, maxBytes: 1024 * 1024, allowEOF: true) else { break }
                if let rewrittenResp = egress.rewriteBufferedResponse(rawHeader: rawRespHdr, body: respBody, host: host, requestTarget: reqTarget) {
                    guard Self.nwSendSync(conn: downConn, data: rewrittenResp.header),
                          Self.nwSendSync(conn: downConn, data: rewrittenResp.body) else { break }
                } else {
                    let scrubbedHdr = egress.scrubResponseBytes(rawRespHdr)
                    let scrubbedBody = egress.scrubResponseBytes(respBody)
                    guard Self.nwSendSync(conn: downConn, data: scrubbedHdr),
                          Self.nwSendSync(conn: downConn, data: scrubbedBody) else { break }
                }
            } else {
                let scrubbedHdr = egress.scrubResponseBytes(rawRespHdr)
                guard Self.nwSendSync(conn: downConn, data: scrubbedHdr) else { break }

                let canScrubBody = respMeta.contentEncoding.isEmpty || respMeta.contentEncoding == "identity"
                let bodyScrubber: ((Data) -> Data)? = canScrubBody ? { egress.scrubResponseBytes($0) } : nil
                if reqMeta.isHEAD || (100...199).contains(respMeta.statusCode) || respMeta.statusCode == 204 || respMeta.statusCode == 304 {
                    // No body
                } else if respMeta.isChunked {
                    if !Self.forwardChunkedBody(from: respReader, to: downConn, scrubber: bodyScrubber) { break }
                } else if let cl = respMeta.explicitContentLength {
                    if !Self.forwardFixedBody(from: respReader, to: downConn, length: cl, scrubber: bodyScrubber) { break }
                } else {
                    while let chunk = respReader.readSome(maxBytes: 32_768) {
                        let out = bodyScrubber?(chunk) ?? chunk
                        if !Self.nwSendSync(conn: downConn, data: out) { break }
                    }
                    break
                }
            }

            if reqMeta.wantsClose || respMeta.wantsClose {
                break
            }
        }

        // Gracefully flush TLS close_notify / buffered response bytes before tearing down loopback relay
        let flushSem = DispatchSemaphore(value: 0)
        downConn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
            flushSem.signal()
        })
        _ = flushSem.wait(timeout: .now() + .seconds(2))
        usleep(30_000)
        downConn.cancel()
        upConn.cancel()
        _ = Darwin.shutdown(bridgeFD, SHUT_RDWR)
        _ = Darwin.shutdown(clientFD, SHUT_RDWR)
        _ = rawRelayGroup.wait(timeout: .now() + .seconds(2))
    }

    private final class NWBufferedReader {
        private let conn: NWConnection
        private var buffer = Data()
        private var eof = false

        init(conn: NWConnection) {
            self.conn = conn
        }

        private func fill(timeoutSec: Int = 30) -> Bool {
            if eof { return false }
            let sem = DispatchSemaphore(value: 0)
            let box = OSAllocatedUnfairLock(initialState: (data: Data?.none, done: false))
            conn.receive(minimumIncompleteLength: 1, maximumLength: 32_768) { data, _, isComplete, error in
                box.withLock {
                    $0.data = data
                    $0.done = isComplete || error != nil
                }
                sem.signal()
            }
            guard sem.wait(timeout: .now() + .seconds(timeoutSec)) == .success else {
                eof = true
                return false
            }
            let (chunk, done) = box.withLock { ($0.data, $0.done) }
            if let chunk, !chunk.isEmpty {
                buffer.append(chunk)
                if done { eof = true }
                return true
            }
            eof = true
            return false
        }

        func readUntil(delimiter: Data, maxBytes: Int) -> Data? {
            while true {
                if let range = buffer.range(of: delimiter) {
                    let end = range.upperBound
                    let out = Data(buffer[buffer.startIndex..<end])
                    buffer.removeSubrange(buffer.startIndex..<end)
                    return out
                }
                if buffer.count > maxBytes { return nil }
                if !fill() { return nil }
            }
        }

        func readExact(count: Int) -> Data? {
            guard count >= 0 else { return nil }
            while buffer.count < count {
                if !fill() { return nil }
            }
            let out = Data(buffer[buffer.startIndex..<buffer.index(buffer.startIndex, offsetBy: count)])
            buffer.removeSubrange(buffer.startIndex..<buffer.index(buffer.startIndex, offsetBy: count))
            return out
        }

        func readSome(maxBytes: Int) -> Data? {
            if buffer.isEmpty {
                guard fill() else { return nil }
            }
            let take = min(maxBytes, buffer.count)
            let end = buffer.index(buffer.startIndex, offsetBy: take)
            let out = Data(buffer[buffer.startIndex..<end])
            buffer.removeSubrange(buffer.startIndex..<end)
            return out
        }
    }

    private struct HTTPHeaderMeta {
        var isHEAD = false
        var statusCode = 0
        var isChunked = false
        var explicitContentLength: Int? = nil
        var contentLength: Int { explicitContentLength ?? 0 }
        var wantsClose = false
        var contentEncoding = ""
    }

    private static func parseHTTPHeaderMeta(_ rawHeader: Data) -> HTTPHeaderMeta {
        var meta = HTTPHeaderMeta()
        guard let str = String(data: rawHeader, encoding: .utf8) else { return meta }
        let lines = str.components(separatedBy: "\r\n")
        if let first = lines.first {
            let parts = first.split(separator: " ")
            if parts.first?.uppercased() == "HEAD" { meta.isHEAD = true }
            if parts.first?.hasPrefix("HTTP/") == true, parts.count >= 2 {
                meta.statusCode = Int(parts[1]) ?? 0
            }
        }
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = line[..<colon].lowercased()
            let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
            if k == "content-length", let n = Int(v), n >= 0 { meta.explicitContentLength = n }
            if k == "transfer-encoding", v.contains("chunked") { meta.isChunked = true }
            if k == "connection", v.contains("close") { meta.wantsClose = true }
            if k == "content-encoding" { meta.contentEncoding = v }
        }
        return meta
    }

    private static func nwSendSync(conn: NWConnection, data: Data) -> Bool {
        if data.isEmpty { return true }
        let sem = DispatchSemaphore(value: 0)
        let failed = OSAllocatedUnfairLock(initialState: false)
        conn.send(content: data, completion: .contentProcessed { err in
            if err != nil { failed.withLock { $0 = true } }
            sem.signal()
        })
        guard sem.wait(timeout: .now() + .seconds(20)) == .success else { return false }
        return !failed.withLock { $0 }
    }

    private static func forwardFixedBody(from reader: NWBufferedReader, to conn: NWConnection, length: Int, scrubber: ((Data) -> Data)?) -> Bool {
        var remaining = length
        while remaining > 0 {
            guard let chunk = reader.readSome(maxBytes: min(32_768, remaining)) else { return false }
            let out = scrubber?(chunk) ?? chunk
            if !nwSendSync(conn: conn, data: out) { return false }
            remaining -= chunk.count
        }
        return true
    }

    private static func forwardChunkedBody(from reader: NWBufferedReader, to conn: NWConnection, scrubber: ((Data) -> Data)?) -> Bool {
        let crlf = Data("\r\n".utf8)
        while true {
            guard let sizeLine = reader.readUntil(delimiter: crlf, maxBytes: 4096) else { return false }
            let lineStr = String(decoding: sizeLine.dropLast(2), as: UTF8.self)
            let hexPart = lineStr.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkLen = Int(hexPart, radix: 16), chunkLen >= 0, chunkLen <= 64 * 1024 * 1024 else { return false }
            if !nwSendSync(conn: conn, data: sizeLine) { return false }
            if chunkLen == 0 {
                // Forward trailer lines until blank line
                while let trailer = reader.readUntil(delimiter: crlf, maxBytes: 8192) {
                    if !nwSendSync(conn: conn, data: trailer) { return false }
                    if trailer == crlf { return true }
                }
                return false
            }
            guard let chunkData = reader.readExact(count: chunkLen + 2) else { return false }
            if let scrubber, chunkData.count >= 2 {
                let bodyOnly = Data(chunkData.prefix(chunkLen))
                let suffix = Data(chunkData.suffix(2))
                var scrubbed = scrubber(bodyOnly)
                scrubbed.append(suffix)
                if !nwSendSync(conn: conn, data: scrubbed) { return false }
            } else {
                if !nwSendSync(conn: conn, data: chunkData) { return false }
            }
        }
    }

    private static func extractRequestTarget(_ rawHeader: Data) -> String {
        guard let str = String(data: rawHeader, encoding: .utf8),
              let first = str.components(separatedBy: "\r\n").first else { return "/" }
        let parts = first.split(separator: " ")
        return parts.count >= 2 ? String(parts[1]) : "/"
    }

    private static func readFullBody(from reader: NWBufferedReader, meta: HTTPHeaderMeta, maxBytes: Int, allowEOF: Bool = false) -> Data? {
        if meta.isChunked {
            let crlf = Data("\r\n".utf8)
            var out = Data()
            while true {
                guard let sizeLine = reader.readUntil(delimiter: crlf, maxBytes: 4096) else { return nil }
                let lineStr = String(decoding: sizeLine.dropLast(2), as: UTF8.self)
                let hexPart = lineStr.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
                guard let chunkLen = Int(hexPart, radix: 16), chunkLen >= 0 else { return nil }
                if chunkLen == 0 {
                    while let trailer = reader.readUntil(delimiter: crlf, maxBytes: 8192) {
                        if trailer == crlf { return out }
                    }
                    return nil
                }
                guard out.count + chunkLen <= maxBytes,
                      let chunkData = reader.readExact(count: chunkLen + 2) else { return nil }
                out.append(chunkData.prefix(chunkLen))
            }
        }
        if let cl = meta.explicitContentLength {
            guard cl <= maxBytes else { return nil }
            if cl == 0 { return Data() }
            return reader.readExact(count: cl)
        }
        if allowEOF {
            var out = Data()
            while let chunk = reader.readSome(maxBytes: 32_768) {
                guard out.count + chunk.count <= maxBytes else { return nil }
                out.append(chunk)
            }
            return out
        }
        return Data()
    }

    /// Streams an AWS S3 `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (`aws-chunked`) request body,
    /// stripping per-chunk signatures into raw bytes for an upstream `UNSIGNED-PAYLOAD` PUT in O(1) memory.
    private static func forwardAWSChunkedBodyDecoded(from reader: NWBufferedReader, to conn: NWConnection) -> Bool {
        let crlf = Data("\r\n".utf8)
        while true {
            guard let sizeLine = reader.readUntil(delimiter: crlf, maxBytes: 4096) else { return false }
            let lineStr = String(decoding: sizeLine.dropLast(2), as: UTF8.self)
            let hexPart = lineStr.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkLen = Int(hexPart, radix: 16), chunkLen >= 0, chunkLen <= 64 * 1024 * 1024 else { return false }
            if chunkLen == 0 {
                while let trailer = reader.readUntil(delimiter: crlf, maxBytes: 8192) {
                    if trailer == crlf { return true }
                }
                return false
            }
            var remaining = chunkLen
            while remaining > 0 {
                guard let part = reader.readSome(maxBytes: min(32_768, remaining)) else { return false }
                if !nwSendSync(conn: conn, data: part) { return false }
                remaining -= part.count
            }
            guard let endCRLF = reader.readExact(count: 2), endCRLF == crlf else { return false }
        }
    }

    private func pumpBidirectionalWithNWConnection(
        clientFD: Int32,
        host: String,
        port: UInt16,
        initialBytes: Data
    ) {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return }
        let connID = UUID()
        let nwQueue = DispatchQueue(label: "com.uplayyou.glassvault.sni.nw.\(connID.uuidString.prefix(8))")
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        guard registerNWConnection(connID, conn) else {
            conn.forceCancel()
            return
        }
        defer {
            unregisterNWConnection(connID)
            conn.forceCancel()
        }

        let readySem = DispatchSemaphore(value: 0)
        let stateLock = OSAllocatedUnfairLock(initialState: (signaled: false, connected: false))
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let shouldSignal = stateLock.withLock { st -> Bool in
                    guard !st.signaled else { return false }
                    st.signaled = true
                    st.connected = true
                    return true
                }
                if shouldSignal { readySem.signal() }
            case .failed, .cancelled:
                let shouldSignal = stateLock.withLock { st -> Bool in
                    guard !st.signaled else { return false }
                    st.signaled = true
                    st.connected = false
                    return true
                }
                if shouldSignal { readySem.signal() }
            default:
                break
            }
        }
        conn.start(queue: nwQueue)

        guard readySem.wait(timeout: .now() + .seconds(12)) == .success,
              stateLock.withLock({ $0.connected }),
              isStillAuthorized() else {
            return
        }

        let initSendSem = DispatchSemaphore(value: 0)
        let initErrLock = OSAllocatedUnfairLock(initialState: false)
        conn.send(content: initialBytes, completion: .contentProcessed { err in
            if err != nil { initErrLock.withLock { $0 = true } }
            initSendSem.signal()
        })
        guard initSendSem.wait(timeout: .now() + .seconds(12)) == .success,
              !initErrLock.withLock({ $0 }),
              isStillAuthorized() else {
            return
        }

        // Upstream -> Client pump with synchronous socket backpressure before scheduling the next `receive`
        let rxDoneGroup = DispatchGroup()
        rxDoneGroup.enter()
        @Sendable func receiveNext() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 32_768) { [weak self] data, _, isComplete, error in
                guard let self else {
                    _ = Darwin.shutdown(clientFD, SHUT_RDWR)
                    rxDoneGroup.leave()
                    return
                }
                if var chunk = data, !chunk.isEmpty {
                    defer { zeroData(&chunk) }
                    let ok = self.isStillAuthorized() && SocketIO.sendAll(
                        fd: clientFD,
                        data: chunk,
                        deadlineNs: clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 15_000_000_000
                    )
                    if !ok || error != nil || isComplete {
                        _ = Darwin.shutdown(clientFD, SHUT_RDWR)
                        conn.cancel()
                        rxDoneGroup.leave()
                        return
                    }
                    receiveNext()
                } else {
                    _ = Darwin.shutdown(clientFD, SHUT_RDWR)
                    conn.cancel()
                    rxDoneGroup.leave()
                }
            }
        }
        receiveNext()

        // Client -> Upstream pump enforcing `ClientRecords` TLS framing boundaries and bounded send backpressure
        var buf = [UInt8](repeating: 0, count: 32_768)
        defer { zeroBytes(&buf) }
        var records = ClientRecords()
        var pfd = pollfd(fd: clientFD, events: Int16(POLLIN), revents: 0)
        while isStillAuthorized() {
            pfd.revents = 0
            let rc = Darwin.poll(&pfd, 1, 1000)
            if rc < 0 {
                if errno == EINTR { continue }
                break
            }
            if rc == 0 { continue }
            let count = Darwin.read(clientFD, &buf, buf.count)
            if count < 0 && (errno == EINTR || errno == EAGAIN) { continue }
            guard count > 0, isStillAuthorized() else { break }

            let validAndCopied: Data? = buf.withUnsafeBytes { raw in
                let bytes = UnsafeRawBufferPointer(rebasing: raw[..<count])
                guard records.accepts(bytes) else { return nil }
                return Data(bytes)
            }
            guard var payload = validAndCopied else {
                conn.forceCancel()
                break
            }
            let sendSem = DispatchSemaphore(value: 0)
            let sendFailed = OSAllocatedUnfairLock(initialState: false)
            conn.send(content: payload, completion: .contentProcessed { err in
                if err != nil { sendFailed.withLock { $0 = true } }
                sendSem.signal()
            })
            zeroData(&payload)
            if sendSem.wait(timeout: .now() + .seconds(15)) != .success || sendFailed.withLock({ $0 }) {
                break
            }
        }

        _ = Darwin.shutdown(clientFD, SHUT_RDWR)
        conn.forceCancel()
        // Wait for Upstream -> Client callback to exit before `clientFD` is closed by caller's `defer`
        _ = rxDoneGroup.wait(timeout: .now() + .seconds(3))
    }

    private func pumpBidirectional(fdA: Int32, fdB: Int32) {
        var buf = [UInt8](repeating: 0, count: 32_768)
        defer { zeroBytes(&buf) }
        var records = ClientRecords()
        var fds = [pollfd(fd: fdA, events: Int16(POLLIN), revents: 0),
                   pollfd(fd: fdB, events: Int16(POLLIN), revents: 0)]
        while isStillAuthorized() {
            let rc = Darwin.poll(&fds, 2, 1000)
            if rc < 0 {
                if errno == EINTR { continue }
                return
            }
            for index in 0..<2 where fds[index].revents != 0 {
                let count = Darwin.read(fds[index].fd, &buf, buf.count)
                if count < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                guard count > 0, isStillAuthorized() else { return }
                let sent = buf.withUnsafeBytes { raw -> Bool in
                    let bytes = UnsafeRawBufferPointer(rebasing: raw[..<count])
                    guard index != 0 || records.accepts(bytes) else { return false }
                    return SocketIO.sendAll(fd: fds[1 - index].fd, bytes: bytes,
                                            deadlineNs: clock_gettime_nsec_np(CLOCK_MONOTONIC) + 15_000_000_000)
                }
                if !sent { return }
            }
        }
    }
}

