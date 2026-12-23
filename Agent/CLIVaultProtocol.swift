import Darwin
import Foundation

// MARK: - Private Unix Socket IPC Protocol (`LOCAL_PEERTOKEN` + `SCM_RIGHTS`)

/// Zero-secret request envelope sent from the thin foreground CLI plug to the background `Glass Vault.app` daemon.
/// Contains strictly public command arguments and terminal geometry — zero credentials, paths, or redaction tables.
struct SandboxExecutionRequest: Codable, Sendable {
    let cliName: String
    let profileHint: String?
    let explicitVLT: String?
    let args: [String]
    let callerCwd: String
    let callerEnv: [String: String]
    let isInteractiveTTY: Bool
    let windowRows: UInt16
    let windowCols: UInt16
}

struct VaultIPCRequest: Codable {
    enum Kind: String, Codable {
        case command
        case executeInSandbox
    }
    let kind: Kind
    var command: String?
    var sandboxRequest: SandboxExecutionRequest?
}

struct VaultIPCResponse: Codable {
    var ok: Bool
    var payload: Data?
    var exitCode: Int32?
    var errorMessage: String?
}

enum UnixDescriptorTransfer {
    private static let maxTransferredFDs = 4
    private static func darwinAlign32(_ n: Int) -> Int { (n + 3) & ~3 }
    private static let cmsgHeaderLen = darwinAlign32(MemoryLayout<cmsghdr>.size)
    private static func cmsgLen(fdCount: Int) -> Int {
        cmsgHeaderLen + fdCount * MemoryLayout<Int32>.size
    }
    private static func cmsgSpace(fdCount: Int) -> Int {
        cmsgHeaderLen + darwinAlign32(fdCount * MemoryLayout<Int32>.size)
    }

    static func sendFrame(sockFD: Int32, payload: Data, attachedFDs: [Int32] = [], deadlineNs: UInt64) -> Bool {
        guard attachedFDs.count <= maxTransferredFDs,
              attachedFDs.allSatisfy({ $0 >= 0 }) else { return false }
        var lenBE = UInt32(payload.count).bigEndian
        let headerData = withUnsafeBytes(of: &lenBE) { Data($0) }
        guard SocketIO.sendAll(fd: sockFD, data: headerData, deadlineNs: deadlineNs) else { return false }
        guard !attachedFDs.isEmpty else {
            return SocketIO.sendAll(fd: sockFD, data: payload, deadlineNs: deadlineNs)
        }
        guard let firstByteVal = payload.first else { return false }
        var firstByte = firstByteVal
        let space = cmsgSpace(fdCount: attachedFDs.count)
        let len = cmsgLen(fdCount: attachedFDs.count)
        var control = [UInt8](repeating: 0, count: space)

        let firstSent: Bool = withUnsafeMutablePointer(to: &firstByte) { bytePtr in
            var iov = iovec(iov_base: UnsafeMutableRawPointer(bytePtr), iov_len: 1)
            return withUnsafeMutablePointer(to: &iov) { iovPtr in
                control.withUnsafeMutableBytes { (ctrlBuf: UnsafeMutableRawBufferPointer) -> Bool in
                    var msg = msghdr()
                    msg.msg_iov = iovPtr
                    msg.msg_iovlen = 1
                    msg.msg_control = ctrlBuf.baseAddress
                    msg.msg_controllen = socklen_t(space)
                    if let cmsg = ctrlBuf.baseAddress?.assumingMemoryBound(to: cmsghdr.self) {
                        cmsg.pointee.cmsg_len = socklen_t(len)
                        cmsg.pointee.cmsg_level = SOL_SOCKET
                        cmsg.pointee.cmsg_type = SCM_RIGHTS
                        let dataPtr = UnsafeMutableRawPointer(cmsg).advanced(by: cmsgHeaderLen)
                        attachedFDs.withUnsafeBytes { fdRaw in
                            if let base = fdRaw.baseAddress {
                                memcpy(dataPtr, base, fdRaw.count)
                            }
                        }
                    }
                    while SocketIO.waitForIO(fd: sockFD, events: POLLOUT, deadlineNs: deadlineNs) {
                        let n = Darwin.sendmsg(sockFD, &msg, 0)
                        if n == 1 { return true }
                        if n < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                        return false
                    }
                    return false
                }
            }
        }
        guard firstSent else { return false }
        if payload.count > 1 {
            return SocketIO.sendAll(fd: sockFD, data: Data(payload.dropFirst()), deadlineNs: deadlineNs)
        }
        return true
    }

    static func receiveFrame(sockFD: Int32, maxBytes: Int, deadlineNs: UInt64) -> (Data, [Int32])? {
        guard let lenBytes = SocketIO.readExact(fd: sockFD, count: 4, deadlineNs: deadlineNs), lenBytes.count == 4 else {
            return nil
        }
        let length = lenBytes.withUnsafeBytes { Int($0.load(as: UInt32.self).bigEndian) }
        guard length >= 0, length <= maxBytes else { return nil }
        if length == 0 { return (Data(), []) }

        var firstByte: UInt8 = 0
        var receivedFDs: [Int32] = []
        let maxSpace = cmsgSpace(fdCount: maxTransferredFDs)
        var control = [UInt8](repeating: 0, count: maxSpace)

        let gotFirst: Bool = withUnsafeMutablePointer(to: &firstByte) { bytePtr in
            var iov = iovec(iov_base: UnsafeMutableRawPointer(bytePtr), iov_len: 1)
            return withUnsafeMutablePointer(to: &iov) { iovPtr in
                control.withUnsafeMutableBytes { (ctrlBuf: UnsafeMutableRawBufferPointer) -> Bool in
                    while SocketIO.waitForIO(fd: sockFD, events: POLLIN, deadlineNs: deadlineNs) {
                        var msg = msghdr()
                        msg.msg_iov = iovPtr
                        msg.msg_iovlen = 1
                        msg.msg_control = ctrlBuf.baseAddress
                        msg.msg_controllen = socklen_t(maxSpace)
                        let n = Darwin.recvmsg(sockFD, &msg, 0)
                        if n == 1 {
                            var extracted: [Int32] = []
                            if msg.msg_controllen >= socklen_t(cmsgLen(fdCount: 1)),
                               let cmsg = ctrlBuf.baseAddress?.assumingMemoryBound(to: cmsghdr.self),
                               cmsg.pointee.cmsg_level == SOL_SOCKET,
                               cmsg.pointee.cmsg_type == SCM_RIGHTS,
                               Int(cmsg.pointee.cmsg_len) >= cmsgLen(fdCount: 1) {
                                let rawBytes = min(Int(cmsg.pointee.cmsg_len), Int(msg.msg_controllen)) - cmsgHeaderLen
                                let count = max(0, min(maxTransferredFDs, rawBytes / MemoryLayout<Int32>.size))
                                let dataPtr = UnsafeRawPointer(cmsg).advanced(by: cmsgHeaderLen)
                                for idx in 0..<count {
                                    var fdVal: Int32 = -1
                                    memcpy(&fdVal, dataPtr.advanced(by: idx * MemoryLayout<Int32>.size), MemoryLayout<Int32>.size)
                                    if fdVal >= 0 {
                                        _ = fcntl(fdVal, F_SETFD, FD_CLOEXEC)
                                        extracted.append(fdVal)
                                    }
                                }
                            }
                            if (msg.msg_flags & MSG_CTRUNC) != 0 {
                                for fd in extracted { close(fd) }
                                return false
                            }
                            receivedFDs = extracted
                            return true
                        }
                        if n == 0 { return false }
                        if errno == EINTR || errno == EAGAIN { continue }
                        return false
                    }
                    return false
                }
            }
        }
        guard gotFirst else { return nil }
        var out = Data(capacity: length)
        out.append(firstByte)
        if length > 1 {
            guard let rest = SocketIO.readExact(fd: sockFD, count: length - 1, deadlineNs: deadlineNs) else {
                for fd in receivedFDs { close(fd) }
                return nil
            }
            out.append(rest)
        }
        return (out, receivedFDs)
    }
}

func duplicateOrOpenDevNull(_ fd: Int32, forWrite: Bool) -> Int32 {
    if fd >= 0 {
        let duped = fcntl(fd, F_DUPFD_CLOEXEC, 0)
        if duped >= 0 { return duped }
    }
    return Darwin.open("/dev/null", (forWrite ? O_WRONLY : O_RDONLY) | O_CLOEXEC)
}
