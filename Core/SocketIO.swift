import Darwin
import Foundation

// MARK: - Socket I/O (H-08, M-06, M-09, L-07)

enum SocketIO {
    static func makeUnixAddr(path: String) -> (sockaddr_un, socklen_t)? {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8CString)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for i in 0..<pathBytes.count {
                raw[i] = UInt8(bitPattern: pathBytes[i])
            }
        }
        let len = socklen_t(MemoryLayout<sa_family_t>.size + MemoryLayout<UInt8>.size + pathBytes.count)
        return (addr, len)
    }

    static func bindPrivateUnixSocket(path: String, backlog: Int32 = 32) throws -> BoundSocket {
        let dir = (path as NSString).deletingLastPathComponent
        let dirFD = try FileSecurity.openVerifiedPrivateDirectory(dir, mode: 0o700)
        var keepDirFD = false
        defer {
            if !keepDirFD {
                close(dirFD)
            }
        }

        let base = (path as NSString).lastPathComponent
        var st = stat()
        if fstatat(dirFD, base, &st, AT_SYMLINK_NOFOLLOW) == 0 {
            if (st.st_mode & S_IFMT) == S_IFSOCK && st.st_uid == getuid() {
                _ = unlinkat(dirFD, base, 0)
            } else {
                throw FileSecurityError.invalidDirectory(path)
            }
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw FileSecurityError.writeFailed(path, errno)
        }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
            let err = errno
            close(fd)
            throw FileSecurityError.writeFailed(path, err)
        }

        guard let (addrVal, addrLen) = makeUnixAddr(path: path) else {
            close(fd)
            throw FileSecurityError.invalidDirectory(path)
        }
        var addr = addrVal
        // Parent directory is already verified 0700 owned by getuid(), and chmod(0o600) + fstatat
        // run BEFORE listen() below; avoiding process-global umask() prevents races with concurrent threads.
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, addrLen)
            }
        }
        guard rc == 0 else {
            let err = errno
            close(fd)
            throw FileSecurityError.writeFailed(path, err)
        }

        guard chmod(path, 0o600) == 0 else {
            let err = errno
            close(fd)
            _ = unlinkat(dirFD, base, 0)
            throw FileSecurityError.writeFailed(path, err)
        }
        var boundSt = stat()
        guard fstatat(dirFD, base, &boundSt, AT_SYMLINK_NOFOLLOW) == 0,
              (boundSt.st_mode & S_IFMT) == S_IFSOCK,
              boundSt.st_uid == getuid(),
              (boundSt.st_mode & 0o777) == 0o600 else {
            close(fd)
            _ = unlinkat(dirFD, base, 0)
            throw FileSecurityError.insecurePermissions(path, boundSt.st_mode)
        }

        guard listen(fd, backlog) == 0 else {
            let err = errno
            close(fd)
            _ = unlinkat(dirFD, base, 0)
            throw FileSecurityError.writeFailed(path, err)
        }
        keepDirFD = true
        return BoundSocket(
            fd: fd,
            dirFD: dirFD,
            fileName: base,
            path: path,
            dev: boundSt.st_dev,
            inode: UInt64(boundSt.st_ino)
        )
    }

    /// Unlinks a socket via pinned `dirFD` only if `(dev, inode)` still matches the bound socket (H-08, R2-M10).
    static func safeUnlinkBoundSocket(_ bound: BoundSocket) {
        defer {
            if bound.dirFD >= 0 {
                close(bound.dirFD)
            }
        }
        var st = stat()
        if bound.dirFD >= 0,
           fstatat(bound.dirFD, bound.fileName, &st, AT_SYMLINK_NOFOLLOW) == 0,
           (st.st_mode & S_IFMT) == S_IFSOCK,
           st.st_dev == bound.dev,
           UInt64(st.st_ino) == bound.inode {
            _ = unlinkat(bound.dirFD, bound.fileName, 0)
        }
    }

    static func configureStream(_ fd: Int32) -> Bool {
        var enabled: Int32 = 1
        return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0
            && fcntl(fd, F_SETFL, O_NONBLOCK) == 0
            && setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
    }

    static func waitForIO(fd: Int32, events: Int32, deadlineNs: UInt64) -> Bool {
        var item = pollfd(fd: fd, events: Int16(events), revents: 0)
        while true {
            let now = clock_gettime_nsec_np(CLOCK_MONOTONIC)
            guard now < deadlineNs else { return false }
            let milliseconds = Int32(clamping: (deadlineNs - now - 1) / 1_000_000 + 1)
            let result = poll(&item, 1, milliseconds)
            if result < 0 && errno == EINTR { continue }
            let readyMask = item.events | Int16(POLLERR | POLLHUP)
            return result > 0 && (item.revents & readyMask) != 0
                && clock_gettime_nsec_np(CLOCK_MONOTONIC) < deadlineNs
        }
    }

    static func sendAll(fd: Int32, data: Data,
                        deadlineNs: UInt64 = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 10_000_000_000) -> Bool {
        data.withUnsafeBytes { sendAll(fd: fd, bytes: $0, deadlineNs: deadlineNs) }
    }

    static func sendAll(fd: Int32, bytes: UnsafeRawBufferPointer, deadlineNs: UInt64) -> Bool {
        var sent = 0
        while sent < bytes.count {
            guard clock_gettime_nsec_np(CLOCK_MONOTONIC) < deadlineNs else { return false }
            let n = Darwin.send(fd, bytes.baseAddress!.advanced(by: sent), bytes.count - sent, MSG_DONTWAIT)
            if n > 0 {
                sent += n
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && errno == EAGAIN {
                guard waitForIO(fd: fd, events: POLLOUT, deadlineNs: deadlineNs) else { return false }
            } else {
                return false
            }
        }
        return true
    }

    static func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { writeAll(fd: fd, bytes: $0) }
    }

    static func writeAll(fd: Int32, bytes raw: UnsafeRawBufferPointer) -> Bool {
        guard let base = raw.baseAddress else { return true }
        var written = 0
        while written < raw.count {
            let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            written += n
        }
        return true
    }

    static func readExact(fd: Int32, count: Int, deadlineNs: UInt64? = nil) -> Data? {
        if count == 0 { return Data() }
        guard count > 0 else { return nil }
        return try? readIntoWipingBuffer(capacity: count) { buffer in
            var total = 0
            while total < count {
                if let deadline = deadlineNs, !waitForIO(fd: fd, events: POLLIN, deadlineNs: deadline) {
                    throw POSIXError(.ETIMEDOUT)
                }
                let n = Darwin.read(fd, buffer.advanced(by: total), count - total)
                if n < 0 {
                    if errno == EINTR { continue }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) && deadlineNs != nil { continue }
                    throw POSIXError(.EIO)
                }
                guard n > 0 else { throw POSIXError(.EIO) }
                total += n
            }
            return total
        }
    }

    static func isValidLineContent(_ line: String) -> Bool {
        !line.isEmpty && line.utf8.allSatisfy { $0 >= 0x20 && $0 != 0x7F }
    }

    static func readLineStrict(fd: Int32, maxBytes: Int = VaultLimits.cliLineMaxBytes, deadlineNs: UInt64? = nil) -> String? {
        var buf = Data()
        var byte: UInt8 = 0
        var sawLF = false
        while buf.count < maxBytes {
            if let deadline = deadlineNs, !waitForIO(fd: fd, events: POLLIN, deadlineNs: deadline) {
                return nil
            }
            let n = Darwin.read(fd, &byte, 1)
            if n == 0 { break }
            if n < 0 {
                if errno == EINTR { continue }
                if (errno == EAGAIN || errno == EWOULDBLOCK) && deadlineNs != nil { continue }
                return nil
            }
            if byte == 0x0A {
                sawLF = true
                break
            }
            if byte < 0x20 || byte == 0x7F {
                return nil
            }
            buf.append(byte)
        }
        guard sawLF, !buf.isEmpty else { return nil }
        return String(data: buf, encoding: .utf8)
    }

    static func verifySameUIDPeer(fd: Int32) -> Bool {
        var euid: uid_t = 0
        var egid: gid_t = 0
        return getpeereid(fd, &euid, &egid) == 0 && euid == getuid()
    }
}

