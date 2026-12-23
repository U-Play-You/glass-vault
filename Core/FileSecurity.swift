import CryptoKit
import Darwin
import Foundation

// MARK: - File Security & Directory-FD Operations (H-05, H-08, H-09, M-09)

enum FileSecurityError: LocalizedError {
    case invalidDirectory(String)
    case symlinkNotAllowed(String)
    case insecurePermissions(String, mode_t)
    case fileAlreadyExists(String)
    case writeFailed(String, Int32)
    case disallowedSecretPath(String)
    case ambiguousSecretName(String)
    case fileTooLarge(String, Int64)

    var errorDescription: String? {
        switch self {
        case .invalidDirectory(let p): return "Invalid or insecure directory: \(p)"
        case .symlinkNotAllowed(let p): return "Symlink not allowed at path: \(p)"
        case .insecurePermissions(let p, let m): return "Insecure permissions (0\(String(m & 0o777, radix: 8))) on \(p)"
        case .fileAlreadyExists(let p): return "File already exists: \(p)"
        case .writeFailed(let p, let code): return "Atomic write failed for \(p) (errno \(code))"
        case .disallowedSecretPath(let p): return "Disallowed or inaccessible secret path: \(p)"
        case .ambiguousSecretName(let n): return "Ambiguous secret name '\(n)': specify .vlt filename explicitly"
        case .fileTooLarge(let p, let max): return "File \(p) exceeds limit (\(max) bytes)"
        }
    }
}

struct FileIdentity: Equatable, Hashable, Sendable {
    let dev: dev_t
    let inode: UInt64
    let mtimeSec: Int
    let mtimeNsec: Int
    let size: Int64

    static func fromStat(_ st: stat) -> FileIdentity {
        FileIdentity(dev: st.st_dev, inode: UInt64(st.st_ino),
                     mtimeSec: st.st_mtimespec.tv_sec, mtimeNsec: st.st_mtimespec.tv_nsec,
                     size: st.st_size)
    }

    func matchesPrivateFile(_ st: stat) -> Bool {
        (st.st_mode & S_IFMT) == S_IFREG && st.st_uid == getuid()
            && st.st_nlink == 1 && st.st_mode & 0o077 == 0 && self == .fromStat(st)
    }
}

struct VerifiedSecretSnapshot: Sendable {
    let canonicalPath: String
    let fileName: String
    let identity: FileIdentity
    let ciphertext: Data
    let ciphertextSHA256: String
}

struct BoundSocket: Sendable {
    let fd: Int32
    let dirFD: Int32
    let fileName: String
    let path: String
    let dev: dev_t
    let inode: UInt64
}

/// Process-wide single-instance advisory lock (`flock(LOCK_EX | LOCK_NB)`).
final class SingleInstanceLock {
    private var fd: Int32 = -1
    let lockPath: String

    init(lockPath: String = VaultPaths.lockFilePath) {
        self.lockPath = lockPath
    }

    func tryAcquire() throws -> Bool {
        let dir = (lockPath as NSString).deletingLastPathComponent
        let dirFD = try FileSecurity.openVerifiedPrivateDirectory(dir, mode: 0o700)
        defer { close(dirFD) }

        let base = (lockPath as NSString).lastPathComponent
        let lockFD = openat(dirFD, base, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard lockFD >= 0 else {
            throw FileSecurityError.writeFailed(lockPath, errno)
        }
        var st = stat()
        guard fstat(lockFD, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == getuid(), st.st_nlink == 1 else {
            close(lockFD)
            throw FileSecurityError.disallowedSecretPath(lockPath)
        }
        if flock(lockFD, LOCK_EX | LOCK_NB) != 0 {
            let err = errno
            close(lockFD)
            if err == EWOULDBLOCK || err == EAGAIN {
                return false
            }
            throw FileSecurityError.writeFailed(lockPath, err)
        }
        guard fchmod(lockFD, 0o600) == 0 else {
            let err = errno
            close(lockFD)
            throw FileSecurityError.writeFailed(lockPath, err)
        }
        self.fd = lockFD
        return true
    }

    func release() {
        if fd >= 0 {
            _ = flock(fd, LOCK_UN)
            close(fd)
            fd = -1
        }
    }

    deinit {
        release()
    }
}

enum FileSecurity {
    /// Ensures `path` exists as a non-symlink directory owned by `getuid()` with exact `mode`,
    /// returning an open `O_DIRECTORY` file descriptor pinned to that directory.
    static func openVerifiedPrivateDirectory(_ path: String, mode: mode_t = 0o700) throws -> Int32 {
        var st = stat()
        if lstat(path, &st) != 0 {
            try FileManager.default.createDirectory(
                atPath: path,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: Int(mode)]
            )
        } else if (st.st_mode & S_IFMT) == S_IFLNK {
            throw FileSecurityError.symlinkNotAllowed(path)
        }

        let dirFD = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw FileSecurityError.invalidDirectory(path)
        }
        var fst = stat()
        guard fstat(dirFD, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFDIR,
              fst.st_uid == getuid() else {
            close(dirFD)
            throw FileSecurityError.invalidDirectory(path)
        }
        if (fst.st_mode & 0o777) != mode {
            guard fchmod(dirFD, mode) == 0 else {
                let err = errno
                close(dirFD)
                throw FileSecurityError.writeFailed(path, err)
            }
            var after = stat()
            guard fstat(dirFD, &after) == 0, (after.st_mode & 0o777) == mode else {
                close(dirFD)
                throw FileSecurityError.insecurePermissions(path, fst.st_mode)
            }
        }
        return dirFD
    }

    static func ensurePrivateDirectory(_ path: String, mode: mode_t = 0o700) throws {
        let fd = try openVerifiedPrivateDirectory(path, mode: mode)
        close(fd)
    }

    /// Atomically writes `data` to `path` using a verified directory FD (`openat` + `fchmod` + `fsync` + `renameat` / `renameatx_np(RENAME_EXCL)`).
    @discardableResult
    static func atomicWritePrivateFile(
        _ data: Data,
        to path: String,
        mode: mode_t = 0o600,
        dirMode: mode_t = 0o700,
        exclusiveCreate: Bool = false,
        expectedFile: FileIdentity? = nil
    ) throws -> FileIdentity {
        let dir = (path as NSString).deletingLastPathComponent
        let fileName = (path as NSString).lastPathComponent
        guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.utf8.contains(0x2F) else {
            throw FileSecurityError.disallowedSecretPath(path)
        }

        let dirFD = try openVerifiedPrivateDirectory(dir, mode: dirMode)
        defer { close(dirFD) }

        let tmpName = ".tmp.\(UUID().uuidString)"
        let fd = openat(dirFD, tmpName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        guard fd >= 0 else {
            throw FileSecurityError.writeFailed(path, errno)
        }
        var committed = false
        defer {
            close(fd)
            if !committed {
                _ = unlinkat(dirFD, tmpName, 0)
            }
        }

        guard SocketIO.writeAll(fd: fd, data: data) else {
            throw FileSecurityError.writeFailed(path, errno)
        }
        guard fchmod(fd, mode) == 0 else {
            throw FileSecurityError.writeFailed(path, errno)
        }
        var fst = stat()
        guard fstat(fd, &fst) == 0, (fst.st_mode & 0o777) == mode else {
            throw FileSecurityError.insecurePermissions(path, fst.st_mode)
        }
        guard fsync(fd) == 0 else {
            throw FileSecurityError.writeFailed(path, errno)
        }

        if exclusiveCreate {
            if renameatx_np(dirFD, tmpName, dirFD, fileName, UInt32(RENAME_EXCL)) != 0 {
                let err = errno
                if err == EEXIST {
                    throw FileSecurityError.fileAlreadyExists(path)
                }
                throw FileSecurityError.writeFailed(path, err)
            }
        } else {
            if let expectedFile {
                var current = stat()
                guard fstatat(dirFD, fileName, &current, AT_SYMLINK_NOFOLLOW) == 0,
                      expectedFile.matchesPrivateFile(current) else {
                    throw FileSecurityError.disallowedSecretPath(path)
                }
            }
            if renameat(dirFD, tmpName, dirFD, fileName) != 0 {
                throw FileSecurityError.writeFailed(path, errno)
            }
        }
        committed = true
        _ = fsync(dirFD)
        return .fromStat(fst)
    }

    /// Reads a regular file owned by `getuid()` with `O_NOFOLLOW`, verifying `requirePrivatePermissions` (`(mode & 0o077) == 0`)
    /// and checking `fstat` identity consistently against the opened FD.
    static func readPrivateRegularFile(
        at path: String,
        maxBytes: Int64 = VaultLimits.maxEncryptedCredentialBytes,
        requirePrivatePermissions: Bool = true,
        readLogTail: Bool = false
    ) throws -> (data: Data, identity: FileIdentity) {
        let rawDir = (path as NSString).deletingLastPathComponent
        let dir = rawDir.isEmpty ? "." : rawDir
        let base = (path as NSString).lastPathComponent
        guard !base.isEmpty, base != ".", base != "..", !base.utf8.contains(0x2F) else {
            throw FileSecurityError.disallowedSecretPath(path)
        }

        let dirFlags: Int32 = requirePrivatePermissions
            ? (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            : (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        let dirFD = Darwin.open(dir, dirFlags)
        guard dirFD >= 0 else {
            throw FileSecurityError.disallowedSecretPath(path)
        }
        defer { close(dirFD) }

        var dst = stat()
        guard fstat(dirFD, &dst) == 0, (dst.st_mode & S_IFMT) == S_IFDIR else {
            throw FileSecurityError.invalidDirectory(dir)
        }
        if requirePrivatePermissions {
            guard dst.st_uid == getuid() else {
                throw FileSecurityError.invalidDirectory(dir)
            }
            if (dst.st_mode & 0o077) != 0 {
                throw FileSecurityError.insecurePermissions(dir, dst.st_mode)
            }
        }

        return try readRegularFile(dirFD: dirFD, path: path, maxBytes: maxBytes,
                                   requirePrivatePermissions: requirePrivatePermissions, readLogTail: readLogTail)
    }

    static func deleteUnchangedSource(at path: String, expected: FileIdentity, plaintext: Data) throws {
        let rawDir = (path as NSString).deletingLastPathComponent
        let dir = rawDir.isEmpty ? "." : rawDir
        let base = (path as NSString).lastPathComponent
        guard !base.isEmpty, base != ".", base != "..", !base.utf8.contains(0x2F) else {
            throw FileSecurityError.disallowedSecretPath(path)
        }
        let dirFD = Darwin.open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard dirFD >= 0 else { throw FileSecurityError.invalidDirectory(dir) }
        defer { close(dirFD) }

        var current = try readRegularFile(dirFD: dirFD, path: path, maxBytes: Int64(plaintext.count),
                                          requirePrivatePermissions: false)
        defer { zeroData(&current.data) }
        var entry = stat()
        guard current.identity == expected, constantTimeEqual(current.data, plaintext),
              fstatat(dirFD, base, &entry, AT_SYMLINK_NOFOLLOW) == 0,
              entry.st_dev == expected.dev, UInt64(entry.st_ino) == expected.inode,
              entry.st_size == expected.size, entry.st_mtimespec.tv_sec == expected.mtimeSec,
              entry.st_mtimespec.tv_nsec == expected.mtimeNsec else {
            throw FileSecurityError.disallowedSecretPath(path)
        }
        guard unlinkat(dirFD, base, 0) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }

    private static func readRegularFile(
        dirFD: Int32, path: String, maxBytes: Int64, requirePrivatePermissions: Bool,
        readLogTail: Bool = false
    ) throws -> (data: Data, identity: FileIdentity) {
        let base = (path as NSString).lastPathComponent
        // R2-M11: O_NONBLOCK prevents hanging if an attacker replaced the path with a FIFO/device
        let fd = openat(dirFD, base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else {
            throw FileSecurityError.disallowedSecretPath(path)
        }
        defer { close(fd) }

        var fst = stat()
        guard fstat(fd, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_uid == getuid(), !requirePrivatePermissions || fst.st_nlink == 1 else {
            throw FileSecurityError.disallowedSecretPath(path)
        }
        if requirePrivatePermissions && (fst.st_mode & 0o077) != 0 {
            throw FileSecurityError.insecurePermissions(path, fst.st_mode)
        }
        guard fst.st_size >= 0, maxBytes >= 0, readLogTail || fst.st_size <= maxBytes else {
            throw FileSecurityError.fileTooLarge(path, maxBytes)
        }

        let data: Data
        if readLogTail {
            // Read the initial length only. A simultaneous append belongs to the next snapshot.
            let length = min(fst.st_size, maxBytes)
            guard fst.st_nlink == 1, lseek(fd, fst.st_size - length, SEEK_SET) >= 0,
                  let tail = SocketIO.readExact(fd: fd, count: Int(length)) else {
                throw FileSecurityError.disallowedSecretPath(path)
            }
            data = tail
        } else {
            data = try readAllFD(fd, maxBytes: Int(fst.st_size))
            let expected = FileIdentity.fromStat(fst)
            var after = stat()
            guard data.count == fst.st_size,
                  fstat(fd, &after) == 0, FileIdentity.fromStat(after) == expected,
                  fstatat(dirFD, base, &after, AT_SYMLINK_NOFOLLOW) == 0,
                  FileIdentity.fromStat(after) == expected, after.st_uid == getuid(),
                  !requirePrivatePermissions || expected.matchesPrivateFile(after) else {
                throw FileSecurityError.disallowedSecretPath(path)
            }
        }
        return (data, FileIdentity.fromStat(fst))
    }

    private static func containsDoubleDotUTF8(_ s: String) -> Bool {
        var prevDot = false
        for b in s.utf8 {
            if b == 0x2E {
                if prevDot { return true }
                prevDot = true
            } else {
                prevDot = false
            }
        }
        return false
    }

    // POSIX parses bytes even when Swift groups a slash or dot with a combining mark.
    static func isSecretNameComponent(_ name: String) -> Bool {
        !name.isEmpty && name.utf8.first != 0x2E && !name.utf8.contains(0x2F)
            && !containsDoubleDotUTF8(name) && SocketIO.isValidLineContent(name)
    }

    static func isAllowedSecretFileName(_ name: String) -> Bool {
        isSecretNameComponent(name) && name.hasSuffix(VaultPaths.secretFileExtension)
    }

    /// Unified canonical base lease key (`cli:<canonical-secretsDir>/<fileName>`) shared by broker, LOCK_SECRET, DELETE_SECRET, and GUI (R4-H07).
    static func canonicalSecretBaseKey(fileName: String, under secretsDir: String = VaultPaths.secretsDir) -> String? {
        let normalized = fileName.hasSuffix(VaultPaths.secretFileExtension)
            ? fileName
            : (fileName + VaultPaths.secretFileExtension)
        guard isAllowedSecretFileName(normalized) else { return nil }
        var dirLstat = stat()
        if lstat(secretsDir, &dirLstat) == 0 && (dirLstat.st_mode & S_IFMT) == S_IFLNK {
            return nil
        }
        guard let rootPtr = realpath(secretsDir, nil) else {
            return nil
        }
        defer { free(rootPtr) }
        let root = String(cString: rootPtr)
        let prefix = root.hasSuffix("/") ? root : (root + "/")
        return "cli:\(prefix)\(normalized)"
    }

    /// Securely resolves, opens (via pinned `secretsDir` FD + `O_NOFOLLOW`), validates, and snapshots
    /// a `.vlt` secret file in one TOCTOU-free step (H-05, M-09, M-10).
    static func loadVerifiedSecretSnapshot(
        rawPath: String,
        under secretsDir: String = VaultPaths.secretsDir,
        maxBytes: Int64 = VaultLimits.maxEncryptedCredentialBytes
    ) throws -> VerifiedSecretSnapshot {
        guard SocketIO.isValidLineContent(rawPath) else {
            throw FileSecurityError.disallowedSecretPath(rawPath)
        }
        // R2-M11: Refuse top-level symlink on secretsDir BEFORE realpath resolution
        var dirLstat = stat()
        if lstat(secretsDir, &dirLstat) == 0 && (dirLstat.st_mode & S_IFMT) == S_IFLNK {
            throw FileSecurityError.symlinkNotAllowed(secretsDir)
        }
        guard let rootPtr = realpath(secretsDir, nil) else {
            throw FileSecurityError.invalidDirectory(secretsDir)
        }
        defer { free(rootPtr) }
        let root = String(cString: rootPtr)

        let dirFD = Darwin.open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw FileSecurityError.invalidDirectory(root)
        }
        defer { close(dirFD) }

        var dst = stat()
        guard fstat(dirFD, &dst) == 0,
              (dst.st_mode & S_IFMT) == S_IFDIR,
              dst.st_uid == getuid(),
              (dst.st_mode & 0o077) == 0 else {
            throw FileSecurityError.invalidDirectory(root)
        }

        // Support bare account names (e.g. "gh" or "gh.vlt") directly under secretsDir
        let candidatePath: String
        if !rawPath.utf8.contains(0x2F) {
            guard isSecretNameComponent(rawPath) else {
                throw FileSecurityError.disallowedSecretPath(rawPath)
            }
            if isAllowedSecretFileName(rawPath) {
                candidatePath = root + "/" + rawPath
            } else {
                let vltRel = rawPath + VaultPaths.secretFileExtension
                guard isAllowedSecretFileName(vltRel) else {
                    throw FileSecurityError.disallowedSecretPath(rawPath)
                }
                var vltSt = stat()
                guard fstatat(dirFD, vltRel, &vltSt, AT_SYMLINK_NOFOLLOW) == 0 else {
                    throw FileSecurityError.disallowedSecretPath(rawPath)
                }
                candidatePath = root + "/" + vltRel
            }
        } else {
            candidatePath = rawPath
        }

        // Resolve canonical path and require direct single-level child of secretsDir with allowed extension
        var rawSt = stat()
        if lstat(candidatePath, &rawSt) == 0 && (rawSt.st_mode & S_IFMT) == S_IFLNK {
            throw FileSecurityError.symlinkNotAllowed(candidatePath)
        }
        guard let targetPtr = realpath(candidatePath, nil) else {
            throw FileSecurityError.disallowedSecretPath(rawPath)
        }
        defer { free(targetPtr) }
        let canonical = String(cString: targetPtr)

        let prefix = root.hasSuffix("/") ? root : (root + "/")
        guard canonical.utf8.starts(with: prefix.utf8) else {
            throw FileSecurityError.disallowedSecretPath(rawPath)
        }
        let relName = String(decoding: canonical.utf8.dropFirst(prefix.utf8.count), as: UTF8.self)
        guard isAllowedSecretFileName(relName) else {
            throw FileSecurityError.disallowedSecretPath(rawPath)
        }

        let fd = openat(dirFD, relName, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else {
            throw FileSecurityError.disallowedSecretPath(canonical)
        }
        defer { close(fd) }

        var fst = stat()
        guard fstat(fd, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_nlink == 1, fst.st_uid == getuid(),
              (fst.st_mode & 0o077) == 0,
              fst.st_size > 0,
              fst.st_size <= maxBytes else {
            throw FileSecurityError.disallowedSecretPath(canonical)
        }

        let ciphertext = try readAllFD(fd, maxBytes: Int(fst.st_size))
        let identity = FileIdentity.fromStat(fst)
        var after = stat()
        guard ciphertext.count == fst.st_size, fstat(fd, &after) == 0, identity.matchesPrivateFile(after),
              fstatat(dirFD, relName, &after, AT_SYMLINK_NOFOLLOW) == 0, identity.matchesPrivateFile(after) else {
            throw FileSecurityError.disallowedSecretPath(canonical)
        }
        return VerifiedSecretSnapshot(
            canonicalPath: canonical,
            fileName: relName,
            identity: identity,
            ciphertext: ciphertext,
            ciphertextSHA256: ciphertextDigest(ciphertext)
        )
    }

    static func ciphertextDigest(_ bytes: Data) -> String {
        let digits = Array("0123456789abcdef".utf8)
        let digest = SHA256.hash(data: bytes)
        var hex = [UInt8]()
        hex.reserveCapacity(SHA256.Digest.byteCount * 2)
        for byte in digest {
            hex.append(digits[Int(byte >> 4)])
            hex.append(digits[Int(byte & 15)])
        }
        return String(decoding: hex, as: UTF8.self)
    }

    static func verifyCurrentSecret(_ snapshot: VerifiedSecretSnapshot, under secretsDir: String) throws {
        let current = try loadVerifiedSecretSnapshot(rawPath: snapshot.fileName, under: secretsDir)
        guard current.canonicalPath == snapshot.canonicalPath,
              current.identity == snapshot.identity,
              current.ciphertextSHA256 == snapshot.ciphertextSHA256 else {
            throw FileSecurityError.disallowedSecretPath(snapshot.canonicalPath)
        }
    }

    // Read directly into one bounded allocation. The extra byte distinguishes EOF from overflow.
    static func readAllFD(_ fd: Int32, maxBytes: Int) throws -> Data {
        guard maxBytes >= 0, maxBytes < Int.max else {
            throw FileSecurityError.fileTooLarge("fd", Int64(maxBytes))
        }
        return try readIntoWipingBuffer(capacity: maxBytes + 1) { buffer in
            var used = 0
            while used <= maxBytes {
                let n = Darwin.read(fd, buffer.advanced(by: used), maxBytes + 1 - used)
                if n == 0 { return used }
                if n < 0 {
                    if errno == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                used += n
            }
            throw FileSecurityError.fileTooLarge("fd", Int64(maxBytes))
        }
    }
}

