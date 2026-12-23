import CryptoKit
import Darwin
import Foundation
import Security
import os

// MARK: - Scrubbed System Logging (`OSLog` + Scrubbed CLI `stderr`)

enum SafeLog {
    static let subsystem = "com.uplayyou.glassvault"

    static func info(category: StaticString, _ title: StaticString, detail: String? = nil) {
        let logger = Logger(subsystem: subsystem, category: String(describing: category))
        if let detail, !detail.isEmpty {
            let clean = MagpieRedactor.scrub(detail).output
            logger.info("\(title, privacy: .public): \(clean, privacy: .private)")
        } else {
            logger.info("\(title, privacy: .public)")
        }
    }

    static func notice(category: StaticString, _ title: StaticString, detail: String? = nil) {
        let logger = Logger(subsystem: subsystem, category: String(describing: category))
        if let detail, !detail.isEmpty {
            let clean = MagpieRedactor.scrub(detail).output
            logger.notice("\(title, privacy: .public): \(clean, privacy: .private)")
        } else {
            logger.notice("\(title, privacy: .public)")
        }
    }

    static func warning(category: StaticString, _ title: StaticString, detail: String? = nil) {
        let logger = Logger(subsystem: subsystem, category: String(describing: category))
        if let detail, !detail.isEmpty {
            let clean = MagpieRedactor.scrub(detail).output
            logger.warning("\(title, privacy: .public): \(clean, privacy: .private)")
        } else {
            logger.warning("\(title, privacy: .public)")
        }
    }

    static func error(category: StaticString, _ title: StaticString, detail: String? = nil) {
        let logger = Logger(subsystem: subsystem, category: String(describing: category))
        if let detail, !detail.isEmpty {
            let clean = MagpieRedactor.scrub(detail).output
            logger.error("\(title, privacy: .public): \(clean, privacy: .private)")
        } else {
            logger.error("\(title, privacy: .public)")
        }
    }

    /// Writes a user-facing CLI message to `stderr` only AFTER scrubbing through `MagpieRedactor`
    /// so unexpected underlying errors can never leak raw credentials to terminal scrollback.
    static func stderr(_ line: String) {
        let clean = MagpieRedactor.scrub(line).output
        fputs(clean.hasSuffix("\n") ? clean : (clean + "\n"), Darwin.stderr)
        fflush(Darwin.stderr)
    }
}

// MARK: - Shared Security Limits

enum VaultLimits {
    static let maxEncryptedCredentialBytes: Int64 = 128 * 1024
    static let maxVaultFileBytes: Int64 = 4 * 1024 * 1024
    static let maxIdentityFileBytes: Int64 = 65_536
    static let maxSSHAgentPacketBytes: Int = 262_144
    static let maxConcurrentConnections: Int = 32
    static let cliLineMaxBytes: Int = 4096
}

// MARK: - Secure Memory & Constant-Time Helpers

// Also wipe the original allocation when the last Data owner releases it after copy-on-write.
func readIntoWipingBuffer(capacity: Int, fill: (UnsafeMutableRawPointer) throws -> Int) throws -> Data {
    guard let memory = malloc(capacity) else { throw POSIXError(.ENOMEM) }
    let release: (UnsafeMutableRawPointer, Int) -> Void = { pointer, _ in
        _ = memset_s(pointer, capacity, 0, capacity)
        free(pointer)
    }
    do {
        let used = try fill(memory)
        guard used > 0 else {
            release(memory, capacity)
            return Data()
        }
        return Data(bytesNoCopy: memory, count: used, deallocator: .custom(release))
    } catch {
        release(memory, capacity)
        throw error
    }
}

func zeroData(_ data: inout Data) {
    let count = data.count
    guard count > 0 else { return }
    data.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            _ = memset_s(base, count, 0, count)
        }
    }
    data.removeAll(keepingCapacity: false)
}

/// Holds a small secret (e.g. a 32-byte `.vlt` `fileKey`) in page-locked (`mlock`) heap memory
/// and unconditionally overwrites it with `memset_s` + `munlock` before releasing.
final class MlockedSecretBuffer: @unchecked Sendable {
    private let pointer: UnsafeMutableRawPointer?
    private let length: Int
    private let isLocked: Bool
    private let lock = OSAllocatedUnfairLock(initialState: false) // true once explicitly wiped

    var isPageLocked: Bool { isLocked }

    init(copying data: Data, forceMlockFailure: Bool = false) {
        self.length = data.count
        guard data.count > 0, let mem = malloc(data.count) else {
            self.pointer = nil
            self.isLocked = false
            return
        }
        data.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                memcpy(mem, base, data.count)
            }
        }
        self.isLocked = forceMlockFailure ? false : (mlock(mem, data.count) == 0)
        self.pointer = mem
    }

    func withReadCopy<T>(_ body: (Data) throws -> T) throws -> T {
        var copy = Data()
        defer { zeroData(&copy) }
        let ok = lock.withLockUnchecked { wiped -> Bool in
            guard !wiped, let ptr = pointer, length > 0 else { return false }
            copy = Data(bytes: ptr, count: length)
            return true
        }
        guard ok else {
            throw POSIXError(.ECANCELED)
        }
        return try body(copy)
    }

    func wipe() {
        lock.withLockUnchecked { wiped in
            guard !wiped else { return }
            wiped = true
            if let ptr = pointer, length > 0 {
                _ = memset_s(ptr, length, 0, length)
                if isLocked {
                    _ = munlock(ptr, length)
                }
            }
        }
    }

    deinit {
        wipe()
        if let ptr = pointer {
            free(ptr)
        }
    }
}

func zeroBytes(_ bytes: inout [UInt8]) {
    let count = bytes.count
    guard count > 0 else { return }
    bytes.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            _ = memset_s(base, count, 0, count)
        }
    }
    bytes.removeAll(keepingCapacity: false)
}

func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    if a.isEmpty { return true }
    return a.withUnsafeBytes { rawA in
        b.withUnsafeBytes { rawB in
            guard let baseA = rawA.baseAddress, let baseB = rawB.baseAddress else { return false }
            return Darwin.timingsafe_bcmp(baseA, baseB, a.count) == 0
        }
    }
}

