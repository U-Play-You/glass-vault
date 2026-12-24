import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import ObjectiveC.runtime
import Security
import os

// MARK: - Self-Contained Memory / Timing Helpers (Shared by Main App, Auth Helper & Tests)

@inline(__always)
func ahZeroData(_ data: inout Data) {
    let count = data.count
    guard count > 0 else { return }
    data.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            _ = memset_s(base, count, 0, count)
        }
    }
    data.removeAll(keepingCapacity: false)
}

@inline(__always)
func ahConstantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count {
        diff |= a[a.startIndex + i] ^ b[b.startIndex + i]
    }
    return diff == 0
}

// MARK: - LAContext Externalized Handle Bridge (Direction-B: Parent Retains Real LAContext)

enum LAContextExternalizer {
    private typealias GetDataFn = @convention(c) (AnyObject, Selector) -> Unmanaged<NSData>?
    private typealias AllocFn = @convention(c) (AnyClass, Selector) -> UnsafeMutableRawPointer?
    private typealias InitWithDataFn = @convention(c) (UnsafeMutableRawPointer, Selector, NSData) -> UnsafeMutableRawPointer?

    private static let getSelector = NSSelectorFromString("externalizedContext")
    private static let allocSelector = NSSelectorFromString("alloc")
    private static let initSelector = NSSelectorFromString("initWithExternalizedContext:")

    static func extract(from context: LAContext) -> Data? {
        guard let method = class_getInstanceMethod(LAContext.self, getSelector) else {
            return nil
        }
        let imp = method_getImplementation(method)
        let fn = unsafeBitCast(imp, to: GetDataFn.self)
        guard let unmanaged = fn(context, getSelector) else { return nil }
        let nsData = unmanaged.takeUnretainedValue()
        guard nsData.length > 0 else { return nil }
        return Data(bytes: nsData.bytes, count: nsData.length)
    }

    static func reconstruct(from data: Data) -> LAContext? {
        guard !data.isEmpty,
              let allocMethod = class_getClassMethod(LAContext.self, allocSelector),
              let initMethod = class_getInstanceMethod(LAContext.self, initSelector) else {
            return nil
        }
        let allocFn = unsafeBitCast(method_getImplementation(allocMethod), to: AllocFn.self)
        let initFn = unsafeBitCast(method_getImplementation(initMethod), to: InitWithDataFn.self)
        guard let rawAlloc = allocFn(LAContext.self, allocSelector) else {
            return nil
        }
        let nsData = data as NSData
        guard let rawInit = initFn(rawAlloc, initSelector, nsData) else {
            return nil
        }
        return Unmanaged<LAContext>.fromOpaque(rawInit).takeRetainedValue()
    }
}

// MARK: - Kernel audit_token_t & SecCode Identity Pinning

struct AuthHelperCodeInfo: Sendable {
    let identifier: String
    let teamID: String?
    let cdhash: Data
}

enum AuthHelperCodeIdentity {
    static let mainBundleIdentifier = "com.uplayyou.glassvault"
    static let helperBundleIdentifier = "com.uplayyou.glassvault.auth-helper"

    static func inspectStaticBundle(atPath path: String) -> AuthHelperCodeInfo? {
        let url = URL(fileURLWithPath: path) as CFURL
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode else {
            return nil
        }
        guard SecStaticCodeCheckValidity(staticCode, SecCSFlags(), nil) == errSecSuccess else {
            return nil
        }
        return extractInfo(from: staticCode)
    }

    static func inspectSelf() -> AuthHelperCodeInfo? {
        var selfCode: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &selfCode) == errSecSuccess,
              let selfCode else {
            return nil
        }
        guard SecCodeCheckValidity(selfCode, SecCSFlags(), nil) == errSecSuccess else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode else {
            return nil
        }
        return extractInfo(from: staticCode)
    }

    static func verifySocketPeer(
        fd: Int32,
        expectedPID: pid_t,
        expectedIdentifier: String,
        expectedCDHash: Data,
        expectedTeamID: String?
    ) -> Bool {
        guard expectedPID > 1, !expectedCDHash.isEmpty else { return false }

        var peerPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidLen) == 0,
              peerPID == expectedPID else {
            return false
        }

        var token = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenLen) == 0,
              Int(tokenLen) == MemoryLayout<audit_token_t>.size,
              token.val.5 == UInt32(expectedPID) else {
            return false
        }

        let tokenData = withUnsafeBytes(of: &token) { Data($0) }
        let attrs: [CFString: Any] = [kSecGuestAttributeAudit: tokenData]
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(), &guest) == errSecSuccess,
              let guest else {
            return false
        }
        guard SecCodeCheckValidity(guest, SecCSFlags(), nil) == errSecSuccess else {
            return false
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode,
              let info = extractInfo(from: staticCode) else {
            return false
        }
        guard info.identifier == expectedIdentifier,
              ahConstantTimeEqual(info.cdhash, expectedCDHash) else {
            return false
        }
        if let expectedTeamID, !expectedTeamID.isEmpty {
            guard info.teamID == expectedTeamID else { return false }
        }
        return true
    }

    static func locateHelperBundle() -> (appBundlePath: String, executablePath: String, cdhash: Data, teamID: String?)? {
        let selfTeamID = inspectSelf()?.teamID
        let mainBundlePath = Bundle.main.bundlePath
        var candidates = [
            mainBundlePath + "/Contents/Helpers/GlassVaultAuthHelper.app",
        ]
        if !mainBundlePath.hasSuffix(".app") {
            candidates.append("/Applications/Glass Vault.app/Contents/Helpers/GlassVaultAuthHelper.app")
        }
        #if DEBUG
        candidates.append(FileManager.default.currentDirectoryPath + "/build/Glass Vault.app/Contents/Helpers/GlassVaultAuthHelper.app")
        #endif
        for appPath in candidates {
            let exePath = appPath + "/Contents/MacOS/GlassVaultAuthHelper"
            guard FileManager.default.isExecutableFile(atPath: exePath),
                  let info = inspectStaticBundle(atPath: appPath),
                  info.identifier == helperBundleIdentifier else {
                continue
            }
            if let selfTeamID, !selfTeamID.isEmpty, info.teamID != selfTeamID {
                continue
            }
            return (appPath, exePath, info.cdhash, info.teamID)
        }
        return nil
    }

    private static func extractInfo(from staticCode: SecStaticCode) -> AuthHelperCodeInfo? {
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [CFString: Any],
              let identifier = info[kSecCodeInfoIdentifier] as? String, !identifier.isEmpty,
              let cdhash = info[kSecCodeInfoUnique] as? Data, !cdhash.isEmpty else {
            return nil
        }
        let teamID = info[kSecCodeInfoTeamIdentifier] as? String
        return AuthHelperCodeInfo(identifier: identifier, teamID: teamID, cdhash: cdhash)
    }
}

// MARK: - Wire Protocol Messages

struct AuthHelperPromptPayload: Codable, Sendable {
    let token: UInt64
    let kindRaw: String
    let badge: String
    let primaryTitle: String
    let secondaryDetail: String
    let footerText: String
    let externalizedContextB64: String
    let policyRawValue: Int
    let localizedReason: String
    let initialTTL: TimeInterval
    let canCacheLease: Bool
    let allowPasswordFallback: Bool
    let isCompanionOnly: Bool
    let isCompanionAvailable: Bool
    let promptHintText: String?
    let secCodeBadgeText: String?
    let secCodeVerified: Bool
    let canBlacklist: Bool
}

enum AuthHelperParentMessage: Codable, Sendable {
    case present(AuthHelperPromptPayload)
    case dismiss(restoreFocus: Bool)
}

enum AuthHelperChildMessage: Codable, Sendable {
    case mounted(token: UInt64)
    case ttlChanged(token: UInt64, ttl: TimeInterval)
    case evaluateResult(token: UInt64, ok: Bool, errorCode: Int?, errorDomain: String?, errorMessage: String?)
    case cancelRequested(token: UInt64, reason: String)
    case blacklistRequested(token: UInt64)
    case passwordFallbackRequested(token: UInt64)
    case mountFailed(token: UInt64, message: String)
}

// MARK: - Ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305 Encrypted Unnamed Socketpair Channel

enum AuthHelperChannelError: Error, Sendable {
    case invalidFD
    case peerVerificationFailed
    case handshakeFailed
    case closed
    case frameTooLarge
    case cryptoFailed
    case ioFailed(Int32)
}

final class AuthHelperChannel: @unchecked Sendable {
    static let maxFrameBytes = 65_536
    private static let publicKeyBytes = 32
    private static let dirParentToHelper: UInt8 = 0x01
    private static let dirHelperToParent: UInt8 = 0x02

    private struct State {
        var fd: Int32
        var isClosed: Bool = false
        var activeIOCount: Int = 0
        var sendKeyBytes: Data
        var recvKeyBytes: Data
        var sendSeq: UInt64 = 0
        var recvSeq: UInt64 = 0
    }

    private let stateLock: OSAllocatedUnfairLock<State>
    private let sendDir: UInt8
    private let recvDir: UInt8
    private let readLock = OSAllocatedUnfairLock()
    private let writeLock = OSAllocatedUnfairLock()

    private init(fd: Int32, sendKey: Data, recvKey: Data, sendDir: UInt8, recvDir: UInt8) {
        self.stateLock = OSAllocatedUnfairLock(initialState: State(fd: fd, sendKeyBytes: sendKey, recvKeyBytes: recvKey))
        self.sendDir = sendDir
        self.recvDir = recvDir
    }

    deinit {
        close()
    }

    static func handshakeAsParent(
        fd: Int32,
        childPID: pid_t,
        expectedHelperCDHash: Data,
        expectedTeamID: String?,
        selfCDHash: Data,
        timeoutMs: UInt64 = 5_000
    ) throws -> AuthHelperChannel {
        try performHandshake(
            fd: fd,
            isParent: true,
            expectedPeerPID: childPID,
            expectedPeerIdentifier: AuthHelperCodeIdentity.helperBundleIdentifier,
            expectedPeerCDHash: expectedHelperCDHash,
            expectedTeamID: expectedTeamID,
            selfCDHash: selfCDHash,
            timeoutMs: timeoutMs
        )
    }

    static func handshakeAsHelper(
        fd: Int32,
        expectedParentPID: pid_t,
        expectedParentCDHash: Data,
        expectedTeamID: String?,
        selfCDHash: Data,
        timeoutMs: UInt64 = 5_000
    ) throws -> AuthHelperChannel {
        try performHandshake(
            fd: fd,
            isParent: false,
            expectedPeerPID: expectedParentPID,
            expectedPeerIdentifier: AuthHelperCodeIdentity.mainBundleIdentifier,
            expectedPeerCDHash: expectedParentCDHash,
            expectedTeamID: expectedTeamID,
            selfCDHash: selfCDHash,
            timeoutMs: timeoutMs
        )
    }

    static func handshakeForTesting(
        fd: Int32,
        isParent: Bool,
        expectedPeerPID: pid_t,
        expectedPeerIdentifier: String,
        expectedPeerCDHash: Data,
        expectedTeamID: String?,
        selfCDHash: Data,
        timeoutMs: UInt64 = 5_000
    ) throws -> AuthHelperChannel {
        try performHandshake(
            fd: fd,
            isParent: isParent,
            expectedPeerPID: expectedPeerPID,
            expectedPeerIdentifier: expectedPeerIdentifier,
            expectedPeerCDHash: expectedPeerCDHash,
            expectedTeamID: expectedTeamID,
            selfCDHash: selfCDHash,
            timeoutMs: timeoutMs
        )
    }

    /// Handshake ordering ensures XNU updates post-`exec` `LOCAL_PEERTOKEN` on `socketpair` before inspection:
    /// 1. Helper sends 32B ephemeral `childPub` first.
    /// 2. Parent reads `childPub`, then validates `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + `CDHash`.
    /// 3. Parent sends 32B ephemeral `parentPub`.
    /// 4. Helper reads `parentPub`, then validates `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + `CDHash`.
    private static func performHandshake(
        fd: Int32,
        isParent: Bool,
        expectedPeerPID: pid_t,
        expectedPeerIdentifier: String,
        expectedPeerCDHash: Data,
        expectedTeamID: String?,
        selfCDHash: Data,
        timeoutMs: UInt64
    ) throws -> AuthHelperChannel {
        guard fd >= 0, fcntl(fd, F_GETFD) >= 0 else {
            throw AuthHelperChannelError.invalidFD
        }
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ timeoutMs * 1_000_000

        let myKey = Curve25519.KeyAgreement.PrivateKey()
        let myPub = myKey.publicKey.rawRepresentation
        let peerPubData: Data
        let parentPub: Data
        let childPub: Data
        let parentPID: pid_t
        let childPID: pid_t
        let parentCDHash: Data
        let childCDHash: Data

        if isParent {
            peerPubData = try readExact(fd: fd, count: publicKeyBytes, deadlineNs: dl)
            guard AuthHelperCodeIdentity.verifySocketPeer(
                fd: fd,
                expectedPID: expectedPeerPID,
                expectedIdentifier: expectedPeerIdentifier,
                expectedCDHash: expectedPeerCDHash,
                expectedTeamID: expectedTeamID
            ) else {
                throw AuthHelperChannelError.peerVerificationFailed
            }
            try writeAll(fd: fd, data: myPub, deadlineNs: dl)
            parentPub = myPub
            childPub = peerPubData
            parentPID = getpid()
            childPID = expectedPeerPID
            parentCDHash = selfCDHash
            childCDHash = expectedPeerCDHash
        } else {
            try writeAll(fd: fd, data: myPub, deadlineNs: dl)
            peerPubData = try readExact(fd: fd, count: publicKeyBytes, deadlineNs: dl)
            guard AuthHelperCodeIdentity.verifySocketPeer(
                fd: fd,
                expectedPID: expectedPeerPID,
                expectedIdentifier: expectedPeerIdentifier,
                expectedCDHash: expectedPeerCDHash,
                expectedTeamID: expectedTeamID
            ) else {
                throw AuthHelperChannelError.peerVerificationFailed
            }
            parentPub = peerPubData
            childPub = myPub
            parentPID = expectedPeerPID
            childPID = getpid()
            parentCDHash = expectedPeerCDHash
            childCDHash = selfCDHash
        }

        let peerPubKey: Curve25519.KeyAgreement.PublicKey
        do {
            peerPubKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPubData)
        } catch {
            throw AuthHelperChannelError.handshakeFailed
        }
        let sharedSecret: SharedSecret
        do {
            sharedSecret = try myKey.sharedSecretFromKeyAgreement(with: peerPubKey)
        } catch {
            throw AuthHelperChannelError.handshakeFailed
        }

        var salt = Data()
        salt.append(parentPub)
        salt.append(childPub)

        var info = Data("GlassVaultAuthHelper-v1|".utf8)
        info.append(parentCDHash)
        info.append(childCDHash)
        var pPIDBE = UInt32(bitPattern: parentPID).bigEndian
        var cPIDBE = UInt32(bitPattern: childPID).bigEndian
        withUnsafeBytes(of: &pPIDBE) { info.append(contentsOf: $0) }
        withUnsafeBytes(of: &cPIDBE) { info.append(contentsOf: $0) }

        let derived = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: info,
            outputByteCount: 64
        )
        var keyMaterial = derived.withUnsafeBytes { Data($0) }
        defer { ahZeroData(&keyMaterial) }
        let p2h = Data(keyMaterial.prefix(32))
        let h2p = Data(keyMaterial.suffix(32))

        if isParent {
            return AuthHelperChannel(fd: fd, sendKey: p2h, recvKey: h2p, sendDir: dirParentToHelper, recvDir: dirHelperToParent)
        } else {
            return AuthHelperChannel(fd: fd, sendKey: h2p, recvKey: p2h, sendDir: dirHelperToParent, recvDir: dirParentToHelper)
        }
    }

    func send<T: Encodable>(_ message: T, timeoutMs: UInt64 = 5_000) throws {
        var plaintext = try JSONEncoder().encode(message)
        defer { ahZeroData(&plaintext) }
        try sendRawPayload(plaintext, timeoutMs: timeoutMs)
    }

    func receive<T: Decodable>(_ type: T.Type, timeoutMs: UInt64? = nil) throws -> T {
        var plaintext = try receiveRawPayload(timeoutMs: timeoutMs)
        defer { ahZeroData(&plaintext) }
        return try JSONDecoder().decode(T.self, from: plaintext)
    }

    func sendRawPayload(_ plaintext: Data, timeoutMs: UInt64 = 5_000) throws {
        guard plaintext.count <= Self.maxFrameBytes else {
            throw AuthHelperChannelError.frameTooLarge
        }
        writeLock.lock()
        defer { writeLock.unlock() }

        let (fd, keyData, seq): (Int32, Data, UInt64) = try stateLock.withLockUnchecked { st in
            guard !st.isClosed, st.fd >= 0 else { throw AuthHelperChannelError.closed }
            st.activeIOCount += 1
            let next = st.sendSeq
            st.sendSeq &+= 1
            return (st.fd, st.sendKeyBytes, next)
        }
        defer { endIO() }
        var keyCopy = keyData
        defer { ahZeroData(&keyCopy) }

        let nonceData = Self.makeNonce(direction: sendDir, sequence: seq)
        let aad = Self.makeAAD(direction: sendDir, sequence: seq)
        let box: ChaChaPoly.SealedBox
        do {
            let symKey = SymmetricKey(data: keyCopy)
            let nonce = try ChaChaPoly.Nonce(data: nonceData)
            box = try ChaChaPoly.seal(plaintext, using: symKey, nonce: nonce, authenticating: aad)
        } catch {
            throw AuthHelperChannelError.cryptoFailed
        }
        let body = box.ciphertext + box.tag
        var frame = Data()
        frame.reserveCapacity(4 + body.count)
        var lenBE = UInt32(body.count).bigEndian
        withUnsafeBytes(of: &lenBE) { frame.append(contentsOf: $0) }
        frame.append(body)

        let dl = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ timeoutMs * 1_000_000
        try Self.writeAll(fd: fd, data: frame, deadlineNs: dl)
    }

    func receiveRawPayload(timeoutMs: UInt64? = nil) throws -> Data {
        readLock.lock()
        defer { readLock.unlock() }

        let (fd, keyData, seq): (Int32, Data, UInt64) = try stateLock.withLockUnchecked { st in
            guard !st.isClosed, st.fd >= 0 else { throw AuthHelperChannelError.closed }
            st.activeIOCount += 1
            let next = st.recvSeq
            st.recvSeq &+= 1
            return (st.fd, st.recvKeyBytes, next)
        }
        defer { endIO() }
        var keyCopy = keyData
        defer { ahZeroData(&keyCopy) }

        let deadlineNs: UInt64? = timeoutMs.map { clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ $0 * 1_000_000 }
        let lenData = try Self.readExact(fd: fd, count: 4, deadlineNs: deadlineNs)
        let cipherLen: UInt32 = lenData.withUnsafeBytes { raw in
            let b0 = UInt32(raw[0])
            let b1 = UInt32(raw[1])
            let b2 = UInt32(raw[2])
            let b3 = UInt32(raw[3])
            return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
        }
        guard cipherLen >= 16, Int(cipherLen) <= Self.maxFrameBytes + 16 else {
            throw AuthHelperChannelError.frameTooLarge
        }
        let combined = try Self.readExact(fd: fd, count: Int(cipherLen), deadlineNs: deadlineNs)
        let ct = combined.prefix(combined.count - 16)
        let tag = combined.suffix(16)

        let nonceData = Self.makeNonce(direction: recvDir, sequence: seq)
        let aad = Self.makeAAD(direction: recvDir, sequence: seq)
        do {
            let symKey = SymmetricKey(data: keyCopy)
            let nonce = try ChaChaPoly.Nonce(data: nonceData)
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
            return try ChaChaPoly.open(box, using: symKey, authenticating: aad)
        } catch {
            throw AuthHelperChannelError.cryptoFailed
        }
    }

    private func endIO() {
        let fdToClose: Int32 = stateLock.withLockUnchecked { st in
            st.activeIOCount -= 1
            if st.isClosed && st.activeIOCount == 0 && st.fd >= 0 {
                let old = st.fd
                st.fd = -1
                return old
            }
            return -1
        }
        if fdToClose >= 0 {
            _ = Darwin.close(fdToClose)
        }
    }

    func close() {
        let (fdToShutdown, fdToClose): (Int32, Int32) = stateLock.withLockUnchecked { st in
            let current = st.fd
            guard !st.isClosed else {
                if st.activeIOCount == 0 && current >= 0 {
                    st.fd = -1
                    return (-1, current)
                }
                return (-1, -1)
            }
            st.isClosed = true
            ahZeroData(&st.sendKeyBytes)
            ahZeroData(&st.recvKeyBytes)
            if st.activeIOCount == 0 && current >= 0 {
                st.fd = -1
                return (current, current)
            }
            return (current, -1)
        }
        if fdToShutdown >= 0 {
            _ = Darwin.shutdown(fdToShutdown, SHUT_RDWR)
        }
        if fdToClose >= 0 {
            _ = Darwin.close(fdToClose)
        }
    }

    private static func makeNonce(direction: UInt8, sequence: UInt64) -> Data {
        var out = Data([direction, 0, 0, 0])
        var be = sequence.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
        return out
    }

    private static func makeAAD(direction: UInt8, sequence: UInt64) -> Data {
        var out = Data([direction])
        var be = sequence.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
        return out
    }

    private static func waitPoll(fd: Int32, events: Int16, deadlineNs: UInt64?) -> Bool {
        while true {
            var pfd = pollfd(fd: fd, events: events, revents: 0)
            var timeoutMs: Int32 = -1
            if let deadlineNs {
                let now = clock_gettime_nsec_np(CLOCK_MONOTONIC)
                if now >= deadlineNs { return false }
                let remMs = (deadlineNs - now) / 1_000_000
                timeoutMs = Int32(min(Int64(Int32.max), max(1, Int64(remMs))))
            }
            let rc = Darwin.poll(&pfd, 1, timeoutMs)
            if rc > 0 { return true }
            if rc == 0 { return false }
            if errno == EINTR { continue }
            return false
        }
    }

    private static func readExact(fd: Int32, count: Int, deadlineNs: UInt64?) throws -> Data {
        var out = Data()
        out.reserveCapacity(count)
        var buf = [UInt8](repeating: 0, count: min(count, 8192))
        while out.count < count {
            if deadlineNs != nil {
                guard waitPoll(fd: fd, events: Int16(POLLIN), deadlineNs: deadlineNs) else {
                    throw AuthHelperChannelError.closed
                }
            }
            let want = min(buf.count, count - out.count)
            let n = Darwin.read(fd, &buf, want)
            if n > 0 {
                out.append(contentsOf: buf[0..<n])
            } else if n == 0 {
                throw AuthHelperChannelError.closed
            } else if errno == EINTR {
                continue
            } else if errno == EAGAIN || errno == EWOULDBLOCK {
                guard waitPoll(fd: fd, events: Int16(POLLIN), deadlineNs: deadlineNs) else {
                    throw AuthHelperChannelError.closed
                }
            } else {
                throw AuthHelperChannelError.ioFailed(errno)
            }
        }
        return out
    }

    private static func writeAll(fd: Int32, data: Data, deadlineNs: UInt64) throws {
        var sent = 0
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            while sent < data.count {
                guard waitPoll(fd: fd, events: Int16(POLLOUT), deadlineNs: deadlineNs) else {
                    throw AuthHelperChannelError.closed
                }
                let n = Darwin.write(fd, base.advanced(by: sent), data.count - sent)
                if n > 0 {
                    sent += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue
                } else {
                    throw AuthHelperChannelError.ioFailed(n < 0 ? errno : EPIPE)
                }
            }
        }
    }
}
