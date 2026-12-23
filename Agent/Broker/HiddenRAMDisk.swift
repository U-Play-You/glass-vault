import CryptoKit
import Darwin
import Foundation
import os

// MARK: - Shared 16 MB Hidden Pure RAM Disk Base (`HiddenRAMDiskManager`, Coexisting With Main Program Lifecycle)

final class HiddenRAMDiskManager: @unchecked Sendable {
    static let shared = HiddenRAMDiskManager()

    /// 32,768 * 512-byte sectors = 16 MiB (`16,777,216` bytes) pure RAM block device (`ram://32768`).
    static let sectorCount: Int = 32_768
    static let volumeSizeBytes: Int64 = 16_777_216
    static let volumeName = "GlassVaultRAM"

    private struct PinState {
        var deviceNode: String? = nil
        var mountedPath: String? = nil
        var mountedStDev: dev_t = 0
        var activePinCount: Int = 0
        var detachWhenUnpinned: Bool = false
        var shuttingDown: Bool = false
    }

    private let customContainerParent: String?
    private let stateLock = OSAllocatedUnfairLock(initialState: PinState())
    private let lifecycleSemaphore = DispatchSemaphore(value: 1)

    init(customContainerParent: String? = nil) {
        self.customContainerParent = customContainerParent
    }

    func containerDirectoryPath() throws -> String {
        let rawBase = customContainerParent ?? NSTemporaryDirectory()
        try FileManager.default.createDirectory(atPath: rawBase, withIntermediateDirectories: true)
        guard let canonPtr = realpath(rawBase, nil) else {
            throw BrokerError.sandboxWorkspaceFailed("realpath failed on RAM disk parent directory")
        }
        defer { free(canonPtr) }
        let canonBase = String(cString: canonPtr)
        return "\(canonBase)/com.uplayyou.glassvault-ram-\(getuid())"
    }

    func mountPointPath() throws -> String {
        "\(try containerDirectoryPath())/mnt"
    }

    private func deviceStateFilePath() throws -> String {
        "\(try containerDirectoryPath())/device.state"
    }

    var isMounted: Bool {
        liveMountedDeviceNode() != nil
    }

    var mountedDeviceNode: String? {
        liveMountedDeviceNode()
    }

    /// Returns the verified `/dev/diskN` backing `mountPointPath()` iff it is a live, separate `0700` `nobrowse,nosuid,nodev` volume owned by `getuid()`.
    func liveMountedDeviceNode() -> String? {
        guard let container = try? containerDirectoryPath() else { return nil }
        let mnt = container + "/mnt"
        return Self.verifyLiveRAMMount(mountPoint: mnt, containerDir: container)?.deviceNode
    }

    /// Called when the main daemon (`CLIVaultServer.start()`) launches:
    /// 1. Sweeps and force-ejects any stale crash-orphan RAM disk from an earlier `SIGKILL` / power-loss session so XNU reclaims old pages.
    /// 2. Mounts a fresh 16 MB `nobrowse,nosuid,nodev` `0700` hidden RAM disk (with Spotlight & FSEvents indexing disabled) to coexist for the main program's lifetime.
    @discardableResult
    func startCoexistingWithDaemon() throws -> String {
        lifecycleSemaphore.wait()
        defer { lifecycleSemaphore.signal() }

        let canReset = stateLock.withLockUnchecked { state -> Bool in
            state.shuttingDown = false
            state.detachWhenUnpinned = false
            return state.activePinCount == 0
        }
        if canReset {
            _ = performDetachUnderLifecycleLock()
        } else if let existing = liveMountedDeviceNode(),
                  let mnt = try? mountPointPath() {
            var mntSt = stat()
            if lstat(mnt, &mntSt) == 0 {
                stateLock.withLockUnchecked { state in
                    state.deviceNode = existing
                    state.mountedPath = mnt
                    state.mountedStDev = mntSt.st_dev
                }
                return mnt
            }
        }
        return try performMountUnderLifecycleLock()
    }

    /// Detaches any orphaned 16 MB GlassVault RAM disk left behind by a prior crash WITHOUT mounting a new volume.
    /// Keeps idle systems at zero persistent mount points.
    @discardableResult
    func cleanupStaleOnStartup() -> Bool {
        lifecycleSemaphore.wait()
        defer { lifecycleSemaphore.signal() }
        return performDetachUnderLifecycleLock()
    }

    /// Pins the live 16 MB hidden RAM disk in `<0.02ms` when warm (or lazily mounts it when `allowAutoMount == true`).
    /// The returned `releasePin` closure MUST be invoked only AFTER all file descriptors opened inside the RAM disk have been closed.
    func acquirePinnedMount(
        allowAutoMount: Bool = true,
        detachOnFinalUnpin: Bool = false
    ) throws -> (mountPath: String, releasePin: @Sendable () -> Void) {
        if detachOnFinalUnpin {
            stateLock.withLockUnchecked { $0.detachWhenUnpinned = true }
        }
        if let fast = tryFastPinExistingMount() {
            return fast
        }
        guard allowAutoMount else {
            throw BrokerError.sandboxWorkspaceFailed("16 MB hidden RAM disk is not mounted")
        }

        lifecycleSemaphore.wait()
        var needsSignal = true
        defer {
            if needsSignal { lifecycleSemaphore.signal() }
        }

        if let rechecked = tryFastPinExistingMount() {
            return rechecked
        }
        let isShuttingDown = stateLock.withLockUnchecked { $0.shuttingDown }
        if isShuttingDown {
            throw BrokerError.sandboxWorkspaceFailed("daemon is shutting down RAM disk")
        }

        let mounted = try performMountUnderLifecycleLock()
        var mntSt = stat()
        guard lstat(mounted, &mntSt) == 0 else {
            throw BrokerError.sandboxWorkspaceFailed("lstat failed on newly mounted RAM disk")
        }
        stateLock.withLockUnchecked { state in
            state.mountedPath = mounted
            state.mountedStDev = mntSt.st_dev
            state.activePinCount += 1
            if detachOnFinalUnpin {
                state.detachWhenUnpinned = true
            }
        }
        needsSignal = false
        lifecycleSemaphore.signal()
        return (mounted, makeOneShotUnpinClosure())
    }

    /// Pins the 16 MB hidden RAM disk ONLY if it is already mounted in kernel VFS (never spawns `diskutil`).
    func tryAcquireExistingMount() -> (mountPath: String, releasePin: @Sendable () -> Void)? {
        tryFastPinExistingMount()
    }

    /// Zero-wipes and removes any idle `s-*` / `u-*` entries on the RAM disk while keeping the 16 MB volume mounted alongside the main program.
    func wipeIdleSessionEntries() {
        guard let mnt = try? mountPointPath(), liveMountedDeviceNode() != nil else { return }
        Self.sweepTransientEntries(inMountPoint: mnt)
    }

    /// Called when the main daemon (`CLIVaultServer.stop()`) exits so the 16 MB hidden RAM disk is cleanly unmounted & ejected with the main program.
    @discardableResult
    func stopWithDaemon(waitIfPinnedMs: Int = 1200) -> Bool {
        stateLock.withLockUnchecked { state in
            state.shuttingDown = true
            state.detachWhenUnpinned = true
        }
        return forceDetachAndReclaim(waitIfPinnedMs: waitIfPinnedMs, keepShuttingDownFlag: true)
    }

    /// Unmounts and ejects the 16 MB RAM disk (`/dev/diskN`) so XNU immediately reclaims all physical RAM pages.
    @discardableResult
    func forceDetachAndReclaim(waitIfPinnedMs: Int = 500, keepShuttingDownFlag: Bool = false) -> Bool {
        stateLock.withLockUnchecked { state in
            state.detachWhenUnpinned = true
            if !keepShuttingDownFlag {
                state.shuttingDown = false
            }
        }

        let stepMs = 10
        var waited = 0
        while waited < waitIfPinnedMs {
            let pins = stateLock.withLockUnchecked { $0.activePinCount }
            if pins == 0 { break }
            usleep(useconds_t(stepMs * 1000))
            waited += stepMs
        }

        lifecycleSemaphore.wait()
        defer { lifecycleSemaphore.signal() }

        let pinsNow = stateLock.withLockUnchecked { $0.activePinCount }
        guard pinsNow == 0 else {
            // Final `releasePin()` will automatically execute `performDetachUnderLifecycleLock()` once the last FD closes
            return false
        }
        return performDetachUnderLifecycleLock()
    }

    // MARK: Internal Fast Pin & Mount/Unmount Mechanics

    private func tryFastPinExistingMount() -> (mountPath: String, releasePin: @Sendable () -> Void)? {
        let fastCached: String? = stateLock.withLockUnchecked { state -> String? in
            guard !state.shuttingDown else { return nil }
            if let cachedPath = state.mountedPath, state.mountedStDev != 0 {
                var st = stat()
                if lstat(cachedPath, &st) == 0,
                   st.st_dev == state.mountedStDev,
                   (st.st_mode & S_IFMT) == S_IFDIR,
                   st.st_uid == getuid(),
                   (st.st_mode & 0o077) == 0 {
                    state.activePinCount += 1
                    return cachedPath
                }
            }
            return nil
        }
        if let fastCached {
            return (fastCached, makeOneShotUnpinClosure())
        }

        // Cross-process VFS discovery (e.g. foreground `gh --version` or `glassvault record` reusing the running daemon's mounted RAM disk)
        guard let container = try? containerDirectoryPath() else { return nil }
        let mnt = container + "/mnt"
        guard let verified = Self.verifyLiveRAMMount(mountPoint: mnt, containerDir: container) else {
            return nil
        }
        let pinned: Bool = stateLock.withLockUnchecked { state in
            guard !state.shuttingDown else { return false }
            state.deviceNode = verified.deviceNode
            state.mountedPath = mnt
            state.mountedStDev = verified.stDev
            state.activePinCount += 1
            return true
        }
        guard pinned else { return nil }
        return (mnt, makeOneShotUnpinClosure())
    }

    private func makeOneShotUnpinClosure() -> (@Sendable () -> Void) {
        let releasedOnce = OSAllocatedUnfairLock(initialState: false)
        return { [weak self] in
            let first = releasedOnce.withLock { done -> Bool in
                if done { return false }
                done = true
                return true
            }
            guard first, let self else { return }
            let shouldDeferredDetach = self.stateLock.withLockUnchecked { state -> Bool in
                if state.activePinCount > 0 {
                    state.activePinCount -= 1
                }
                return state.activePinCount == 0 && (state.detachWhenUnpinned || state.shuttingDown)
            }
            if shouldDeferredDetach {
                DispatchQueue.global(qos: .utility).async { [weak self] in
                    guard let self else { return }
                    self.lifecycleSemaphore.wait()
                    defer { self.lifecycleSemaphore.signal() }
                    let ready = self.stateLock.withLockUnchecked {
                        $0.activePinCount == 0 && ($0.detachWhenUnpinned || $0.shuttingDown)
                    }
                    if ready {
                        _ = self.performDetachUnderLifecycleLock()
                    }
                }
            }
        }
    }

    private func performMountUnderLifecycleLock() throws -> String {
        let containerDir = try containerDirectoryPath()
        let containerFD = try FileSecurity.openVerifiedPrivateDirectory(containerDir, mode: 0o700)
        close(containerFD)

        let mountPoint = containerDir + "/mnt"
        if let verified = Self.verifyLiveRAMMount(mountPoint: mountPoint, containerDir: containerDir) {
            Self.installVolumeSentinels(mountPoint: mountPoint)
            stateLock.withLockUnchecked { state in
                state.deviceNode = verified.deviceNode
                state.mountedPath = mountPoint
                state.mountedStDev = verified.stDev
                state.detachWhenUnpinned = false
            }
            return mountPoint
        }

        let mntPrepFD = try FileSecurity.openVerifiedPrivateDirectory(mountPoint, mode: 0o700)
        close(mntPrepFD)

        // 1. Attach 16 MiB pure RAM block device (`32768 * 512B`) via macOS 26 native `diskutil image attach --noMount`
        var attachRes = Self.runSystemUtility(
            executable: "/usr/sbin/diskutil",
            args: ["image", "attach", "--noMount", "ram://\(Self.sectorCount)"]
        )
        if attachRes.exitCode != 0 {
            attachRes = Self.runSystemUtility(
                executable: "/usr/bin/hdiutil",
                args: ["attach", "-nomount", "ram://\(Self.sectorCount)"]
            )
        }
        guard attachRes.exitCode == 0,
              let devNode = Self.parseAttachedWholeDiskDevice(attachRes.stdout) else {
            throw BrokerError.sandboxWorkspaceFailed("无法创建 16 MB 内存块设备: \(attachRes.stderr)")
        }

        let stateFile = try deviceStateFilePath()
        _ = try? FileSecurity.atomicWritePrivateFile(Data((devNode + "\n").utf8), to: stateFile, mode: 0o600, dirMode: 0o700)

        let rawDevNode = devNode.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk")
        var mountedOK = false
        defer {
            if !mountedOK {
                _ = Darwin.unmount(mountPoint, 0)
                _ = Self.ejectRAMDiskDevice(devNode)
                _ = Darwin.unlink(stateFile)
            }
        }

        // 2. Format as owner-private `0700` HFS+ volume (`~14ms`)
        let fmtRes = Self.runSystemUtility(
            executable: "/sbin/newfs_hfs",
            args: [
                "-v", Self.volumeName,
                "-U", String(getuid()),
                "-G", String(getgid()),
                "-M", "0700",
                rawDevNode,
            ]
        )
        guard fmtRes.exitCode == 0 else {
            throw BrokerError.sandboxWorkspaceFailed("格式化 16 MB 内存盘失败: \(fmtRes.stderr)")
        }

        // 3. Invisible mount (`nobrowse,nosuid,nodev` — completely hidden from Desktop, Finder, Sidebar & Open Panels; `~5ms`)
        let mntRes = Self.runSystemUtility(
            executable: "/sbin/mount_hfs",
            args: ["-o", "nobrowse,nosuid,nodev", devNode, mountPoint]
        )
        guard mntRes.exitCode == 0 else {
            throw BrokerError.sandboxWorkspaceFailed("挂载 16 MB 隐藏内存盘失败: \(mntRes.stderr)")
        }

        // 4. Immediately lock volume root `0700` and drop `.metadata_never_index` + `.fseventsd/no_log` to block Spotlight & FSEvents
        Self.installVolumeSentinels(mountPoint: mountPoint)

        guard let verified = Self.verifyLiveRAMMount(mountPoint: mountPoint, containerDir: containerDir),
              verified.deviceNode == devNode else {
            throw BrokerError.sandboxWorkspaceFailed("16 MB 隐藏内存盘挂载安全校验失败")
        }

        mountedOK = true
        stateLock.withLockUnchecked { state in
            state.deviceNode = devNode
            state.mountedPath = mountPoint
            state.mountedStDev = verified.stDev
            state.detachWhenUnpinned = false
        }
        return mountPoint
    }

    @discardableResult
    private func performDetachUnderLifecycleLock() -> Bool {
        let recordedInMemory = stateLock.withLockUnchecked { $0.deviceNode }
        let containerDir = try? containerDirectoryPath()
        let mountPoint = containerDir.map { $0 + "/mnt" }
        let stateFile = containerDir.map { $0 + "/device.state" }

        var targetDevNode: String? = nil
        if let containerDir, let mountPoint,
           let verified = Self.verifyLiveRAMMount(mountPoint: mountPoint, containerDir: containerDir) {
            targetDevNode = verified.deviceNode
            Self.sweepTransientEntries(inMountPoint: mountPoint)

            var unmounted = false
            for attempt in 0..<6 {
                if Darwin.unmount(mountPoint, 0) == 0 {
                    unmounted = true
                    break
                }
                if errno != EBUSY {
                    break
                }
                usleep(useconds_t((attempt + 1) * 20_000))
            }
            if !unmounted {
                _ = Self.runSystemUtility(executable: "/sbin/umount", args: [mountPoint])
            }
        }

        if targetDevNode == nil {
            if let memDev = recordedInMemory, Self.isSafe16MBVirtualRAMDevice(memDev) {
                targetDevNode = memDev
            } else if let stateFile,
                      let rawData = try? Data(contentsOf: URL(fileURLWithPath: stateFile)),
                      let saved = String(data: rawData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      Self.isSafe16MBVirtualRAMDevice(saved) {
                targetDevNode = saved
            }
        }

        var ejectedOK = true
        if let dev = targetDevNode {
            ejectedOK = Self.ejectRAMDiskDevice(dev)
        }

        let stillMounted: Bool = {
            guard let containerDir, let mountPoint else { return false }
            return Self.verifyLiveRAMMount(mountPoint: mountPoint, containerDir: containerDir) != nil
        }()

        if !stillMounted {
            if let stateFile { _ = Darwin.unlink(stateFile) }
            if let mountPoint { _ = Darwin.rmdir(mountPoint) }
            stateLock.withLockUnchecked { state in
                state.deviceNode = nil
                state.mountedPath = nil
                state.mountedStDev = 0
                state.detachWhenUnpinned = false
            }
        }
        return !stillMounted && ejectedOK
    }

    // MARK: Static Verification, Sentinel & Subprocess Helpers

    private static func decodeStatfsPath<T>(_ tuple: T) -> String {
        withUnsafeBytes(of: tuple) { raw in
            let prefix = raw.prefix { $0 != 0 }
            return String(decoding: prefix, as: UTF8.self)
        }
    }

    private static func isValidWholeDiskDeviceNode(_ raw: String) -> Bool {
        guard raw.hasPrefix("/dev/disk") else { return false }
        let digits = raw.dropFirst("/dev/disk".count)
        guard !digits.isEmpty, digits.count <= 4, digits.allSatisfy({ $0.isASCII && $0.isNumber }),
              let num = Int(digits), num >= 2 else {
            return false
        }
        return true
    }

    private static func parseAttachedWholeDiskDevice(_ output: String) -> String? {
        for token in output.split(whereSeparator: { $0.isWhitespace }) {
            let s = String(token)
            if isValidWholeDiskDeviceNode(s) {
                return s
            }
        }
        return nil
    }

    private static func verifyLiveRAMMount(
        mountPoint: String,
        containerDir: String
    ) -> (deviceNode: String, stDev: dev_t)? {
        var parSt = stat()
        var mntSt = stat()
        guard lstat(containerDir, &parSt) == 0,
              (parSt.st_mode & S_IFMT) == S_IFDIR,
              parSt.st_uid == getuid(),
              (parSt.st_mode & 0o077) == 0,
              lstat(mountPoint, &mntSt) == 0,
              (mntSt.st_mode & S_IFMT) == S_IFDIR,
              mntSt.st_uid == getuid(),
              (mntSt.st_mode & 0o077) == 0,
              mntSt.st_dev != parSt.st_dev else {
            return nil
        }

        var sfs = statfs()
        guard statfs(mountPoint, &sfs) == 0,
              sfs.f_owner == getuid() else {
            return nil
        }
        let flags = Int32(bitPattern: sfs.f_flags)
        let requiredFlags = MNT_LOCAL | MNT_DONTBROWSE | MNT_NOSUID | MNT_NODEV
        guard (flags & requiredFlags) == requiredFlags else {
            return nil
        }
        let mntOn = decodeStatfsPath(sfs.f_mntonname)
        let mntFrom = decodeStatfsPath(sfs.f_mntfromname)
        guard mntOn == mountPoint, isValidWholeDiskDeviceNode(mntFrom) else {
            return nil
        }
        return (mntFrom, mntSt.st_dev)
    }

    /// Confirms via `diskutil info -plist` that an unmounted recovery device node from `device.state`
    /// is genuinely a 16 MiB removable virtual disk image (never a physical drive).
    private static func isSafe16MBVirtualRAMDevice(_ devNode: String) -> Bool {
        guard isValidWholeDiskDeviceNode(devNode) else { return false }
        var st = stat()
        guard lstat(devNode, &st) == 0, (st.st_mode & S_IFMT) == S_IFBLK else { return false }
        let info = runSystemUtility(executable: "/usr/sbin/diskutil", args: ["info", "-plist", devNode])
        guard info.exitCode == 0,
              let plistData = info.stdout.data(using: .utf8),
              let dict = (try? PropertyListSerialization.propertyList(from: plistData, format: nil)) as? [String: Any] else {
            return false
        }
        let totalSize = (dict["TotalSize"] as? NSNumber)?.int64Value ?? -1
        let removable = (dict["RemovableMedia"] as? Bool) ?? false
        let virtualStr = (dict["VirtualOrPhysical"] as? String) ?? ""
        let busProto = (dict["BusProtocol"] as? String) ?? ""
        return totalSize == volumeSizeBytes
            && removable
            && (virtualStr == "Virtual" || busProto == "Disk Image")
    }

    private static func ejectRAMDiskDevice(_ devNode: String) -> Bool {
        guard isValidWholeDiskDeviceNode(devNode) else { return false }
        var st = stat()
        if lstat(devNode, &st) != 0 { return true }
        let ej = runSystemUtility(executable: "/usr/sbin/diskutil", args: ["eject", devNode])
        if ej.exitCode == 0 { return true }
        let hd = runSystemUtility(executable: "/usr/bin/hdiutil", args: ["detach", "-force", devNode])
        if hd.exitCode == 0 { return true }
        return lstat(devNode, &st) != 0
    }

    private static func installVolumeSentinels(mountPoint: String) {
        let mntFD = Darwin.open(mountPoint, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard mntFD >= 0 else { return }
        defer { close(mntFD) }
        _ = fchmod(mntFD, 0o700)

        let neverIdxFD = openat(mntFD, ".metadata_never_index", O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if neverIdxFD >= 0 { close(neverIdxFD) }

        if mkdirat(mntFD, ".fseventsd", 0o700) == 0 || errno == EEXIST {
            let fsevFD = openat(mntFD, ".fseventsd", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if fsevFD >= 0 {
                let noLogFD = openat(fsevFD, "no_log", O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
                if noLogFD >= 0 { close(noLogFD) }
                close(fsevFD)
            }
        }
    }

    private static func sweepTransientEntries(inMountPoint mountPoint: String) {
        let mntFD = Darwin.open(mountPoint, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard mntFD >= 0 else { return }
        defer { close(mntFD) }
        var st = stat()
        guard fstat(mntFD, &st) == 0, st.st_uid == getuid() else { return }
        _ = EphemeralSandboxWorkspace.sweepTransientEntries(inDirectoryFD: mntFD)
    }

    /// Spawns a local system disk utility with `POSIX_SPAWN_CLOEXEC_DEFAULT` and sanitized `LC_ALL=C` environment
    /// so zero daemon sockets, locks, or vault file descriptors can ever leak across subprocess boundaries.
    private static func runSystemUtility(
        executable: String,
        args: [String],
        timeoutSeconds: Int = 15
    ) -> (exitCode: Int32, stdout: String, stderr: String) {
        var outPipe: [Int32] = [-1, -1]
        var errPipe: [Int32] = [-1, -1]
        guard Darwin.pipe(&outPipe) == 0 else { return (-1, "", "pipe failed") }
        guard Darwin.pipe(&errPipe) == 0 else {
            close(outPipe[0]); close(outPipe[1])
            return (-1, "", "pipe failed")
        }
        for fd in [outPipe[0], outPipe[1], errPipe[0], errPipe[1]] {
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        }

        var actions: posix_spawn_file_actions_t? = nil
        var attr: posix_spawnattr_t? = nil
        guard posix_spawn_file_actions_init(&actions) == 0 else {
            for fd in outPipe + errPipe { close(fd) }
            return (-1, "", "file_actions_init failed")
        }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attr) == 0 else {
            for fd in outPipe + errPipe { close(fd) }
            return (-1, "", "spawnattr_init failed")
        }
        defer { posix_spawnattr_destroy(&attr) }

        guard posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO) == 0,
              posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO) == 0,
              posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0 else {
            for fd in outPipe + errPipe { close(fd) }
            return (-1, "", "spawn setup failed")
        }

        let argvStrings = [executable] + args
        var cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) } + [nil]
        var cEnv: [UnsafeMutablePointer<CChar>?] = [
            strdup("PATH=/usr/sbin:/sbin:/usr/bin:/bin"),
            strdup("LC_ALL=C"),
            nil,
        ]
        defer {
            for p in cArgv { if let p { free(p) } }
            for p in cEnv { if let p { free(p) } }
        }

        var pid: pid_t = 0
        let rc = Darwin.posix_spawn(&pid, executable, &actions, &attr, &cArgv, &cEnv)
        close(outPipe[1])
        close(errPipe[1])
        guard rc == 0, pid > 0 else {
            close(outPipe[0])
            close(errPipe[0])
            return (-1, "", String(cString: strerror(rc)))
        }

        let outLock = OSAllocatedUnfairLock(initialState: Data())
        let errLock = OSAllocatedUnfairLock(initialState: Data())
        let grp = DispatchGroup()
        for (rfd, targetLock) in [(outPipe[0], outLock), (errPipe[0], errLock)] {
            grp.enter()
            DispatchQueue.global(qos: .utility).async {
                defer {
                    close(rfd)
                    grp.leave()
                }
                var buf = [UInt8](repeating: 0, count: 4096)
                while true {
                    let n = Darwin.read(rfd, &buf, buf.count)
                    if n > 0 {
                        let slice = Data(buf[0..<n])
                        targetLock.withLockUnchecked { data in
                            if data.count < 65_536 { data.append(slice) }
                        }
                    } else if n == 0 || (errno != EINTR && errno != EAGAIN) {
                        break
                    }
                }
            }
        }

        let deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ (UInt64(max(1, timeoutSeconds)) * 1_000_000_000)
        var status: Int32 = 0
        var exited = false
        while clock_gettime_nsec_np(CLOCK_MONOTONIC) < deadline {
            let w = waitpid(pid, &status, WNOHANG)
            if w == pid {
                exited = true
                break
            }
            if w < 0 && errno != EINTR { break }
            usleep(5_000)
        }
        if !exited {
            _ = kill(pid, SIGKILL)
            _ = waitpid(pid, &status, 0)
        }
        _ = grp.wait(timeout: .now() + .seconds(2))

        let outStr = String(data: outLock.withLockUnchecked { $0 }, encoding: .utf8) ?? ""
        let errStr = String(data: errLock.withLockUnchecked { $0 }, encoding: .utf8) ?? ""
        let code: Int32
        if !exited {
            code = -1
        } else if (status & 0x7F) == 0 {
            code = (status >> 8) & 0xFF
        } else {
            code = 128 + (status & 0x7F)
        }
        return (code, outStr, errStr)
    }
}

// MARK: - Layer 1 & 4: `0700` Hidden RAM-Disk Snapshot Materialization, OAuth Refresh Diff & Zero-Fill Wipe

final class EphemeralSandboxWorkspace: @unchecked Sendable {
    let rootDir: String
    let homeDir: String
    let tmpDir: String
    let isBackedByRAMDisk: Bool

    private var parentFD: Int32
    private var sessionFD: Int32
    private var homeFD: Int32
    private let sessionName: String
    private let originalDigests: [String: SHA256.Digest]
    private let unpinRAMDisk: (@Sendable () -> Void)?
    private let lock = OSAllocatedUnfairLock()
    private var wiped = false

    private static let ignoredPathPrefixes: [String] = [
        "Library/Caches/", "Library/Logs/", "Library/Saved Application State/",
        ".cache/", ".npm/_logs/", ".npm/", ".local/state/",
    ]

    private static let ignoredExactNames: Set<String> = [
        ".DS_Store", ".CFUserTextEncoding", ".zsh_history", ".bash_history", ".lesshst", ".viminfo",
    ]

    static func userSandboxBaseDir(customTempParent: String? = nil) throws -> String {
        let rawTempBase = customTempParent ?? NSTemporaryDirectory()
        try FileManager.default.createDirectory(atPath: rawTempBase, withIntermediateDirectories: true)
        guard let canonTempPtr = realpath(rawTempBase, nil) else {
            throw BrokerError.sandboxWorkspaceFailed("realpath failed on temporary directory")
        }
        let canonTemp = String(cString: canonTempPtr)
        free(canonTempPtr)
        return "\(canonTemp)/com.uplayyou.glassvault-sbx-\(getuid())"
    }

    @discardableResult
    fileprivate static func sweepTransientEntries(inDirectoryFD parent: Int32) -> Int {
        var sweptCount = 0
        try? forEachEntry(in: parent) { name in
            guard name.hasPrefix("s-"), UUID(uuidString: String(name.dropFirst(2))) != nil else { return }
            wipeEntry(in: parent, name: name)
            sweptCount += 1
        }
        return sweptCount
    }

    /// Sweeps and zero-wipes any orphan `s-*` sandbox directories left behind if the daemon suffered
    /// an unexpected power loss or `SIGKILL` mid-command. Safe to run at daemon startup after acquiring `SingleInstanceLock`.
    @discardableResult
    static func sweepOrphanWorkspaces(customTempParent: String? = nil) -> Int {
        guard let userRoot = try? userSandboxBaseDir(customTempParent: customTempParent) else {
            return 0
        }
        let parent = open(userRoot, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { return 0 }
        defer { close(parent) }
        var st = stat()
        guard fstat(parent, &st) == 0, st.st_uid == getuid(), st.st_mode & 0o077 == 0 else { return 0 }
        return sweepTransientEntries(inDirectoryFD: parent)
    }

    init(
        snapshot: VLTSnapshotPayload? = nil,
        customTempParent: String? = nil,
        ramDiskManager: HiddenRAMDiskManager = .shared,
        allowAutoMountRAMDisk: Bool = true,
        preferRAMDisk: Bool = true,
        detachRAMDiskOnRelease: Bool = false
    ) throws {
        try snapshot?.validate()
        let userRoot: String
        let unpin: (@Sendable () -> Void)?
        if let customTempParent {
            userRoot = try Self.userSandboxBaseDir(customTempParent: customTempParent)
            unpin = nil
            isBackedByRAMDisk = false
        } else if !preferRAMDisk {
            // Protocol-matched Tier 1 sessions hold ONLY worthless random placeholders — use a fast plain 0700 temp dir!
            userRoot = try Self.userSandboxBaseDir(customTempParent: nil)
            unpin = nil
            isBackedByRAMDisk = false
        } else if allowAutoMountRAMDisk {
            let pinned = try ramDiskManager.acquirePinnedMount(
                allowAutoMount: true,
                detachOnFinalUnpin: detachRAMDiskOnRelease
            )
            userRoot = pinned.mountPath
            unpin = pinned.releasePin
            isBackedByRAMDisk = true
        } else if let pinned = ramDiskManager.tryAcquireExistingMount() {
            userRoot = pinned.mountPath
            unpin = pinned.releasePin
            isBackedByRAMDisk = true
        } else {
            userRoot = try Self.userSandboxBaseDir(customTempParent: nil)
            unpin = nil
            isBackedByRAMDisk = false
        }

        var releaseOnError = true
        defer {
            if releaseOnError { unpin?() }
        }

        let parent = try FileSecurity.openVerifiedPrivateDirectory(userRoot)
        let name = "s-" + UUID().uuidString.lowercased()
        var session: Int32 = -1
        var home: Int32 = -1
        var created = false
        do {
            guard mkdirat(parent, name, 0o700) == 0 else { throw Self.unsafeEntry }
            created = true
            session = try Self.openDirectory(in: parent, name: name)
            guard mkdirat(session, "home", 0o700) == 0, mkdirat(session, "tmp", 0o700) == 0 else {
                throw Self.unsafeEntry
            }
            home = try Self.openDirectory(in: session, name: "home")
            for file in snapshot?.files ?? [] {
                try Self.mount(file, in: home)
            }
        } catch {
            if home >= 0 { close(home) }
            if session >= 0 { close(session) }
            if created { Self.wipeEntry(in: parent, name: name) }
            close(parent)
            throw error
        }
        parentFD = parent
        sessionFD = session
        homeFD = home
        sessionName = name
        unpinRAMDisk = unpin
        originalDigests = Dictionary(uniqueKeysWithValues: (snapshot?.files ?? []).map {
            ($0.relativePath, SHA256.hash(data: $0.data))
        })
        rootDir = userRoot + "/" + name
        homeDir = rootDir + "/home"
        tmpDir = rootDir + "/tmp"
        releaseOnError = false
    }

    deinit {
        secureWipeAndRemove()
    }

    /// Captures legitimate OAuth token refresh mutations inside tracked configuration paths (`!original.files.isEmpty`).
    func captureRefreshedSnapshotIfChanged(
        envVars: [VLTSnapshotEnvVar],
        preservingProxyPolicy: VLTAuthoritativeProxyPolicy? = nil,
        preservingProxyRecipe: ProxyProtocolRecipe? = nil
    ) -> VLTSnapshotPayload? {
        guard !originalDigests.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        let paths = Set(originalDigests.keys)
        guard !wiped, let scanned = try? scanRegularFiles(allowedPaths: paths),
              Set(scanned.map(\.relativePath)) == paths,
              scanned.contains(where: { originalDigests[$0.relativePath] != SHA256.hash(data: $0.data) }) else {
            return nil
        }
        let candidate = VLTSnapshotPayload(
            envVars: envVars,
            files: scanned,
            proxyRecipe: preservingProxyRecipe,
            proxyPolicy: preservingProxyPolicy
        )
        guard (try? candidate.validate()) != nil else { return nil }
        return candidate
    }

    /// Captures `S1 - S0` newly created configuration files after an interactive sandbox login recording session.
    func captureRecordedLoginFiles() throws -> [VLTSnapshotFile] {
        lock.lock()
        defer { lock.unlock() }
        guard !wiped else { throw Self.unsafeEntry }
        return try scanRegularFiles(allowedPaths: nil)
    }

    func secureWipeAndRemove() {
        var shouldUnpin = false
        lock.lock()
        if !wiped {
            wiped = true
            Self.wipeContents(of: homeFD, depth: 0)
            Self.wipeContents(of: sessionFD, depth: 0)
            if Self.matchesEntry(sessionFD, in: parentFD, name: sessionName) {
                _ = unlinkat(parentFD, sessionName, AT_REMOVEDIR)
            }
            // Close all directory FDs BEFORE releasing the RAM-disk pin so VFS vnode refcount hits 0 immediately
            if homeFD >= 0 { close(homeFD); homeFD = -1 }
            if sessionFD >= 0 { close(sessionFD); sessionFD = -1 }
            if parentFD >= 0 { close(parentFD); parentFD = -1 }
            shouldUnpin = true
        }
        lock.unlock()
        if shouldUnpin {
            unpinRAMDisk?()
        }
    }

    private static var unsafeEntry: BrokerError {
        .sandboxWorkspaceFailed("沙盒文件不安全或已变更")
    }

    private static func matchesEntry(_ fd: Int32, in parent: Int32, name: String) -> Bool {
        var opened = stat(), current = stat()
        return fstat(fd, &opened) == 0 && opened.st_uid == getuid()
            && fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) == 0
            && opened.st_dev == current.st_dev && opened.st_ino == current.st_ino
    }

    private static func openDirectory(in parent: Int32, name: String) throws -> Int32 {
        let fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw unsafeEntry }
        guard matchesEntry(fd, in: parent, name: name) else {
            close(fd)
            throw unsafeEntry
        }
        return fd
    }

    private static func mount(_ file: VLTSnapshotFile, in home: Int32) throws {
        let parts = file.relativePath.utf8.split(separator: 47).map { String(decoding: $0, as: UTF8.self) }
        guard let leaf = parts.last else { throw unsafeEntry }
        var parent = home
        defer { if parent != home { close(parent) } }
        for part in parts.dropLast() {
            guard mkdirat(parent, part, 0o700) == 0 || errno == EEXIST else { throw unsafeEntry }
            let next = try openDirectory(in: parent, name: part)
            if parent != home { close(parent) }
            parent = next
        }
        let fd = openat(parent, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw unsafeEntry }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_nlink == 1, st.st_uid == getuid(),
              SocketIO.writeAll(fd: fd, data: file.data),
              matchesEntry(fd, in: parent, name: leaf) else { throw unsafeEntry }
    }

    private static func forEachEntry(in parent: Int32, visit: (String) throws -> Void) throws {
        let fd = try openDirectory(in: parent, name: ".")
        guard let dir = fdopendir(fd) else {
            close(fd)
            throw unsafeEntry
        }
        defer { closedir(dir) }
        while true {
            errno = 0
            guard let entry = readdir(dir) else {
                if errno != 0 { throw unsafeEntry }
                return
            }
            let name = withUnsafeBytes(of: entry.pointee.d_name) { bytes in
                String(bytes: bytes.prefix { $0 != 0 }, encoding: .utf8)
            }
            guard let name else { throw unsafeEntry }
            if name != "." && name != ".." { try visit(name) }
        }
    }

    private static func shouldIgnoreRelativePath(_ rel: String) -> Bool {
        for pref in ignoredPathPrefixes where rel.hasPrefix(pref) {
            return true
        }
        let base = (rel as NSString).lastPathComponent
        if ignoredExactNames.contains(base) || base.hasSuffix(".log") || base.hasSuffix(".tmp") || base.hasSuffix(".lock") {
            return true
        }
        return false
    }

    private func scanRegularFiles(allowedPaths: Set<String>?) throws -> [VLTSnapshotFile] {
        guard Self.matchesEntry(homeFD, in: sessionFD, name: "home") else { throw Self.unsafeEntry }
        var collected: [VLTSnapshotFile] = []
        var remaining = VLTSnapshotPayload.maxUncompressedBytes
        var entries = 0
        func walk(_ parent: Int32, prefix: String) throws {
            try Self.forEachEntry(in: parent) { name in
                entries += 1
                guard entries <= 4096 else { throw Self.unsafeEntry }
                let path = prefix + name
                if let allowedPaths {
                    guard allowedPaths.contains(path) || allowedPaths.contains(where: { $0.hasPrefix(path + "/") }) else { return }
                } else if Self.shouldIgnoreRelativePath(path) { return }
                guard VLTSnapshotPayload.normalizeAndValidateRelativePath(path) == path else { throw Self.unsafeEntry }
                var st = stat()
                guard fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) == 0, st.st_uid == getuid() else {
                    throw Self.unsafeEntry
                }
                if st.st_mode & S_IFMT == S_IFDIR {
                    let child = try Self.openDirectory(in: parent, name: name)
                    defer { close(child) }
                    try walk(child, prefix: path + "/")
                    guard Self.matchesEntry(child, in: parent, name: name) else { throw Self.unsafeEntry }
                    return
                }
                guard st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1 else { return }
                remaining -= path.utf8.count
                guard collected.count < VLTSnapshotPayload.maxFileCount, st.st_size >= 0, st.st_size <= remaining else {
                    throw BrokerError.malformedCredential("沙盒快照超过 60 KiB 或文件数量上限")
                }
                let fd = openat(parent, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
                guard fd >= 0 else { throw Self.unsafeEntry }
                defer { close(fd) }
                let identity = FileIdentity.fromStat(st)
                func stable() -> Bool {
                    var current = stat()
                    return fstat(fd, &current) == 0 && current.st_nlink == 1 && current.st_uid == getuid()
                        && current.st_mode & S_IFMT == S_IFREG && FileIdentity.fromStat(current) == identity
                        && Self.matchesEntry(fd, in: parent, name: name)
                }
                guard stable() else { throw Self.unsafeEntry }
                let data = try FileSecurity.readAllFD(fd, maxBytes: Int(st.st_size))
                guard stable(), data.count == st.st_size else { throw Self.unsafeEntry }
                remaining -= data.count
                collected.append(VLTSnapshotFile(relativePath: path, data: data))
            }
        }
        try walk(homeFD, prefix: "")
        return collected.sorted { $0.relativePath < $1.relativePath }
    }

    private static func wipeContents(of parent: Int32, depth: Int) {
        guard depth < 64 else { return }
        try? forEachEntry(in: parent) { name in
            wipeEntry(in: parent, name: name, depth: depth)
        }
    }

    private static func wipeEntry(in parent: Int32, name: String, depth: Int = 0) {
        var st = stat()
        guard fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) == 0, st.st_uid == getuid() else { return }
        if st.st_mode & S_IFMT == S_IFDIR {
            guard let child = try? openDirectory(in: parent, name: name) else { return }
            defer { close(child) }
            wipeContents(of: child, depth: depth + 1)
            if matchesEntry(child, in: parent, name: name) { _ = unlinkat(parent, name, AT_REMOVEDIR) }
            return
        }
        if st.st_mode & S_IFMT == S_IFREG && st.st_nlink == 1 {
            let fd = openat(parent, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            if fd >= 0 {
                defer { close(fd) }
                var current = stat()
                guard fstat(fd, &current) == 0, current.st_nlink == 1, current.st_mode & S_IFMT == S_IFREG,
                      FileIdentity.fromStat(current) == .fromStat(st),
                      matchesEntry(fd, in: parent, name: name) else { return }
                let zeros = Data(count: min(Int(current.st_size), 256 * 1024))
                _ = SocketIO.writeAll(fd: fd, data: zeros)
                _ = ftruncate(fd, 0)
                _ = fsync(fd)
            }
        }
        _ = unlinkat(parent, name, 0)
    }
}

