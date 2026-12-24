import Darwin
import Foundation
import os

// MARK: - Managed Isolated Homebrew Store (`/opt/vbrew`, owned by dedicated non-admin user)

enum ManagedBrewStore {
    static let defaultPrefix = "/opt/vbrew"
    static let defaultOwnerUser = "brewvault"
    static let defaultOwnerHome = "/Users/brewvault"
    static let defaultOwnerGroup = "staff"

    static func brewBinaryPath(prefix: String = defaultPrefix) -> String {
        "\(prefix)/bin/brew"
    }

    static func binDir(prefix: String = defaultPrefix) -> String {
        "\(prefix)/bin"
    }

    struct VerifiedIsolatedPrefix: Equatable, Sendable {
        let prefix: String
        let ownerUID: uid_t
        let ownerName: String
    }

    struct ManagedCLIEntry: Identifiable, Equatable, Sendable {
        var id: String { executablePath }
        let cliName: String
        let executablePath: String
        let resolvedPath: String
        let packageName: String?
        let packageVersion: String?
        let isCask: Bool
        let identitySummary: String?
    }

    struct ManagedBrewPackage: Identifiable, Equatable, Sendable {
        var id: String { "\(isCask ? "cask" : "formula"):\(name)" }
        let name: String
        let version: String
        let isCask: Bool
        let installedOnRequest: Bool
        let binaries: [String]
    }

    struct ManagedBrewStoreInfo: Equatable, Sendable {
        let prefix: String
        let ownerUID: uid_t
        let ownerName: String
        let brewBinaryPath: String
        let installedBinaries: [ManagedCLIEntry]
        let installedPackages: [ManagedBrewPackage]

        var topLevelPackages: [ManagedBrewPackage] {
            installedPackages.filter(\.installedOnRequest)
        }

        var dependencyPackages: [ManagedBrewPackage] {
            installedPackages.filter { !$0.installedOnRequest }
        }
    }

    enum ManagedBrewStoreStatus: Equatable, Sendable {
        case notInstalled(prefix: String)
        case insecureConfiguration(prefix: String, reason: String)
        case ready(ManagedBrewStoreInfo)

        var prefix: String {
            switch self {
            case .notInstalled(let p), .insecureConfiguration(let p, _):
                return p
            case .ready(let info):
                return info.prefix
            }
        }
    }

    struct ManagedBrewCatalogItem: Identifiable, Equatable, Sendable {
        var id: String { "\(isCask ? "cask" : "formula"):\(packageName)" }
        let packageName: String
        let cliName: String
        let displayName: String
        let summary: String
        let isCask: Bool
    }

    static let curatedCatalog: [ManagedBrewCatalogItem] = [
        ManagedBrewCatalogItem(
            packageName: "gh",
            cliName: "gh",
            displayName: "GitHub CLI",
            summary: "GitHub 官方命令行工具（Formula）",
            isCask: false
        ),
        ManagedBrewCatalogItem(
            packageName: "aliyun-cli",
            cliName: "aliyun",
            displayName: "Alibaba Cloud CLI",
            summary: "阿里云官方命令行工具（Formula）",
            isCask: false
        ),
        ManagedBrewCatalogItem(
            packageName: "azure-cli",
            cliName: "az",
            displayName: "Azure CLI",
            summary: "Microsoft Azure 命令行工具（Cask）",
            isCask: true
        ),
        ManagedBrewCatalogItem(
            packageName: "cloudflare-cli4",
            cliName: "cli4",
            displayName: "Cloudflare CLI",
            summary: "Cloudflare API v4 命令行工具（Formula）",
            isCask: false
        ),
        ManagedBrewCatalogItem(
            packageName: "awscli",
            cliName: "aws",
            displayName: "AWS CLI",
            summary: "Amazon Web Services 命令行工具（Formula）",
            isCask: false
        ),
        ManagedBrewCatalogItem(
            packageName: "vercel-cli",
            cliName: "vercel",
            displayName: "Vercel CLI",
            summary: "Vercel 部署与管理命令行工具（Formula）",
            isCask: false
        ),
        ManagedBrewCatalogItem(
            packageName: "flyctl",
            cliName: "flyctl",
            displayName: "Fly.io CLI",
            summary: "Fly.io 应用与机器管理工具（Formula）",
            isCask: false
        ),
        ManagedBrewCatalogItem(
            packageName: "doctl",
            cliName: "doctl",
            displayName: "DigitalOcean CLI",
            summary: "DigitalOcean 官方命令行工具（Formula）",
            isCask: false
        ),
    ]

    // MARK: - Validation

    static func isValidPackageToken(_ raw: String) -> Bool {
        guard !raw.isEmpty, raw.count <= 96 else { return false }
        guard !raw.hasPrefix("-"), !raw.hasPrefix("/"), !raw.hasSuffix("/") else { return false }
        guard !raw.contains(".."), !raw.contains("//") else { return false }
        let slashCount = raw.filter { $0 == "/" }.count
        guard slashCount <= 2 else { return false }
        return raw.utf8.allSatisfy { b in
            (b >= 0x41 && b <= 0x5A) // A-Z
                || (b >= 0x61 && b <= 0x7A) // a-z
                || (b >= 0x30 && b <= 0x39) // 0-9
                || b == 0x40 // @
                || b == 0x2E // .
                || b == 0x5F // _
                || b == 0x2B // +
                || b == 0x2F // /
                || b == 0x2D // -
        }
    }

    static func isHelperRuntimeShimName(_ rawName: String) -> Bool {
        let lower = rawName.lowercased()
        if lower == "brew" || lower == "pip" || lower == "pip3" || lower == "wheel" || lower == "wheel3" {
            return true
        }
        if lower.hasPrefix("python2.") || lower.hasPrefix("python3.") || lower == "python3-config" {
            return true
        }
        if lower.hasPrefix("pip3.") || lower.hasPrefix("idle") || lower.hasPrefix("pydoc") || lower.hasPrefix("2to3") || lower.hasPrefix("wheel") {
            return true
        }
        if lower.hasPrefix("python3") && lower.hasSuffix("-config") {
            return true
        }
        if lower.hasSuffix("_completer") || lower.hasSuffix("-completer") {
            return true
        }
        return false
    }

    private static func normalizedAbsolutePath(_ raw: String) -> String? {
        guard raw.hasPrefix("/"), !raw.contains("\0"), !raw.contains("..") else { return nil }
        var p = raw
        while p.count > 1 && p.hasSuffix("/") {
            p.removeLast()
        }
        return p
    }

    private static func parentDirectory(of path: String) -> String {
        let p = (path as NSString).deletingLastPathComponent
        return p.isEmpty ? "/" : p
    }

    private static func ancestorDirectories(of absolutePath: String) -> [String] {
        guard absolutePath.hasPrefix("/") else { return [] }
        let comps = absolutePath.split(separator: "/").map(String.init)
        var out: [String] = ["/"]
        var cur = ""
        for comp in comps {
            cur += "/" + comp
            out.append(cur)
        }
        return out
    }

    private static func ownerName(forUID uid: uid_t) -> String {
        if let pw = getpwuid(uid), let cName = pw.pointee.pw_name {
            let s = String(cString: cName)
            if !s.isEmpty { return s }
        }
        return "uid:\(uid)"
    }

    private static func defaultIsWritable(_ path: String) -> Bool {
        Darwin.access(path, W_OK) == 0
    }

    private static func verifyNonWritableDirectory(
        _ dirPath: String,
        allowedUIDs: Set<uid_t>,
        isWritable: (String) -> Bool,
        label: String
    ) -> BrokerError? {
        var st = stat()
        guard lstat(dirPath, &st) == 0 else {
            return .disallowedExecutable("无法检查\(label)目录 \(dirPath) (errno \(errno))")
        }
        let ftype = st.st_mode & S_IFMT
        guard ftype == S_IFDIR else {
            return .disallowedExecutable("\(label)路径不是真实目录（禁止软链）：\(dirPath)")
        }
        guard allowedUIDs.contains(st.st_uid) else {
            return .disallowedExecutable("\(label)目录 \(dirPath) 属主异常（uid \(st.st_uid)）")
        }
        guard (st.st_mode & 0o022) == 0 else {
            return .disallowedExecutable("\(label)目录 \(dirPath) 存在组或其他用户写权限")
        }
        guard !isWritable(dirPath) else {
            return .disallowedExecutable("\(label)目录 \(dirPath) 对当前用户可写")
        }
        return nil
    }

    /// Verifies that `prefix` is a non-symlink directory directly inside a `root`-owned read-only `expectedParentRoot`,
    /// owned by a dedicated non-root, non-current UID with strict `go-w` permissions and zero ACL write access.
    static func verifyIsolatedReadOnlyPrefix(
        at rawPrefix: String = defaultPrefix,
        expectedParentRoot rawParentRoot: String = "/opt",
        currentUID: uid_t = getuid(),
        isWritable: (String) -> Bool = defaultIsWritable
    ) -> Result<VerifiedIsolatedPrefix, BrokerError> {
        guard let prefix = normalizedAbsolutePath(rawPrefix),
              let parentRoot = normalizedAbsolutePath(rawParentRoot),
              prefix != "/",
              prefix.hasPrefix(parentRoot == "/" ? "/" : parentRoot + "/") else {
            return .failure(.disallowedExecutable("托管隔离仓库前缀必须位于 \(rawParentRoot) 下：\(rawPrefix)"))
        }
        let remainder = String(prefix.dropFirst((parentRoot == "/" ? "/" : parentRoot + "/").count))
        guard !remainder.isEmpty, !remainder.contains("/") else {
            return .failure(.disallowedExecutable("托管隔离仓库前缀必须是 \(parentRoot) 下的直接子目录：\(prefix)"))
        }

        // Verify `/` and every component up to `expectedParentRoot` are root-owned real directories, non-writable.
        for anc in ancestorDirectories(of: parentRoot) {
            if let err = verifyNonWritableDirectory(anc, allowedUIDs: [0], isWritable: isWritable, label: "父级") {
                return .failure(err)
            }
        }

        var st = stat()
        guard lstat(prefix, &st) == 0 else {
            return .failure(.disallowedExecutable("托管隔离仓库目录不存在：\(prefix)"))
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            return .failure(.disallowedExecutable("托管隔离仓库路径必须是真实目录（禁止软链）：\(prefix)"))
        }
        let ownerUID = st.st_uid
        guard ownerUID != 0, ownerUID != currentUID else {
            return .failure(.disallowedExecutable("托管隔离仓库必须归独立非管理员专用用户所有（当前属主 uid \(ownerUID)）"))
        }
        guard (st.st_mode & 0o022) == 0 else {
            return .failure(.disallowedExecutable("托管隔离仓库 \(prefix) 存在组或其他用户写权限（请执行修复只读权限）"))
        }
        guard !isWritable(prefix) else {
            return .failure(.disallowedExecutable("托管隔离仓库 \(prefix) 对当前用户可写（可能存在 ACL 写权限）"))
        }

        return .success(VerifiedIsolatedPrefix(
            prefix: prefix,
            ownerUID: ownerUID,
            ownerName: ownerName(forUID: ownerUID)
        ))
    }

    private static func verifyPathTreeUnderPrefix(
        _ fullPath: String,
        verifiedPrefix: VerifiedIsolatedPrefix,
        isWritable: (String) -> Bool
    ) -> BrokerError? {
        let prefixWithSlash = verifiedPrefix.prefix + "/"
        guard fullPath.hasPrefix(prefixWithSlash) else {
            return .disallowedExecutable("路径越界，不在托管隔离仓库 \(verifiedPrefix.prefix) 内：\(fullPath)")
        }
        let allowedUIDs: Set<uid_t> = [0, verifiedPrefix.ownerUID]
        let relative = String(fullPath.dropFirst(prefixWithSlash.count))
        let components = relative.split(separator: "/").map(String.init)
        guard !components.isEmpty else {
            return .disallowedExecutable("非法托管路径：\(fullPath)")
        }

        // Check every intermediate component (directory or symlink) strictly under `verifiedPrefix.prefix`.
        var current = verifiedPrefix.prefix
        for (idx, comp) in components.enumerated() {
            current += "/" + comp
            let isLeaf = (idx == components.count - 1)
            var st = stat()
            guard lstat(current, &st) == 0 else {
                return .disallowedExecutable("无法访问托管路径组件 \(current) (errno \(errno))")
            }
            let ftype = st.st_mode & S_IFMT
            if ftype == S_IFLNK {
                guard allowedUIDs.contains(st.st_uid) else {
                    return .disallowedExecutable("托管软链 \(current) 属主异常（uid \(st.st_uid)）")
                }
            } else if ftype == S_IFDIR {
                if let err = verifyNonWritableDirectory(current, allowedUIDs: allowedUIDs, isWritable: isWritable, label: "托管") {
                    return err
                }
            } else if isLeaf && ftype == S_IFREG {
                guard allowedUIDs.contains(st.st_uid) else {
                    return .disallowedExecutable("托管文件 \(current) 属主异常（uid \(st.st_uid)）")
                }
                guard (st.st_mode & 0o022) == 0 else {
                    return .disallowedExecutable("托管文件 \(current) 存在组或其他用户写权限")
                }
                guard !isWritable(current) else {
                    return .disallowedExecutable("托管文件 \(current) 对当前用户可写")
                }
            } else {
                return .disallowedExecutable("托管路径包含非法文件类型：\(current)")
            }
        }
        return nil
    }

    /// Strict verification for an executable owned by a dedicated non-root, non-current UID inside `allowedPrefix`.
    static func verifyIsolatedReadOnlyExecutable(
        executablePath rawExePath: String,
        resolvedPath rawResolvedPath: String,
        verifiedFD: Int32,
        allowedPrefix: String = defaultPrefix,
        expectedParentRoot: String = "/opt",
        currentUID: uid_t = getuid(),
        isWritable: (String) -> Bool = defaultIsWritable
    ) -> Result<VerifiedIsolatedPrefix, BrokerError> {
        guard let exePath = normalizedAbsolutePath(rawExePath),
              let resolvedPath = normalizedAbsolutePath(rawResolvedPath) else {
            return .failure(.disallowedExecutable("托管程序路径格式非法"))
        }

        let verified: VerifiedIsolatedPrefix
        switch verifyIsolatedReadOnlyPrefix(
            at: allowedPrefix,
            expectedParentRoot: expectedParentRoot,
            currentUID: currentUID,
            isWritable: isWritable
        ) {
        case .success(let v):
            verified = v
        case .failure(let err):
            return .failure(err)
        }

        let prefixWithSlash = verified.prefix + "/"
        guard exePath.hasPrefix(prefixWithSlash), resolvedPath.hasPrefix(prefixWithSlash) else {
            return .failure(.disallowedExecutable("可执行文件不在托管隔离仓库 \(verified.prefix) 内：\(resolvedPath)"))
        }

        if let err = verifyPathTreeUnderPrefix(exePath, verifiedPrefix: verified, isWritable: isWritable) {
            return .failure(err)
        }
        if let err = verifyPathTreeUnderPrefix(resolvedPath, verifiedPrefix: verified, isWritable: isWritable) {
            return .failure(err)
        }

        var st = stat()
        guard fstat(verifiedFD, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            return .failure(.disallowedExecutable("托管程序不是常规文件：\(resolvedPath)"))
        }
        guard st.st_uid == verified.ownerUID else {
            return .failure(.disallowedExecutable("托管程序属主 uid \(st.st_uid) 与仓库属主 uid \(verified.ownerUID) 不一致：\(resolvedPath)"))
        }
        guard (st.st_mode & 0o022) == 0 else {
            return .failure(.disallowedExecutable("托管程序存在组或其他用户写权限：\(resolvedPath)"))
        }
        guard (st.st_mode & 0o111) != 0 else {
            return .failure(.disallowedExecutable("托管文件不可执行：\(resolvedPath)"))
        }
        guard !isWritable(resolvedPath) else {
            return .failure(.disallowedExecutable("托管程序对当前用户可写：\(resolvedPath)"))
        }

        return .success(verified)
    }

    /// Ensures `#!` script interpreters invoked by a managed isolated CLI cannot point back to a user-writable interpreter.
    static func verifyShebangInterpreterIsolation(
        interpreterResolvedPath rawInterpPath: String,
        interpreterFD: Int32,
        isolatedPrefix: VerifiedIsolatedPrefix,
        currentUID: uid_t = getuid(),
        isWritable: (String) -> Bool = defaultIsWritable
    ) throws {
        guard let interpPath = normalizedAbsolutePath(rawInterpPath) else {
            throw BrokerError.disallowedExecutable("托管脚本解释器路径无效：\(rawInterpPath)")
        }
        var ist = stat()
        guard fstat(interpreterFD, &ist) == 0, (ist.st_mode & S_IFMT) == S_IFREG else {
            throw BrokerError.disallowedExecutable("托管脚本解释器不是常规文件：\(interpPath)")
        }
        guard (ist.st_mode & 0o022) == 0 else {
            throw BrokerError.disallowedExecutable("托管脚本解释器存在组或其他用户写权限：\(interpPath)")
        }
        guard !isWritable(interpPath) else {
            throw BrokerError.disallowedExecutable("托管脚本解释器对当前用户可写：\(interpPath)")
        }
        if ist.st_uid == 0 {
            let parent = parentDirectory(of: interpPath)
            for anc in ancestorDirectories(of: parent) {
                if let err = verifyNonWritableDirectory(anc, allowedUIDs: [0], isWritable: isWritable, label: "解释器父级") {
                    throw err
                }
            }
            return
        }
        if ist.st_uid == isolatedPrefix.ownerUID && ist.st_uid != currentUID {
            let prefixWithSlash = isolatedPrefix.prefix + "/"
            guard interpPath.hasPrefix(prefixWithSlash) else {
                throw BrokerError.disallowedExecutable("托管脚本解释器越界至隔离仓库之外：\(interpPath)")
            }
            if let err = verifyPathTreeUnderPrefix(interpPath, verifiedPrefix: isolatedPrefix, isWritable: isWritable) {
                throw err
            }
            return
        }
        throw BrokerError.disallowedExecutable("托管脚本解释器属主不受信任（uid \(ist.st_uid)）：\(interpPath)")
    }

    // MARK: - Store Inspection & Managed CLI Lookup

    private static func parsePackageCoordinates(fromResolvedPath resolved: String, prefix: String) -> (name: String?, version: String?, isCask: Bool) {
        let cellarPref = prefix + "/Cellar/"
        if resolved.hasPrefix(cellarPref) {
            let parts = String(resolved.dropFirst(cellarPref.count)).split(separator: "/").map(String.init)
            if parts.count >= 2 {
                return (parts[0], parts[1], false)
            }
        }
        let caskPref = prefix + "/Caskroom/"
        if resolved.hasPrefix(caskPref) {
            let parts = String(resolved.dropFirst(caskPref.count)).split(separator: "/").map(String.init)
            if parts.count >= 2 {
                return (parts[0], parts[1], true)
            }
        }
        return (nil, nil, false)
    }

    private static func readInstalledOnRequest(receiptPath: String) -> Bool {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: receiptPath)),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let val = obj["installed_on_request"] as? Bool else {
            return false
        }
        return val
    }

    static func inspectStatus(prefix rawPrefix: String = defaultPrefix) -> ManagedBrewStoreStatus {
        guard let prefix = normalizedAbsolutePath(rawPrefix) else {
            return .insecureConfiguration(prefix: rawPrefix, reason: "前缀路径无效")
        }
        let brewPath = brewBinaryPath(prefix: prefix)

        var dirSt = stat()
        if lstat(prefix, &dirSt) != 0 {
            if errno == ENOENT { return .notInstalled(prefix: prefix) }
            return .insecureConfiguration(prefix: prefix, reason: "无法访问 \(prefix) (errno \(errno))")
        }
        var brewSt = stat()
        if lstat(brewPath, &brewSt) != 0 {
            if errno == ENOENT { return .notInstalled(prefix: prefix) }
            return .insecureConfiguration(prefix: prefix, reason: "无法访问 \(brewPath) (errno \(errno))")
        }

        let verified: VerifiedIsolatedPrefix
        switch verifyIsolatedReadOnlyPrefix(at: prefix) {
        case .success(let v):
            verified = v
        case .failure(let err):
            return .insecureConfiguration(prefix: prefix, reason: err.localizedDescription)
        }

        // Verify `<prefix>/bin/brew` is also strictly isolated under `verified`.
        guard let brewResolvedPtr = realpath(brewPath, nil) else {
            return .insecureConfiguration(prefix: prefix, reason: "无法解析 \(brewPath) 真实路径")
        }
        let brewResolved = String(cString: brewResolvedPtr)
        free(brewResolvedPtr)
        let brewFD = open(brewResolved, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard brewFD >= 0 else {
            return .insecureConfiguration(prefix: prefix, reason: "无法安全打开 \(brewResolved) (errno \(errno))")
        }
        let brewVerify = verifyIsolatedReadOnlyExecutable(
            executablePath: brewPath,
            resolvedPath: brewResolved,
            verifiedFD: brewFD,
            allowedPrefix: prefix
        )
        close(brewFD)
        if case .failure(let err) = brewVerify {
            return .insecureConfiguration(prefix: prefix, reason: err.localizedDescription)
        }

        let fm = FileManager.default
        // First collect package receipt metadata (`installed_on_request`) for Formulae and Casks so transitive
        // dependencies that happen to link utilities (lz4, xz, zstd, openssl, etc.) stay folded under dependencies
        // instead of polluting the primary CLI list and credential picker.
        var packageVersions: [String: (name: String, version: String, isCask: Bool, onRequest: Bool)] = [:]
        let cellarDir = "\(prefix)/Cellar"
        if let pkgNames = try? fm.contentsOfDirectory(atPath: cellarDir).sorted() {
            for pkgName in pkgNames where !pkgName.hasPrefix(".") {
                let pkgDir = "\(cellarDir)/\(pkgName)"
                guard let versions = try? fm.contentsOfDirectory(atPath: pkgDir).filter({ !$0.hasPrefix(".") }).sorted(by: { $0.localizedStandardCompare($1) == .orderedDescending }),
                      let latestVer = versions.first else { continue }
                let receiptPath = "\(pkgDir)/\(latestVer)/INSTALL_RECEIPT.json"
                let onReq = readInstalledOnRequest(receiptPath: receiptPath)
                packageVersions["formula:\(pkgName)"] = (pkgName, latestVer, false, onReq)
            }
        }
        let caskroomDir = "\(prefix)/Caskroom"
        if let caskNames = try? fm.contentsOfDirectory(atPath: caskroomDir).sorted() {
            for caskName in caskNames where !caskName.hasPrefix(".") {
                let caskDir = "\(caskroomDir)/\(caskName)"
                guard let versions = try? fm.contentsOfDirectory(atPath: caskDir).filter({ !$0.hasPrefix(".") }).sorted(by: { $0.localizedStandardCompare($1) == .orderedDescending }),
                      let latestVer = versions.first else { continue }
                let receiptPath = "\(caskDir)/.metadata/INSTALL_RECEIPT.json"
                let onReq = fm.fileExists(atPath: receiptPath) ? readInstalledOnRequest(receiptPath: receiptPath) : true
                packageVersions["cask:\(caskName)"] = (caskName, latestVer, true, onReq)
            }
        }

        // Enumerate verified CLI executables under `<prefix>/bin`.
        let binPath = binDir(prefix: prefix)
        var binaries: [ManagedCLIEntry] = []
        var pkgBinariesMap: [String: [String]] = [:]

        if let names = try? fm.contentsOfDirectory(atPath: binPath).sorted() {
            for name in names {
                if name.hasPrefix(".") || isHelperRuntimeShimName(name) { continue }
                if VLTPolicy.forbiddenConsumerBinaries.contains(name.lowercased()) { continue }
                let exePath = "\(binPath)/\(name)"
                guard let snap = try? VLTPolicy.validateManagedExecutableBindingOnDisk(cli: name, executablePath: exePath, allowedPrefix: prefix) else {
                    continue
                }
                let coords = parsePackageCoordinates(fromResolvedPath: snap.resolvedPath, prefix: prefix)
                let pkgKey = coords.name.map { "\(coords.isCask ? "cask" : "formula"):\($0)" }
                if let pkgKey {
                    pkgBinariesMap[pkgKey, default: []].append(name)
                }
                let isPrimaryExecutable = pkgKey.flatMap { packageVersions[$0]?.onRequest } ?? true
                guard isPrimaryExecutable else { continue }
                let entry = ManagedCLIEntry(
                    cliName: name,
                    executablePath: exePath,
                    resolvedPath: snap.resolvedPath,
                    packageName: coords.name,
                    packageVersion: coords.version,
                    isCask: coords.isCask,
                    identitySummary: snap.identity.displaySummary
                )
                binaries.append(entry)
            }
        }

        var packages: [ManagedBrewPackage] = packageVersions.map { key, meta in
            ManagedBrewPackage(
                name: meta.name,
                version: meta.version,
                isCask: meta.isCask,
                installedOnRequest: meta.onRequest,
                binaries: (pkgBinariesMap[key] ?? []).sorted()
            )
        }

        packages.sort {
            if $0.installedOnRequest != $1.installedOnRequest { return $0.installedOnRequest && !$1.installedOnRequest }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }

        return .ready(ManagedBrewStoreInfo(
            prefix: verified.prefix,
            ownerUID: verified.ownerUID,
            ownerName: verified.ownerName,
            brewBinaryPath: brewPath,
            installedBinaries: binaries,
            installedPackages: packages
        ))
    }

    /// Resolves a CLI strictly from the Managed Isolated Brew Store (`<prefix>/bin/<cli>`).
    /// NEVER searches `/opt/homebrew`, `/usr/local`, `$PATH`, or user-writable toolchain directories.
    static func managedExecutablePath(forCLI rawCLI: String, prefix: String = defaultPrefix) -> String? {
        let cli = rawCLI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cli.isEmpty,
              cli.lowercased() != "brew",
              !isHelperRuntimeShimName(cli),
              !VLTPolicy.forbiddenConsumerBinaries.contains(cli.lowercased()),
              cli.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else {
            return nil
        }
        let candidate = "\(binDir(prefix: prefix))/\(cli)"
        var st = stat()
        guard lstat(candidate, &st) == 0 else { return nil }
        guard (try? VLTPolicy.validateManagedExecutableBindingOnDisk(cli: cli, executablePath: candidate, allowedPrefix: prefix)) != nil else {
            return nil
        }
        return candidate
    }
}

// MARK: - Terminal-Bridged Privileged Operations (`bootstrap`, `install`, `upgrade`, `uninstall`, `repairPermissions`)

// MARK: - Embedded PTY Live Log Buffer & Single-`sudo` Runner

struct ManagedBrewLogBuffer: Sendable {
    private let maxLines: Int
    private var completedLines: [String] = []
    private var currentLine: String = ""
    private var pendingRaw: String = ""

    init(maxLines: Int = 1500) {
        self.maxLines = max(100, maxLines)
    }

    var trailingIncompleteLine: String {
        currentLine
    }

    var renderedText: String {
        if completedLines.isEmpty {
            return currentLine
        }
        if currentLine.isEmpty {
            return completedLines.joined(separator: "\n")
        }
        return completedLines.joined(separator: "\n") + "\n" + currentLine
    }

    mutating func appendChunk(_ text: String) {
        guard !text.isEmpty else { return }
        pendingRaw.append(text)
        let stripped = Self.stripANSI(from: &pendingRaw)
        var prevWasCR = false
        for ch in stripped {
            if ch == "\r" {
                prevWasCR = true
                currentLine = ""
                continue
            }
            if ch == "\n" {
                completedLines.append(currentLine)
                if completedLines.count > maxLines {
                    completedLines.removeFirst(completedLines.count - maxLines)
                }
                currentLine = ""
                prevWasCR = false
                continue
            }
            if prevWasCR {
                prevWasCR = false
            }
            currentLine.append(ch)
        }
    }

    mutating func flush() {
        guard !pendingRaw.isEmpty else { return }
        let rem = pendingRaw
        pendingRaw = ""
        currentLine.append(rem)
    }

    /// Strips ANSI CSI, OSC, and 2-byte ESC sequences, retaining any incomplete trailing ESC sequence in `pending`.
    private static func stripANSI(from pending: inout String) -> String {
        let scalars = Array(pending.unicodeScalars)
        var out: [UnicodeScalar] = []
        out.reserveCapacity(scalars.count)
        var i = 0
        while i < scalars.count {
            let s = scalars[i]
            if s.value == 0x1B {
                if i + 1 >= scalars.count {
                    pending = String(String.UnicodeScalarView(scalars[i...]))
                    return String(String.UnicodeScalarView(out))
                }
                let next = scalars[i + 1].value
                if next == 0x5B { // CSI: ESC [ ... final byte 0x40..0x7E
                    var j = i + 2
                    while j < scalars.count {
                        let c = scalars[j].value
                        if c >= 0x40 && c <= 0x7E {
                            i = j + 1
                            break
                        }
                        j += 1
                    }
                    if j >= scalars.count {
                        pending = String(String.UnicodeScalarView(scalars[i...]))
                        return String(String.UnicodeScalarView(out))
                    }
                    continue
                } else if next == 0x5D { // OSC: ESC ] ... BEL (0x07) or ST (ESC \)
                    var j = i + 2
                    var terminated = false
                    while j < scalars.count {
                        if scalars[j].value == 0x07 {
                            i = j + 1
                            terminated = true
                            break
                        }
                        if scalars[j].value == 0x1B && j + 1 < scalars.count && scalars[j + 1].value == 0x5C {
                            i = j + 2
                            terminated = true
                            break
                        }
                        j += 1
                    }
                    if !terminated {
                        pending = String(String.UnicodeScalarView(scalars[i...]))
                        return String(String.UnicodeScalarView(out))
                    }
                    continue
                } else {
                    // 2-byte ESC sequence (e.g. ESC =, ESC >)
                    i += 2
                    continue
                }
            }
            if s.value == 0x08 { // Backspace
                if !out.isEmpty && out.last?.value != 0x0A {
                    out.removeLast()
                }
                i += 1
                continue
            }
            // Keep tab, LF, CR, and printable scalars
            if s.value == 0x09 || s.value == 0x0A || s.value == 0x0D || s.value >= 0x20 {
                out.append(s)
            }
            i += 1
        }
        pending = ""
        return String(String.UnicodeScalarView(out))
    }
}

enum ManagedBrewStoreRunner {
    enum Operation: Sendable, Equatable {
        case bootstrap
        case install(package: String, isCask: Bool)
        case upgrade(package: String?)
        case uninstall(package: String, isCask: Bool)
        case cleanupCache
        case repairPermissions

        var displayTitle: String {
            switch self {
            case .bootstrap: return "初始化隔离 Brew 仓库"
            case .install(let pkg, let isCask): return "安装 \(pkg)\(isCask ? " (Cask)" : "")"
            case .upgrade(let pkg): return pkg.map { "更新 \($0)" } ?? "更新全部托管 CLI"
            case .uninstall(let pkg, _): return "卸载 \(pkg)"
            case .cleanupCache: return "清理隔离仓库缓存与孤儿依赖"
            case .repairPermissions: return "修复隔离仓库只读权限"
            }
        }
    }

    struct OperationResult: Sendable, Equatable {
        let exitCode: Int32
        let timedOut: Bool
        let cancelled: Bool
    }

    final class RunningOperationHandle: @unchecked Sendable {
        private struct State {
            var childPID: pid_t = -1
            var masterFD: Int32 = -1
            var cancelled: Bool = false
            var closed: Bool = false
        }

        private let state = OSAllocatedUnfairLock(initialState: State())

        fileprivate func attach(childPID: pid_t, masterFD: Int32) {
            state.withLock {
                $0.childPID = childPID
                $0.masterFD = masterFD
            }
        }

        fileprivate func detachAndClearMasterFD() -> Int32 {
            state.withLock {
                $0.closed = true
                let fd = $0.masterFD
                $0.masterFD = -1
                return fd
            }
        }

        var wasCancelled: Bool {
            state.withLock { $0.cancelled }
        }

        func submitPassword(_ password: String) {
            var bytes = Data((password + "\n").utf8)
            defer { zeroData(&bytes) }
            writeBytes(bytes)
        }

        func sendInterrupt() {
            writeBytes(Data([0x03]))
        }

        private func writeBytes(_ data: Data) {
            let fd = state.withLock { $0.closed ? Int32(-1) : $0.masterFD }
            guard fd >= 0 else { return }
            data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if n > 0 {
                        written += n
                    } else if n < 0 && errno == EINTR {
                        continue
                    } else {
                        break
                    }
                }
            }
        }

        func cancel() {
            let pid: pid_t = state.withLock {
                $0.cancelled = true
                return $0.childPID
            }
            // Send Ctrl-C (`0x03`) through the PTY first so the kernel line discipline
            // delivers SIGINT to the entire foreground process group, including cross-UID
            // `sudo` / `brewvault` children where `kill()` from our UID returns EPERM.
            sendInterrupt()
            guard pid > 1 else { return }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(400)) { [weak self] in
                guard let self else { return }
                let stillOpen = self.state.withLock { !$0.closed }
                guard stillOpen else { return }
                _ = Darwin.kill(-pid, SIGTERM)
                _ = Darwin.kill(pid, SIGTERM)
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(800)) { [weak self] in
                    guard let self else { return }
                    let stillRunning = self.state.withLock { !$0.closed }
                    if stillRunning {
                        _ = Darwin.kill(-pid, SIGKILL)
                        _ = Darwin.kill(pid, SIGKILL)
                    }
                }
            }
        }
    }

    private static func shellSingleQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static let writeOwnerBrewEnvSH = """
    umask 022
    target="$1"
    mkdir -p "$(dirname "$target")"
    tmp="${target}.tmp.$$"
    {
      printf "HOMEBREW_NO_SUDO=1\\n"
      printf "HOMEBREW_NO_ASK=1\\n"
      printf "HOMEBREW_NO_ENV_HINTS=1\\n"
      if [ -n "$2" ]; then printf "http_proxy=%s\\n" "$2"; fi
      if [ -n "$3" ]; then printf "https_proxy=%s\\n" "$3"; fi
      if [ -n "$4" ]; then printf "all_proxy=%s\\n" "$4"; fi
      if [ -n "$5" ]; then printf "no_proxy=%s\\n" "$5"; fi
    } > "$tmp"
    mv -f "$tmp" "$target"
    """

    static func renderScript(
        for op: Operation,
        prefix: String = ManagedBrewStore.defaultPrefix,
        ownerUser: String = ManagedBrewStore.defaultOwnerUser,
        ownerHome: String = ManagedBrewStore.defaultOwnerHome
    ) throws -> String {
        guard prefix.hasPrefix("/"), !prefix.contains(".."),
              ownerUser.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }),
              !ownerUser.isEmpty,
              ownerHome.hasPrefix("/"), !ownerHome.contains("..") else {
            throw BrokerError.invalidPolicy("托管隔离仓库参数无效")
        }

        let qPrefix = shellSingleQuote(prefix)
        let qOwner = shellSingleQuote(ownerUser)
        let qOwnerHome = shellSingleQuote(ownerHome)
        let qTitle = shellSingleQuote(op.displayTitle)
        let singleLineWriteEnv = writeOwnerBrewEnvSH.replacingOccurrences(of: "\n", with: "; ")

        var bodyLines: [String] = []
        switch op {
        case .bootstrap:
            bodyLines.append(contentsOf: [
                "gv_detect_proxy",
                "echo \"[1/5] 检查并创建隐藏非管理员账户 ${OWNER}…\"",
                "if ! /usr/bin/id \"${OWNER}\" >/dev/null 2>&1; then",
                "  USED_UIDS=\"$(/usr/bin/dscl . -list /Users UniqueID | /usr/bin/awk '{print $2}')\"",
                "  NEXT_UID=\"\"",
                "  for u in $(/usr/bin/seq 401 499); do",
                "    if ! printf '%s\\n' \"$USED_UIDS\" | /usr/bin/grep -qx \"$u\"; then",
                "      NEXT_UID=\"$u\"",
                "      break",
                "    fi",
                "  done",
                "  if [[ -z \"$NEXT_UID\" ]]; then",
                "    echo \"未找到可用的系统隐藏 UID (401..499)\" >&2",
                "    exit 1",
                "  fi",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\"",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\" UserShell /bin/zsh",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\" RealName \"GlassVault Brew Store\"",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\" UniqueID \"${NEXT_UID}\"",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\" PrimaryGroupID 20",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\" NFSHomeDirectory \"${OWNER_HOME}\"",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\" IsHidden 1",
                "  /usr/bin/sudo /usr/bin/dscl . -create \"/Users/${OWNER}\" Password \"*\"",
                "fi",
                "/usr/bin/sudo /usr/sbin/createhomedir -c -u \"${OWNER}\" >/dev/null 2>&1 || {",
                "  /usr/bin/sudo /bin/mkdir -p \"${OWNER_HOME}\"",
                "  /usr/bin/sudo /usr/sbin/chown \"${OWNER}:staff\" \"${OWNER_HOME}\"",
                "  /usr/bin/sudo /bin/chmod 0750 \"${OWNER_HOME}\"",
                "}",
                "echo \"[2/5] 准备只读隔离目录 ${PREFIX}…\"",
                "/usr/bin/sudo /bin/mkdir -p \"${PREFIX}\"",
                "/usr/bin/sudo /usr/sbin/chown \"${OWNER}:staff\" \"${PREFIX}\"",
                "/usr/bin/sudo /bin/chmod 0755 \"${PREFIX}\"",
                "/usr/bin/sudo /bin/chmod -N \"${PREFIX}\" 2>/dev/null || true",
                "echo \"[3/5] 配置 ${OWNER} 内部 brew.env（HOMEBREW_NO_SUDO=1 与代理同步）…\"",
                "gv_sync_owner_brew_env",
                "echo \"[4/5] 以 ${OWNER} 身份下载并初始化官方 Homebrew…\"",
                "gv_build_owner_env",
                "if [[ ! -x \"${PREFIX}/bin/brew\" ]]; then",
                "  /usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c 'umask 022 && /usr/bin/curl -fsSL https://github.com/Homebrew/brew/tarball/HEAD | /usr/bin/tar xz --strip-components 1 -C \"$1\"' _ \"${PREFIX}\"",
                "fi",
                "/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c '\"$1/bin/brew\" update --force --quiet </dev/null' _ \"${PREFIX}\"",
                "echo \"[5/5] 锁定只读权限与清除 ACL…\"",
                "/usr/bin/sudo /bin/chmod -R go-w \"${PREFIX}\"",
                "/usr/bin/sudo /bin/chmod -RN \"${PREFIX}\" 2>/dev/null || true",
            ])

        case .install(let pkg, let isCask):
            guard ManagedBrewStore.isValidPackageToken(pkg) else {
                throw BrokerError.invalidPolicy("包名格式非法：\(pkg)")
            }
            let qPkg = shellSingleQuote(pkg)
            let caskFlag = isCask ? "--cask" : ""
            let qCaskFlag = shellSingleQuote(caskFlag)
            bodyLines.append(contentsOf: [
                "gv_detect_proxy",
                "gv_build_owner_env",
                "/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c 'set -eu; umask 022; prefix=\"$1\"; owner_home=\"$2\"; pkg=\"$3\"; cask_flag=\"$4\"; p_http=\"$5\"; p_https=\"$6\"; p_all=\"$7\"; p_no=\"$8\"; target=\"${owner_home}/.homebrew/brew.env\"; mkdir -p \"${owner_home}/.homebrew\"; tmp=\"${target}.tmp.$$\"; { printf \"HOMEBREW_NO_SUDO=1\\nHOMEBREW_NO_ASK=1\\nHOMEBREW_NO_ENV_HINTS=1\\n\"; if [ -n \"$p_http\" ]; then printf \"http_proxy=%s\\n\" \"$p_http\"; fi; if [ -n \"$p_https\" ]; then printf \"https_proxy=%s\\n\" \"$p_https\"; fi; if [ -n \"$p_all\" ]; then printf \"all_proxy=%s\\n\" \"$p_all\"; fi; if [ -n \"$p_no\" ]; then printf \"no_proxy=%s\\n\" \"$p_no\"; fi; } > \"$tmp\"; mv -f \"$tmp\" \"$target\"; if [ -n \"$cask_flag\" ]; then \"${prefix}/bin/brew\" install \"$cask_flag\" \"$pkg\" </dev/null; else \"${prefix}/bin/brew\" install \"$pkg\" </dev/null; fi; echo \"==> 自动清理下载与构建缓存…\"; \"${prefix}/bin/brew\" cleanup --prune=all -s </dev/null || true; /bin/rm -rf \"${owner_home}/Library/Caches/go-build\" \"${owner_home}/Library/Caches/pip\" 2>/dev/null || true; /bin/chmod -R go-w \"$prefix\"' _ \"${PREFIX}\" \"${OWNER_HOME}\" \(qPkg) \(qCaskFlag) \"${GV_HTTP_PROXY}\" \"${GV_HTTPS_PROXY}\" \"${GV_ALL_PROXY}\" \"${GV_NO_PROXY}\"",
            ])

        case .upgrade(let pkg):
            let qPkg: String
            if let pkg {
                guard ManagedBrewStore.isValidPackageToken(pkg) else {
                    throw BrokerError.invalidPolicy("包名格式非法：\(pkg)")
                }
                qPkg = shellSingleQuote(pkg)
            } else {
                qPkg = "''"
            }
            bodyLines.append(contentsOf: [
                "gv_detect_proxy",
                "gv_build_owner_env",
                "/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c 'set -eu; umask 022; prefix=\"$1\"; owner_home=\"$2\"; pkg=\"$3\"; p_http=\"$4\"; p_https=\"$5\"; p_all=\"$6\"; p_no=\"$7\"; target=\"${owner_home}/.homebrew/brew.env\"; mkdir -p \"${owner_home}/.homebrew\"; tmp=\"${target}.tmp.$$\"; { printf \"HOMEBREW_NO_SUDO=1\\nHOMEBREW_NO_ASK=1\\nHOMEBREW_NO_ENV_HINTS=1\\n\"; if [ -n \"$p_http\" ]; then printf \"http_proxy=%s\\n\" \"$p_http\"; fi; if [ -n \"$p_https\" ]; then printf \"https_proxy=%s\\n\" \"$p_https\"; fi; if [ -n \"$p_all\" ]; then printf \"all_proxy=%s\\n\" \"$p_all\"; fi; if [ -n \"$p_no\" ]; then printf \"no_proxy=%s\\n\" \"$p_no\"; fi; } > \"$tmp\"; mv -f \"$tmp\" \"$target\"; \"${prefix}/bin/brew\" update </dev/null; if [ -n \"$pkg\" ]; then \"${prefix}/bin/brew\" upgrade \"$pkg\" </dev/null; else \"${prefix}/bin/brew\" upgrade </dev/null; fi; echo \"==> 自动清理孤儿依赖与下载缓存…\"; \"${prefix}/bin/brew\" autoremove </dev/null || true; \"${prefix}/bin/brew\" cleanup --prune=all -s </dev/null || true; /bin/rm -rf \"${owner_home}/Library/Caches/go-build\" \"${owner_home}/Library/Caches/pip\" 2>/dev/null || true; /bin/chmod -R go-w \"$prefix\"' _ \"${PREFIX}\" \"${OWNER_HOME}\" \(qPkg) \"${GV_HTTP_PROXY}\" \"${GV_HTTPS_PROXY}\" \"${GV_ALL_PROXY}\" \"${GV_NO_PROXY}\"",
            ])

        case .uninstall(let pkg, let isCask):
            guard ManagedBrewStore.isValidPackageToken(pkg) else {
                throw BrokerError.invalidPolicy("包名格式非法：\(pkg)")
            }
            let qPkg = shellSingleQuote(pkg)
            let qCaskFlag = shellSingleQuote(isCask ? "--cask" : "")
            bodyLines.append(contentsOf: [
                "gv_build_owner_env",
                "/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c 'set -eu; umask 022; prefix=\"$1\"; owner_home=\"$2\"; pkg=\"$3\"; cask_flag=\"$4\"; if [ -n \"$cask_flag\" ]; then \"${prefix}/bin/brew\" uninstall \"$cask_flag\" \"$pkg\" </dev/null; else \"${prefix}/bin/brew\" uninstall \"$pkg\" </dev/null; fi; echo \"==> 自动清理孤儿依赖与下载缓存…\"; \"${prefix}/bin/brew\" autoremove </dev/null || true; \"${prefix}/bin/brew\" cleanup --prune=all -s </dev/null || true; /bin/rm -rf \"${owner_home}/Library/Caches/go-build\" \"${owner_home}/Library/Caches/pip\" 2>/dev/null || true; /bin/chmod -R go-w \"$prefix\"' _ \"${PREFIX}\" \"${OWNER_HOME}\" \(qPkg) \(qCaskFlag)",
            ])

        case .cleanupCache:
            bodyLines.append(contentsOf: [
                "gv_build_owner_env",
                "/usr/bin/sudo -H -u \"${OWNER}\" /usr/bin/env -i \"${GV_OWNER_ENV[@]}\" /bin/sh -c 'set -eu; umask 022; prefix=\"$1\"; owner_home=\"$2\"; echo \"==> 清理前缓存占用：\"; /usr/bin/du -sh \"${owner_home}/Library/Caches/Homebrew\" \"${owner_home}/Library/Caches/go-build\" \"${owner_home}/Library/Caches/pip\" \"${owner_home}/go\" 2>/dev/null || echo \"（暂无缓存目录）\"; echo \"==> 移除不再使用的孤儿依赖…\"; \"${prefix}/bin/brew\" autoremove </dev/null || true; echo \"==> 清理 Homebrew 下载与旧版本缓存…\"; \"${prefix}/bin/brew\" cleanup --prune=all -s </dev/null; echo \"==> 清理临时构建缓存…\"; if [ -d \"${owner_home}/go/pkg/mod/cache\" ]; then /bin/chmod -R u+w \"${owner_home}/go/pkg/mod/cache\" 2>/dev/null || true; /bin/rm -rf \"${owner_home}/go/pkg/mod/cache\" 2>/dev/null || true; fi; /bin/rm -rf \"${owner_home}/Library/Caches/go-build\" \"${owner_home}/Library/Caches/pip\" 2>/dev/null || true; /bin/chmod -R go-w \"$prefix\"; echo \"==> 清理后缓存占用：\"; /usr/bin/du -sh \"${owner_home}/Library/Caches/Homebrew\" \"${owner_home}/go\" 2>/dev/null || echo \"（已清空）\"' _ \"${PREFIX}\" \"${OWNER_HOME}\"",
            ])

        case .repairPermissions:
            bodyLines.append(contentsOf: [
                "/usr/bin/sudo /usr/sbin/chown -R \"${OWNER}:staff\" \"${PREFIX}\"",
                "/usr/bin/sudo /bin/chmod -R go-w \"${PREFIX}\"",
                "/usr/bin/sudo /bin/chmod -RN \"${PREFIX}\" 2>/dev/null || true",
            ])
        }

        let headerLines: [String] = [
            "#!/bin/zsh -l",
            "set -uo pipefail",
            "PREFIX=\(qPrefix)",
            "OWNER=\(qOwner)",
            "OWNER_HOME=\(qOwnerHome)",
            "TITLE=\(qTitle)",
            "echo \"GlassVault 托管隔离 CLI 仓库 · ${TITLE}\"",
            "echo \"仓库路径: ${PREFIX} · 只读属主: ${OWNER}:staff\"",
            "cd /tmp",
            "GV_HTTP_PROXY=\"\"",
            "GV_HTTPS_PROXY=\"\"",
            "GV_ALL_PROXY=\"\"",
            "GV_NO_PROXY=\"\"",
            "gv_valid_proxy_url() {",
            "  local re='^(https?|socks5h?)://([A-Za-z0-9._-]+(:[A-Za-z0-9._%+-]+)?@)?(\\[[0-9A-Fa-f:]+\\]|[A-Za-z0-9._-]+)(:[0-9]{1,5})?/?$'",
            "  [[ -n \"${1:-}\" && \"${1}\" =~ $re ]]",
            "}",
            "gv_valid_no_proxy() {",
            "  local re='^[A-Za-z0-9.,:*_/-]+$'",
            "  [[ -n \"${1:-}\" && \"${1}\" =~ $re ]]",
            "}",
            "gv_detect_proxy() {",
            "  GV_HTTP_PROXY=\"${http_proxy:-${HTTP_PROXY:-}}\"",
            "  GV_HTTPS_PROXY=\"${https_proxy:-${HTTPS_PROXY:-}}\"",
            "  GV_ALL_PROXY=\"${all_proxy:-${ALL_PROXY:-}}\"",
            "  GV_NO_PROXY=\"${no_proxy:-${NO_PROXY:-}}\"",
            "  if [[ -z \"${GV_HTTP_PROXY}\" && -z \"${GV_HTTPS_PROXY}\" && -z \"${GV_ALL_PROXY}\" ]]; then",
            "    GV_HTTP_PROXY=\"$(/bin/launchctl getenv http_proxy 2>/dev/null || true)\"",
            "    [[ -z \"${GV_HTTP_PROXY}\" ]] && GV_HTTP_PROXY=\"$(/bin/launchctl getenv HTTP_PROXY 2>/dev/null || true)\"",
            "    GV_HTTPS_PROXY=\"$(/bin/launchctl getenv https_proxy 2>/dev/null || true)\"",
            "    [[ -z \"${GV_HTTPS_PROXY}\" ]] && GV_HTTPS_PROXY=\"$(/bin/launchctl getenv HTTPS_PROXY 2>/dev/null || true)\"",
            "    GV_ALL_PROXY=\"$(/bin/launchctl getenv all_proxy 2>/dev/null || true)\"",
            "    [[ -z \"${GV_ALL_PROXY}\" ]] && GV_ALL_PROXY=\"$(/bin/launchctl getenv ALL_PROXY 2>/dev/null || true)\"",
            "    [[ -z \"${GV_NO_PROXY}\" ]] && GV_NO_PROXY=\"$(/bin/launchctl getenv no_proxy 2>/dev/null || true)\"",
            "    [[ -z \"${GV_NO_PROXY}\" ]] && GV_NO_PROXY=\"$(/bin/launchctl getenv NO_PROXY 2>/dev/null || true)\"",
            "  fi",
            "  if [[ -z \"${GV_HTTP_PROXY}\" && -z \"${GV_HTTPS_PROXY}\" && -z \"${GV_ALL_PROXY}\" ]]; then",
            "    local sc_out=\"$(/usr/sbin/scutil --proxy 2>/dev/null || true)\"",
            "    local http_en=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/HTTPEnable/{print $3; exit}')\"",
            "    local http_host=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/HTTPProxy/{print $3; exit}')\"",
            "    local http_port=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/HTTPPort/{print $3; exit}')\"",
            "    local https_en=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/HTTPSEnable/{print $3; exit}')\"",
            "    local https_host=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/HTTPSProxy/{print $3; exit}')\"",
            "    local https_port=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/HTTPSPort/{print $3; exit}')\"",
            "    local socks_en=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/SOCKSEnable/{print $3; exit}')\"",
            "    local socks_host=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/SOCKSProxy/{print $3; exit}')\"",
            "    local socks_port=\"$(printf '%s\\n' \"${sc_out}\" | /usr/bin/awk '/SOCKSPort/{print $3; exit}')\"",
            "    [[ \"${http_en}\" == \"1\" && -n \"${http_host}\" && -n \"${http_port}\" ]] && GV_HTTP_PROXY=\"http://${http_host}:${http_port}\"",
            "    [[ \"${https_en}\" == \"1\" && -n \"${https_host}\" && -n \"${https_port}\" ]] && GV_HTTPS_PROXY=\"http://${https_host}:${https_port}\"",
            "    [[ \"${socks_en}\" == \"1\" && -n \"${socks_host}\" && -n \"${socks_port}\" ]] && GV_ALL_PROXY=\"socks5h://${socks_host}:${socks_port}\"",
            "  fi",
            "  gv_valid_proxy_url \"${GV_HTTP_PROXY}\" || GV_HTTP_PROXY=\"\"",
            "  gv_valid_proxy_url \"${GV_HTTPS_PROXY}\" || GV_HTTPS_PROXY=\"\"",
            "  gv_valid_proxy_url \"${GV_ALL_PROXY}\" || GV_ALL_PROXY=\"\"",
            "  gv_valid_no_proxy \"${GV_NO_PROXY}\" || GV_NO_PROXY=\"\"",
            "  if [[ -n \"${GV_HTTPS_PROXY}\" || -n \"${GV_HTTP_PROXY}\" || -n \"${GV_ALL_PROXY}\" ]]; then",
            "    echo \"继承代理: ${GV_HTTPS_PROXY:-${GV_HTTP_PROXY:-${GV_ALL_PROXY}}}\"",
            "  else",
            "    echo \"代理状态: 未检测到代理，使用直连\"",
            "  fi",
            "}",
            "gv_build_owner_env() {",
            "  GV_OWNER_ENV=(HOME=\"${OWNER_HOME}\" USER=\"${OWNER}\" LOGNAME=\"${OWNER}\" PWD=/tmp PATH=\"/usr/bin:/bin:/usr/sbin:/sbin\" HOMEBREW_NO_SUDO=1 HOMEBREW_NO_ASK=1 HOMEBREW_NO_ENV_HINTS=1)",
            "  [[ -n \"${GV_HTTP_PROXY}\" ]] && GV_OWNER_ENV+=(http_proxy=\"${GV_HTTP_PROXY}\" HTTP_PROXY=\"${GV_HTTP_PROXY}\")",
            "  [[ -n \"${GV_HTTPS_PROXY}\" ]] && GV_OWNER_ENV+=(https_proxy=\"${GV_HTTPS_PROXY}\" HTTPS_PROXY=\"${GV_HTTPS_PROXY}\")",
            "  [[ -n \"${GV_ALL_PROXY}\" ]] && GV_OWNER_ENV+=(all_proxy=\"${GV_ALL_PROXY}\" ALL_PROXY=\"${GV_ALL_PROXY}\")",
            "  [[ -n \"${GV_NO_PROXY}\" ]] && GV_OWNER_ENV+=(no_proxy=\"${GV_NO_PROXY}\" NO_PROXY=\"${GV_NO_PROXY}\")",
            "}",
            "gv_sync_owner_brew_env() {",
            "  /usr/bin/sudo -H -u \"${OWNER}\" /bin/sh -c \(shellSingleQuote(singleLineWriteEnv)) _ \"${OWNER_HOME}/.homebrew/brew.env\" \"${GV_HTTP_PROXY}\" \"${GV_HTTPS_PROXY}\" \"${GV_ALL_PROXY}\" \"${GV_NO_PROXY}\"",
            "}",
            "gv_rc=0",
            "(",
            "  set -euo pipefail",
        ]

        let indentedBody = bodyLines.map { "  " + $0 }
        let footerLines: [String] = [
            ") || gv_rc=$?",
            "if [[ \"${gv_rc}\" -eq 0 ]]; then",
            "  echo \"[GlassVault] 操作完成（exit 0）。\"",
            "else",
            "  echo \"[GlassVault] 操作未完成（exit ${gv_rc}）。\"",
            "fi",
            "exit \"${gv_rc}\"",
        ]
        return (headerLines + indentedBody + footerLines).joined(separator: "\n") + "\n"
    }

    static func runEmbedded(
        _ op: Operation,
        prefix: String = ManagedBrewStore.defaultPrefix,
        ownerUser: String = ManagedBrewStore.defaultOwnerUser,
        ownerHome: String = ManagedBrewStore.defaultOwnerHome,
        timeoutSeconds: UInt64 = 1200,
        onHandleReady: (@Sendable (RunningOperationHandle) -> Void)? = nil,
        onLogUpdated: @escaping @Sendable (String) -> Void,
        onPasswordPrompt: @escaping @Sendable (_ prompt: String, _ reply: @escaping @Sendable (String?) -> Void) -> Void
    ) throws -> OperationResult {
        let scriptText = try renderScript(
            for: op,
            prefix: prefix,
            ownerUser: ownerUser,
            ownerHome: ownerHome
        )
        return try runEmbedded(
            scriptText: scriptText,
            timeoutSeconds: timeoutSeconds,
            onHandleReady: onHandleReady,
            onLogUpdated: onLogUpdated,
            onPasswordPrompt: onPasswordPrompt
        )
    }

    static func runEmbedded(
        scriptText: String,
        timeoutSeconds: UInt64 = 1200,
        onHandleReady: (@Sendable (RunningOperationHandle) -> Void)? = nil,
        onLogUpdated: @escaping @Sendable (String) -> Void,
        onPasswordPrompt: @escaping @Sendable (_ prompt: String, _ reply: @escaping @Sendable (String?) -> Void) -> Void
    ) throws -> OperationResult {
        try FileSecurity.ensurePrivateDirectory(VaultPaths.runtimeDir, mode: 0o700)
        let token = UUID().uuidString.prefix(12).lowercased()
        let scriptPath = "\(VaultPaths.runtimeDir)/GlassVault-Brew-\(token).zsh"
        try FileSecurity.atomicWritePrivateFile(
            Data(scriptText.utf8),
            to: scriptPath,
            mode: 0o700,
            dirMode: 0o700,
            exclusiveCreate: true
        )
        defer { _ = Darwin.unlink(scriptPath) }

        var masterFD: Int32 = -1
        var slaveFD: Int32 = -1
        var ws = winsize(ws_row: 32, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0)
        guard Darwin.openpty(&masterFD, &slaveFD, nil, nil, &ws) == 0,
              masterFD >= 0, slaveFD >= 0 else {
            if masterFD >= 0 { close(masterFD) }
            if slaveFD >= 0 { close(slaveFD) }
            throw BrokerError.sandboxWorkspaceFailed("无法创建内嵌终端会话（openpty 失败）")
        }
        _ = fcntl(masterFD, F_SETFD, FD_CLOEXEC)
        _ = fcntl(slaveFD, F_SETFD, FD_CLOEXEC)

        let handle = RunningOperationHandle()
        var fileActions: posix_spawn_file_actions_t? = nil
        guard posix_spawn_file_actions_init(&fileActions) == 0 else {
            close(masterFD)
            close(slaveFD)
            throw BrokerError.sandboxWorkspaceFailed("posix_spawn_file_actions_init 失败")
        }
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        // Dup2 the PTY slave to stdio; the /usr/bin/perl trampoline invokes TIOCSCTTY before exec'ing zsh.
        let ioOK = posix_spawn_file_actions_addchdir(&fileActions, "/tmp") == 0
            && posix_spawn_file_actions_adddup2(&fileActions, slaveFD, STDIN_FILENO) == 0
            && posix_spawn_file_actions_adddup2(&fileActions, slaveFD, STDOUT_FILENO) == 0
            && posix_spawn_file_actions_adddup2(&fileActions, slaveFD, STDERR_FILENO) == 0
        guard ioOK else {
            close(masterFD)
            close(slaveFD)
            throw BrokerError.sandboxWorkspaceFailed("内嵌终端 stdio 重定向失败")
        }

        var spawnAttr: posix_spawnattr_t? = nil
        guard posix_spawnattr_init(&spawnAttr) == 0 else {
            close(masterFD)
            close(slaveFD)
            throw BrokerError.sandboxWorkspaceFailed("posix_spawnattr_init 失败")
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

        let flags = Int16(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSID)
        guard posix_spawnattr_setsigdefault(&spawnAttr, &defaultSigs) == 0,
              posix_spawnattr_setflags(&spawnAttr, flags) == 0 else {
            close(masterFD)
            close(slaveFD)
            throw BrokerError.sandboxWorkspaceFailed("posix_spawnattr 设置失败")
        }

        // Build clean inherited environment without DYLD_* loader vars.
        let hostEnv = ProcessInfo.processInfo.environment
        var childEnv: [String: String] = [
            "HOME": hostEnv["HOME"] ?? VaultPaths.homeDir,
            "USER": hostEnv["USER"] ?? NSUserName(),
            "LOGNAME": hostEnv["LOGNAME"] ?? (hostEnv["USER"] ?? NSUserName()),
            "SHELL": "/bin/zsh",
            "TERM": "xterm-256color",
            "LANG": hostEnv["LANG"] ?? "en_US.UTF-8",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        ]
        for key in ["http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"] {
            if let v = hostEnv[key], !v.isEmpty {
                childEnv[key] = v
            }
        }

        let argvStrings = [
            "/usr/bin/perl",
            "-e",
            "ioctl(STDIN, 0x20007461, 0); exec @ARGV or exit 127;",
            "--",
            "/bin/zsh",
            "-l",
            scriptPath,
        ]
        var cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) } + [nil]
        var cEnvp: [UnsafeMutablePointer<CChar>?] = childEnv.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer {
            for p in cArgv { if let p { free(p) } }
            for p in cEnvp { if let p { free(p) } }
        }

        var childPID: pid_t = -1
        let spawnRC = cArgv.withUnsafeMutableBufferPointer { argvBuf in
            cEnvp.withUnsafeMutableBufferPointer { envpBuf in
                posix_spawn(&childPID, "/usr/bin/perl", &fileActions, &spawnAttr, argvBuf.baseAddress, envpBuf.baseAddress)
            }
        }
        close(slaveFD)
        guard spawnRC == 0, childPID > 0 else {
            close(masterFD)
            throw BrokerError.sandboxWorkspaceFailed("无法启动内嵌执行进程（errno \(spawnRC)）")
        }

        let curFlags = fcntl(masterFD, F_GETFL)
        if curFlags >= 0 {
            _ = fcntl(masterFD, F_SETFL, curFlags | O_NONBLOCK)
        }
        handle.attach(childPID: childPID, masterFD: masterFD)
        onHandleReady?(handle)

        defer {
            let fdToClose = handle.detachAndClearMasterFD()
            if fdToClose >= 0 { close(fdToClose) }
        }

        var logBuffer = ManagedBrewLogBuffer()
        var lastEmitNs: UInt64 = 0
        let awaitingPassword = OSAllocatedUnfairLock(initialState: false)
        var buf = [UInt8](repeating: 0, count: 4096)
        var utf8Carry = Data()
        var reaped = false
        var waitStatus: Int32 = 0
        var sawEOF = false
        var timedOut = false
        let deadlineNs = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ (timeoutSeconds * 1_000_000_000)

        func decodeUTF8Chunk(_ raw: Data) -> String {
            utf8Carry.append(raw)
            var len = utf8Carry.count
            while len > 0 {
                if let s = String(data: utf8Carry.prefix(len), encoding: .utf8) {
                    utf8Carry.removeFirst(len)
                    return s
                }
                if utf8Carry.count - len >= 3 {
                    // Invalid sequence; decode lossily
                    let s = String(decoding: utf8Carry, as: UTF8.self)
                    utf8Carry.removeAll()
                    return s
                }
                len -= 1
            }
            return ""
        }

        func isSudoPasswordPrompt(_ line: String) -> Bool {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, trimmed.count <= 160 else { return false }
            let lower = trimmed.lowercased()
            if lower.hasSuffix("password:") || lower.hasSuffix("密码:") || lower.hasSuffix("密码：") {
                return true
            }
            if lower.contains("password") && (lower.hasSuffix(":") || lower.hasSuffix("：")) {
                return true
            }
            return false
        }

        while true {
            let nowNs = clock_gettime_nsec_np(CLOCK_MONOTONIC)
            if nowNs >= deadlineNs {
                timedOut = true
                handle.cancel()
                break
            }

            if !sawEOF {
                var pfd = pollfd(fd: masterFD, events: Int16(POLLIN | POLLHUP), revents: 0)
                _ = Darwin.poll(&pfd, 1, 120)
                var gotNewline = false
                var didRead = false
                while true {
                    let n = Darwin.read(masterFD, &buf, buf.count)
                    if n > 0 {
                        didRead = true
                        let chunk = decodeUTF8Chunk(Data(buf[0..<n]))
                        if !chunk.isEmpty {
                            if chunk.contains("\n") { gotNewline = true }
                            logBuffer.appendChunk(chunk)
                        }
                    } else if n == 0 {
                        sawEOF = true
                        break
                    } else {
                        if errno == EAGAIN || errno == EWOULDBLOCK { break }
                        if errno == EINTR { continue }
                        sawEOF = true
                        break
                    }
                }
                if didRead {
                    let tNow = clock_gettime_nsec_np(CLOCK_MONOTONIC)
                    if gotNewline || tNow &- lastEmitNs >= 60_000_000 {
                        lastEmitNs = tNow
                        onLogUpdated(logBuffer.renderedText)
                    }
                }

                // Detect sudo password prompt when PTY echo is disabled.
                let trailing = logBuffer.trailingIncompleteLine
                if !awaitingPassword.withLock({ $0 }), isSudoPasswordPrompt(trailing) {
                    var tio = termios()
                    if tcgetattr(masterFD, &tio) == 0 && (tio.c_lflag & tcflag_t(ECHO)) == 0 {
                        awaitingPassword.withLock { $0 = true }
                        onLogUpdated(logBuffer.renderedText)
                        onPasswordPrompt(trailing.trimmingCharacters(in: .whitespaces)) { pw in
                            if let pw {
                                handle.submitPassword(pw)
                            } else {
                                handle.sendInterrupt()
                                handle.cancel()
                            }
                            awaitingPassword.withLock { $0 = false }
                        }
                    }
                }
            }

            if !reaped {
                let w = waitpid(childPID, &waitStatus, WNOHANG)
                if w == childPID {
                    reaped = true
                }
            }
            if reaped && sawEOF {
                break
            }
            if reaped && !sawEOF {
                // Drain briefly after child exit
                var pfd = pollfd(fd: masterFD, events: Int16(POLLIN), revents: 0)
                if Darwin.poll(&pfd, 1, 50) <= 0 {
                    sawEOF = true
                    break
                }
            }
        }

        if !reaped {
            while true {
                let w = waitpid(childPID, &waitStatus, 0)
                if w == childPID || (w < 0 && errno != EINTR) {
                    break
                }
            }
        }
        if !utf8Carry.isEmpty {
            logBuffer.appendChunk(String(decoding: utf8Carry, as: UTF8.self))
            utf8Carry.removeAll()
        }
        logBuffer.flush()
        onLogUpdated(logBuffer.renderedText)

        let exitCode: Int32
        if (waitStatus & 0x7F) == 0 {
            exitCode = (waitStatus >> 8) & 0xFF
        } else {
            exitCode = 128 + (waitStatus & 0x7F)
        }
        return OperationResult(exitCode: exitCode, timedOut: timedOut, cancelled: handle.wasCancelled)
    }

    static func sweepStaleBrewOpArtifacts(inRuntimeDir runtimeDir: String) {
        var st = stat()
        guard lstat(runtimeDir, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == getuid(),
              let entries = try? FileManager.default.contentsOfDirectory(atPath: runtimeDir) else {
            return
        }
        for name in entries {
            if name.hasPrefix("GlassVault-Brew-")
                || (name.hasPrefix("brew-") && name.hasSuffix(".sock")) {
                _ = Darwin.unlink(runtimeDir + "/" + name)
            }
        }
    }
}
