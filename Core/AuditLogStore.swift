import Darwin
import Foundation
import SQLite3
import os

// MARK: - Audit Models

enum AuditCategory: String, Codable, CaseIterable, Identifiable, Sendable {
    case cli = "CLI"
    case ssh = "SSH"
    case gitSig = "Git"

    var id: String { rawValue }

    var cliToken: String {
        switch self {
        case .cli: return "cli"
        case .ssh: return "ssh"
        case .gitSig: return "git"
        }
    }

    static func fromCLI(_ raw: String) -> AuditCategory? {
        switch raw.lowercased() {
        case "cli": return .cli
        case "ssh": return .ssh
        case "git", "gitsig", "git_sig": return .gitSig
        default: return nil
        }
    }
}

enum AuditOutcome: String, Codable, CaseIterable, Identifiable, Sendable {
    case approvedBiometric = "Touch ID"
    case approvedLease = "授权复用"
    case unlockedDevice = "设备已解锁"
    case approvedBypass = "免验证放行"
    case tamperedBlocked = "封条拦截"
    case policyBlocked = "策略拦截"
    case denied = "已拒绝"
    case error = "失败"

    var id: String { rawValue }
}

struct AuditEvent: Codable, Identifiable, Hashable, Sendable {
    let id: UUID
    let seq: Int
    let timestampEpochMs: Int64
    let category: AuditCategory
    let credential: String
    let target: String
    let outcome: AuditOutcome
    let leaseSummary: String
    let verifiedPrincipal: String
    let caller: String?
    let command: String
    let redactedCount: Int
    let processChain: [ProcessStepRecord]
    let cwd: String

    // Derived only from the displayed fields. Keep the existing JSONL schema.
    private enum CodingKeys: String, CodingKey {
        case id, seq, timestampEpochMs, category, credential, target, outcome, leaseSummary
        case verifiedPrincipal, caller, command, redactedCount, processChain, cwd
    }

    fileprivate var displayCaller: String?
    fileprivate var searchFields: String?
    private(set) var formattedTimestamp: String = ""
    private(set) var tableCommandPreview: String = ""
    fileprivate var cachedIsAIAgent: Bool?

    fileprivate static func formatEpochMsForDisplay(_ epochMs: Int64) -> String {
        var sec = time_t(epochMs / 1000)
        var tmVal = tm()
        localtime_r(&sec, &tmVal)
        return String(
            format: "%02d-%02d %02d:%02d:%02d",
            Int(tmVal.tm_mon + 1),
            Int(tmVal.tm_mday),
            Int(tmVal.tm_hour),
            Int(tmVal.tm_min),
            Int(tmVal.tm_sec)
        )
    }

    fileprivate static func makeSingleLineTablePreview(_ raw: String) -> String {
        let maxChars = 180
        let hasNewline = raw.utf8.contains { $0 == 0x0A || $0 == 0x0D || $0 == 0x09 }
        if !hasNewline && raw.utf8.count <= maxChars {
            // Share raw's buffer directly via Swift String CoW (zero heap allocation)
            return raw
        }
        var out = ""
        out.reserveCapacity(min(raw.utf8.count, maxChars + 4))
        var count = 0
        var prevSpace = false
        for ch in raw {
            if ch == "\n" || ch == "\r" || ch == "\t" {
                if !prevSpace && !out.isEmpty {
                    out.append(" ")
                    prevSpace = true
                    count += 1
                }
            } else {
                out.append(ch)
                prevSpace = (ch == " ")
                count += 1
            }
            if count >= maxChars {
                out.append("…")
                break
            }
        }
        return out
    }

    fileprivate mutating func prepareForDisplay() {
        let label = resolvedCallerDisplay
        displayCaller = label
        formattedTimestamp = Self.formatEpochMsForDisplay(timestampEpochMs)
        tableCommandPreview = Self.makeSingleLineTablePreview(command)
        cachedIsAIAgent = (label == "Agent" || ProcessInspector.isKnownAIAgentCallerLabel(label) || verifiedPrincipal.lowercased().hasPrefix("agent:"))
        let chainSearch = processChain.map { "\($0.exe) \($0.argv.joined(separator: " "))" }.joined(separator: " ")
        searchFields = "\(label) \(credential) \(command) \(target) \(cwd) \(verifiedPrincipal) \(chainSearch)".lowercased()
    }

    func matchesSearch(_ normalizedText: String) -> Bool {
        normalizedText.isEmpty || searchFields?.contains(normalizedText) == true
    }

    var timestamp: Date {
        Date(timeIntervalSince1970: TimeInterval(timestampEpochMs) / 1000.0)
    }

    var resolvedCallerDisplay: String {
        if let displayCaller { return displayCaller }
        if let c = caller, !c.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return ProcessInspector.normalizeCallerDisplayLabel(c)
        }
        return "未知来源"
    }

    var isAIAgentCaller: Bool {
        if let cachedIsAIAgent { return cachedIsAIAgent }
        let label = resolvedCallerDisplay
        if label == "Agent" || ProcessInspector.isKnownAIAgentCallerLabel(label) {
            return true
        }
        return verifiedPrincipal.lowercased().hasPrefix("agent:")
    }
}

// MARK: - SE-Encrypted & Per-Day Hash-Chained SQLite3 Audit Log Store (`audit.sqlite`, `GVA1`)

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

final class AuditLogStore: ObservableObject {
    @Published private(set) var events: [AuditEvent] = [] {
        didSet { eventsRevision &+= 1 }
    }
    private(set) var eventsRevision = UInt64.zero
    private(set) var displayedClearGeneration = UInt64.zero
    private(set) var displayedLoadFailed = false
    private(set) var displayedTamperReason: String? = nil

    let logPath: String
    let keyProvider: AuditLogKeyProvider
    let retentionDays: Int
    let maxEntries: Int
    let readOnly: Bool

    private let lineEncoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }()

    private struct Entry {
        let event: AuditEvent
        let dayKey: Int
        var entryHash: Data
    }

    private struct State {
        var db: OpaquePointer? = nil
        var chronological: [Entry] = []
        var lastHashByDay: [Int: Data] = [:]
        var lastSeq: Int = 0
        var lastPrunedDayKey: Int = 0
        var pendingExpiredPrune = false
        var cipher: AuditLogCipher? = nil
        var persistedFile: FileIdentity? = nil
        var publicationPending = false
        var clearGeneration = UInt64.zero
        var failedToLoad = false
        var tamperReason: String? = nil
    }

    private static let maxDatabaseBytes: Int64 = 32 * 1024 * 1024
    private static let maxRecordJSONBytes = 1 * 1024 * 1024
    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private let publicationQueue = DispatchQueue(label: "GlassVault.audit.publication", qos: .userInitiated)

    var loadFailed: Bool {
        stateLock.withLockUnchecked { $0.failedToLoad }
    }
    var tamperReason: String? {
        stateLock.withLockUnchecked { $0.tamperReason }
    }

    init(
        logPath: String = VaultPaths.auditLogPath,
        keyProvider: AuditLogKeyProvider? = nil,
        retentionDays: Int = 30,
        maxEntries: Int = 10_000,
        readOnly: Bool = false
    ) {
        self.logPath = logPath
        self.keyProvider = keyProvider ?? .hardwareSE(keyPath: AuditLogKeyProvider.defaultKeyPath(forLogPath: logPath))
        self.retentionDays = max(1, retentionDays)
        self.maxEntries = max(10, maxEntries)
        self.readOnly = readOnly
        load()
        let (failed, tamper) = stateLock.withLockUnchecked { ($0.failedToLoad, $0.tamperReason) }
        displayedLoadFailed = failed
        displayedTamperReason = tamper
        if let tamper {
            SafeLog.error(category: "audit", "audit database integrity verification failed", detail: tamper)
        } else if failed {
            SafeLog.warning(category: "audit", "audit database unavailable, persistence disabled until recovery")
        }
    }

    deinit {
        stateLock.withLockUnchecked { state in
            if let db = state.db {
                sqlite3_close_v2(db)
                state.db = nil
            }
        }
    }

    private func cutoffEpochMs(now: Date = Date()) -> Int64 {
        let cutoff = now.timeIntervalSince1970 - TimeInterval(retentionDays) * 86_400.0
        return Int64(cutoff * 1000.0)
    }

    private static func verifyPrivateRegularOrMissing(at path: String, maxBytes: Int64?) -> (exists: Bool, identity: FileIdentity?, valid: Bool) {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            return (false, nil, errno == ENOENT)
        }
        let isRegular = (st.st_mode & S_IFMT) == S_IFREG
        let isPrivate = st.st_uid == getuid() && (st.st_mode & 0o077) == 0 && st.st_nlink == 1
        let sizeOK = maxBytes.map { st.st_size <= $0 } ?? true
        return (true, FileIdentity.fromStat(st), isRegular && isPrivate && sizeOK)
    }

    private static func tightenSidecarPermissions(dbPath: String) {
        for suffix in ["-wal", "-shm"] {
            let sidecar = dbPath + suffix
            var st = stat()
            if lstat(sidecar, &st) == 0,
               (st.st_mode & S_IFMT) == S_IFREG,
               st.st_uid == getuid(),
               st.st_nlink == 1 {
                if (st.st_mode & 0o077) != 0 {
                    _ = chmod(sidecar, 0o600)
                }
            }
        }
    }

    private func openDatabaseLocked(_ state: inout State, createIfMissing: Bool) throws -> OpaquePointer {
        if let existing = state.db {
            return existing
        }

        let dir = (logPath as NSString).deletingLastPathComponent
        let fileName = (logPath as NSString).lastPathComponent
        let dirFD = try FileSecurity.openVerifiedPrivateDirectory(dir, mode: 0o700)
        defer { close(dirFD) }

        let mainCheck = Self.verifyPrivateRegularOrMissing(at: logPath, maxBytes: Self.maxDatabaseBytes)
        guard mainCheck.valid else {
            throw FileSecurityError.disallowedSecretPath(logPath)
        }
        for suffix in ["-wal", "-shm"] {
            let sc = Self.verifyPrivateRegularOrMissing(at: logPath + suffix, maxBytes: Self.maxDatabaseBytes)
            guard sc.valid else {
                throw FileSecurityError.disallowedSecretPath(logPath + suffix)
            }
        }

        var identity = mainCheck.identity
        if !mainCheck.exists {
            guard !readOnly, createIfMissing else {
                throw FileSecurityError.disallowedSecretPath(logPath)
            }
            let fd = openat(dirFD, fileName, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            if fd >= 0 {
                var st = stat()
                let statOK = (fstat(fd, &st) == 0)
                close(fd)
                guard statOK else { throw FileSecurityError.writeFailed(logPath, errno) }
                identity = FileIdentity.fromStat(st)
            } else if errno == EEXIST {
                let recheck = Self.verifyPrivateRegularOrMissing(at: logPath, maxBytes: Self.maxDatabaseBytes)
                guard recheck.exists, recheck.valid, let id = recheck.identity else {
                    throw FileSecurityError.disallowedSecretPath(logPath)
                }
                identity = id
            } else {
                throw FileSecurityError.writeFailed(logPath, errno)
            }
        }

        var handle: OpaquePointer? = nil
        let flags = (readOnly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE) | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(logPath, &handle, flags, nil)
        guard rc == SQLITE_OK, let db = handle else {
            if let handle { sqlite3_close_v2(handle) }
            throw AuditCipherError.invalidEnvelopeFormat
        }

        do {
            try Self.execSQL(db, "PRAGMA busy_timeout = 5000;")
            if readOnly {
                try Self.execSQL(db, "PRAGMA query_only = ON;")
            } else {
                try Self.execSQL(db, "PRAGMA temp_store = MEMORY;")
                try Self.execSQL(db, "PRAGMA secure_delete = ON;")
                if createIfMissing {
                    try Self.execSQL(db, "PRAGMA journal_mode = WAL;")
                    try Self.execSQL(db, "PRAGMA synchronous = FULL;")
                    try Self.execSQL(db, """
                        CREATE TABLE IF NOT EXISTS audit_events (
                            seq        INTEGER PRIMARY KEY,
                            day_key    INTEGER NOT NULL,
                            prev_hash  BLOB NOT NULL,
                            entry_hash BLOB NOT NULL,
                            payload    BLOB NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS idx_audit_day ON audit_events(day_key);
                        """)
                }
            }
        } catch {
            sqlite3_close_v2(db)
            throw error
        }

        if !readOnly {
            Self.tightenSidecarPermissions(dbPath: logPath)
        }
        var postOpenStat = stat()
        if lstat(logPath, &postOpenStat) == 0 {
            identity = FileIdentity.fromStat(postOpenStat)
        }
        state.db = db
        state.persistedFile = identity
        return db
    }

    private static func execSQL(_ db: OpaquePointer, _ sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>? = nil
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if let errMsg { sqlite3_free(errMsg) }
        guard rc == SQLITE_OK else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
    }

    private static func bindBlob(_ stmt: OpaquePointer, index: Int32, data: Data) throws {
        let rc = data.withUnsafeBytes { raw in
            sqlite3_bind_blob(stmt, index, raw.baseAddress, Int32(raw.count), sqliteTransient)
        }
        guard rc == SQLITE_OK else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
    }

    private static func columnData(_ stmt: OpaquePointer, index: Int32) -> Data {
        let count = Int(sqlite3_column_bytes(stmt, index))
        guard count > 0, let ptr = sqlite3_column_blob(stmt, index) else {
            return Data()
        }
        return Data(bytes: ptr, count: count)
    }

    private func verifyInodeMatchesLocked(_ state: State) -> Bool {
        guard let expected = state.persistedFile else { return true }
        var st = stat()
        guard lstat(logPath, &st) == 0 else { return false }
        let isRegular = (st.st_mode & S_IFMT) == S_IFREG
        let isPrivate = st.st_uid == getuid() && (st.st_mode & 0o077) == 0 && st.st_nlink == 1
        // Under SQLite WAL mode, auto-checkpoint and crash recovery legitimately mutate main DB
        // mtime/size on the SAME inode. Enforce immutable (dev, inode) + strict private regular-file
        // attributes while letting GVA1 row-level HMAC/AEAD chains detect any content tampering.
        let sameInode = (st.st_dev == expected.dev && UInt64(st.st_ino) == expected.inode)
        return isRegular && isPrivate && sameInode && st.st_size <= Self.maxDatabaseBytes
    }

    // Strictly validates every row in `audit_events` along its per-day `GVA1` encrypted hash chain.
    // Any corrupt DB, missing key, ciphertext tampering, row deletion, reordering, or day-bucket swap fails closed.
    private func load() {
        var st = stat()
        guard lstat(logPath, &st) == 0 else {
            stateLock.withLockUnchecked { $0.failedToLoad = (errno != ENOENT) }
            return
        }
        let check = Self.verifyPrivateRegularOrMissing(at: logPath, maxBytes: Self.maxDatabaseBytes)
        guard check.valid else {
            stateLock.withLockUnchecked { state in
                state.failedToLoad = true
                if (st.st_mode & S_IFMT) == S_IFREG && st.st_nlink == 1 && st.st_size > Self.maxDatabaseBytes {
                    state.tamperReason = "审计数据库超过 32 MB 上限或被异常填充"
                }
            }
            return
        }
        if st.st_size == 0 {
            stateLock.withLockUnchecked { $0.persistedFile = check.identity }
            return
        }

        let cutoffMs = cutoffEpochMs()
        let cutoffDayKey = AuditLogCipher.utcDayKey(forEpochMs: cutoffMs)
        let decoder = JSONDecoder()

        let loadedEvents: [AuditEvent] = stateLock.withLockUnchecked { state in
            let db: OpaquePointer
            do {
                db = try openDatabaseLocked(&state, createIfMissing: false)
            } catch {
                state.failedToLoad = true
                state.tamperReason = "审计数据库无法打开或权限异常（疑似被篡改）"
                return []
            }

            var stmt: OpaquePointer? = nil
            let sql = "SELECT seq, day_key, prev_hash, entry_hash, payload FROM audit_events ORDER BY seq ASC;"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let query = stmt else {
                state.failedToLoad = true
                state.tamperReason = "审计数据库结构损坏或非法的 GVA1 数据库文件"
                sqlite3_close_v2(db)
                state.db = nil
                return []
            }
            defer { sqlite3_finalize(query) }

            var cipher: AuditLogCipher? = nil
            var lastHashByDay: [Int: Data] = [:]
            var parsed: [Entry] = []
            var maxSeq = 0
            var hasExpiredDays = false

            while true {
                let stepRC = sqlite3_step(query)
                if stepRC == SQLITE_DONE {
                    break
                }
                guard stepRC == SQLITE_ROW else {
                    state.chronological.removeAll()
                    state.lastHashByDay.removeAll()
                    state.failedToLoad = true
                    state.tamperReason = "审计数据库读取中断（疑似损坏或被篡改）"
                    sqlite3_close_v2(db)
                    state.db = nil
                    return []
                }

                if cipher == nil {
                    do {
                        cipher = try AuditLogCipher.open(provider: keyProvider, createIfMissing: false)
                    } catch {
                        state.chronological.removeAll()
                        state.lastHashByDay.removeAll()
                        state.failedToLoad = true
                        state.tamperReason = error.localizedDescription
                        sqlite3_close_v2(db)
                        state.db = nil
                        return []
                    }
                }

                let seq64 = sqlite3_column_int64(query, 0)
                let dayKey64 = sqlite3_column_int64(query, 1)
                let prevHash = Self.columnData(query, index: 2)
                let entryHash = Self.columnData(query, index: 3)
                let payload = Self.columnData(query, index: 4)

                do {
                    guard seq64 > 0, seq64 < Int64(Int.max), dayKey64 > 0, dayKey64 < Int64(Int32.max) else {
                        throw AuditCipherError.invalidEnvelopeFormat
                    }
                    let seq = Int(seq64)
                    let dayKey = Int(dayKey64)
                    let expectedPrev = lastHashByDay[dayKey] ?? AuditLogCipher.zeroHash
                    var plainJSON = try cipher!.openRow(
                        seq: seq,
                        dayKey: dayKey,
                        prevHash: prevHash,
                        entryHash: entryHash,
                        payload: payload,
                        expectedPrevHash: expectedPrev
                    )
                    defer { zeroData(&plainJSON) }

                    var event = try decoder.decode(AuditEvent.self, from: plainJSON)
                    guard event.seq == seq else {
                        throw AuditCipherError.sequenceMismatch
                    }
                    guard AuditLogCipher.utcDayKey(forEpochMs: event.timestampEpochMs) == dayKey else {
                        throw AuditCipherError.dayBucketMismatch
                    }

                    lastHashByDay[dayKey] = entryHash
                    if seq > maxSeq { maxSeq = seq }

                    if dayKey < cutoffDayKey {
                        hasExpiredDays = true
                    } else if event.timestampEpochMs >= cutoffMs {
                        event.prepareForDisplay()
                        parsed.append(Entry(event: event, dayKey: dayKey, entryHash: entryHash))
                    }
                } catch {
                    state.chronological.removeAll()
                    state.lastHashByDay.removeAll()
                    state.failedToLoad = true
                    state.tamperReason = error.localizedDescription
                    sqlite3_close_v2(db)
                    state.db = nil
                    return []
                }
            }

            if parsed.count > maxEntries {
                parsed.removeFirst(parsed.count - maxEntries)
            }
            var postLoadStat = stat()
            if lstat(logPath, &postLoadStat) == 0 {
                state.persistedFile = FileIdentity.fromStat(postLoadStat)
            }
            if readOnly, let openDB = state.db {
                sqlite3_close_v2(openDB)
                state.db = nil
            }
            state.cipher = cipher
            state.chronological = parsed
            state.lastHashByDay = lastHashByDay
            state.lastSeq = maxSeq
            state.pendingExpiredPrune = hasExpiredDays
            return state.chronological.reversed().map(\.event)
        }
        events = loadedEvents
    }

    private func insertRow(_ db: OpaquePointer, seq: Int, dayKey: Int, prevHash: Data, entryHash: Data, payload: Data) throws {
        var stmt: OpaquePointer? = nil
        let sql = "INSERT INTO audit_events(seq, day_key, prev_hash, entry_hash, payload) VALUES (?, ?, ?, ?, ?);"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let insert = stmt else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
        defer { sqlite3_finalize(insert) }
        sqlite3_bind_int64(insert, 1, Int64(seq))
        sqlite3_bind_int64(insert, 2, Int64(dayKey))
        try Self.bindBlob(insert, index: 3, data: prevHash)
        try Self.bindBlob(insert, index: 4, data: entryHash)
        try Self.bindBlob(insert, index: 5, data: payload)
        guard sqlite3_step(insert) == SQLITE_DONE else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
    }

    private func deleteDay(_ db: OpaquePointer, dayKey: Int) throws {
        var stmt: OpaquePointer? = nil
        guard sqlite3_prepare_v2(db, "DELETE FROM audit_events WHERE day_key = ?;", -1, &stmt, nil) == SQLITE_OK, let del = stmt else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
        defer { sqlite3_finalize(del) }
        sqlite3_bind_int64(del, 1, Int64(dayKey))
        guard sqlite3_step(del) == SQLITE_DONE else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
    }

    private func deleteDaysOlderThan(_ db: OpaquePointer, cutoffDayKey: Int) throws {
        var stmt: OpaquePointer? = nil
        guard sqlite3_prepare_v2(db, "DELETE FROM audit_events WHERE day_key < ?;", -1, &stmt, nil) == SQLITE_OK, let del = stmt else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
        defer { sqlite3_finalize(del) }
        sqlite3_bind_int64(del, 1, Int64(cutoffDayKey))
        guard sqlite3_step(del) == SQLITE_DONE else {
            throw AuditCipherError.invalidEnvelopeFormat
        }
    }

    /// Re-chains ONLY the single boundary `day_key` when `maxEntries` drops rows mid-day.
    /// Normal 30-day rolling expiration deletes entire days via `day_key < cutoffDayKey` and NEVER calls this.
    private func rechainSingleDay(_ db: OpaquePointer, dayKey: Int, state: inout State, cipher: AuditLogCipher) throws {
        try deleteDay(db, dayKey: dayKey)
        var prevHash = AuditLogCipher.zeroHash
        for idx in state.chronological.indices where state.chronological[idx].dayKey == dayKey {
            var plain = try lineEncoder.encode(state.chronological[idx].event)
            defer { zeroData(&plain) }
            let sealed = try cipher.sealRow(
                plaintextJSON: plain,
                seq: state.chronological[idx].event.seq,
                dayKey: dayKey,
                prevHash: prevHash
            )
            try insertRow(
                db,
                seq: state.chronological[idx].event.seq,
                dayKey: dayKey,
                prevHash: prevHash,
                entryHash: sealed.entryHash,
                payload: sealed.payload
            )
            state.chronological[idx].entryHash = sealed.entryHash
            prevHash = sealed.entryHash
        }
        state.lastHashByDay[dayKey] = prevHash
    }

    @discardableResult
    func record(
        category: AuditCategory,
        credential: String,
        target: String,
        outcome: AuditOutcome,
        leaseSummary: String,
        verifiedPrincipal: String,
        invocation: ProcessInvocationSnapshot,
        timestamp: Date = Date()
    ) -> AuditEvent {
        let tsMs = Int64(timestamp.timeIntervalSince1970 * 1000.0)
        let dayKey = AuditLogCipher.utcDayKey(forEpochMs: tsMs)
        let cutoffMs = cutoffEpochMs()
        let cutoffDayKey = AuditLogCipher.utcDayKey(forEpochMs: cutoffMs)

        let (event, shouldPublish): (AuditEvent, Bool) = stateLock.withLockUnchecked { state in
            let seq = state.lastSeq >= Int.max - 1 ? 1 : state.lastSeq + 1
            let cleanCaller = invocation.caller.trimmingCharacters(in: .whitespacesAndNewlines)
            var event = AuditEvent(
                id: UUID(),
                seq: seq,
                timestampEpochMs: tsMs,
                category: category,
                credential: credential,
                target: target,
                outcome: outcome,
                leaseSummary: leaseSummary,
                verifiedPrincipal: verifiedPrincipal,
                caller: cleanCaller.isEmpty ? nil : ProcessInspector.normalizeCallerDisplayLabel(cleanCaller),
                command: invocation.command,
                redactedCount: invocation.redactedCount,
                processChain: invocation.processChain,
                cwd: invocation.cwd
            )
            event.prepareForDisplay()
            guard tsMs >= cutoffMs,
                  var plainJSON = try? lineEncoder.encode(event),
                  plainJSON.count <= Self.maxRecordJSONBytes else {
                return (event, false)
            }
            defer { zeroData(&plainJSON) }

            state.lastSeq = seq
            let prevHash = state.lastHashByDay[dayKey] ?? AuditLogCipher.zeroHash

            if !readOnly && !state.failedToLoad {
                do {
                    if state.persistedFile != nil && !verifyInodeMatchesLocked(state) {
                        throw FileSecurityError.disallowedSecretPath(logPath)
                    }
                    let cipher: AuditLogCipher
                    if let existing = state.cipher {
                        cipher = existing
                    } else {
                        let opened = try AuditLogCipher.open(provider: keyProvider, createIfMissing: true)
                        state.cipher = opened
                        cipher = opened
                    }
                    let db = try openDatabaseLocked(&state, createIfMissing: true)
                    let sealed = try cipher.sealRow(
                        plaintextJSON: plainJSON,
                        seq: seq,
                        dayKey: dayKey,
                        prevHash: prevHash
                    )

                    state.chronological.append(Entry(event: event, dayKey: dayKey, entryHash: sealed.entryHash))
                    state.lastHashByDay[dayKey] = sealed.entryHash

                    var droppedFullDays = Set<Int>()
                    var partialBoundaryDay: Int? = nil
                    if state.chronological.count > maxEntries {
                        let dropCount = state.chronological.count - maxEntries
                        let dropped = state.chronological.prefix(dropCount)
                        state.chronological.removeFirst(dropCount)
                        let survivingDays = Set(state.chronological.map(\.dayKey))
                        for item in dropped {
                            if survivingDays.contains(item.dayKey) {
                                partialBoundaryDay = item.dayKey
                            } else {
                                droppedFullDays.insert(item.dayKey)
                            }
                        }
                        for fullDay in droppedFullDays {
                            state.lastHashByDay.removeValue(forKey: fullDay)
                        }
                    }

                    let shouldPruneExpired = state.pendingExpiredPrune || state.lastPrunedDayKey != cutoffDayKey
                    if shouldPruneExpired {
                        state.chronological.removeAll { $0.dayKey < cutoffDayKey }
                        state.lastHashByDay = state.lastHashByDay.filter { $0.key >= cutoffDayKey }
                    }

                    try Self.execSQL(db, "BEGIN IMMEDIATE;")
                    do {
                        try insertRow(
                            db,
                            seq: seq,
                            dayKey: dayKey,
                            prevHash: prevHash,
                            entryHash: sealed.entryHash,
                            payload: sealed.payload
                        )
                        if shouldPruneExpired {
                            try deleteDaysOlderThan(db, cutoffDayKey: cutoffDayKey)
                        }
                        for fullDay in droppedFullDays where fullDay >= cutoffDayKey {
                            try deleteDay(db, dayKey: fullDay)
                        }
                        if let boundaryDay = partialBoundaryDay, boundaryDay >= cutoffDayKey {
                            try rechainSingleDay(db, dayKey: boundaryDay, state: &state, cipher: cipher)
                        }
                        try Self.execSQL(db, "COMMIT;")
                    } catch {
                        _ = try? Self.execSQL(db, "ROLLBACK;")
                        throw error
                    }

                    state.pendingExpiredPrune = false
                    state.lastPrunedDayKey = cutoffDayKey
                    Self.tightenSidecarPermissions(dbPath: logPath)
                    var postStat = stat()
                    if lstat(logPath, &postStat) == 0 {
                        state.persistedFile = FileIdentity.fromStat(postStat)
                    }
                } catch {
                    // Preserve on-disk evidence and keep new records in memory only.
                    state.failedToLoad = true
                    if let db = state.db {
                        sqlite3_close_v2(db)
                        state.db = nil
                    }
                    if state.chronological.last?.event.id != event.id {
                        state.chronological.append(Entry(event: event, dayKey: dayKey, entryHash: prevHash))
                    }
                    SafeLog.error(category: "audit", "audit database persistence failed", detail: error.localizedDescription)
                }
            } else {
                state.chronological.append(Entry(event: event, dayKey: dayKey, entryHash: prevHash))
                if state.chronological.count > maxEntries {
                    state.chronological.removeFirst(state.chronological.count - maxEntries)
                }
            }

            let publish = markPublicationPending(&state)
            return (event, publish)
        }
        if shouldPublish {
            dispatchPublication()
        }
        return event
    }

    @discardableResult
    func clearHistory() -> Bool {
        let (ok, shouldPublish): (Bool, Bool) = stateLock.withLockUnchecked { state in
            let dir = (logPath as NSString).deletingLastPathComponent
            let name = (logPath as NSString).lastPathComponent
            guard let dirFD = try? FileSecurity.openVerifiedPrivateDirectory(dir) else { return (false, false) }
            defer { close(dirFD) }

            if let db = state.db {
                sqlite3_close_v2(db)
                state.db = nil
            }
            guard unlinkat(dirFD, name, 0) == 0 || errno == ENOENT else { return (false, false) }
            _ = unlinkat(dirFD, name + "-wal", 0)
            _ = unlinkat(dirFD, name + "-shm", 0)

            state.chronological.removeAll()
            state.lastHashByDay.removeAll()
            state.lastSeq = 0
            state.lastPrunedDayKey = 0
            state.pendingExpiredPrune = false
            state.persistedFile = nil
            state.failedToLoad = false
            state.tamperReason = nil
            state.clearGeneration &+= 1
            return (true, markPublicationPending(&state))
        }
        if shouldPublish {
            dispatchPublication()
        }
        return ok
    }

    func snapshot() -> [AuditEvent] {
        stateLock.withLockUnchecked { $0.chronological.reversed().map(\.event) }
    }

    func formatCLIHistory(limit: Int = 30, category: AuditCategory? = nil, credential: String? = nil, asJSON: Bool = false) -> String {
        let entries = stateLock.withLockUnchecked { $0.chronological }
        let search = credential?.lowercased()
        let filtered = entries.reversed().lazy.map(\.event).filter { ev in
            if let cat = category, ev.category != cat { return false }
            if let cred = search, !cred.isEmpty {
                if !ev.credential.lowercased().contains(cred) { return false }
            }
            return true
        }
        let slice = Array(filtered.prefix(max(1, limit)))

        if asJSON {
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let data = try? enc.encode(slice), let str = String(data: data, encoding: .utf8) {
                return str + "\n"
            }
            return "[]\n"
        }

        if entries.isEmpty {
            return "glassvault: no audit history entries\n"
        }

        var lines: [String] = ["[Audit] local \(retentionDays)-day SE-encrypted SQLite log (\(entries.count) total)"]
        if slice.isEmpty {
            lines.append("(no matching entries)")
            return lines.joined(separator: "\n") + "\n"
        }

        let df = DateFormatter()
        df.dateFormat = "MM-dd HH:mm:ss"
        for ev in slice {
            let ts = df.string(from: ev.timestamp)
            let redactTag = ev.redactedCount > 0 ? " [redacted:\(ev.redactedCount)]" : ""
            let credential = AuditSanitizer.stripControlChars(ev.credential)
            let caller = AuditSanitizer.stripControlChars(ev.resolvedCallerDisplay)
            let command = AuditSanitizer.stripControlChars(ev.command)
            lines.append("#\(ev.seq)\t\(ts)\t[\(ev.category.rawValue)]\t\(ev.outcome.rawValue)\t\(caller)\t\(credential)\t\(command)\(redactTag)")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    // Build the presentation snapshot off the main thread.
    private func markPublicationPending(_ state: inout State) -> Bool {
        guard !state.publicationPending else { return false }
        state.publicationPending = true
        return true
    }

    private func dispatchPublication() {
        // Coalesce writes until the UI is ready instead of queuing full arrays.
        DispatchQueue.main.async { [weak self] in
            self?.publicationQueue.async { [weak self] in self?.preparePublication() }
        }
    }

    private func preparePublication() {
        let (generation, failed, tamper, entries) = stateLock.withLockUnchecked { state -> (UInt64, Bool, String?, [Entry]) in
            state.publicationPending = false
            return (state.clearGeneration, state.failedToLoad, state.tamperReason, state.chronological)
        }

        let rows = entries.reversed().map(\.event)
        let stillCurrent = stateLock.withLockUnchecked { state in
            generation == state.clearGeneration
        }
        guard stillCurrent else { return }
        DispatchQueue.main.async { [weak self] in
            self?.displayedLoadFailed = failed
            self?.displayedTamperReason = tamper
            self?.displayedClearGeneration = generation
            self?.events = rows
        }
    }
}
