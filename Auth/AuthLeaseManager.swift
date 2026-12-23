import AppKit
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security
import os

// MARK: - Lease Models & HUD/Notification Hooks

enum LeaseKind: String, Codable, Sendable {
    case sshKey
    case cliSecret
}

struct LeaseResource: Hashable, Sendable {
    /// Canonical two-slot per-credential lease key (`<baseKey>|terminal` or `<baseKey>|agent`).
    /// Never includes remote host, git action, or ciphertext hash in `key`, guaranteeing at most
    /// two active leases (`常规终端` and `Agent`) per credential without stacking.
    let key: String
    /// Base resource identifier (`ssh:<keyID>` or `cli:<canonicalPath>`) for bulk locking and UI grouping.
    let baseKey: String
    let kind: LeaseKind
    let displayName: String
    /// Optional `.vlt` ciphertext & hardware identity digests validated against the active `LeaseEntry`
    /// so unauthorized external file replacement evicts the slot in-place instead of stacking a new slot.
    let expectedCiphertextSHA256: String?
    let expectedIdentitySHA256: String?

    init(
        key: String,
        baseKey: String,
        kind: LeaseKind,
        displayName: String,
        expectedCiphertextSHA256: String? = nil,
        expectedIdentitySHA256: String? = nil
    ) {
        self.key = key
        self.baseKey = baseKey
        self.kind = kind
        self.displayName = displayName
        self.expectedCiphertextSHA256 = expectedCiphertextSHA256
        self.expectedIdentitySHA256 = expectedIdentitySHA256
    }

    static func canonicalCallerSlot(_ raw: String) -> String {
        if raw == "whitelist" {
            return "whitelist"
        }
        if raw == "agent" || raw.hasPrefix("agent:") {
            return "agent"
        }
        if raw == "terminal" || raw.hasPrefix("terminal:") {
            return "terminal"
        }
        return "unverified"
    }

    static func sshKey(id: UUID, name: String, callerCategory: String) -> LeaseResource {
        let base = "ssh:\(id.uuidString)"
        let slot = canonicalCallerSlot(callerCategory)
        return LeaseResource(
            key: "\(base)|\(slot)",
            baseKey: base,
            kind: .sshKey,
            displayName: name
        )
    }

    static func cliSecret(
        canonicalPath: String,
        ciphertextSHA256: String,
        identitySHA256: String,
        callerCategory: String,
        displayNameOverride: String? = nil
    ) -> LeaseResource {
        let base = "cli:\(canonicalPath)"
        let slot = canonicalCallerSlot(callerCategory)
        let fallbackName = (URL(fileURLWithPath: canonicalPath).lastPathComponent as NSString).deletingPathExtension
        let name = (displayNameOverride?.isEmpty == false) ? displayNameOverride! : fallbackName
        return LeaseResource(
            key: "\(base)|\(slot)",
            baseKey: base,
            kind: .cliSecret,
            displayName: name,
            expectedCiphertextSHA256: ciphertextSHA256,
            expectedIdentitySHA256: identitySHA256
        )
    }
}

struct LeaseSnapshot: Identifiable, Equatable, Sendable {
    var id: UUID { leaseID }
    let leaseID: UUID
    let resourceKey: String
    let baseKey: String
    let kind: LeaseKind
    let displayName: String
    let unlockedAt: Date
    let expiresAt: Date
    let remainingSeconds: Int

    var callerCategoryTitle: String {
        let slot = resourceKey.split(separator: "|").last.map(String.init) ?? ""
        if slot == "whitelist" { return "白名单共享" }
        return (slot == "agent" || slot.hasPrefix("agent:")) ? "Agent" : "常规终端"
    }
}

struct GlobalBypassSnapshot: Equatable, Sendable {
    let bypassID: UUID
    let startedAt: Date
    let monotonicExpirationNs: UInt64

    var remainingSeconds: Int {
        let now = clock_gettime_nsec_np(CLOCK_MONOTONIC)
        guard now < monotonicExpirationNs else { return 0 }
        return Int((monotonicExpirationNs - now + 999_999_999) / 1_000_000_000)
    }
    let duration: TimeInterval
    let callCount: Int
    let lastUsedAt: Date?
}

struct PreparedAuthContext {
    let context: LAContext
    let didEvaluatePolicy: Bool
    let leaseID: UUID
    let flightID: UUID?
    let cachedLeaseID: UUID?
    let usedGlobalBypassID: UUID?
    let resource: LeaseResource
    let effectiveTTL: TimeInterval
    let shouldRememberTTL: Bool
    let capturedGlobalGeneration: UInt64
    let capturedBaseGeneration: UInt64
    let capturedSettingsGeneration: UInt64
    let requestDeadline: DispatchTime
    let callerDisplay: String
    let notificationTitle: String?
}

enum AuthLeaseError: LocalizedError {
    case authenticationCancelled(String)
    case authenticationTimedOut
    case revokedDuringAuthentication
    case policyUnavailable(String)

    var errorDescription: String? {
        switch self {
        case .authenticationCancelled(let m): return "Authentication cancelled or denied: \(m)"
        case .authenticationTimedOut: return "Authentication timed out"
        case .revokedDuringAuthentication: return "Authentication revoked by lock event"
        case .policyUnavailable(let m): return "Authentication policy unavailable: \(m)"
        }
    }
}

enum ApprovalPresentationResult: Sendable {
    case mounted
    case evaluatedRemotely(ok: Bool, errorCode: Int?, errorDomain: String?, errorMessage: String?)
    case cancelled
    case failed(String)
}

struct ApprovalPresentationRequest {
    let kind: LeaseKind
    let badge: String
    let primaryTitle: String
    let secondaryDetail: String
    let footerText: String
    let context: LAContext
    var policy: LAPolicy = .deviceOwnerAuthenticationWithBiometrics
    var localizedReason: String = ""
    let initialTTL: TimeInterval
    let canCacheLease: Bool
    let allowPasswordFallback: Bool
    let isCompanionOnly: Bool
    var isCompanionAvailable: Bool = false
    var promptHintText: String? = nil
    var secCodeBadgeText: String? = nil
    var secCodeVerified: Bool = false
    let onTTLChanged: (TimeInterval) -> Void
    let onCancel: () -> Void
    var onDenyAndBlacklist: (() -> Void)? = nil
    let onRequestPasswordFallback: () -> Void
}

protocol AuthFeedbackDelegate: AnyObject {
    func presentEmbeddedApproval(
        _ request: ApprovalPresentationRequest,
        onResult: @escaping (ApprovalPresentationResult) -> Void
    ) -> UInt64
    func dismissEmbeddedApproval(token: UInt64, restoreFocus: Bool)
    func dismissAllApprovals()
    func finishApprovalSession()
    func postUnlockedNotification(leaseID: UUID, resource: LeaseResource, caller: String, titleOverride: String?)
    func removeUnlockedNotification(leaseID: UUID)
    func clearAllNotifications()
}

// MARK: - AuthLeaseManager (H-01..03, R2-H02, R2-M04..07, R2-L07)

final class AuthLeaseManager: ObservableObject {
    @Published private(set) var activeLeases: [LeaseSnapshot] = [] {
        didSet { leasesByBaseKey = Dictionary(grouping: activeLeases, by: \.baseKey) }
    }
    private var leasesByBaseKey: [String: [LeaseSnapshot]] = [:]

    // Display only. Authorization always uses the locked, monotonic lease state.
    @MainActor
    func activeLeases(for baseKey: String) -> [LeaseSnapshot] {
        leasesByBaseKey[baseKey] ?? []
    }
    @Published private(set) var globalBypass: GlobalBypassSnapshot? = nil

    weak var feedbackDelegate: AuthFeedbackDelegate?

    // Tunnel & Warm Sandbox keep-alive tiers (0s instant hardware auth -> independent session lifetime)
    static let allowedDefaultTTLs: [TimeInterval] = [0, 900, 3600, 21_600, 86_400]
    static let allowedBypassDurations: [TimeInterval] = [300, 600, 900]
    static let maxCumulativeLeaseDuration: TimeInterval = 86_400 // 24h ceiling for tunnel / warm sandbox keep-alive
    static let authPromptTimeoutSeconds: TimeInterval = 60

    private final class GlobalBypassEntry {
        let bypassID: UUID
        let laContext: LAContext
        let startedAt: Date
        let monotonicExpirationNs: UInt64
        let duration: TimeInterval
        var callCount: Int = 0
        var lastUsedAt: Date? = nil

        init(bypassID: UUID, laContext: LAContext, startedAt: Date, monotonicExpirationNs: UInt64, duration: TimeInterval) {
            self.bypassID = bypassID
            self.laContext = laContext
            self.startedAt = startedAt
            self.monotonicExpirationNs = monotonicExpirationNs
            self.duration = duration
        }

        func snapshot() -> GlobalBypassSnapshot {
            GlobalBypassSnapshot(
                bypassID: bypassID,
                startedAt: startedAt,
                monotonicExpirationNs: monotonicExpirationNs,
                duration: duration,
                callCount: callCount,
                lastUsedAt: lastUsedAt
            )
        }

        func invalidate() {
            laContext.invalidate()
        }

        deinit {
            laContext.invalidate()
        }
    }

    private final class LeaseEntry {
        let leaseID: UUID
        var resource: LeaseResource
        var ciphertextSHA256: String?
        var identitySHA256: String?
        let laContext: LAContext
        let firstUnlockedMonotonicNs: UInt64
        var monotonicExpirationNs: UInt64
        let unlockedAt: Date

        init(
            leaseID: UUID,
            resource: LeaseResource,
            laContext: LAContext,
            firstUnlockedMonotonicNs: UInt64,
            monotonicExpirationNs: UInt64,
            unlockedAt: Date
        ) {
            self.leaseID = leaseID
            self.resource = resource
            self.ciphertextSHA256 = resource.expectedCiphertextSHA256
            self.identitySHA256 = resource.expectedIdentitySHA256
            self.laContext = laContext
            self.firstUnlockedMonotonicNs = firstUnlockedMonotonicNs
            self.monotonicExpirationNs = monotonicExpirationNs
            self.unlockedAt = unlockedAt
        }

        func invalidate() {
            laContext.invalidate()
        }

        deinit {
            laContext.invalidate()
        }
    }

    private final class PendingLeaseCommitGate: @unchecked Sendable {
        let flightID: UUID
        let resourceKey: String
        let baseKey: String
        private let group = DispatchGroup()
        private let gateLock = OSAllocatedUnfairLock()
        private var completed = false

        init(flightID: UUID, resourceKey: String, baseKey: String) {
            self.flightID = flightID
            self.resourceKey = resourceKey
            self.baseKey = baseKey
            group.enter()
        }

        func signalCompleted() {
            gateLock.lock()
            guard !completed else {
                gateLock.unlock()
                return
            }
            completed = true
            gateLock.unlock()
            group.leave()
        }

        func wait(until deadline: DispatchTime) {
            let cap = DispatchTime.now() + .seconds(5)
            let effectiveDeadline = (deadline < cap) ? deadline : cap
            _ = group.wait(timeout: effectiveDeadline)
        }

        deinit {
            signalCompleted()
        }
    }

    private let lock = OSAllocatedUnfairLock()
    private var leases: [String: LeaseEntry] = [:]
    private var activeBypass: GlobalBypassEntry? = nil
    private var inFlightContexts: [UUID: (baseKey: String, kind: LeaseKind, ctx: LAContext)] = [:]
    private var pendingCommitGates: [String: PendingLeaseCommitGate] = [:]
    private var globalGeneration: UInt64 = 1
    private var baseGenerations: [String: UInt64] = [:]
    private var sshSettingsGeneration: UInt64 = 1
    private var cliSettingsGeneration: UInt64 = 1

    /// Internal test-only seam for deterministic concurrent burst verification without popping OS Touch ID dialogs.
    var policyEvaluatorForTesting: (@Sendable (LAContext, LAPolicy, String, @escaping @Sendable (Bool, Error?) -> Void) -> Void)? = nil

    private let promptQueue = DispatchQueue(label: "com.uplayyou.glassvault.auth.prompt")
    private var sweepTimer: DispatchSourceTimer?
    private var observersInstalled = false

    var onLockAll: ((String) -> Void)? = nil
    var onTightenKeepAlive: ((LeaseKind, TimeInterval) -> Void)? = nil
    var onBypassEnded: ((UUID, String) -> Void)? = nil

    // R2-M05: Strict NSNumber-only UserDefaults whitelist validation (rejects strings/booleans/NaN)
    private static func readStrictWhitelistedTTL(forKey key: String, fallback: TimeInterval) -> TimeInterval {
        guard let obj = UserDefaults.standard.object(forKey: key) else {
            return fallback
        }
        guard let num = obj as? NSNumber else {
            return 0
        }
        if CFGetTypeID(num) == CFBooleanGetTypeID() {
            return 0
        }
        let val = num.doubleValue
        guard val.isFinite, Self.allowedDefaultTTLs.contains(val) else {
            return 0
        }
        return val
    }

    var defaultSSHTTLSeconds: TimeInterval {
        get {
            Self.readStrictWhitelistedTTL(forKey: "glassvault.defaultSSHTTL", fallback: 3600)
        }
        set {
            let valid = Self.allowedDefaultTTLs.contains(newValue) ? newValue : 0
            lock.lock()
            sshSettingsGeneration &+= 1
            UserDefaults.standard.set(NSNumber(value: valid), forKey: "glassvault.defaultSSHTTL")
            lock.unlock()
            tightenExistingLeases(kind: .sshKey, maxRemaining: valid)
            onTightenKeepAlive?(.sshKey, valid)
        }
    }

    var defaultCLITTLSeconds: TimeInterval {
        get {
            Self.readStrictWhitelistedTTL(forKey: "glassvault.defaultCLITTL", fallback: 900)
        }
        set {
            let valid = Self.allowedDefaultTTLs.contains(newValue) ? newValue : 0
            lock.lock()
            cliSettingsGeneration &+= 1
            UserDefaults.standard.set(NSNumber(value: valid), forKey: "glassvault.defaultCLITTL")
            lock.unlock()
            tightenExistingLeases(kind: .cliSecret, maxRemaining: valid)
            onTightenKeepAlive?(.cliSecret, valid)
        }
    }

    /// Persists the user's chosen quick-TTL from the approval card (strictly whitelisted),
    /// advancing settings generation and tightening existing leases consistently with Settings (R4-M08).
    func rememberTTL(_ ttl: TimeInterval, for kind: LeaseKind) {
        let valid = Self.allowedDefaultTTLs.contains(ttl) ? ttl : 0
        lock.lock()
        let removedIDs = persistRememberedTTLLocked(valid, for: kind, now: Self.monotonicNowNs(), excludingLeaseID: nil)
        lock.unlock()
        if !removedIDs.isEmpty { notifyRevocation() }
        for id in removedIDs {
            feedbackDelegate?.removeUnlockedNotification(leaseID: id)
        }
    }

    @discardableResult
    private func persistRememberedTTLLocked(
        _ valid: TimeInterval,
        for kind: LeaseKind,
        now: UInt64,
        excludingLeaseID: UUID?
    ) -> [UUID] {
        switch kind {
        case .sshKey:
            sshSettingsGeneration &+= 1
            UserDefaults.standard.set(NSNumber(value: valid), forKey: "glassvault.defaultSSHTTL")
        case .cliSecret:
            cliSettingsGeneration &+= 1
            UserDefaults.standard.set(NSNumber(value: valid), forKey: "glassvault.defaultCLITTL")
        }
        return tightenExistingLeasesLocked(kind: kind, maxRemaining: valid, now: now, excludingLeaseID: excludingLeaseID)
    }

    private func settingsGenLocked(for kind: LeaseKind) -> UInt64 {
        kind == .sshKey ? sshSettingsGeneration : cliSettingsGeneration
    }

    private func currentDefaultTTLLocked(for kind: LeaseKind) -> TimeInterval {
        kind == .sshKey
            ? Self.readStrictWhitelistedTTL(forKey: "glassvault.defaultSSHTTL", fallback: 3600)
            : Self.readStrictWhitelistedTTL(forKey: "glassvault.defaultCLITTL", fallback: 900)
    }

    init(installSystemObservers: Bool = true) {
        if installSystemObservers {
            setupLifecycleObservers()
            setupSweepTimer()
        }
    }

    deinit {
        sweepTimer?.cancel()
        lock.lock()
        activeBypass?.invalidate()
        activeBypass = nil
        for (_, entry) in leases { entry.invalidate() }
        leases.removeAll(keepingCapacity: false)
        for (_, inflight) in inFlightContexts { inflight.ctx.invalidate() }
        inFlightContexts.removeAll(keepingCapacity: false)
        let leftoverGates = Array(pendingCommitGates.values)
        pendingCommitGates.removeAll(keepingCapacity: false)
        lock.unlock()
        for g in leftoverGates { g.signalCompleted() }
    }

    private func releasePendingCommitGateLocked(flightID: UUID?, resourceKey: String) -> PendingLeaseCommitGate? {
        guard let fid = flightID,
              let gate = pendingCommitGates[resourceKey],
              gate.flightID == fid else {
            return nil
        }
        pendingCommitGates.removeValue(forKey: resourceKey)
        return gate
    }

    private static func monotonicNowNs() -> UInt64 {
        clock_gettime_nsec_np(CLOCK_MONOTONIC)
    }

    private static func secondsToNs(_ seconds: TimeInterval) -> UInt64 {
        let clamped = max(0, min(maxCumulativeLeaseDuration, seconds))
        return UInt64(clamped * 1_000_000_000.0)
    }

    /// Classifies cached `LAContext` failures caused by invalidated contexts or Secure Enclave ~10m hardware
    /// ACM token expiry when `interactionNotAllowed = true` blocks silent `CoreAuthUI` system dialog popups (R2-M07).
    static func isRetryableStaleContextError(_ error: Error) -> Bool {
        if let ckErr = error as? CryptoKitError {
            if case .underlyingCoreCryptoError(let code) = ckErr {
                if code == errSecInteractionNotAllowed
                    || code == errSecAuthFailed
                    || code == Int32(LAError.invalidContext.rawValue)
                    || code == Int32(LAError.notInteractive.rawValue) {
                    return true
                }
            }
        }
        let ns = error as NSError
        if ns.domain == LAErrorDomain {
            let code = LAError.Code(rawValue: ns.code)
            if code == .invalidContext || code == .notInteractive {
                return true
            }
        } else if ns.domain == NSOSStatusErrorDomain || ns.domain == (kCFErrorDomainOSStatus as String) {
            if ns.code == Int(errSecInteractionNotAllowed) || ns.code == Int(errSecAuthFailed) {
                return true
            }
        } else if ns.domain == "TKErrorDomain" {
            // TKErrorCodeAuthenticationNeeded (-9) / TKErrorCodeAuthenticationFailed (-5) when SEP ACM token expired under interactionNotAllowed
            if ns.code == -9 || ns.code == -5 {
                return true
            }
        }
        if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? Error,
           isRetryableStaleContextError(underlying) {
            return true
        }
        if let multiples = ns.userInfo[NSMultipleUnderlyingErrorsKey] as? [Error],
           multiples.contains(where: { isRetryableStaleContextError($0) }) {
            return true
        }
        return false
    }

    /// Automatic password/system-auth fallback ONLY when biometry/companion is genuinely unavailable or locked out (for `.userPresence` ONLY).
    private static func isImmediateBiometryFallbackError(_ error: Error?) -> Bool {
        guard let ns = error as NSError?, ns.domain == LAErrorDomain else { return false }
        switch LAError.Code(rawValue: ns.code) {
        case .biometryLockout, .userFallback, .biometryNotAvailable, .biometryNotEnrolled,
             .biometryNotPaired, .biometryDisconnected, .companionNotAvailable:
            return true
        default:
            return false
        }
    }

    /// Non-lockout biometric mismatch inside `LAAuthenticationView`, eligible for an in-card retry without popping macOS's system dialog.
    private static func isRetryableBiometryMismatchError(_ error: Error?) -> Bool {
        guard let ns = error as NSError?, ns.domain == LAErrorDomain else { return false }
        return LAError.Code(rawValue: ns.code) == .authenticationFailed
    }

    // MARK: Single-Lock Prompt State Machine (R2-M04)

    enum PromptOutcome {
        case pending
        case approved(TimeInterval)
        case cancelled(String)
        case biometryRetryableFailure
        case passwordFallbackRequested
        case timedOut
        case mountFailed(String)
    }

    final class PromptStateMachine {
        private let stateLock = OSAllocatedUnfairLock()
        private let canCacheLease: Bool
        private let allowPasswordFallback: Bool
        private var selectedTTL: TimeInterval
        private var outcome: PromptOutcome = .pending
        private var startedEval = false
        private let sem = DispatchSemaphore(value: 0)

        init(initialTTL: TimeInterval, canCacheLease: Bool, allowPasswordFallback: Bool) {
            self.canCacheLease = canCacheLease
            self.allowPasswordFallback = allowPasswordFallback
            self.selectedTTL = canCacheLease && AuthLeaseManager.allowedDefaultTTLs.contains(initialTTL) ? initialTTL : 0
        }

        func setTTL(_ v: TimeInterval) {
            guard canCacheLease, AuthLeaseManager.allowedDefaultTTLs.contains(v) else { return }
            stateLock.lock()
            if case .pending = outcome {
                selectedTTL = v
            }
            stateLock.unlock()
        }

        func currentTTL() -> TimeInterval {
            stateLock.lock()
            defer { stateLock.unlock() }
            return canCacheLease ? selectedTTL : 0
        }

        func tryBeginEvaluation() -> Bool {
            stateLock.lock()
            defer { stateLock.unlock() }
            guard case .pending = outcome, !startedEval else { return false }
            startedEval = true
            return true
        }

        func completeFromLA(ok: Bool, error: Error?, context: LAContext) {
            stateLock.lock()
            guard case .pending = outcome else {
                stateLock.unlock()
                // Late LA callback arrived after user cancel / timeout / fallback -> invalidate immediately
                if ok {
                    context.invalidate()
                }
                return
            }
            if ok {
                outcome = .approved(canCacheLease ? selectedTTL : 0)
            } else if AuthLeaseManager.isRetryableBiometryMismatchError(error) {
                outcome = .biometryRetryableFailure
            } else if allowPasswordFallback && AuthLeaseManager.isImmediateBiometryFallbackError(error) {
                outcome = .passwordFallbackRequested
            } else {
                outcome = .cancelled(error?.localizedDescription ?? "user cancelled")
            }
            stateLock.unlock()
            sem.signal()
        }

        func requestCancel(_ reason: String = "user cancelled", context: LAContext) {
            stateLock.lock()
            guard case .pending = outcome else {
                stateLock.unlock()
                return
            }
            outcome = .cancelled(reason)
            stateLock.unlock()
            context.invalidate()
            sem.signal()
        }

        func requestPasswordFallback(context: LAContext) {
            guard allowPasswordFallback else { return }
            stateLock.lock()
            guard case .pending = outcome else {
                stateLock.unlock()
                return
            }
            outcome = .passwordFallbackRequested
            stateLock.unlock()
            context.invalidate()
            sem.signal()
        }

        func completeMountFailed(_ reason: String, context: LAContext) {
            stateLock.lock()
            guard case .pending = outcome else {
                stateLock.unlock()
                return
            }
            outcome = .mountFailed(reason)
            stateLock.unlock()
            context.invalidate()
            sem.signal()
        }

        func wait(until deadline: DispatchTime, context: LAContext) -> PromptOutcome {
            if sem.wait(timeout: deadline) == .timedOut {
                stateLock.lock()
                if case .pending = outcome {
                    outcome = .timedOut
                }
                let finalOutcome = outcome
                stateLock.unlock()
                if case .timedOut = finalOutcome {
                    context.invalidate()
                }
                return finalOutcome
            }
            stateLock.lock()
            let finalOutcome = outcome
            stateLock.unlock()
            return finalOutcome
        }
    }

    // MARK: Full-Lifecycle Auth (Prepare -> Hardware Operation -> FinalizeAndCommit / Abort) (R2-H02)

    private func entryMatchesExpectedDigests(_ entry: LeaseEntry, for resource: LeaseResource) -> Bool {
        if let expCipher = resource.expectedCiphertextSHA256, entry.ciphertextSHA256 != expCipher {
            return false
        }
        if let expIdent = resource.expectedIdentitySHA256, entry.identitySHA256 != expIdent {
            return false
        }
        return true
    }

    private func existingValidEntryLocked(for resource: LeaseResource, now: UInt64) -> LeaseEntry? {
        guard let entry = leases[resource.key] else { return nil }
        if now >= entry.monotonicExpirationNs || !entryMatchesExpectedDigests(entry, for: resource) {
            let evictedID = entry.leaseID
            entry.invalidate()
            leases.removeValue(forKey: resource.key)
            schedulePublishLocked()
            DispatchQueue.main.async { [weak self] in
                self?.feedbackDelegate?.removeUnlockedNotification(leaseID: evictedID)
            }
            return nil
        }
        return entry
    }

    static let sessionRevoked = Notification.Name("GlassVault.sessionRevoked")

    func isSessionAuthorized(_ prepared: PreparedAuthContext) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard globalGeneration == prepared.capturedGlobalGeneration,
              (baseGenerations[prepared.resource.baseKey] ?? 0) == prepared.capturedBaseGeneration else { return false }
        let now = Self.monotonicNowNs()
        if let id = prepared.usedGlobalBypassID {
            guard let bypass = activeBypass else { return false }
            return bypass.bypassID == id && now < bypass.monotonicExpirationNs
        }
        if prepared.cachedLeaseID != nil || prepared.effectiveTTL > 0 {
            guard let entry = leases[prepared.resource.key] else { return false }
            return entry.leaseID == prepared.leaseID && now < entry.monotonicExpirationNs
        }
        return true
    }

    private func notifyRevocation() {
        NotificationCenter.default.post(name: Self.sessionRevoked, object: self)
    }

    func isGenerationValid(for prepared: PreparedAuthContext) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return (globalGeneration == prepared.capturedGlobalGeneration)
            && ((baseGenerations[prepared.resource.baseKey] ?? 0) == prepared.capturedBaseGeneration)
    }

    static func permitsGlobalBypass(protection: KeyProtectionLevel, callerVerified: Bool,
                                    allowLeaseCaching: Bool = true, allowGlobalBypass: Bool, forcePrompt: Bool) -> Bool {
        _ = allowLeaseCaching
        return protection == .userPresence && callerVerified && allowGlobalBypass && !forcePrompt
    }

    func prepareContext(
        for resource: LeaseResource,
        protection: KeyProtectionLevel,
        reason: String,
        requestedTTL: TimeInterval? = nil,
        callerVerified: Bool,
        hudBadge: String,
        hudPrimary: String,
        hudSecondary: String,
        hudFooter: String,
        callerDisplay: String,
        notificationTitle: String? = nil,
        forcePrompt: Bool = false,
        allowLeaseCaching: Bool = true,
        allowExistingLeaseReuse: Bool = true,
        allowGlobalBypass: Bool = false,
        allowCompanion: Bool = true,
        secCodeBadgeText: String? = nil,
        secCodeVerified: Bool = false,
        onDenyAndBlacklist: (() -> Void)? = nil,
        inheritedGlobalGen: UInt64? = nil,
        inheritedBaseGen: UInt64? = nil,
        inheritedDeadline: DispatchTime? = nil
    ) throws -> PreparedAuthContext {
        // R2-H02, R2-M06, R3-M01: Capture (or inherit on retry) deadline and generations atomically at request entry
        let deadline = inheritedDeadline ?? (DispatchTime.now() + Self.authPromptTimeoutSeconds)
        guard DispatchTime.now() < deadline else {
            throw AuthLeaseError.authenticationTimedOut
        }

        let canCacheLease = callerVerified && allowLeaseCaching
        let canBypass = Self.permitsGlobalBypass(
            protection: protection, callerVerified: callerVerified, allowLeaseCaching: allowLeaseCaching,
            allowGlobalBypass: allowGlobalBypass, forcePrompt: forcePrompt
        )

        lock.lock()
        // R3-M01: If retrying, require original generation still valid inside the same critical section
        if let inhG = inheritedGlobalGen, globalGeneration != inhG {
            lock.unlock()
            throw AuthLeaseError.revokedDuringAuthentication
        }
        if let inhB = inheritedBaseGen, (baseGenerations[resource.baseKey] ?? 0) != inhB {
            lock.unlock()
            throw AuthLeaseError.revokedDuringAuthentication
        }

        let entryGlobalGen = inheritedGlobalGen ?? globalGeneration
        let entryBaseGen = inheritedBaseGen ?? (baseGenerations[resource.baseKey] ?? 0)
        var entrySettingsGen = settingsGenLocked(for: resource.kind)
        // R3-M02: Atomically sample default TTL alongside settingsGeneration inside lock
        let rawRequestedTTL = requestedTTL ?? currentDefaultTTLLocked(for: resource.kind)
        let sanitizedRequestedTTL: TimeInterval = Self.allowedDefaultTTLs.contains(rawRequestedTTL) ? rawRequestedTTL : 0
        var initialEffectiveTTL: TimeInterval = canCacheLease ? min(sanitizedRequestedTTL, Self.maxCumulativeLeaseDuration) : 0

        if !protection.requiresAuthentication {
            lock.unlock()
            let nonInteractiveCtx = LAContext()
            nonInteractiveCtx.interactionNotAllowed = true
            return PreparedAuthContext(
                context: nonInteractiveCtx,
                didEvaluatePolicy: false,
                leaseID: UUID(),
                flightID: nil,
                cachedLeaseID: nil,
                usedGlobalBypassID: nil,
                resource: resource,
                effectiveTTL: 0,
                shouldRememberTTL: false,
                capturedGlobalGeneration: entryGlobalGen,
                capturedBaseGeneration: entryBaseGen,
                capturedSettingsGeneration: entrySettingsGen,
                requestDeadline: deadline,
                callerDisplay: callerDisplay,
                notificationTitle: notificationTitle
            )
        }

        if canBypass {
            let now = Self.monotonicNowNs()
            if let bypass = activeBypass, now < bypass.monotonicExpirationNs {
                lock.unlock()
                return PreparedAuthContext(
                    context: bypass.laContext,
                    didEvaluatePolicy: false,
                    leaseID: bypass.bypassID,
                    flightID: nil,
                    cachedLeaseID: nil,
                    usedGlobalBypassID: bypass.bypassID,
                    resource: resource,
                    effectiveTTL: 0,
                    shouldRememberTTL: false,
                    capturedGlobalGeneration: entryGlobalGen,
                    capturedBaseGeneration: entryBaseGen,
                    capturedSettingsGeneration: entrySettingsGen,
                    requestDeadline: deadline,
                    callerDisplay: callerDisplay,
                    notificationTitle: notificationTitle
                )
            }
        }

        if !forcePrompt && allowExistingLeaseReuse && initialEffectiveTTL > 0 {
            let now = Self.monotonicNowNs()
            if let existing = existingValidEntryLocked(for: resource, now: now) {
                lock.unlock()
                return PreparedAuthContext(
                    context: existing.laContext,
                    didEvaluatePolicy: false,
                    leaseID: existing.leaseID,
                    flightID: nil,
                    cachedLeaseID: existing.leaseID,
                    usedGlobalBypassID: nil,
                    resource: resource,
                    effectiveTTL: initialEffectiveTTL,
                    shouldRememberTTL: false,
                    capturedGlobalGeneration: entryGlobalGen,
                    capturedBaseGeneration: entryBaseGen,
                    capturedSettingsGeneration: entrySettingsGen,
                    requestDeadline: deadline,
                    callerDisplay: callerDisplay,
                    notificationTitle: notificationTitle
                )
            }
        }
        lock.unlock()

        guard !Thread.isMainThread else {
            throw AuthLeaseError.policyUnavailable("prepareContext must run off main thread")
        }

        return try promptQueue.sync {
            guard DispatchTime.now() < deadline else {
                throw AuthLeaseError.authenticationTimedOut
            }

            // R2-H02: Reject queued requests if a lock/sleep happened while waiting in promptQueue
            lock.lock()
            // Wait if an earlier concurrent request for the exact same `resource.key` just passed Touch ID
            // and is currently executing its ~20-40ms Secure Enclave decrypt/sign before `finalizeAndCommit`,
            // so concurrent CLI bursts (e.g., Codex firing multiple `gh` commands) prompt Touch ID only ONCE.
            if !forcePrompt && allowExistingLeaseReuse && canCacheLease, let pendingGate = pendingCommitGates[resource.key] {
                lock.unlock()
                pendingGate.wait(until: deadline)
                guard DispatchTime.now() < deadline else {
                    throw AuthLeaseError.authenticationTimedOut
                }
                lock.lock()
            }
            let validOnDequeue = (globalGeneration == entryGlobalGen)
                && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
            if !validOnDequeue {
                lock.unlock()
                throw AuthLeaseError.revokedDuringAuthentication
            }
            let curSettingsGen = settingsGenLocked(for: resource.kind)
            if curSettingsGen != entrySettingsGen {
                // Refresh TTL if settings changed while queued (either tightened in Settings or remembered from prior prompt)
                if requestedTTL == nil {
                    let latestDefault = currentDefaultTTLLocked(for: resource.kind)
                    let validDefault = Self.allowedDefaultTTLs.contains(latestDefault) ? latestDefault : 0
                    initialEffectiveTTL = canCacheLease ? min(validDefault, Self.maxCumulativeLeaseDuration) : 0
                } else {
                    initialEffectiveTTL = canCacheLease ? min(initialEffectiveTTL, currentDefaultTTLLocked(for: resource.kind)) : 0
                }
                entrySettingsGen = curSettingsGen
            }
            if canBypass {
                let now = Self.monotonicNowNs()
                if let bypass = activeBypass, now < bypass.monotonicExpirationNs {
                    lock.unlock()
                    return PreparedAuthContext(
                        context: bypass.laContext,
                        didEvaluatePolicy: false,
                        leaseID: bypass.bypassID,
                        flightID: nil,
                        cachedLeaseID: nil,
                        usedGlobalBypassID: bypass.bypassID,
                        resource: resource,
                        effectiveTTL: 0,
                        shouldRememberTTL: false,
                        capturedGlobalGeneration: entryGlobalGen,
                        capturedBaseGeneration: entryBaseGen,
                        capturedSettingsGeneration: entrySettingsGen,
                        requestDeadline: deadline,
                        callerDisplay: callerDisplay,
                        notificationTitle: notificationTitle
                    )
                }
            }
            if !forcePrompt && allowExistingLeaseReuse && initialEffectiveTTL > 0 {
                let now = Self.monotonicNowNs()
                if let existing = existingValidEntryLocked(for: resource, now: now) {
                    lock.unlock()
                    return PreparedAuthContext(
                        context: existing.laContext,
                        didEvaluatePolicy: false,
                        leaseID: existing.leaseID,
                        flightID: nil,
                        cachedLeaseID: existing.leaseID,
                        usedGlobalBypassID: nil,
                        resource: resource,
                        effectiveTTL: initialEffectiveTTL,
                        shouldRememberTTL: false,
                        capturedGlobalGeneration: entryGlobalGen,
                        capturedBaseGeneration: entryBaseGen,
                        capturedSettingsGeneration: entrySettingsGen,
                        requestDeadline: deadline,
                        callerDisplay: callerDisplay,
                        notificationTitle: notificationTitle
                    )
                }
            }
            lock.unlock()

            let probe = LAContext()
            var probeErr: NSError?

            let embeddedPolicy: LAPolicy?
            let allowPasswordFallback: Bool
            let isCompanionOnly: Bool
            let isCompanionAvailable: Bool

            switch protection {
            case .biometryCurrentSet:
                if policyEvaluatorForTesting == nil {
                    guard probe.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &probeErr) else {
                        throw AuthLeaseError.policyUnavailable(probeErr?.localizedDescription ?? "biometry unavailable")
                    }
                }
                embeddedPolicy = .deviceOwnerAuthenticationWithBiometrics
                allowPasswordFallback = false
                isCompanionOnly = false
                isCompanionAvailable = false

            case .userPresence:
                let companionOrBioPolicy: LAPolicy
                let companionOnlyPolicy: LAPolicy
                if #available(macOS 15.0, *) {
                    companionOrBioPolicy = .deviceOwnerAuthenticationWithBiometricsOrCompanion
                    companionOnlyPolicy = .deviceOwnerAuthenticationWithCompanion
                } else {
                    companionOrBioPolicy = .deviceOwnerAuthenticationWithBiometricsOrWatch
                    companionOnlyPolicy = .deviceOwnerAuthenticationWithWatch
                }
                let canBio = probe.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                let canCompanion = allowCompanion && probe.canEvaluatePolicy(companionOnlyPolicy, error: nil)
                let canBioOrCompanion = allowCompanion && probe.canEvaluatePolicy(companionOrBioPolicy, error: nil)

                if policyEvaluatorForTesting != nil {
                    embeddedPolicy = allowCompanion ? companionOrBioPolicy : .deviceOwnerAuthenticationWithBiometrics
                    allowPasswordFallback = true
                    isCompanionOnly = false
                    isCompanionAvailable = canCompanion
                } else if allowCompanion && canBioOrCompanion {
                    // Concurrent Touch ID + paired Apple Watch when both are available, Touch ID when no Watch is nearby,
                    // or native animated Apple Watch glyph in `LAAuthenticationView` when in clamshell / Mac mini Watch-only mode.
                    embeddedPolicy = companionOrBioPolicy
                    allowPasswordFallback = true
                    isCompanionOnly = !canBio && canCompanion
                    isCompanionAvailable = canCompanion
                } else if canBio {
                    // Pre-Watch legacy SSH key / unmigrated `.vlt` (`allowCompanion == false`) -> Touch ID only in HUD
                    embeddedPolicy = .deviceOwnerAuthenticationWithBiometrics
                    allowPasswordFallback = true
                    isCompanionOnly = false
                    isCompanionAvailable = false
                } else {
                    guard probe.canEvaluatePolicy(.deviceOwnerAuthentication, error: &probeErr) else {
                        throw AuthLeaseError.policyUnavailable(probeErr?.localizedDescription ?? "authentication unavailable")
                    }
                    embeddedPolicy = nil
                    allowPasswordFallback = true
                    isCompanionOnly = false
                    isCompanionAvailable = false
                }

            case .unlockedDevice:
                embeddedPolicy = nil
                allowPasswordFallback = false
                isCompanionOnly = false
                isCompanionAvailable = false
            }

            let flightID = UUID()
            var keepFlightRegistered = false
            defer {
                if !keepFlightRegistered {
                    lock.lock()
                    inFlightContexts.removeValue(forKey: flightID)
                    lock.unlock()
                }
            }

            var didInteractInEmbeddedCard = false
            var carryTTL = initialEffectiveTTL

            // Path 1: Plan A Embedded Liquid Glass Approval Card with native LAAuthenticationView
            if let embeddedPolicy, let delegate = feedbackDelegate {
                var retryHint: String? = nil
                let maxEmbeddedAttempts = 2

                embeddedLoop: for embeddedAttempt in 0..<maxEmbeddedAttempts {
                    guard DispatchTime.now() < deadline else {
                        delegate.dismissAllApprovals()
                        throw AuthLeaseError.authenticationTimedOut
                    }

                    let ctx = LAContext()
                    // H-02: NEVER inherit recent Mac unlock biometry; always require explicit authorization
                    ctx.touchIDAuthenticationAllowableReuseDuration = 0
                    ctx.localizedCancelTitle = "拒绝"
                    ctx.localizedReason = reason

                    lock.lock()
                    let stillValidBeforeReg = (globalGeneration == entryGlobalGen)
                        && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
                    if !stillValidBeforeReg {
                        lock.unlock()
                        ctx.invalidate()
                        if embeddedAttempt > 0 {
                            delegate.dismissAllApprovals()
                        }
                        throw AuthLeaseError.revokedDuringAuthentication
                    }
                    inFlightContexts[flightID] = (baseKey: resource.baseKey, kind: resource.kind, ctx: ctx)
                    lock.unlock()

                    let sm = PromptStateMachine(
                        initialTTL: carryTTL,
                        canCacheLease: canCacheLease,
                        allowPasswordFallback: allowPasswordFallback
                    )

                    let request = ApprovalPresentationRequest(
                        kind: resource.kind,
                        badge: hudBadge,
                        primaryTitle: hudPrimary,
                        secondaryDetail: hudSecondary,
                        footerText: hudFooter,
                        context: ctx,
                        policy: embeddedPolicy,
                        localizedReason: reason,
                        initialTTL: carryTTL,
                        canCacheLease: canCacheLease,
                        allowPasswordFallback: allowPasswordFallback,
                        isCompanionOnly: isCompanionOnly,
                        isCompanionAvailable: isCompanionAvailable,
                        promptHintText: retryHint,
                        secCodeBadgeText: secCodeBadgeText,
                        secCodeVerified: secCodeVerified,
                        onTTLChanged: { newTTL in
                            sm.setTTL(newTTL)
                        },
                        onCancel: {
                            sm.requestCancel("user cancelled", context: ctx)
                        },
                        onDenyAndBlacklist: onDenyAndBlacklist.map { blacklistAction in
                            {
                                sm.requestCancel("blacklisted by user", context: ctx)
                                DispatchQueue.global(qos: .userInitiated).async {
                                    blacklistAction()
                                }
                            }
                        },
                        onRequestPasswordFallback: {
                            sm.requestPasswordFallback(context: ctx)
                        }
                    )

                    didInteractInEmbeddedCard = true
                    let token = delegate.presentEmbeddedApproval(request) { result in
                        switch result {
                        case .mounted:
                            guard sm.tryBeginEvaluation() else { return }
                            if let testEval = self.policyEvaluatorForTesting {
                                testEval(ctx, embeddedPolicy, reason) { ok, err in
                                    sm.completeFromLA(ok: ok, error: err, context: ctx)
                                }
                            } else {
                                ctx.evaluatePolicy(embeddedPolicy, localizedReason: reason) { ok, err in
                                    sm.completeFromLA(ok: ok, error: err, context: ctx)
                                }
                            }
                        case .evaluatedRemotely(let ok, let code, let domain, let msg):
                            _ = sm.tryBeginEvaluation()
                            let remoteErr: NSError? = ok ? nil : NSError(
                                domain: domain ?? LAErrorDomain,
                                code: code ?? LAError.userCancel.rawValue,
                                userInfo: msg.map { [NSLocalizedDescriptionKey: $0] }
                            )
                            sm.completeFromLA(ok: ok, error: remoteErr, context: ctx)
                        case .cancelled:
                            sm.requestCancel("dismissed before mount", context: ctx)
                        case .failed(let msg):
                            sm.completeMountFailed(msg, context: ctx)
                        }
                    }

                    if token == 0 {
                        sm.completeMountFailed("embedded approval unavailable", context: ctx)
                    }

                    let outcome = sm.wait(until: deadline, context: ctx)
                    carryTTL = sm.currentTTL()

                    if case .biometryRetryableFailure = outcome,
                       embeddedAttempt + 1 < maxEmbeddedAttempts,
                       DispatchTime.now() < deadline {
                        // Keep the Liquid Glass approval card open and re-arm a fresh LAContext in-place
                        // instead of tearing down and popping macOS's system Touch ID dialog!
                        ctx.invalidate()
                        retryHint = allowPasswordFallback
                            ? "未识别指纹，请再试一次或点击右下角使用密码"
                            : "未识别指纹，请再试一次"
                        continue embeddedLoop
                    }

                    let isTransitioningToFallback: Bool
                    switch outcome {
                    case .passwordFallbackRequested where allowPasswordFallback:
                        isTransitioningToFallback = true
                    case .biometryRetryableFailure where allowPasswordFallback:
                        isTransitioningToFallback = true
                    default:
                        isTransitioningToFallback = false
                    }

                    if token != 0 {
                        delegate.dismissEmbeddedApproval(token: token, restoreFocus: !isTransitioningToFallback)
                    }

                    switch outcome {
                    case .approved(let frozenTTL):
                        // Forbid `SecKey` / `CryptoTokenKit` from ever spawning macOS's system `CoreAuthUI` dialog
                        // if Secure Enclave firmware later expires its ~10m internal ACM token inside a longer lease.
                        ctx.interactionNotAllowed = true
                        let effectiveApprovedTTL = canCacheLease ? frozenTTL : 0
                        lock.lock()
                        let stillValid = (globalGeneration == entryGlobalGen)
                            && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
                        if stillValid && effectiveApprovedTTL > 0 {
                            pendingCommitGates[resource.key] = PendingLeaseCommitGate(
                                flightID: flightID,
                                resourceKey: resource.key,
                                baseKey: resource.baseKey
                            )
                        }
                        lock.unlock()
                        guard stillValid else {
                            ctx.invalidate()
                            throw AuthLeaseError.revokedDuringAuthentication
                        }
                        // Keep flightID registered until finalizeAndCommit / abortPrepared (R2-H02)
                        keepFlightRegistered = true
                        return PreparedAuthContext(
                            context: ctx,
                            didEvaluatePolicy: true,
                            leaseID: UUID(),
                            flightID: flightID,
                            cachedLeaseID: nil,
                            usedGlobalBypassID: nil,
                            resource: resource,
                            effectiveTTL: effectiveApprovedTTL,
                            shouldRememberTTL: false,
                            capturedGlobalGeneration: entryGlobalGen,
                            capturedBaseGeneration: entryBaseGen,
                            capturedSettingsGeneration: entrySettingsGen,
                            requestDeadline: deadline,
                            callerDisplay: callerDisplay,
                            notificationTitle: notificationTitle
                        )

                    case .timedOut:
                        ctx.invalidate()
                        throw AuthLeaseError.authenticationTimedOut

                    case .cancelled(let msg):
                        ctx.invalidate()
                        lock.lock()
                        let stillValid = (globalGeneration == entryGlobalGen)
                            && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
                        lock.unlock()
                        if !stillValid {
                            throw AuthLeaseError.revokedDuringAuthentication
                        }
                        throw AuthLeaseError.authenticationCancelled(msg)

                    case .mountFailed(let msg):
                        ctx.invalidate()
                        throw AuthLeaseError.authenticationCancelled(msg)

                    case .passwordFallbackRequested, .biometryRetryableFailure:
                        ctx.invalidate()
                        guard allowPasswordFallback else {
                            throw AuthLeaseError.authenticationCancelled("authentication failed")
                        }
                        lock.lock()
                        let stillValid = (globalGeneration == entryGlobalGen)
                            && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
                        lock.unlock()
                        guard stillValid else {
                            delegate.finishApprovalSession()
                            throw AuthLeaseError.revokedDuringAuthentication
                        }
                        // Fall through to Path 2 with the same deadline & carryTTL
                        break embeddedLoop

                    case .pending:
                        ctx.invalidate()
                        throw AuthLeaseError.authenticationCancelled("unexpected pending state")
                    }
                }
            }

            // Path 2: System Password / Device Owner Fallback (clamshell / user button / Touch ID failure / headless)
            defer {
                if didInteractInEmbeddedCard {
                    feedbackDelegate?.finishApprovalSession()
                }
            }

            guard DispatchTime.now() < deadline else {
                throw AuthLeaseError.authenticationTimedOut
            }

            let fallbackPolicy: LAPolicy = (protection == .biometryCurrentSet)
                ? .deviceOwnerAuthenticationWithBiometrics
                : .deviceOwnerAuthentication

            let pwCtx = LAContext()
            // H-02: NEVER inherit recent Mac unlock biometry; always require explicit authorization
            pwCtx.touchIDAuthenticationAllowableReuseDuration = 0
            pwCtx.localizedCancelTitle = "拒绝"
            pwCtx.localizedReason = reason

            var pwPolicyErr: NSError?
            if policyEvaluatorForTesting == nil {
                guard pwCtx.canEvaluatePolicy(fallbackPolicy, error: &pwPolicyErr) else {
                    pwCtx.invalidate()
                    throw AuthLeaseError.policyUnavailable(pwPolicyErr?.localizedDescription ?? "policy unavailable")
                }
            }

            lock.lock()
            let stillValidBeforePW = (globalGeneration == entryGlobalGen)
                && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
            if !stillValidBeforePW {
                lock.unlock()
                pwCtx.invalidate()
                throw AuthLeaseError.revokedDuringAuthentication
            }
            inFlightContexts[flightID] = (baseKey: resource.baseKey, kind: resource.kind, ctx: pwCtx)
            lock.unlock()

            let pwSM = PromptStateMachine(
                initialTTL: carryTTL,
                canCacheLease: canCacheLease,
                allowPasswordFallback: false
            )
            if pwSM.tryBeginEvaluation() {
                if let testEval = self.policyEvaluatorForTesting {
                    testEval(pwCtx, fallbackPolicy, reason) { ok, err in
                        pwSM.completeFromLA(ok: ok, error: err, context: pwCtx)
                    }
                } else {
                    pwCtx.evaluatePolicy(fallbackPolicy, localizedReason: reason) { ok, err in
                        pwSM.completeFromLA(ok: ok, error: err, context: pwCtx)
                    }
                }
            }

            let pwOutcome = pwSM.wait(until: deadline, context: pwCtx)
            switch pwOutcome {
            case .approved(let frozenTTL):
                pwCtx.interactionNotAllowed = true
                let effectiveApprovedTTL = canCacheLease ? frozenTTL : 0
                lock.lock()
                let stillValid = (globalGeneration == entryGlobalGen)
                    && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
                if stillValid && effectiveApprovedTTL > 0 {
                    pendingCommitGates[resource.key] = PendingLeaseCommitGate(
                        flightID: flightID,
                        resourceKey: resource.key,
                        baseKey: resource.baseKey
                    )
                }
                lock.unlock()
                guard stillValid else {
                    pwCtx.invalidate()
                    throw AuthLeaseError.revokedDuringAuthentication
                }
                // Keep flightID registered until finalizeAndCommit / abortPrepared (R2-H02)
                keepFlightRegistered = true
                return PreparedAuthContext(
                    context: pwCtx,
                    didEvaluatePolicy: true,
                    leaseID: UUID(),
                    flightID: flightID,
                    cachedLeaseID: nil,
                    usedGlobalBypassID: nil,
                    resource: resource,
                    effectiveTTL: effectiveApprovedTTL,
                    shouldRememberTTL: false,
                    capturedGlobalGeneration: entryGlobalGen,
                    capturedBaseGeneration: entryBaseGen,
                    capturedSettingsGeneration: entrySettingsGen,
                    requestDeadline: deadline,
                    callerDisplay: callerDisplay,
                    notificationTitle: notificationTitle
                )

            case .timedOut:
                pwCtx.invalidate()
                throw AuthLeaseError.authenticationTimedOut

            case .cancelled(let msg), .mountFailed(let msg):
                pwCtx.invalidate()
                lock.lock()
                let stillValid = (globalGeneration == entryGlobalGen)
                    && ((baseGenerations[resource.baseKey] ?? 0) == entryBaseGen)
                lock.unlock()
                if !stillValid {
                    throw AuthLeaseError.revokedDuringAuthentication
                }
                throw AuthLeaseError.authenticationCancelled(msg)

            case .passwordFallbackRequested, .biometryRetryableFailure, .pending:
                pwCtx.invalidate()
                throw AuthLeaseError.authenticationCancelled("fallback did not complete")
            }
        }
    }

    /// Aborts a prepared context on error/early exit, cleaning up `inFlightContexts` and invalidating new contexts (R2-H02).
    func abortPrepared(_ prepared: PreparedAuthContext) {
        var gateToSignal: PendingLeaseCommitGate? = nil
        if let fid = prepared.flightID {
            lock.lock()
            inFlightContexts.removeValue(forKey: fid)
            gateToSignal = releasePendingCommitGateLocked(flightID: fid, resourceKey: prepared.resource.key)
            lock.unlock()
        }
        gateToSignal?.signalCompleted()
        if prepared.didEvaluatePolicy {
            prepared.context.invalidate()
        }
    }

    /// Unified final authorization check & optional new-lease commit across ALL paths (cached, new auth, unlockedDevice) (R2-H02, R2-M05, R2-L07, R3-M01, R3-L01, R4-M07, R4-M08).
    /// Pass `deferOneShotInvalidation: true` to keep a `0s` context alive briefly for post-commit hardware seal/ACL signing;
    /// callers MUST pair it with `defer { releaseDeferredOneShotContext(prepared) }`.
    func finalizeAndCommit(_ prepared: PreparedAuthContext, deferOneShotInvalidation: Bool = false) throws {
        var finalTTL: TimeInterval = 0
        var shouldPostNotification = false
        var replacedLeaseID: UUID? = nil
        var tightenedRemovedIDs: [UUID] = []

        lock.lock()
        // R3-M01: Sample monotonic clock inside lock critical section
        let now = Self.monotonicNowNs()
        if let fid = prepared.flightID {
            inFlightContexts.removeValue(forKey: fid)
        }
        let finishedGate = releasePendingCommitGateLocked(flightID: prepared.flightID, resourceKey: prepared.resource.key)
        defer { finishedGate?.signalCompleted() }

        // R4-M07: Enforce request deadline BEFORE committing or releasing any authorization
        guard DispatchTime.now() < prepared.requestDeadline else {
            lock.unlock()
            if prepared.didEvaluatePolicy {
                prepared.context.invalidate()
            }
            throw AuthLeaseError.authenticationTimedOut
        }

        let stillValid = (globalGeneration == prepared.capturedGlobalGeneration)
            && ((baseGenerations[prepared.resource.baseKey] ?? 0) == prepared.capturedBaseGeneration)
        if !stillValid {
            lock.unlock()
            if prepared.didEvaluatePolicy {
                prepared.context.invalidate()
            }
            throw AuthLeaseError.revokedDuringAuthentication
        }

        if !prepared.didEvaluatePolicy {
            if let bypassID = prepared.usedGlobalBypassID {
                guard let bypass = activeBypass,
                      bypass.bypassID == bypassID,
                      now < bypass.monotonicExpirationNs else {
                    lock.unlock()
                    throw AuthLeaseError.revokedDuringAuthentication
                }
                bypass.callCount += 1
                bypass.lastUsedAt = Date()
                publishBypassLocked()
                lock.unlock()
                return
            }
            // R2-H02: Cached lease hits MUST verify lease still exists, matches leaseID + expected digests, and hasn't expired
            if let cachedID = prepared.cachedLeaseID {
                guard let entry = leases[prepared.resource.key],
                      entry.leaseID == cachedID,
                      now < entry.monotonicExpirationNs,
                      entryMatchesExpectedDigests(entry, for: prepared.resource) else {
                    lock.unlock()
                    throw AuthLeaseError.revokedDuringAuthentication
                }
            }
            lock.unlock()
            return
        }

        // Newly evaluated policy: check settingsGeneration so in-flight requests cannot re-expand tightened settings (R2-M05)
        let allowRemember: Bool
        if settingsGenLocked(for: prepared.resource.kind) == prepared.capturedSettingsGeneration {
            finalTTL = prepared.effectiveTTL
            allowRemember = prepared.shouldRememberTTL
        } else {
            finalTTL = min(prepared.effectiveTTL, currentDefaultTTLLocked(for: prepared.resource.kind))
            allowRemember = false
        }

        if finalTTL > 0 {
            let exp = now &+ Self.secondsToNs(finalTTL)
            let entry = LeaseEntry(
                leaseID: prepared.leaseID,
                resource: prepared.resource,
                laContext: prepared.context,
                firstUnlockedMonotonicNs: now,
                monotonicExpirationNs: exp,
                unlockedAt: Date()
            )
            if let old = leases.removeValue(forKey: prepared.resource.key) {
                old.invalidate()
                replacedLeaseID = old.leaseID
            }
            leases[prepared.resource.key] = entry
            schedulePublishLocked()
            shouldPostNotification = true
        }

        if allowRemember {
            tightenedRemovedIDs = persistRememberedTTLLocked(
                finalTTL,
                for: prepared.resource.kind,
                now: now,
                excludingLeaseID: finalTTL > 0 ? prepared.leaseID : nil
            )
        }
        lock.unlock()

        if let replacedLeaseID {
            feedbackDelegate?.removeUnlockedNotification(leaseID: replacedLeaseID)
        }
        if replacedLeaseID != nil || !tightenedRemovedIDs.isEmpty { notifyRevocation() }
        for id in tightenedRemovedIDs {
            feedbackDelegate?.removeUnlockedNotification(leaseID: id)
        }

        if finalTTL <= 0 && !deferOneShotInvalidation {
            prepared.context.invalidate()
        }

        if shouldPostNotification {
            // R2-L07: Verify leaseID is still active right before posting notification
            lock.lock()
            let stillActive = leases[prepared.resource.key]?.leaseID == prepared.leaseID
            lock.unlock()
            if stillActive {
                feedbackDelegate?.postUnlockedNotification(
                    leaseID: prepared.leaseID,
                    resource: prepared.resource,
                    caller: prepared.callerDisplay,
                    titleOverride: prepared.notificationTitle
                )
            }
        }
    }

    /// Invalidates a `0s` (or tightened-to-`0s`) one-shot `LAContext` after post-commit hardware sealing completes.
    func releaseDeferredOneShotContext(_ prepared: PreparedAuthContext) {
        guard prepared.didEvaluatePolicy else { return }
        lock.lock()
        let isStillActiveLease = leases[prepared.resource.key]?.leaseID == prepared.leaseID
        lock.unlock()
        if !isStillActiveLease {
            prepared.context.invalidate()
        }
    }

    struct CommittedSessionLease: Sendable {
        let ttl: TimeInterval
        let originBypassID: UUID?
    }

    /// Validates deadline/generations for a newly evaluated authorization and returns the user's selected
    /// keep-alive TTL WITHOUT storing the `LAContext` inside `AuthLeaseManager` (used by `SSHTunnelManager`
    /// and `WarmCLISandboxManager` for 0s instant hardware auth + independent session lifetime).
    /// When satisfied via Global Bypass, clamps TTL strictly to the bypass's remaining duration and returns `originBypassID`.
    /// Callers MUST invalidate `prepared.context` only when `prepared.didEvaluatePolicy` is true.
    func commitAndExtractSessionLease(_ prepared: PreparedAuthContext) throws -> CommittedSessionLease {
        lock.lock()
        if let fid = prepared.flightID {
            inFlightContexts.removeValue(forKey: fid)
        }
        let finishedGate = releasePendingCommitGateLocked(flightID: prepared.flightID, resourceKey: prepared.resource.key)
        defer { finishedGate?.signalCompleted() }
        guard DispatchTime.now() < prepared.requestDeadline else {
            lock.unlock()
            if prepared.didEvaluatePolicy { prepared.context.invalidate() }
            throw AuthLeaseError.authenticationTimedOut
        }
        let stillValid = (globalGeneration == prepared.capturedGlobalGeneration)
            && ((baseGenerations[prepared.resource.baseKey] ?? 0) == prepared.capturedBaseGeneration)
        guard stillValid else {
            lock.unlock()
            if prepared.didEvaluatePolicy { prepared.context.invalidate() }
            throw AuthLeaseError.revokedDuringAuthentication
        }
        if !prepared.didEvaluatePolicy {
            if let bypassID = prepared.usedGlobalBypassID {
                let now = Self.monotonicNowNs()
                guard let bypass = activeBypass, bypass.bypassID == bypassID, now < bypass.monotonicExpirationNs else {
                    lock.unlock()
                    throw AuthLeaseError.revokedDuringAuthentication
                }
                let remainingNs = bypass.monotonicExpirationNs - now
                let bypassRemaining = max(0, Double(remainingNs) / 1_000_000_000.0)
                bypass.callCount += 1
                bypass.lastUsedAt = Date()
                publishBypassLocked()
                let baseTTL = currentDefaultTTLLocked(for: prepared.resource.kind)
                let clampedTTL = min(baseTTL, bypassRemaining)
                lock.unlock()
                return CommittedSessionLease(ttl: clampedTTL, originBypassID: bypassID)
            }
            let ttl = currentDefaultTTLLocked(for: prepared.resource.kind)
            lock.unlock()
            return CommittedSessionLease(ttl: ttl, originBypassID: nil)
        }
        let finalTTL: TimeInterval
        if settingsGenLocked(for: prepared.resource.kind) == prepared.capturedSettingsGeneration {
            finalTTL = prepared.effectiveTTL
        } else {
            finalTTL = min(prepared.effectiveTTL, currentDefaultTTLLocked(for: prepared.resource.kind))
        }
        lock.unlock()
        return CommittedSessionLease(ttl: finalTTL, originBypassID: nil)
    }

    func commitAndExtractTTL(_ prepared: PreparedAuthContext) throws -> TimeInterval {
        try commitAndExtractSessionLease(prepared).ttl
    }

    /// Returns the longest-lived active lease `LAContext` bound to `baseKey` (for ACL/seal updates without extra Touch ID).
    /// Returns `nil` once the credential's lease is revoked or expired.
    func activeCredentialLeaseContext(forBaseKey baseKey: String) -> LAContext? {
        lock.lock()
        defer { lock.unlock() }
        let now = Self.monotonicNowNs()
        return leases.values
            .filter { $0.resource.baseKey == baseKey && now < $0.monotonicExpirationNs }
            .sorted { $0.monotonicExpirationNs > $1.monotonicExpirationNs }
            .first?.laContext
    }

    /// Updates the bound ciphertext digest in-place across all active leases (`常规终端` and `Agent`) of a `.vlt` baseKey
    /// when an authorized sandboxed OAuth CLI legitimately rotates and re-seals its snapshot on disk.
    func updateAuthorizedCiphertext(
        forBaseKey baseKey: String,
        expectedPreviousCiphertextSHA256: String,
        newCiphertextSHA256: String,
        identitySHA256: String
    ) {
        lock.lock()
        let now = Self.monotonicNowNs()
        for (_, entry) in leases where entry.resource.baseKey == baseKey && now < entry.monotonicExpirationNs {
            if entry.ciphertextSHA256 == expectedPreviousCiphertextSHA256 && entry.identitySHA256 == identitySHA256 {
                entry.ciphertextSHA256 = newCiphertextSHA256
                entry.resource = LeaseResource(
                    key: entry.resource.key,
                    baseKey: entry.resource.baseKey,
                    kind: entry.resource.kind,
                    displayName: entry.resource.displayName,
                    expectedCiphertextSHA256: newCiphertextSHA256,
                    expectedIdentitySHA256: identitySHA256
                )
            }
        }
        lock.unlock()
    }

    func updateAuthorizedCiphertextPreservingIdentity(
        forBaseKey baseKey: String,
        expectedPreviousCiphertextSHA256: String,
        newCiphertextSHA256: String
    ) {
        lock.lock()
        let now = Self.monotonicNowNs()
        for (_, entry) in leases where entry.resource.baseKey == baseKey && now < entry.monotonicExpirationNs {
            if entry.ciphertextSHA256 == expectedPreviousCiphertextSHA256 {
                entry.ciphertextSHA256 = newCiphertextSHA256
                entry.resource = LeaseResource(
                    key: entry.resource.key,
                    baseKey: entry.resource.baseKey,
                    kind: entry.resource.kind,
                    displayName: entry.resource.displayName,
                    expectedCiphertextSHA256: newCiphertextSHA256,
                    expectedIdentitySHA256: entry.identitySHA256
                )
            }
        }
        lock.unlock()
    }

    /// Invalidates a specific lease ONLY if its `leaseID` matches (M-04, L-06, R2-L07).
    func invalidateLease(leaseID: UUID) {
        lock.lock()
        var removed = false
        for (k, v) in leases where v.leaseID == leaseID {
            v.invalidate()
            leases.removeValue(forKey: k)
            removed = true
            break
        }
        if removed {
            schedulePublishLocked()
        }
        lock.unlock()
        if removed {
            notifyRevocation()
            feedbackDelegate?.removeUnlockedNotification(leaseID: leaseID)
        }
    }

    /// Locks all leases (and cancels in-flight prompts/operations) for a base resource (`ssh:<uuid>` or `cli:<path>`) (H-03, R2-H02).
    func lockBaseResource(_ baseKey: String) {
        lock.lock()
        // Lock requests can name arbitrary resources. Retire old counters without
        // making queued requests whose original counter was zero valid again.
        if baseGenerations.count >= 1024 && baseGenerations[baseKey] == nil {
            globalGeneration &+= 1
            baseGenerations.removeAll()
        }
        baseGenerations[baseKey] = (baseGenerations[baseKey] ?? 0) &+ 1
        var removedIDs: [UUID] = []
        var keysToRemove: [String] = []
        for (k, v) in leases where v.resource.baseKey == baseKey {
            v.invalidate()
            removedIDs.append(v.leaseID)
            keysToRemove.append(k)
        }
        for k in keysToRemove { leases.removeValue(forKey: k) }
        var cancelledInFlight = false
        for (_, inflight) in inFlightContexts where inflight.baseKey == baseKey {
            inflight.ctx.invalidate()
            cancelledInFlight = true
        }
        var cancelledGates: [PendingLeaseCommitGate] = []
        for (rk, gate) in pendingCommitGates where gate.baseKey == baseKey {
            cancelledGates.append(gate)
            pendingCommitGates.removeValue(forKey: rk)
        }
        schedulePublishLocked()
        lock.unlock()
        notifyRevocation()
        for g in cancelledGates { g.signalCompleted() }
        for id in removedIDs {
            feedbackDelegate?.removeUnlockedNotification(leaseID: id)
        }
        if cancelledInFlight {
            feedbackDelegate?.dismissAllApprovals()
        }
    }

    /// Immediately invalidates ALL cached AND in-flight `LAContext`s and bumps global generation (H-03, R2-H02).
    func lockAll(reason: String) {
        lock.lock()
        globalGeneration &+= 1
        baseGenerations.removeAll()
        let hadBypass = (activeBypass != nil)
        let endedBypassID = activeBypass?.bypassID
        activeBypass?.invalidate()
        activeBypass = nil
        let count = leases.count
        for (_, entry) in leases {
            entry.invalidate()
        }
        leases.removeAll(keepingCapacity: false)
        for (_, inflight) in inFlightContexts {
            inflight.ctx.invalidate()
        }
        let allGates = Array(pendingCommitGates.values)
        pendingCommitGates.removeAll(keepingCapacity: false)
        schedulePublishLocked()
        if hadBypass { publishBypassLocked() }
        lock.unlock()
        notifyRevocation()
        for g in allGates { g.signalCompleted() }
        feedbackDelegate?.dismissAllApprovals()
        feedbackDelegate?.clearAllNotifications()
        if count > 0 || hadBypass {
            SafeLog.notice(category: "lease", "invalidated LAContext leases", detail: "count=\(count) bypass=\(hadBypass) reason=\(reason)")
        }
        if let endedBypassID {
            onBypassEnded?(endedBypassID, reason)
        }
        onLockAll?(reason)
    }

    // MARK: Global Red-Button Bypass Mode (Explicit 1x Touch ID -> Shared Time-Bounded LAContext)

    func activateGlobalBypass(
        duration: TimeInterval,
        completion: @escaping (Result<GlobalBypassSnapshot, Error>) -> Void
    ) {
        guard Self.allowedBypassDurations.contains(duration) else {
            DispatchQueue.main.async {
                completion(.failure(AuthLeaseError.policyUnavailable("unsupported bypass duration")))
            }
            return
        }
        lock.lock()
        let activationGeneration = globalGeneration
        lock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let minutes = Int(duration / 60)
            let resource = LeaseResource(
                key: "bypass:global",
                baseKey: "bypass:global",
                kind: .cliSecret,
                displayName: "全局免验证"
            )
            do {
                let prepared = try self.prepareContext(
                    for: resource,
                    protection: .userPresence,
                    reason: "开启全局免验证窗口 · \(minutes) 分钟",
                    requestedTTL: 0,
                    callerVerified: false,
                    hudBadge: "全局免验证",
                    hudPrimary: "开启全局免验证 · \(minutes) 分钟",
                    hudSecondary: "常规终端与 Agent 共享免验证 · 放行已验签 SSH、Git 与 .vlt 调用",
                    hudFooter: "",
                    callerDisplay: "Glass Vault 运维模式",
                    notificationTitle: nil,
                    forcePrompt: true,
                    inheritedGlobalGen: activationGeneration
                )
                self.lock.lock()
                if let fid = prepared.flightID {
                    self.inFlightContexts.removeValue(forKey: fid)
                }
                guard DispatchTime.now() < prepared.requestDeadline else {
                    self.lock.unlock()
                    prepared.context.invalidate()
                    throw AuthLeaseError.authenticationTimedOut
                }
                guard self.globalGeneration == prepared.capturedGlobalGeneration else {
                    self.lock.unlock()
                    prepared.context.invalidate()
                    throw AuthLeaseError.revokedDuringAuthentication
                }
                let now = Self.monotonicNowNs()
                let wallNow = Date()
                let expNs = now &+ Self.secondsToNs(duration)
                let entry = GlobalBypassEntry(
                    bypassID: UUID(),
                    laContext: prepared.context,
                    startedAt: wallNow,
                    monotonicExpirationNs: expNs,
                    duration: duration
                )
                let replacedBypassID = self.activeBypass?.bypassID
                self.activeBypass?.invalidate()
                self.activeBypass = entry
                let snap = entry.snapshot()
                self.publishBypassLocked()
                self.lock.unlock()
                if let replacedBypassID {
                    self.onBypassEnded?(replacedBypassID, "replaced by new global bypass")
                }
                self.notifyRevocation()
                DispatchQueue.main.async {
                    completion(.success(snap))
                }
            } catch {
                DispatchQueue.main.async {
                    completion(.failure(error))
                }
            }
        }
    }

    // Queue changes in the same order as the underlying transitions, including lock events.
    private func publishBypassLocked() {
        scheduleExpiryLocked()
        let snapshot = activeBypass?.snapshot()
        DispatchQueue.main.async { [weak self] in
            self?.globalBypass = snapshot
        }
    }

    func stopGlobalBypass(reason: String) {
        lockAll(reason: reason)
    }

    func invalidateBypassIfMatching(_ bypassID: UUID) {
        lock.lock()
        guard let cur = activeBypass, cur.bypassID == bypassID else {
            lock.unlock()
            return
        }
        cur.invalidate()
        activeBypass = nil
        publishBypassLocked()
        lock.unlock()
        onBypassEnded?(bypassID, "global bypass invalidated")
        notifyRevocation()
    }

    @discardableResult
    func injectGlobalBypassForTesting(laContext: LAContext = LAContext(), duration: TimeInterval) -> UUID {
        let now = Self.monotonicNowNs()
        let wallNow = Date()
        let id = UUID()
        let entry = GlobalBypassEntry(
            bypassID: id,
            laContext: laContext,
            startedAt: wallNow,
            monotonicExpirationNs: now &+ Self.secondsToNs(duration),
            duration: duration
        )
        lock.lock()
        let replaced = activeBypass?.bypassID
        activeBypass?.invalidate()
        activeBypass = entry
        publishBypassLocked()
        lock.unlock()
        if let replaced {
            onBypassEnded?(replaced, "replaced in test")
        }
        return id
    }

    private func tightenExistingLeases(kind: LeaseKind, maxRemaining: TimeInterval) {
        lock.lock()
        let removedIDs = tightenExistingLeasesLocked(
            kind: kind,
            maxRemaining: maxRemaining,
            now: Self.monotonicNowNs(),
            excludingLeaseID: nil
        )
        lock.unlock()
        if !removedIDs.isEmpty { notifyRevocation() }
        for id in removedIDs {
            feedbackDelegate?.removeUnlockedNotification(leaseID: id)
        }
    }

    private func tightenExistingLeasesLocked(
        kind: LeaseKind,
        maxRemaining: TimeInterval,
        now: UInt64,
        excludingLeaseID: UUID?
    ) -> [UUID] {
        var changed = false
        var removedIDs: [UUID] = []
        if maxRemaining <= 0 {
            var toRemove: [String] = []
            for (k, v) in leases where v.resource.kind == kind && v.leaseID != excludingLeaseID {
                v.invalidate()
                removedIDs.append(v.leaseID)
                toRemove.append(k)
            }
            for k in toRemove {
                leases.removeValue(forKey: k)
                changed = true
            }
        } else {
            let cap = now &+ Self.secondsToNs(maxRemaining)
            for (_, v) in leases where v.resource.kind == kind && v.leaseID != excludingLeaseID {
                if v.monotonicExpirationNs > cap {
                    v.monotonicExpirationNs = cap
                    changed = true
                }
            }
        }
        if changed {
            schedulePublishLocked()
        }
        return removedIDs
    }

    func sweepExpired() {
        let now = Self.monotonicNowNs()
        lock.lock()
        var bypassExpired = false
        var expiredBypassID: UUID? = nil
        if let bypass = activeBypass, now >= bypass.monotonicExpirationNs {
            bypassExpired = true
            expiredBypassID = bypass.bypassID
            bypass.invalidate()
            activeBypass = nil
            publishBypassLocked()
        }
        var expired: [String] = []
        var expiredIDs: [UUID] = []
        for (k, v) in leases where now >= v.monotonicExpirationNs {
            v.invalidate()
            expired.append(k)
            expiredIDs.append(v.leaseID)
        }
        for k in expired {
            leases.removeValue(forKey: k)
        }
        if !expired.isEmpty {
            schedulePublishLocked()
        } else {
            scheduleExpiryLocked()
        }
        lock.unlock()
        if let expiredBypassID {
            onBypassEnded?(expiredBypassID, "global bypass expired")
        }
        if bypassExpired || !expiredIDs.isEmpty { notifyRevocation() }
        for id in expiredIDs {
            feedbackDelegate?.removeUnlockedNotification(leaseID: id)
        }
    }

    private static func sortLeaseEntries(_ lhs: LeaseEntry, _ rhs: LeaseEntry) -> Bool {
        if lhs.resource.displayName != rhs.resource.displayName {
            return lhs.resource.displayName < rhs.resource.displayName
        }
        if lhs.resource.baseKey != rhs.resource.baseKey {
            return lhs.resource.baseKey < rhs.resource.baseKey
        }
        let lhsTerminal = lhs.resource.key.hasSuffix("|terminal")
        let rhsTerminal = rhs.resource.key.hasSuffix("|terminal")
        if lhsTerminal != rhsTerminal {
            return lhsTerminal
        }
        return lhs.resource.key < rhs.resource.key
    }

    func currentSnapshots() -> [LeaseSnapshot] {
        sweepExpired()
        let now = Self.monotonicNowNs()
        let wallNow = Date()
        lock.lock()
        defer { lock.unlock() }
        return leases.values
            .sorted(by: Self.sortLeaseEntries)
            .map { entry in
                let remNs = entry.monotonicExpirationNs > now ? (entry.monotonicExpirationNs - now) : 0
                let remSec = Double(remNs) / 1_000_000_000.0
                return LeaseSnapshot(
                    leaseID: entry.leaseID,
                    resourceKey: entry.resource.key,
                    baseKey: entry.resource.baseKey,
                    kind: entry.resource.kind,
                    displayName: entry.resource.displayName,
                    unlockedAt: entry.unlockedAt,
                    expiresAt: wallNow.addingTimeInterval(remSec),
                    remainingSeconds: Int(remSec)
                )
            }
    }

    func statusReport() -> String {
        let snaps = currentSnapshots()
        lock.lock()
        let now = Self.monotonicNowNs()
        var bypassLine: String? = nil
        if let bypass = activeBypass, now < bypass.monotonicExpirationNs {
            let remSec = Int(Double(bypass.monotonicExpirationNs - now) / 1_000_000_000.0)
            bypassLine = "[BYPASS] 全局免验证: \(Self.formatRemaining(remSec)) remaining (\(bypass.callCount) calls)"
        }
        lock.unlock()

        if snaps.isEmpty && bypassLine == nil {
            return "locked (0 active LAContext leases)\n"
        }
        var lines: [String] = []
        if let bypassLine { lines.append(bypassLine) }
        for s in snaps {
            let tag = s.kind == .sshKey ? "[SSH · \(s.callerCategoryTitle)]" : "[CLI · \(s.callerCategoryTitle)]"
            lines.append("\(tag) \(s.displayName): \(Self.formatRemaining(s.remainingSeconds)) remaining")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func formatRemaining(until expiresAt: Date, now: Date = Date()) -> String {
        let rem = max(0, Int(ceil(expiresAt.timeIntervalSince(now))))
        return formatRemaining(rem)
    }

    static func formatRemaining(_ sec: Int) -> String {
        let rem = max(0, sec)
        if rem >= 3600 {
            return "\(rem / 3600)h \((rem % 3600) / 60)m"
        } else if rem >= 60 {
            return "\(rem / 60)m \(rem % 60)s"
        }
        return "\(rem)s"
    }

    // MARK: Internal Lifecycle

    private func schedulePublishLocked() {
        scheduleExpiryLocked()
        let now = Self.monotonicNowNs()
        let wallNow = Date()
        let snaps = leases.values
            .sorted(by: Self.sortLeaseEntries)
            .map { entry in
                let remNs = entry.monotonicExpirationNs > now ? (entry.monotonicExpirationNs - now) : 0
                let remSec = Double(remNs) / 1_000_000_000.0
                return LeaseSnapshot(
                    leaseID: entry.leaseID,
                    resourceKey: entry.resource.key,
                    baseKey: entry.resource.baseKey,
                    kind: entry.resource.kind,
                    displayName: entry.resource.displayName,
                    unlockedAt: entry.unlockedAt,
                    expiresAt: wallNow.addingTimeInterval(remSec),
                    remainingSeconds: Int(remSec)
                )
            }
        DispatchQueue.main.async { [weak self] in
            self?.activeLeases = snaps
        }
    }

    private func setupLifecycleObservers() {
        guard !observersInstalled else { return }
        observersInstalled = true
        let onLock: (Notification) -> Void = { [weak self] note in
            self?.lockAll(reason: note.name.rawValue)
        }
        DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main,
            using: onLock
        )
        let nc = NSWorkspace.shared.notificationCenter
        nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main, using: onLock)
        nc.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main, using: onLock)
        nc.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main, using: onLock)
    }

    private func scheduleExpiryLocked() {
        guard let sweepTimer else { return }
        var next = activeBypass?.monotonicExpirationNs ?? UInt64.max
        for lease in leases.values { next = min(next, lease.monotonicExpirationNs) }
        if next == UInt64.max {
            sweepTimer.schedule(deadline: .distantFuture)
            return
        }
        let now = Self.monotonicNowNs()
        sweepTimer.schedule(deadline: .now() + .nanoseconds(Int(next > now ? next - now : 0)))
    }

    private func setupSweepTimer() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .distantFuture)
        timer.setEventHandler { [weak self] in
            self?.sweepExpired()
        }
        timer.resume()
        self.sweepTimer = timer
    }
}
