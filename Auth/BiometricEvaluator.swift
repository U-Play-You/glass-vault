import Foundation
import LocalAuthentication

// MARK: - Unified Harness ACL Mutation Action

enum HarnessACLAction: Sendable {
    case blacklist
    case allow
    case remove

    var actionTitle: String {
        switch self {
        case .blacklist: return "拉黑指定调用程序"
        case .allow: return "将调用程序移回白名单"
        case .remove: return "移除调用程序访问记录"
        }
    }

    func apply(canonicalID: String, to entries: inout [HarnessAccessEntry]) -> Bool {
        switch self {
        case .blacklist:
            return HarnessACLHelper.updateRule(.deny, in: &entries, canonicalID: canonicalID).changed
        case .allow:
            return HarnessACLHelper.updateRule(.allowAfterUnlock, in: &entries, canonicalID: canonicalID).changed
        case .remove:
            return HarnessACLHelper.removeEntry(in: &entries, canonicalID: canonicalID).changed
        }
    }
}

// MARK: - Unified Biometric / Watch / System Password Evaluator

enum BiometricEvaluator {
    typealias PolicyCanEvaluate = (LAContext, LAPolicy, NSErrorPointer) -> Bool
    typealias PolicyEvaluate = (LAContext, LAPolicy, String, @escaping @Sendable (Bool, Error?) -> Void) -> Void

    static var companionOrBiometricsPolicy: LAPolicy {
        if #available(macOS 15.0, *) {
            return .deviceOwnerAuthenticationWithBiometricsOrCompanion
        } else {
            return .deviceOwnerAuthenticationWithBiometricsOrWatch
        }
    }

    static func isFallbackEligibleError(_ error: Error?) -> Bool {
        guard let nsErr = error as NSError?,
              nsErr.domain == LAErrorDomain,
              let code = LAError.Code(rawValue: nsErr.code) else {
            return false
        }
        switch code {
        case .userFallback, .biometryLockout, .biometryNotAvailable, .biometryNotEnrolled, .companionNotAvailable:
            return true
        default:
            return false
        }
    }

    static func evaluateFreshContext(
        requiresStrictBiometry: Bool,
        reason: String,
        timeoutSeconds: Int = 90,
        canEvaluate: PolicyCanEvaluate? = nil,
        evaluate: PolicyEvaluate? = nil
    ) throws -> LAContext {
        let canEvalFn: PolicyCanEvaluate = canEvaluate ?? { ctx, policy, errPtr in
            ctx.canEvaluatePolicy(policy, error: errPtr)
        }
        let evalFn: PolicyEvaluate = evaluate ?? { ctx, policy, localizedReason, reply in
            ctx.evaluatePolicy(policy, localizedReason: localizedReason, reply: reply)
        }

        var ctx = LAContext()
        ctx.touchIDAuthenticationAllowableReuseDuration = 0

        let companionPolicy = companionOrBiometricsPolicy
        let preferCompanionPolicy = !requiresStrictBiometry && canEvalFn(ctx, companionPolicy, nil)
        let primaryPolicy: LAPolicy = requiresStrictBiometry
            ? .deviceOwnerAuthenticationWithBiometrics
            : (preferCompanionPolicy ? companionPolicy : .deviceOwnerAuthentication)

        var availabilityError: NSError?
        guard canEvalFn(ctx, primaryPolicy, &availabilityError) else {
            ctx.invalidate()
            let message = requiresStrictBiometry
                ? "当前环境不可用 Touch ID 生物识别，无法使用「仅限当前录入指纹」级别"
                : (availabilityError?.localizedDescription ?? "系统认证暂不可用")
            throw AuthLeaseError.policyUnavailable(message)
        }

        func evaluateBlocking(_ targetCtx: LAContext, policy: LAPolicy) -> (ok: Bool, error: Error?) {
            let sem = DispatchSemaphore(value: 0)
            nonisolated(unsafe) var ok = false
            nonisolated(unsafe) var outErr: Error?
            evalFn(targetCtx, policy, reason) { success, err in
                ok = success
                outErr = err
                sem.signal()
            }
            if sem.wait(timeout: .now() + .seconds(timeoutSeconds)) == .timedOut {
                return (false, AuthLeaseError.authenticationTimedOut)
            }
            return (ok, outErr)
        }

        var result = evaluateBlocking(ctx, policy: primaryPolicy)
        if !result.ok,
           preferCompanionPolicy,
           isFallbackEligibleError(result.error) {
            ctx.invalidate()
            let fallbackCtx = LAContext()
            fallbackCtx.touchIDAuthenticationAllowableReuseDuration = 0
            ctx = fallbackCtx
            if canEvalFn(ctx, .deviceOwnerAuthentication, nil) {
                result = evaluateBlocking(ctx, policy: .deviceOwnerAuthentication)
            }
        }

        guard result.ok else {
            ctx.invalidate()
            if let authErr = result.error as? AuthLeaseError {
                throw authErr
            }
            throw AuthLeaseError.authenticationCancelled(result.error?.localizedDescription ?? "已取消认证")
        }

        return ctx
    }

    static func evaluateForProtection(
        _ protection: KeyProtectionLevel,
        reason: String,
        timeoutSeconds: Int = 90,
        canEvaluate: PolicyCanEvaluate? = nil,
        evaluate: PolicyEvaluate? = nil
    ) throws -> LAContext? {
        guard protection.requiresAuthentication else { return nil }
        return try evaluateFreshContext(
            requiresStrictBiometry: protection == .biometryCurrentSet,
            reason: reason,
            timeoutSeconds: timeoutSeconds,
            canEvaluate: canEvaluate,
            evaluate: evaluate
        )
    }
}

// MARK: - Unified Authorized Mutation Runner (Lease Reuse -> Fallback Fresh Prompt)

enum AuthorizedMutationRunner {
    static func run<Result>(
        protection: KeyProtectionLevel,
        baseKey: String,
        leaseManager: AuthLeaseManager,
        resourceBuilder: () throws -> LeaseResource,
        reason: String,
        hudBadge: String,
        hudPrimary: String,
        hudSecondary: String,
        allowCompanion: Bool,
        mutation: (LAContext?) throws -> Result
    ) throws -> Result {
        guard protection.requiresAuthentication else {
            return try mutation(nil)
        }

        if let activeCtx = leaseManager.activeCredentialLeaseContext(forBaseKey: baseKey) {
            do {
                return try mutation(activeCtx)
            } catch {
                if !AuthLeaseManager.isRetryableStaleContextError(error) {
                    throw error
                }
            }
        }

        let resource = try resourceBuilder()
        let prepared = try leaseManager.prepareContext(
            for: resource,
            protection: protection,
            reason: reason,
            requestedTTL: 0,
            callerVerified: true,
            hudBadge: hudBadge,
            hudPrimary: hudPrimary,
            hudSecondary: hudSecondary,
            hudFooter: "",
            callerDisplay: "Glass Vault UI",
            notificationTitle: nil,
            forcePrompt: true,
            allowLeaseCaching: false,
            allowExistingLeaseReuse: false,
            allowGlobalBypass: false,
            allowCompanion: allowCompanion
        )
        defer { leaseManager.abortPrepared(prepared) }
        return try mutation(prepared.context)
    }
}
