import Foundation
import UserNotifications

final class NativeNotificationManager: NSObject, UNUserNotificationCenterDelegate {
    private let leaseManager: AuthLeaseManager
    private var isAvailable = false

    private static let categoryId = "GLASSVAULT_UNLOCKED"
    private static let actionLock = "LOCK_NOW"

    init(leaseManager: AuthLeaseManager) {
        self.leaseManager = leaseManager
        super.init()
    }

    func setup() {
        guard Bundle.main.bundleIdentifier != nil else {
            SafeLog.info(category: "notifications", "UNUserNotificationCenter skipped (no bundle id)")
            return
        }
        let center = UNUserNotificationCenter.current()
        center.delegate = self

        let aLock = UNNotificationAction(identifier: Self.actionLock, title: "立即上锁", options: [.destructive])

        let cat = UNNotificationCategory(
            identifier: Self.categoryId,
            actions: [aLock],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([cat])
        center.requestAuthorization(options: [.alert, .sound]) { granted, err in
            if let err {
                SafeLog.warning(category: "notifications", "notification auth error", detail: err.localizedDescription)
            } else {
                SafeLog.info(category: "notifications", "notification auth evaluated", detail: "granted=\(granted)")
            }
        }
        isAvailable = true
    }

    func postUnlocked(leaseID: UUID, resource: LeaseResource, caller: String, titleOverride: String?) {
        guard isAvailable else { return }
        let content = UNMutableNotificationContent()
        content.title = titleOverride ?? "已解锁：\(resource.displayName)"
        content.body = "调用方：\(caller)"
        content.categoryIdentifier = Self.categoryId
        // L-05 & L-06: Store ONLY random leaseID in notification userInfo (never full paths)
        content.userInfo = ["leaseID": leaseID.uuidString]

        let req = UNNotificationRequest(identifier: "gv-lease-\(leaseID.uuidString)", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req) { err in
            if let err {
                SafeLog.warning(category: "notifications", "notification post error", detail: err.localizedDescription)
            }
        }
    }

    func removeUnlocked(leaseID: UUID) {
        guard isAvailable else { return }
        UNUserNotificationCenter.current().removeDeliveredNotifications(
            withIdentifiers: ["gv-lease-\(leaseID.uuidString)"]
        )
    }

    func clearAll() {
        guard isAvailable else { return }
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let info = response.notification.request.content.userInfo
        if let rawID = info["leaseID"] as? String, let leaseID = UUID(uuidString: rawID) {
            if response.actionIdentifier == Self.actionLock {
                leaseManager.invalidateLease(leaseID: leaseID)
            }
        }
        completionHandler()
    }
}

final class AuthFeedbackBridge: AuthFeedbackDelegate {
    let hud: LiquidGlassHUDController
    let notifications: NativeNotificationManager

    init(hud: LiquidGlassHUDController, notifications: NativeNotificationManager) {
        self.hud = hud
        self.notifications = notifications
    }

    func presentEmbeddedApproval(
        _ request: ApprovalPresentationRequest,
        onResult: @escaping (ApprovalPresentationResult) -> Void
    ) -> UInt64 {
        hud.presentApproval(request, onResult: onResult)
    }

    func dismissEmbeddedApproval(token: UInt64, restoreFocus: Bool) {
        hud.dismiss(token: token, restoreFocus: restoreFocus)
    }

    func dismissAllApprovals() {
        hud.dismissAll()
    }

    func finishApprovalSession() {
        hud.finishApprovalSession()
    }

    func postUnlockedNotification(leaseID: UUID, resource: LeaseResource, caller: String, titleOverride: String?) {
        notifications.postUnlocked(leaseID: leaseID, resource: resource, caller: caller, titleOverride: titleOverride)
    }

    func removeUnlockedNotification(leaseID: UUID) {
        notifications.removeUnlocked(leaseID: leaseID)
    }

    func clearAllNotifications() {
        notifications.clearAll()
    }
}
