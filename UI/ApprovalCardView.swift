import AppKit
import Foundation
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

// MARK: - Shared Liquid Glass Approval Card UI (Compiled into both `GlassVault` and `GlassVaultAuthHelper`)

enum ApprovalCardKind: String, Sendable {
    case sshKey
    case cliSecret
}

enum AppActivationHelper {
    @MainActor
    static func forceActivateApplication() {
        let app = NSApplication.shared
        app.unhide(nil)
        app.activate()
        let sel = NSSelectorFromString("activateIgnoringOtherApps:")
        if app.responds(to: sel) {
            typealias ActivateFn = @convention(c) (AnyObject, Selector, ObjCBool) -> Void
            let imp = app.method(for: sel)
            let fn = unsafeBitCast(imp, to: ActivateFn.self)
            fn(app, sel, true)
        }
    }
}

final class ApprovalCardPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
    var onEscape: (() -> Void)?

    override func cancelOperation(_ sender: Any?) {
        onEscape?()
    }
}

/// AppKit container that waits for real window attachment, layout, and active key-window focus
/// before firing `onMounted` (preventing `LAAuthenticationView` `<ApprovalCardPanel> is not key` races)
/// and explicitly tears down `LAAuthenticationView` in `dismantle()`.
final class AuthHostContainerView: NSView {
    private var authView: LAAuthenticationView?
    private var onMountedOnce: (() -> Void)?
    private var readinessObservers: [NSObjectProtocol] = []
    private var readinessDeadlineNs: UInt64 = 0
    private var isDismantled = false

    init(
        context: LAContext,
        controlSize: NSControl.ControlSize,
        onMounted: @escaping () -> Void
    ) {
        self.onMountedOnce = onMounted
        super.init(frame: .zero)
        self.translatesAutoresizingMaskIntoConstraints = false

        let view = LAAuthenticationView(context: context, controlSize: controlSize)
        view.translatesAutoresizingMaskIntoConstraints = false
        addSubview(view)
        NSLayoutConstraint.activate([
            view.centerXAnchor.constraint(equalTo: centerXAnchor),
            view.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
        self.authView = view
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) not supported")
    }

    deinit {
        for obs in readinessObservers {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let win = window, onMountedOnce != nil, !isDismantled else { return }
        if readinessDeadlineNs == 0 {
            readinessDeadlineNs = clock_gettime_nsec_np(CLOCK_MONOTONIC) &+ 450_000_000
            let nc = NotificationCenter.default
            readinessObservers.append(
                nc.addObserver(forName: NSWindow.didBecomeKeyNotification, object: win, queue: .main) { [weak self] _ in
                    self?.checkMountReadinessOnMain(elapsedPolls: 0)
                }
            )
            readinessObservers.append(
                nc.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
                    self?.checkMountReadinessOnMain(elapsedPolls: 0)
                }
            )
        }
        DispatchQueue.main.async { [weak self] in
            self?.checkMountReadinessOnMain(elapsedPolls: 0)
        }
    }

    private func removeReadinessObservers() {
        guard !readinessObservers.isEmpty else { return }
        for obs in readinessObservers {
            NotificationCenter.default.removeObserver(obs)
        }
        readinessObservers.removeAll()
    }

    private func checkMountReadinessOnMain(elapsedPolls: Int) {
        guard !isDismantled, let callback = onMountedOnce else {
            removeReadinessObservers()
            return
        }
        guard let win = self.window, let av = self.authView, av.window === win else {
            return
        }
        win.layoutIfNeeded()

        let nowNs = clock_gettime_nsec_np(CLOCK_MONOTONIC)
        let isFocusedAndLaidOut = win.isVisible
            && win.isKeyWindow
            && NSApplication.shared.isActive
            && !av.bounds.isEmpty
        let timedOutWaitingForFocus = (readinessDeadlineNs > 0 && nowNs >= readinessDeadlineNs)

        if isFocusedAndLaidOut || timedOutWaitingForFocus {
            onMountedOnce = nil
            removeReadinessObservers()
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.isDismantled, self.window != nil, self.authView?.window != nil else { return }
                callback()
            }
            return
        }

        if (elapsedPolls == 1 || elapsedPolls == 4 || elapsedPolls == 9) && win.isVisible {
            win.orderFrontRegardless()
            AppActivationHelper.forceActivateApplication()
            win.makeKeyAndOrderFront(nil)
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(16)) { [weak self] in
            self?.checkMountReadinessOnMain(elapsedPolls: elapsedPolls + 1)
        }
    }

    func dismantle() {
        isDismantled = true
        onMountedOnce = nil
        removeReadinessObservers()
        authView?.removeFromSuperview()
        authView = nil
    }
}

struct EmbeddedLAAuthView: NSViewRepresentable {
    let context: LAContext
    let controlSize: NSControl.ControlSize
    let onMounted: () -> Void

    func makeNSView(context: Context) -> AuthHostContainerView {
        AuthHostContainerView(
            context: self.context,
            controlSize: self.controlSize,
            onMounted: self.onMounted
        )
    }

    func updateNSView(_ nsView: AuthHostContainerView, context: Context) {}

    static func dismantleNSView(_ nsView: AuthHostContainerView, coordinator: ()) {
        nsView.dismantle()
    }
}

@MainActor
final class ApprovalViewState: ObservableObject {
    @Published var presentationToken: UInt64 = 0
    @Published var kind: ApprovalCardKind = .sshKey
    @Published var headerTag: String = "SSH · GLASS VAULT"
    @Published var badgeText: String = "P-384"
    @Published var primaryTitle: String = ""
    @Published var secondaryDetail: String = ""
    @Published var footerText: String = ""
    @Published var laContext: LAContext? = nil
    @Published var selectedTTL: TimeInterval = 900
    @Published var canCacheLease: Bool = true
    @Published var allowPasswordFallback: Bool = true
    @Published var isCompanionOnly: Bool = false
    @Published var isCompanionAvailable: Bool = false
    @Published var promptHintText: String? = nil
    @Published var secCodeBadgeText: String? = nil
    @Published var secCodeVerified: Bool = false

    var onTTLChanged: ((TimeInterval) -> Void)?
    var onCancel: (() -> Void)?
    var onDenyAndBlacklist: (() -> Void)?
    var onRequestPasswordFallback: (() -> Void)?
    var onAuthViewMounted: (() -> Void)?

    func clearSensitiveState() {
        laContext = nil
        isCompanionOnly = false
        isCompanionAvailable = false
        promptHintText = nil
        secCodeBadgeText = nil
        secCodeVerified = false
        onTTLChanged = nil
        onCancel = nil
        onDenyAndBlacklist = nil
        onRequestPasswordFallback = nil
        onAuthViewMounted = nil
        presentationToken &+= 1
    }
}

struct LiquidGlassApprovalCardView: View {
    static let cardSize = CGSize(width: 392, height: 354)

    @ObservedObject var state: ApprovalViewState

    private let ttlOptions: [(label: String, seconds: TimeInterval)] = [
        ("单次", 0),
        ("15m", 900),
        ("1h", 3600),
        ("6h", 21_600),
        ("24h", 86_400),
    ]

    private var accent: Color {
        Color(red: 0.18, green: 0.86, blue: 0.35)
    }

    private var iconName: String {
        state.kind == .sshKey ? "key.fill" : "lock.shield.fill"
    }

    private var defaultPromptHint: String {
        if state.isCompanionOnly {
            return "双击 Apple Watch 侧边按钮批准"
        }
        if state.isCompanionAvailable {
            return "轻触触控 ID 或双击 Apple Watch 批准"
        }
        return "轻触触控 ID 以批准解锁"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // 1. Top Header Bar (fixed y = 16..36)
            HStack(spacing: 7) {
                Circle()
                    .fill(accent)
                    .frame(width: 7, height: 7)
                    .shadow(color: accent.opacity(0.85), radius: 4)

                Text(state.headerTag)
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.88))
                    .tracking(0.6)

                Spacer()

                Text(state.badgeText)
                    .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(accent.opacity(0.95))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(
                        Capsule(style: .continuous)
                            .fill(accent.opacity(0.16))
                            .overlay(
                                Capsule(style: .continuous)
                                    .strokeBorder(accent.opacity(0.35), lineWidth: 0.6)
                            )
                    )
            }
            .frame(height: 20)

            // 2. Target Identity Card (hugs text height; outer 84pt slot pins top edge at y = 48)
            HStack(alignment: .center, spacing: 11) {
                ZStack {
                    Circle()
                        .fill(accent.opacity(0.16))
                        .frame(width: 38, height: 38)
                        .overlay(
                            Circle()
                                .strokeBorder(accent.opacity(0.34), lineWidth: 0.7)
                        )
                    Image(systemName: iconName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(accent)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(state.primaryTitle)
                        .font(.system(size: 15.5, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    Text(state.secondaryDetail)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.white.opacity(0.78))
                        .lineLimit(2)
                        .minimumScaleFactor(0.9)
                        .fixedSize(horizontal: false, vertical: true)

                    if !state.footerText.isEmpty {
                        Text(state.footerText)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(.white.opacity(0.55))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }

                    if let secBadge = state.secCodeBadgeText, !secBadge.isEmpty {
                        let badgeTint: Color = state.secCodeVerified
                            ? Color(red: 0.24, green: 0.78, blue: 0.98)
                            : Color(red: 1.0, green: 0.62, blue: 0.04)
                        HStack(spacing: 4) {
                            Image(systemName: state.secCodeVerified ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                                .font(.system(size: 9, weight: .semibold))
                            Text(secBadge)
                                .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .foregroundStyle(badgeTint)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(
                            Capsule(style: .continuous)
                                .fill(badgeTint.opacity(0.14))
                                .overlay(Capsule().strokeBorder(badgeTint.opacity(0.32), lineWidth: 0.6))
                        )
                        .padding(.top, 2)
                    }
                }

                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(Color.white.opacity(0.06))
                    .overlay(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.12), lineWidth: 0.7)
                    )
            )
            .frame(maxWidth: .infinity, minHeight: 84, maxHeight: 84, alignment: .top)
            .clipped()

            // 3. Embedded Native Touch ID / Watch Authentication View (fixed y = 144..234)
            VStack(spacing: 6) {
                ZStack {
                    if let ctx = state.laContext {
                        EmbeddedLAAuthView(
                            context: ctx,
                            controlSize: .regular,
                            onMounted: { state.onAuthViewMounted?() }
                        )
                        .id(state.presentationToken)
                        .frame(width: 64, height: 64)
                    } else {
                        Color.clear.frame(width: 64, height: 64)
                    }
                }

                Text(state.promptHintText ?? defaultPromptHint)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(state.promptHintText != nil ? Color.orange.opacity(0.92) : .white.opacity(0.82))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .frame(height: 16)
            }
            .frame(maxWidth: .infinity, minHeight: 90, maxHeight: 90, alignment: .center)

            // 4. Quick-TTL Selector (fixed y = 246..294)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(state.kind == .sshKey ? "隧道保活" : "沙盒保活")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(.white.opacity(0.72))
                    Spacer()
                    Text(state.canCacheLease ? "仅本次生效" : "强制单次 · 立即关闭")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(state.canCacheLease ? .white.opacity(0.48) : .orange.opacity(0.88))
                }
                .frame(height: 14)

                HStack(spacing: 5) {
                    ForEach(ttlOptions, id: \.seconds) { opt in
                        let isSelected = state.canCacheLease
                            ? (state.selectedTTL == opt.seconds)
                            : (opt.seconds == 0)
                        Button {
                            guard state.canCacheLease else { return }
                            state.selectedTTL = opt.seconds
                            state.onTTLChanged?(opt.seconds)
                        } label: {
                            Text(opt.label)
                                .font(.system(size: 11, weight: isSelected ? .semibold : .medium, design: .rounded))
                                .foregroundStyle(isSelected ? .white : .white.opacity(0.70))
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(isSelected ? accent.opacity(0.32) : Color.white.opacity(0.06))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                                .strokeBorder(
                                                    isSelected ? accent.opacity(0.72) : Color.white.opacity(0.11),
                                                    lineWidth: isSelected ? 0.9 : 0.6
                                                )
                                        )
                                )
                        }
                        .buttonStyle(.plain)
                        .disabled(!state.canCacheLease)
                    }
                }
                .frame(height: 28)
                .opacity(state.canCacheLease ? 1.0 : 0.65)
            }
            .frame(height: 48, alignment: .top)

            // 5. Bottom Action Row (fixed y = 308..338, clean 14 pt gap below selector)
            HStack(spacing: 8) {
                Button {
                    state.onCancel?()
                } label: {
                    Text("拒绝")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.white.opacity(0.84))
                        .padding(.horizontal, 14)
                        .padding(.vertical, 6)
                        .background(
                            Capsule(style: .continuous)
                                .fill(Color.white.opacity(0.09))
                                .overlay(
                                    Capsule(style: .continuous)
                                        .strokeBorder(Color.white.opacity(0.14), lineWidth: 0.6)
                                )
                        )
                }
                .buttonStyle(.plain)

                if state.secCodeVerified, let blacklistAction = state.onDenyAndBlacklist {
                    Button {
                        blacklistAction()
                    } label: {
                        Text("拉黑")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Color(red: 1.0, green: 0.42, blue: 0.36))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(
                                Capsule(style: .continuous)
                                    .fill(Color(red: 1.0, green: 0.29, blue: 0.24).opacity(0.16))
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(Color(red: 1.0, green: 0.29, blue: 0.24).opacity(0.40), lineWidth: 0.6)
                                    )
                            )
                    }
                    .buttonStyle(.plain)
                }

                Spacer()

                if state.allowPasswordFallback {
                    Button {
                        state.onRequestPasswordFallback?()
                    } label: {
                        Text("使用密码 / 系统认证…")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.white.opacity(0.84))
                            .padding(.horizontal, 14)
                            .padding(.vertical, 6)
                            .background(
                                Capsule(style: .continuous)
                                    .fill(Color.white.opacity(0.09))
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(Color.white.opacity(0.14), lineWidth: 0.6)
                                    )
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .frame(height: 30, alignment: .center)
            .padding(.top, 2)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 16)
        .frame(width: Self.cardSize.width, height: Self.cardSize.height, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: 28, style: .continuous))
        .focusEffectDisabled()
        .preferredColorScheme(.dark)
    }
}

enum ApprovalPanelBuilder {
    @MainActor
    static func buildPanel(viewState: ApprovalViewState) -> ApprovalCardPanel {
        let bounds = NSRect(origin: .zero, size: LiquidGlassApprovalCardView.cardSize)
        let p = ApprovalCardPanel(
            contentRect: bounds,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        p.isFloatingPanel = true
        p.hidesOnDeactivate = false
        p.becomesKeyOnlyIfNeeded = false
        p.level = .popUpMenu
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = false
        p.appearance = NSAppearance(named: .darkAqua)
        p.ignoresMouseEvents = false
        p.isMovableByWindowBackground = false

        let hosting = NSHostingView(rootView: LiquidGlassApprovalCardView(state: viewState))
        hosting.sizingOptions = []
        hosting.frame = bounds
        hosting.autoresizingMask = [.width, .height]
        hosting.wantsLayer = true
        hosting.layer?.backgroundColor = NSColor.clear.cgColor
        hosting.layer?.cornerRadius = 28
        hosting.layer?.masksToBounds = true

        if #available(macOS 26.0, *) {
            let glass = NSGlassEffectView(frame: bounds)
            glass.autoresizingMask = [.width, .height]
            glass.wantsLayer = true
            glass.layer?.cornerRadius = 28
            glass.layer?.masksToBounds = true
            glass.cornerRadius = 28
            glass.style = .regular
            glass.tintColor = nil
            #if compiler(>=6.4)
            if #available(macOS 27.0, *) {
                glass.effectIsInteractive = false
            }
            #endif
            glass.contentView = hosting
            p.contentView = glass
        } else {
            let vfx = NSVisualEffectView(frame: bounds)
            vfx.autoresizingMask = [.width, .height]
            vfx.blendingMode = .behindWindow
            vfx.material = .hudWindow
            vfx.state = .active
            vfx.wantsLayer = true
            vfx.layer?.cornerRadius = 28
            vfx.layer?.masksToBounds = true
            vfx.addSubview(hosting)
            p.contentView = vfx
        }

        return p
    }

    @MainActor
    static func preferredScreen() -> NSScreen? {
        let mouseLoc = NSEvent.mouseLocation
        return NSScreen.screens.first(where: { NSMouseInRect(mouseLoc, $0.frame, false) })
            ?? NSScreen.main
            ?? NSScreen.screens.first
    }

    @MainActor
    static func positionOnActiveScreen(_ panel: ApprovalCardPanel) {
        if let screen = preferredScreen() {
            let size = LiquidGlassApprovalCardView.cardSize
            let vf = screen.visibleFrame
            let x = vf.midX - size.width / 2.0
            let topMargin = max(48.0, round(vf.height * 0.16))
            let y = max(vf.minY + 24.0, vf.maxY - size.height - topMargin)
            panel.setFrame(NSRect(x: x, y: y, width: size.width, height: size.height), display: true)
        }
    }
}
