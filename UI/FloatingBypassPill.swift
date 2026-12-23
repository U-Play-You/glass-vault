import AppKit
import Combine
import Foundation
import SwiftUI

// MARK: - Top-Right Mini Liquid Glass Bypass Capsule (28pt, 14pt radius, 8pt concentric inset)

private let bypassCrispRed = Color(red: 1.0, green: 0.29, blue: 0.24)
private let bypassDeepLockRed = Color(red: 0.78, green: 0.23, blue: 0.22)

@MainActor
private final class FloatingBypassPillModel: ObservableObject {
    @Published var countdownText: String = "00:00"
    @Published var shieldPulse: Bool = false
}

private struct FloatingBypassPillView: View {
    @ObservedObject var pillModel: FloatingBypassPillModel
    let onLock: () -> Void

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "shield.fill")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(bypassCrispRed)
                .scaleEffect(pillModel.shieldPulse ? 1.2 : 1.0)
                .animation(.spring(response: 0.22, dampingFraction: 0.55), value: pillModel.shieldPulse)

            Text(pillModel.countdownText)
                .font(.system(size: 13, weight: .bold, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(bypassCrispRed)
                .fixedSize(horizontal: true, vertical: false)

            Spacer(minLength: 2)

            Button {
                onLock()
            } label: {
                Image(systemName: "lock.fill")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 20, height: 20)
                    .background(
                        Circle()
                            .fill(bypassDeepLockRed)
                    )
            }
            .buttonStyle(.plain)
            .help("点击立即结束全局免验证并上锁")
        }
        .padding(.leading, 10)
        .padding(.trailing, 4)
        .frame(maxWidth: .infinity, minHeight: 28, maxHeight: 28)
        .preferredColorScheme(.dark)
    }
}

private final class NonActivatingBypassPanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

@MainActor
final class FloatingBypassPillController {
    private let leaseManager: AuthLeaseManager
    private let pillModel = FloatingBypassPillModel()
    private var panel: NonActivatingBypassPanel?
    private var hasPositioned = false
    private var timer: Timer?
    private var cancellable: AnyCancellable?
    private var lastObservedUsedAt: Date? = nil
    private let pillHeight: CGFloat = 28
    private let concentricInset: CGFloat = 8

    init(leaseManager: AuthLeaseManager) {
        self.leaseManager = leaseManager
        self.cancellable = leaseManager.$globalBypass
            .receive(on: DispatchQueue.main)
            .sink { [weak self] snap in
                self?.handleBypassChange(snap)
            }
    }

    nonisolated static func formatCountdown(seconds s: Int) -> String {
        if s >= 3600 {
            return String(format: "%d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)
        }
        return String(format: "%02d:%02d", s / 60, s % 60)
    }

    private func handleBypassChange(_ snap: GlobalBypassSnapshot?) {
        guard let snap else {
            stopTimer()
            lastObservedUsedAt = nil
            panel?.orderOut(nil)
            return
        }
        if let usedAt = snap.lastUsedAt, usedAt != lastObservedUsedAt {
            lastObservedUsedAt = usedAt
            pillModel.shieldPulse = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                self?.pillModel.shieldPulse = false
            }
        }
        ensureTimer()
        sync(with: snap)
    }

    private func ensureTimer() {
        if timer != nil { return }
        let t = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.tick()
            }
        }
        RunLoop.main.add(t, forMode: .common)
        self.timer = t
    }

    private func stopTimer() {
        timer?.invalidate()
        timer = nil
    }

    private func tick() {
        guard let snap = leaseManager.globalBypass else {
            stopTimer()
            panel?.orderOut(nil)
            return
        }
        let rem = snap.remainingSeconds
        if rem <= 0 {
            leaseManager.sweepExpired()
            stopTimer()
            panel?.orderOut(nil)
            return
        }
        sync(with: snap)
    }

    private func desiredWidth(for text: String) -> CGFloat {
        let font = NSFont.monospacedSystemFont(ofSize: 13, weight: .bold)
        let textWidth = (text as NSString).size(withAttributes: [.font: font]).width
        // leading(10) + shield(14) + spacing(6) + text + spacing(8) + lock(20) + trailing(4) + safety(4) = 66
        return max(94, ceil(textWidth) + 66)
    }

    private func sync(with snap: GlobalBypassSnapshot) {
        let text = Self.formatCountdown(seconds: snap.remainingSeconds)
        let widthChanged = pillModel.countdownText.count != text.count
        if pillModel.countdownText != text { pillModel.countdownText = text }
        if !widthChanged, hasPositioned, panel?.isVisible == true { return }
        ensurePanel(initialText: text)
        let targetW = desiredWidth(for: text)
        if !hasPositioned {
            positionTopRight(width: targetW)
            hasPositioned = true
        } else if let p = panel, abs(p.frame.width - targetW) > 0.5 {
            let cur = p.frame
            let next = NSRect(x: cur.maxX - targetW, y: cur.maxY - pillHeight, width: targetW, height: pillHeight)
            p.setFrame(next, display: true)
        }
        if panel?.isVisible == false { panel?.orderFrontRegardless() }
    }

    private func ensurePanel(initialText: String) {
        if panel != nil { return }
        let size = NSSize(width: desiredWidth(for: initialText), height: pillHeight)
        let bounds = NSRect(origin: .zero, size: size)
        let p = NonActivatingBypassPanel(
            contentRect: bounds,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        p.level = .statusBar
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.appearance = NSAppearance(named: .darkAqua)
        p.isMovableByWindowBackground = true

        let hosting = NSHostingView(rootView: FloatingBypassPillView(pillModel: pillModel) { [weak self] in
            self?.leaseManager.stopGlobalBypass(reason: "floating pill lock")
        })
        hosting.sizingOptions = []
        hosting.frame = bounds
        hosting.autoresizingMask = [.width, .height]
        hosting.wantsLayer = true
        hosting.layer?.backgroundColor = NSColor.clear.cgColor

        if #available(macOS 26.0, *) {
            let glass = NSGlassEffectView(frame: bounds)
            glass.autoresizingMask = [.width, .height]
            glass.cornerRadius = pillHeight / 2
            glass.style = .regular
            glass.tintColor = nil
            glass.contentView = hosting
            p.contentView = glass
        } else {
            let vfx = NSVisualEffectView(frame: bounds)
            vfx.autoresizingMask = [.width, .height]
            vfx.material = .hudWindow
            vfx.state = .active
            vfx.wantsLayer = true
            vfx.layer?.cornerRadius = pillHeight / 2
            vfx.layer?.masksToBounds = true
            vfx.addSubview(hosting)
            p.contentView = vfx
        }
        self.panel = p
    }

    private func positionTopRight(width: CGFloat) {
        guard let p = panel, let screen = NSScreen.main ?? NSScreen.screens.first else { return }
        let vf = screen.visibleFrame
        let x = round(vf.maxX - width - concentricInset)
        let y = round(vf.maxY - pillHeight - concentricInset)
        p.setFrame(NSRect(x: x, y: y, width: width, height: pillHeight), display: true)
    }
}
