import AppKit
import SwiftUI

/// The window under the menu bar item. Its top edge stays right below the menu bar, and it grows downward.
/// NSPopover is not used, because it keeps its centre or bottom edge when the content changes its size and then runs over the menu bar.
@MainActor
final class MenuBarPanel: NSPanel {
    private static let gap: CGFloat = 6
    private let item: NSStatusBarButton
    private let onClose: () -> Void
    private var clickMonitor: Any?

    init(below item: NSStatusBarButton, content: some View, onClose: @escaping () -> Void) {
        self.item = item
        self.onClose = onClose
        super.init(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
        isReleasedWhenClosed = false
        level = .popUpMenu
        collectionBehavior = [.transient, .ignoresCycle, .fullScreenAuxiliary, .moveToActiveSpace]
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        animationBehavior = .none
        let hosting = NSHostingView(rootView: content.fixedSize().onGeometryChange(for: CGSize.self, of: \.size) { [weak self] size in
            self?.place(size)
        })
        hosting.sizingOptions = []                            // the size comes from place(_:), together with the position
        contentView = hosting
        place(hosting.fittingSize)
    }

    /// Without a title bar a window refuses the keyboard by default, and Escape would not work.
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { close() }

    func show() {
        makeKeyAndOrderFront(nil)
        // Clicks inside this app, such as on the menu bar item itself, do not arrive here.
        clickMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            MainActor.assumeIsolated { self?.close() }
        }
    }

    override func close() {
        guard isVisible else { return }
        clickMonitor.map(NSEvent.removeMonitor)
        clickMonitor = nil
        super.close()
        onClose()
    }

    private func place(_ size: CGSize) {
        guard size.width > 0, size.height > 0, let bar = item.window, let screen = bar.screen ?? NSScreen.main else { return }
        let anchor = bar.convertToScreen(item.convert(item.bounds, to: nil))
        // visibleFrame ends below the menu bar. The item is lower only when a full screen app hides the bar.
        let area = screen.visibleFrame.insetBy(dx: Self.gap, dy: Self.gap)
        let top = min(area.maxY, anchor.minY - Self.gap)
        let left = max(area.minX, min(anchor.midX - size.width / 2, area.maxX - size.width))
        setFrame(NSRect(x: left, y: top - size.height, width: size.width, height: size.height), display: true)
        invalidateShadow()
    }
}
