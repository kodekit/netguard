import AppKit
import SwiftUI

/// Owns the menu bar item and the main window.
/// The window's views exist only while it is open, so a closed window costs no drawing and little memory.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSPopoverDelegate {
    private let model = AppModel()
    private var statusItem: NSStatusItem!
    private var window: NSWindow?
    private var popover: NSPopover?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.appearance = NSAppearance(named: .darkAqua)     // the design is black
        NSApp.mainMenu = MainMenu.make()
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem.button?.target = self
        statusItem.button?.action = #selector(togglePanel)
        model.onStateChange = { [weak self] in self?.updateStatusItem() }
        model.openMainWindow = { [weak self] in self?.showWindow() }
        model.start()
        updateStatusItem()

        let wasStartedAtLogin = NSAppleEventManager.shared().currentAppleEvent?
            .paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        if UserDefaults.standard.bool(forKey: "showPanel") {
            // For screenshots: NetGuard -showPanel YES
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.togglePanel() }
        } else if !wasStartedAtLogin {
            showWindow()
            // For screenshots: NetGuard -showBrowserSetup YES
            if UserDefaults.standard.bool(forKey: "showBrowserSetup") { model.setUpBrowser() }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showWindow()
        return false
    }

    private func updateStatusItem() {
        let isOn = model.state == .protected
        let image = NSImage(systemSymbolName: isOn ? "shield.lefthalf.filled" : "shield.slash", accessibilityDescription: model.stateTitle)
        image?.isTemplate = true
        statusItem.button?.image = image
        statusItem.button?.toolTip = "NetGuard: \(model.stateTitle)"
    }

    // MARK: Window

    func showWindow() {
        popover?.close()
        if window == nil {
            let window = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 1120, height: 740),
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered, defer: true)
            window.title = "NetGuard"
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.toolbar = NSToolbar()                      // gives the window the large Tahoe corners
            window.toolbarStyle = .unified
            window.isReleasedWhenClosed = false
            window.backgroundColor = NSColor(Theme.background)
            window.contentMinSize = NSSize(width: 980, height: 660)
            window.delegate = self
            let content = NSHostingView(rootView: MainView().environment(model))
            content.sizingOptions = []                        // the user sizes the window, not its content
            window.contentView = content
            window.center()
            window.setFrameAutosaveName("Main")
            self.window = window
        }
        NSApp.setActivationPolicy(.regular)
        window?.makeKeyAndOrderFront(nil)
        // The change to a regular app takes effect after this event, and activation works only then.
        DispatchQueue.main.async { NSApp.activate(ignoringOtherApps: true) }
        model.setVisible(.window, true)
    }

    func windowWillClose(_ notification: Notification) {
        model.setVisible(.window, false)
        window?.contentView = nil
        window = nil
        NSApp.setActivationPolicy(.accessory)
    }

    func windowDidChangeOcclusionState(_ notification: Notification) {
        guard let window else { return }
        model.setVisible(.window, window.occlusionState.contains(.visible))
    }

    // MARK: Menu bar panel

    @objc private func togglePanel() {
        if let popover, popover.isShown { popover.close(); return }
        guard let button = statusItem.button else { return }
        let popover = NSPopover()
        popover.behavior = .transient
        popover.animates = false
        popover.appearance = NSApp.appearance                 // otherwise it follows the menu bar
        popover.delegate = self
        popover.contentViewController = NSHostingController(rootView: PanelView().environment(model))
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        self.popover = popover
        model.setVisible(.panel, true)
    }

    func popoverDidClose(_ notification: Notification) {
        model.setVisible(.panel, false)
        popover = nil
    }
}

/// A menu bar app has no menu by default, but text fields need Edit commands and users expect the usual shortcuts.
@MainActor
enum MainMenu {
    static func make() -> NSMenu {
        let menu = NSMenu()
        func add(_ title: String, _ items: [NSMenuItem]) {
            let item = NSMenuItem()
            item.submenu = NSMenu(title: title)
            items.forEach { item.submenu!.addItem($0) }
            menu.addItem(item)
        }
        add("NetGuard", [
            NSMenuItem(title: "About NetGuard", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: ""),
            .separator(),
            NSMenuItem(title: "Hide NetGuard", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"),
            NSMenuItem(title: "Quit NetGuard", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"),
        ])
        add("Edit", [
            NSMenuItem(title: "Undo", action: Selector(("undo:")), keyEquivalent: "z"),
            NSMenuItem(title: "Redo", action: Selector(("redo:")), keyEquivalent: "Z"),
            .separator(),
            NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x"),
            NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c"),
            NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v"),
            NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"),
        ])
        add("Window", [
            NSMenuItem(title: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"),
            NSMenuItem(title: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"),
        ])
        return menu
    }
}
