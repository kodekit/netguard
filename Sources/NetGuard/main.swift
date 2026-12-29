import AppKit

MainActor.assumeIsolated {
    let delegate = AppDelegate()
    NSApplication.shared.delegate = delegate
    // The application does not retain its delegate.
    withExtendedLifetime(delegate) { NSApplication.shared.run() }
}
