import Foundation
import NetGuardCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Talks to the Chrome extension over standard input and output.
/// Each message is JSON after its length as a 32-bit number in the byte order of the machine.
/// Reference: https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-protocol
///
/// Chrome starts this process when the extension connects and closes the input when it is done with it.
final class ChromeMessaging {
    private let store: DataStore
    private let host: ChromeHost
    private let queue = DispatchQueue(label: "netguard.chrome", qos: .userInitiated)
    private var watch: DispatchSourceProtocol?
    private var nextChange: DispatchSourceTimer?
    private var pendingReload = false
    private var fileDates: [Date?] = []
    private var waitsForAppToClose = false

    init(store: DataStore) {
        self.store = store
        host = ChromeHost(store: store)
    }

    func run() -> Never {
        // Nothing but messages may reach Chrome, so other output goes to the error stream.
        let output = dup(STDOUT_FILENO)
        dup2(STDERR_FILENO, STDOUT_FILENO)
        send = { data in
            var length = UInt32(data.count)
            let message = withUnsafeBytes(of: &length) { Data($0) } + data
            message.withUnsafeBytes { raw in
                var offset = 0
                while offset < raw.count {
                    let count = write(output, raw.baseAddress! + offset, raw.count - offset)
                    if count <= 0 { exit(0) }
                    offset += count
                }
            }
        }
        host.settingsChanged = { [unowned self] in control(ControlRequest(.reload)) }
        host.needsRules = { [unowned self] in compile() }
        host.requestsBlocked = { [unowned self] in control(ControlRequest(.record, blocked: $0)) }
        host.openApp = { Self.start("/usr/bin/open", ["-b", NetGuardInfo.bundleID]) }
        queue.sync { startWatching(); scheduleNextChange(); followApp() }

        while let header = Self.read(4) {
            let length = Int(header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
            guard length <= 4 << 20, let message = Self.read(length) else { break }
            queue.sync {
                let before = host.browser?.version
                let answer = host.respond(to: message)
                send(answer)
                if let browser = host.browser, before != browser.version {
                    ChromeConnection.setActive(.init(browser: browser.name, extensionVersion: browser.version), in: store)
                }
            }
        }
        ChromeConnection.setActive(nil, in: store)
        exit(0)
    }

    private var send: (Data) -> Void = { _ in }

    private static func read(_ count: Int) -> Data? {
        var data = Data(count: count)
        let isComplete = data.withUnsafeMutableBytes { raw in
            var offset = 0
            while offset < count {
                let received = Glue.read(STDIN_FILENO, raw.baseAddress! + offset, count - offset)
                if received <= 0 { return false }
                offset += received
            }
            return true
        }
        return isComplete ? data : nil
    }

    // MARK: Changes made elsewhere

    /// Files are replaced, not rewritten, so the folder is what changes.
    private func startWatching() {
        fileDates = dates()
        #if canImport(Darwin)
        let folder = open(store.root.path, O_EVTONLY)
        guard folder >= 0 else { return }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: folder, eventMask: .write, queue: queue)
        #else
        let source = DispatchSource.makeTimerSource(queue: queue)     // Linux is only a test platform
        source.schedule(deadline: .now(), repeating: 0.2)
        #endif
        source.setEventHandler { [unowned self] in folderChanged() }
        source.resume()
        watch = source
    }

    private func dates() -> [Date?] {
        [store.settingsURL, store.dnsRulesURL, store.browserRulesURL, store.browserElementsURL, store.pauseURL, store.appOpenedURL].map {
            try? FileManager.default.attributesOfItem(atPath: $0.path)[.modificationDate] as? Date
        }
    }

    /// A compile replaces several files, so wait until the folder is quiet.
    private func folderChanged() {
        guard !pendingReload, dates() != fileDates else { return }
        pendingReload = true
        queue.asyncAfter(deadline: .now() + 0.15) { [unowned self] in
            pendingReload = false
            fileDates = dates()
            reload()
        }
    }

    private func reload() {
        if host.reload() { send(host.stateMessage()) }
        scheduleNextChange()
        followApp()
    }

    /// The folder shows when the app opens. When it closes, its lock ends.
    private func followApp() {
        guard !waitsForAppToClose, AppPresence.isAppOpen(store) else { return }
        waitsForAppToClose = true
        AppPresence.whenAppCloses(store, on: queue) { [unowned self] in
            waitsForAppToClose = false
            reload()
        }
    }

    private func scheduleNextChange() {
        nextChange?.cancel()
        nextChange = nil
        guard let date = host.nextChange else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(wallDeadline: .now() + max(date.timeIntervalSinceNow, 0) + 0.1)
        timer.setEventHandler { [unowned self] in reload() }
        timer.resume()
        nextChange = timer
    }

    // MARK: Helpers

    /// Sent from another queue, because a slow answer must not delay a page.
    private func control(_ request: ControlRequest) {
        let store = store
        DispatchQueue.global(qos: .utility).async { _ = try? ControlClient.send(request, to: store) }
    }

    private func compile() {
        guard (try? store.editSettings { $0.browserInUse = true }) != nil, let binary = Bundle.main.executableURL else { return }
        Self.start(binary.path, ["update", "--data", store.root.path])
    }

    private static func start(_ path: String, _ arguments: [String]) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        try? process.run()
    }
}

/// The C function, which a method named `read` would hide.
private enum Glue {
    static func read(_ fd: Int32, _ buffer: UnsafeMutableRawPointer, _ count: Int) -> Int {
        #if canImport(Darwin)
        Darwin.read(fd, buffer, count)
        #else
        Glibc.read(fd, buffer, count)
        #endif
    }
}
