import Foundation
import NetGuardCore

/// Filtering lasts as long as the app is open. While it is, macOS asks NetGuard. When it ends, macOS asks the user's own servers again
/// and the service stops. `service.sh`, installed next to the service, changes the network settings.
///
/// All calls run on the service queue.
final class AppSession {
    static let script = "/Library/Application Support/NetGuard/service.sh"

    private(set) var isOpen: Bool
    private let store: DataStore
    private let queue: DispatchQueue
    private let changed: () -> Void
    private let ended: () -> Void
    /// Whether macOS uses NetGuard, or nil when that is not known yet.
    private var isConnected: Bool?
    private var isWaiting = false
    private var job: Process?

    /// `changed` runs when the app opens or closes, `ended` after the user's servers are back.
    init(store: DataStore, queue: DispatchQueue, changed: @escaping () -> Void, ended: @escaping () -> Void) {
        self.store = store
        self.queue = queue
        self.changed = changed
        self.ended = ended
        isOpen = AppPresence.isAppOpen(store)
    }

    func update() {
        let isOpen = AppPresence.isAppOpen(store)
        if isOpen != self.isOpen {
            self.isOpen = isOpen
            changed()
        }
        if isOpen, !isWaiting {
            isWaiting = true
            AppPresence.whenAppCloses(store, on: queue) { [weak self] in
                self?.isWaiting = false
                self?.update()
            }
        }
        guard job == nil else { return }                      // its end calls this again
        if isConnected != isOpen { connect(isOpen) } else if !isOpen { ended() }
    }

    private func connect(_ isOn: Bool) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = [Self.script, isOn ? "connect" : "disconnect"]
        process.terminationHandler = { [self] process in
            let isDone = process.terminationStatus == 0
            // The script refuses while an installation still tests the service.
            queue.asyncAfter(deadline: .now() + (isDone ? 0 : 1)) { [self] in
                job = nil
                isConnected = isDone ? isOn : nil
                update()
            }
        }
        job = process
        // Network settings need root. The child starts with these rights and this process gives them up again at once.
        let hasStarted = Privileges.asRoot { (try? process.run()) != nil }
        if !hasStarted {
            job = nil
            queue.asyncAfter(deadline: .now() + 1) { [weak self] in self?.update() }
        }
    }
}
