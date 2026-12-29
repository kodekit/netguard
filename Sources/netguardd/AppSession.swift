import Foundation
import NetGuardCore

/// Decides when macOS asks NetGuard.
///
/// Filtering lasts as long as the app is open. When it ends, macOS asks the user's own DNS servers again and the service stops.
/// While the app is open, NetGuard first proves that it can reach those servers. A firewall or a lost network can prevent that,
/// and then macOS also asks them directly until NetGuard gets through. `service.sh`, installed next to the service, changes the settings.
///
/// All calls run on the service queue.
final class AppSession {
    struct Handlers {
        var checkUpstream: (@escaping (Bool) -> Void) -> Void
        /// Runs once the app is closed and the user's servers are back.
        var ended: () -> Void
    }

    private static let script = "/Library/Application Support/NetGuard/service.sh"

    private(set) var isOpen: Bool
    var isConnected: Bool { connection == true }
    private let store: DataStore
    private let queue: DispatchQueue
    private let handlers: Handlers
    /// What macOS uses now, or nil when that is not known yet.
    private var connection: Bool?
    private var isReachable = false
    private var failures = 0
    private var isChecking = false
    private var isWaiting = false
    private var nextCheck: DispatchSourceTimer?
    private var job: Process?

    init(store: DataStore, queue: DispatchQueue, handlers: Handlers) {
        self.store = store
        self.queue = queue
        self.handlers = handlers
        isOpen = AppPresence.isAppOpen(store)
    }

    func start() {
        if isOpen { check() }
        update()
    }

    // MARK: The user's DNS servers

    /// A query got no answer from any server. One failure can be chance, so it only leads to a check.
    func upstreamFailed() { if isReachable { checkNow() } }

    func checkNow() {
        guard isOpen, !isChecking else { return }
        nextCheck?.cancel()
        nextCheck = nil
        check()
    }

    private func check() {
        isChecking = true
        handlers.checkUpstream { [unowned self] isReached in
            isChecking = false
            failures = isReached ? 0 : failures + 1
            if isReached { isReachable = true } else if failures > 1 { isReachable = false }
            if !isReached, isOpen { scheduleCheck(after: Double(min(2 * failures, 10))) }
            update()
        }
    }

    private func scheduleCheck(after seconds: Double) {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + seconds, leeway: .milliseconds(200))
        timer.setEventHandler { [unowned self] in checkNow() }
        timer.resume()
        nextCheck = timer
    }

    // MARK: Connection

    private func update() {
        isOpen = AppPresence.isAppOpen(store)
        if isOpen, !isWaiting {
            isWaiting = true
            AppPresence.whenAppCloses(store, on: queue) { [unowned self] in
                isWaiting = false
                update()
                if isOpen { checkNow() }                      // opened again in the meantime
            }
        }
        guard job == nil else { return }                      // its end calls this again
        let isWanted = isOpen && isReachable
        if connection != isWanted { connect(isWanted) } else if !isOpen { handlers.ended() }
    }

    private func connect(_ isOn: Bool) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = [Self.script, isOn ? "connect" : "disconnect"]
        process.terminationHandler = { [self] process in
            let isDone = process.terminationStatus == 0
            queue.asyncAfter(deadline: .now() + (isDone ? 0 : 1)) { [self] in
                job = nil
                connection = isDone ? isOn : nil
                update()
            }
        }
        job = process
        // Network settings need root. The child starts with these rights and this process gives them up again at once.
        let hasStarted = Privileges.asRoot { (try? process.run()) != nil }
        if !hasStarted {
            job = nil
            queue.asyncAfter(deadline: .now() + 1) { [unowned self] in update() }
        }
    }
}
