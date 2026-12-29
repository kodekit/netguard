import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Tells the DNS service and the browser helpers whether the app is open.
///
/// The app holds a shared lock on a file for as long as it runs. The kernel releases it when the process ends for any reason,
/// also after a crash or a force quit, so nothing has to be cleaned up and nobody has to poll.
public final class AppPresence {
    private let file: Int32

    /// Called by the app at its start. Keep the object until the app ends.
    public init?(holding store: DataStore) {
        file = Self.open(store)
        guard file >= 0 else { return nil }
        flock(file, LOCK_SH)                                  // a watcher holds the exclusive lock only for an instant
        // Browser helpers watch the folder, and a new file is what they notice.
        try? store.save(Date(), to: store.appOpenedURL)
    }

    deinit { close(file) }

    public static func isAppOpen(_ store: DataStore) -> Bool {
        let file = open(store)
        guard file >= 0 else { return false }
        defer { close(file) }                                 // also releases the lock
        return flock(file, LOCK_EX | LOCK_NB) != 0
    }

    /// Calls `body` on `queue` once the app has ended. Costs one sleeping thread.
    public static func whenAppCloses(_ store: DataStore, on queue: DispatchQueue, _ body: @escaping () -> Void) {
        let thread = Thread {
            let file = open(store)
            if file >= 0 {
                while flock(file, LOCK_EX) != 0 && errno == EINTR {}
                close(file)
            }
            queue.async(execute: body)
        }
        thread.stackSize = 64 << 10
        thread.start()
    }

    private static func open(_ store: DataStore) -> Int32 {
        // Child processes must not inherit the lock.
        #if canImport(Darwin)
        Darwin.open(store.appLockURL.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        #else
        Glibc.open(store.appLockURL.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        #endif
    }
}

/// Starts the installed DNS service. launchd owns port 53 and starts the service when anything arrives there, so this needs no rights.
public enum ServiceStarter {
    public static func wake(port: UInt16 = 53) {
        #if canImport(Darwin)
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        #else
        let fd = socket(AF_INET, Int32(SOCK_DGRAM.rawValue), 0)
        #endif
        guard fd >= 0 else { return }
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = UInt32(0x7F00_0001).bigEndian
        var byte: UInt8 = 0                                   // not a DNS message, so the service ignores it
        _ = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, &byte, 1, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
    }
}
