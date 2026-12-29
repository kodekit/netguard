import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Keeps the service at the user's rights except for one step.
///
/// macOS lets only root processes and pure daemons send packets to the local network without a permission prompt
/// (Apple TN3179), and most routers are the DNS resolver of their network. launchd therefore starts the service as root.
/// It switches to the user at once, so every file it touches is opened with the user's rights,
/// and becomes root again only for the few system calls that open an upstream socket.
///
/// The effective user belongs to the whole process. `asRoot` must run on the service queue, like all file access.
enum Privileges {
    /// The user that owns the data. Set once at start, before any other thread exists.
    private(set) static var user = getuid()
    private static var canRaise = false

    static func workAs(_ name: String) -> Bool {
        guard getuid() == 0, let entry = getpwnam(name)?.pointee, entry.pw_uid != 0 else { return false }
        #if canImport(Darwin)
        let group = Int32(bitPattern: entry.pw_gid)
        #else
        let group = entry.pw_gid
        #endif
        guard initgroups(name, group) == 0, setegid(entry.pw_gid) == 0, seteuid(entry.pw_uid) == 0 else { return false }
        user = entry.pw_uid
        canRaise = true
        return true
    }

    static func asRoot<T>(_ body: () -> T) -> T {
        guard canRaise else { return body() }
        seteuid(0)
        defer {
            // The caller reads errno after a failure.
            let error = errno
            defer { errno = error }
            // Continuing as root would break the promise above, so stop instead. launchd starts a fresh process.
            if seteuid(user) != 0 { abort() }
        }
        return body()
    }

    /// Gives up root for good. A child process calls this first, because it inherits the real user ID.
    static func dropPermanently() {
        guard getuid() == 0, geteuid() != 0 else { return }
        let target = geteuid()
        guard seteuid(0) == 0, setuid(target) == 0, getuid() == target, seteuid(0) != 0 else { abort() }
    }
}
