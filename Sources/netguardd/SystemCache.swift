import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// The DNS cache of macOS.
enum SystemCache {
    /// mDNSResponder empties its cache on SIGHUP. This is what `killall -HUP mDNSResponder` does.
    static func flush() {
        #if canImport(Darwin)
        Privileges.asRoot {
            var pids = [pid_t](repeating: 0, count: 8192)
            let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
            var name = [CChar](repeating: 0, count: 256)
            for pid in pids.prefix(max(0, Int(count))) where proc_name(pid, &name, UInt32(name.count)) > 0 {
                if String(cString: name) == "mDNSResponder" { kill(pid, SIGHUP) }
            }
        }
        #endif
    }
}
