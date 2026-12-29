import Foundation
import NetGuardCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Checks that a NetGuard service answers on 127.0.0.1.
enum Probe {
    static func run(port: UInt16) -> Bool {
        guard let fd = Sockets.connect(to: "127.0.0.1:\(port)", tcp: false) else { return false }
        defer { close(fd) }
        UnixSocket.setTimeout(fd, seconds: 1)
        let query = DNSMessage.query(name: NetGuardInfo.probeName, id: .random(in: .min ... .max))
        for _ in 0..<10 {
            var reply = [UInt8](repeating: 0, count: 512)
            if write(fd, query, query.count) == query.count {
                let count = read(fd, &reply, reply.count)
                if count > query.count, reply[0] == query[0], reply[1] == query[1],
                   Array(reply[(count - 4)..<count]) == NetGuardInfo.probeAddress { return true }
            }
            usleep(300_000)
        }
        return false
    }
}
