import Foundation
import NetGuardCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Checks that a NetGuard service answers on 127.0.0.1.
enum Probe {
    static func isRunning(port: UInt16) -> Bool {
        ask(NetGuardInfo.probeName, port: port) { Array($0.suffix(4)) == NetGuardInfo.probeAddress }
    }

    /// True when `name` resolves, with "no error" and at least one answer.
    static func resolves(_ name: String, port: UInt16) -> Bool {
        ask(name, port: port) { $0[3] & 0x0F == 0 && ($0[6] != 0 || $0[7] != 0) }
    }

    private static func ask(_ name: String, port: UInt16, isGood: ([UInt8]) -> Bool) -> Bool {
        guard let fd = Sockets.connect(to: "127.0.0.1:\(port)", tcp: false) else { return false }
        defer { close(fd) }
        UnixSocket.setTimeout(fd, seconds: 3)
        let query = DNSMessage.query(name: name, id: .random(in: .min ... .max))
        for _ in 0..<8 {
            var reply = [UInt8](repeating: 0, count: 4096)
            if write(fd, query, query.count) == query.count {
                let count = read(fd, &reply, reply.count)
                if count > query.count, reply[0] == query[0], reply[1] == query[1], isGood(Array(reply[0..<count])) { return true }
            }
            usleep(300_000)
        }
        return false
    }
}
