import Foundation
import NetGuardCore
#if canImport(Darwin)
import Darwin
private let datagram = SOCK_DGRAM, stream = SOCK_STREAM
#else
import Glibc
private let datagram = Int32(SOCK_DGRAM.rawValue), stream = Int32(SOCK_STREAM.rawValue)
#endif

/// Thin wrappers around the BSD socket calls that differ between macOS and Linux.
enum Sockets {
    struct Failure: Error {}

    /// Opens 127.0.0.1 only. Other machines must never reach the resolver.
    static func listen(port: UInt16) throws -> (udp: Int32, tcp: Int32) {
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = UInt32(0x7F00_0001).bigEndian
        func open(_ type: Int32) throws -> Int32 {
            let fd = socket(AF_INET, type, 0)
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, 4)
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            guard fd >= 0, result == 0 else { throw Failure() }
            return fd
        }
        let udp = try open(datagram), tcp = try open(stream)
        #if canImport(Darwin)
        guard Darwin.listen(tcp, 64) == 0 else { throw Failure() }
        #else
        guard Glibc.listen(tcp, 64) == 0 else { throw Failure() }
        #endif
        return (udp, tcp)
    }

    static func setNonBlocking(_ fd: Int32) {
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    }

    static func setBlocking(_ fd: Int32) {
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK)
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    }

    /// Opens a socket connected to `server`, written as "address" or "address:port" ("[v6]:port" for IPv6).
    /// The kernel picks a random source port and drops packets from any other sender.
    /// A TCP socket is returned while it is still connecting. Call `waitForConnection` before using it.
    static func connect(to server: String, tcp: Bool) -> Int32? {
        guard let (host, port) = ResolverAddress.split(server) else { return nil }
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV
        hints.ai_socktype = tcp ? stream : datagram
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &list) == 0, let info = list?.pointee else { return nil }
        defer { freeaddrinfo(list) }
        let fd = socket(info.ai_family, info.ai_socktype, info.ai_protocol)
        guard fd >= 0 else { return nil }
        if tcp { setNonBlocking(fd) }
        #if canImport(Darwin)
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, 4)
        let result = Darwin.connect(fd, info.ai_addr, info.ai_addrlen)
        #else
        let result = Glibc.connect(fd, info.ai_addr, info.ai_addrlen)
        #endif
        guard result == 0 || (tcp && errno == EINPROGRESS) else {
            let error = errno
            close(fd)
            errno = error
            return nil
        }
        return fd
    }

    static func waitForConnection(_ fd: Int32, seconds: Int) -> Bool {
        var entry = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        var error: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard poll(&entry, 1, Int32(seconds * 1000)) == 1,
              getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else { return false }
        setBlocking(fd)
        UnixSocket.setTimeout(fd, seconds: seconds)
        return true
    }

    /// Reads one length-prefixed DNS message from a TCP socket.
    static func readMessage(_ fd: Int32) -> [UInt8]? {
        guard let prefix = readExactly(fd, 2) else { return nil }
        let length = Int(prefix[0]) << 8 | Int(prefix[1])
        return length == 0 ? nil : readExactly(fd, length)
    }

    static func writeMessage(_ fd: Int32, _ message: [UInt8]) -> Bool {
        (try? UnixSocket.write(fd, Data([UInt8(message.count >> 8), UInt8(message.count & 0xFF)] + message))) != nil
    }

    private static func readExactly(_ fd: Int32, _ count: Int) -> [UInt8]? {
        var bytes = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let received = bytes.withUnsafeMutableBytes { recv(fd, $0.baseAddress! + offset, count - offset, 0) }
            guard received > 0 else { return nil }
            offset += received
        }
        return bytes
    }
}
