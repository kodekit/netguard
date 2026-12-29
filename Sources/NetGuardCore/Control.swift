import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Messages between the app and the DNS service: one JSON object per line in each direction, one exchange per connection.
public struct ControlRequest: Codable {
    public enum Command: String, Codable {
        case status, statistics, log, pause, resume, reload, clearLog, resetStatistics, explain, record
    }
    public var command: Command
    public var seconds: Int?
    public var after: UInt64?
    public var limit: Int?
    public var domain: String?
    /// Requests that a browser blocked.
    public var blocked: [BrowserBlock]?

    public init(_ command: Command, seconds: Int? = nil, after: UInt64? = nil, limit: Int? = nil, domain: String? = nil,
                blocked: [BrowserBlock]? = nil) {
        self.command = command
        self.seconds = seconds
        self.after = after
        self.limit = limit
        self.domain = domain
        self.blocked = blocked
    }
}

public struct ServiceStatus: Codable, Equatable {
    public var version = ""
    public var filtering = false
    public var pausedUntil: Date?
    public var rules = 0
    public var upstreams: [String] = []
    public var upstreamOrigin = ""
    /// Set when no resolver answered the last query.
    public var upstreamError: String?
    /// Whether macOS uses NetGuard. False while no DNS server can be reached through it, so that the Mac keeps working DNS.
    public var connected = false
    public var upstreamHealthy: Bool { upstreamError == nil }
    public init() {}
}

public struct ControlResponse: Codable {
    public var status: ServiceStatus?
    public var statistics: Statistics?
    public var log: [LogEntry]?
    public var decision: Decision?
    public var error: String?
    public init() {}
}

public enum NetGuardInfo {
    public static let version = "0.4.0"
    public static let bundleID = "io.github.kodekit.netguard"
    /// The service answers this name itself. When macOS resolves it, system DNS really goes through NetGuard.
    public static let probeName = "check.netguard.internal"
    /// Asked at the user's own DNS servers to find out whether they can be reached.
    public static let testName = "www.apple.com"
    public static let probeAddress: [UInt8] = [127, 0, 0, 2]
}

public enum ControlClient {
    public struct Unavailable: Error {}

    public static func send(_ request: ControlRequest, to store: DataStore, timeout: Int = 3) throws -> ControlResponse {
        let fd = UnixSocket.create()
        guard fd >= 0 else { throw Unavailable() }
        defer { close(fd) }
        UnixSocket.setTimeout(fd, seconds: timeout)
        guard UnixSocket.withAddress(store.controlSocketURL.path, { connect(fd, $0, $1) }) == 0 else { throw Unavailable() }
        try UnixSocket.write(fd, DataStore.encoder.encode(request) + [UInt8(ascii: "\n")])
        guard let data = UnixSocket.readLine(fd, limit: 8 << 20) else { throw Unavailable() }
        return try DataStore.decoder.decode(ControlResponse.self, from: data)
    }
}

public enum UnixSocket {
    public static func create() -> Int32 {
        #if canImport(Darwin)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var on: Int32 = 1
        if fd >= 0 { setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) }
        #else
        let fd = socket(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0)
        #endif
        if fd >= 0 { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
        return fd
    }

    public static func withAddress(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { return -1 }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }

    public static func setTimeout(_ fd: Int32, seconds: Int) {
        var timeout = timeval(tv_sec: .init(seconds), tv_usec: 0)
        let size = socklen_t(MemoryLayout<timeval>.size)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, size)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, size)
    }

    public static func write(_ fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                #if canImport(Darwin)
                let sent = send(fd, raw.baseAddress! + offset, raw.count - offset, 0)
                #else
                let sent = send(fd, raw.baseAddress! + offset, raw.count - offset, Int32(MSG_NOSIGNAL))
                #endif
                guard sent > 0 else { throw ControlClient.Unavailable() }
                offset += sent
            }
        }
    }

    public static func readLine(_ fd: Int32, limit: Int) -> Data? {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while data.count < limit {
            let count = recv(fd, &buffer, buffer.count, 0)
            guard count > 0 else { return nil }
            if let newline = buffer[0..<count].firstIndex(of: UInt8(ascii: "\n")) {
                data.append(contentsOf: buffer[0..<newline])
                return data
            }
            data.append(contentsOf: buffer[0..<count])
        }
        return nil
    }
}
