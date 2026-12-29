import Foundation
import NetGuardCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Answers requests from the app on a Unix socket inside the user's private folder.
/// Only processes of the same user, or root, are accepted.
final class ControlServer {
    private let path: String
    private let stateQueue: DispatchQueue
    private let queue = DispatchQueue(label: "netguard.control", qos: .utility)
    private let handler: (ControlRequest) -> ControlResponse
    private var source: DispatchSourceRead?

    init(path: String, queue: DispatchQueue, handler: @escaping (ControlRequest) -> ControlResponse) {
        self.path = path
        stateQueue = queue
        self.handler = handler
    }

    func start() {
        let fd = UnixSocket.create()
        unlink(path)
        guard fd >= 0, UnixSocket.withAddress(path, { bind(fd, $0, $1) }) == 0, listen(fd, 8) == 0 else {
            // DNS must keep working even when the app cannot connect.
            FileHandle.standardError.write(Data("netguardd: control socket is unavailable\n".utf8))
            return
        }
        chmod(path, 0o600)
        Sockets.setNonBlocking(fd)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [unowned self] in
            let client = accept(fd, nil, nil)
            guard client >= 0 else { return }
            serve(client)
            close(client)
        }
        source.resume()
        self.source = source
    }

    private func serve(_ client: Int32) {
        guard Self.isTrusted(client) else { return }
        Sockets.setBlocking(client)
        UnixSocket.setTimeout(client, seconds: 2)
        guard let line = UnixSocket.readLine(client, limit: 64 * 1024) else { return }
        var response = ControlResponse()
        if let request = try? DataStore.decoder.decode(ControlRequest.self, from: line) {
            response = stateQueue.sync { handler(request) }
        } else {
            response.error = "Invalid request"
        }
        if let data = try? DataStore.encoder.encode(response) {
            try? UnixSocket.write(client, data + [UInt8(ascii: "\n")])
        }
    }

    private static func isTrusted(_ client: Int32) -> Bool {
        #if canImport(Darwin)
        var user = uid_t(), group = gid_t()
        return getpeereid(client, &user, &group) == 0 && (user == Privileges.user || user == 0)
        #else
        return true                                       // The folder permissions are the only guard on Linux, a test platform.
        #endif
    }
}
