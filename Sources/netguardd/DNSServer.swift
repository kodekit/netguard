import Foundation
import NetGuardCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Receives queries, asks `delegate` what to do, and forwards the rest unchanged.
///
/// All state belongs to one serial queue, so there are no locks. Between queries nothing runs: no polling, no idle timer.
final class DNSServer {
    enum Verdict {
        case reply([UInt8])
        case forward
    }

    struct Handlers {
        /// Decides a new query.
        var query: (DNSMessage.Question, UnsafeBufferPointer<UInt8>) -> Verdict
        /// Looks at an answer. Returns a replacement, or nil to pass it on.
        var answer: (DNSMessage.Question, UnsafeBufferPointer<UInt8>, _ query: [UInt8]) -> [UInt8]?
        /// The current upstream resolvers, best first.
        var servers: () -> [String]
        /// Reports a failure in words, or nil after an answer.
        var upstreamHealth: (String?) -> Void
    }

    /// Takes the answer, or our own failure message when no resolver gave one.
    private typealias Deliver = (_ reply: [UInt8], _ isAnswer: Bool) -> Void

    private struct Pending {
        var deliver: Deliver
        var query: [UInt8]                                // with the client's original ID
        var question: DNSMessage.Question
        var id: UInt16                                    // random ID used upstream
        var attempt: Int
        var server: String
        var refusal: [UInt8]?                             // an earlier resolver's answer without a result
        var deadline: DispatchTime
        var source: DispatchSourceRead
    }

    private static let maximumPending = 512
    private static let maximumTCP = 32
    private static let attemptTimeout = DispatchTimeInterval.milliseconds(1500)
    private static let attempts = 4

    private let queue: DispatchQueue
    private let handlers: Handlers
    private var listener: Int32 = -1
    private var sources: [DispatchSourceRead] = []
    private var pending: [Int32: Pending] = [:]
    private var timer: DispatchSourceTimer?
    /// The resolver that answered last. Asking it first avoids a delay on every query while another one is down.
    private var preferred: String?
    /// What went wrong with each resolver since the last answer.
    private var problems: [String: String] = [:]
    private var tcpConnections = 0
    private let tcpQueue = DispatchQueue(label: "netguard.tcp", attributes: .concurrent)
    private var buffer = [UInt8](repeating: 0, count: 65535)

    init(queue: DispatchQueue, handlers: Handlers) {
        self.queue = queue
        self.handlers = handlers
    }

    func start(udp: Int32, tcp: Int32) {
        listener = udp
        Sockets.setNonBlocking(udp)
        Sockets.setNonBlocking(tcp)
        watch(udp) { [unowned self] in receiveQueries() }
        watch(tcp) { [unowned self] in acceptConnections(tcp) }
    }

    private func watch(_ fd: Int32, _ handler: @escaping () -> Void) {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler(handler: handler)
        source.resume()
        sources.append(source)
    }

    // MARK: UDP

    private func receiveQueries() {
        // The limit keeps one busy client from starving upstream answers on the same queue.
        for _ in 0..<64 {
            var client = sockaddr_storage()
            var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &client) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(listener, &buffer, buffer.count, 0, $0, &length)
                }
            }
            guard count > 0 else { return }
            let query = Array(buffer[0..<count])
            query.withUnsafeBufferPointer { bytes in
                guard let question = DNSMessage.parseQuery(bytes) else { return }
                switch handlers.query(question, bytes) {
                case .reply(let reply): send(reply, to: client, length)
                case .forward: forward(query, question, attempt: 0) { [unowned self] reply, _ in send(reply, to: client, length) }
                }
            }
        }
    }

    private func send(_ message: [UInt8], to client: sockaddr_storage, _ length: socklen_t) {
        var client = client
        _ = withUnsafePointer(to: &client) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(listener, message, message.count, 0, $0, length)
            }
        }
    }

    /// Each query gets its own socket. A random port plus a random ID makes forged answers impractical (RFC 5452).
    private func forward(
        _ query: [UInt8], _ question: DNSMessage.Question, attempt: Int, refusal: [UInt8]? = nil, deliver: @escaping Deliver
    ) {
        let servers = orderedServers()
        var attempt = attempt
        while attempt < Self.attempts, !servers.isEmpty, pending.count < Self.maximumPending {
            let server = servers[attempt % servers.count]
            let id = UInt16.random(in: .min ... .max)
            var message = query
            message[0] = UInt8(id >> 8)
            message[1] = UInt8(id & 0xFF)
            guard let fd = Privileges.asRoot({ Self.open(server, sending: message) }) else {
                problems[server] = String(cString: strerror(errno))
                attempt += 1
                continue
            }
            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            source.setEventHandler { [unowned self] in receiveAnswer(fd) }
            source.setCancelHandler { close(fd) }
            pending[fd] = Pending(
                deliver: deliver, query: query, question: question, id: id, attempt: attempt,
                server: server, refusal: refusal, deadline: .now() + Self.attemptTimeout, source: source)
            source.resume()
            startTimer()
            return
        }
        // A refusal comes from a resolver that works. It says more than a failure of our own, so pass it on.
        if refusal == nil { handlers.upstreamHealth(problems.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }.joined(separator: ", ")) }
        var reply = refusal ?? query.withUnsafeBufferPointer { DNSMessage.failureReply(to: $0, question: question) }
        (reply[0], reply[1]) = (query[0], query[1])
        deliver(reply, refusal != nil)
    }

    /// Asks the resolvers for a name that always exists and reports whether any of them answered.
    func checkUpstream(_ done: @escaping (Bool) -> Void) {
        let query = DNSMessage.query(name: NetGuardInfo.testName, id: 0)
        guard let question = query.withUnsafeBufferPointer(DNSMessage.parseQuery) else { return done(false) }
        forward(query, question, attempt: 0) { done($1) }
    }

    private static func open(_ server: String, sending message: [UInt8]) -> Int32? {
        guard let fd = Sockets.connect(to: server, tcp: false) else { return nil }
        Sockets.setNonBlocking(fd)
        if write(fd, message, message.count) == message.count { return fd }
        let error = errno
        close(fd)
        errno = error
        return nil
    }

    private func receiveAnswer(_ fd: Int32) {
        guard let entry = pending[fd] else { return }
        let count = read(fd, &buffer, buffer.count)
        if count < 0 {
            // For example "connection refused": try the next resolver at once.
            if errno != EAGAIN && errno != EINTR { retry(fd, entry, String(cString: strerror(errno))) }
            return
        }
        guard count >= DNSMessage.headerSize else { return }
        var reply = Array(buffer[0..<count])
        let isValid = reply.withUnsafeBufferPointer { bytes in
            bytes[2] & 0x80 != 0 && UInt16(bytes[0]) << 8 | UInt16(bytes[1]) == entry.id
                && (DNSMessage.parseQuestion(bytes).map { $0 == entry.question } ?? false)
        }
        guard isValid else { return }                     // keep waiting for the real answer
        if DNSMessage.isRefusal(reply), entry.attempt + 1 < min(Self.attempts, handlers.servers().count) {
            // The next resolver may do better. Each is asked once, because a refusal does not change.
            var entry = entry
            entry.refusal = reply
            return retry(fd, entry, "refused")
        }
        finish(fd)
        if !DNSMessage.isRefusal(reply) { preferred = entry.server }
        handlers.upstreamHealth(nil)
        problems = [:]
        reply[0] = entry.query[0]
        reply[1] = entry.query[1]
        let replacement = reply.withUnsafeBufferPointer { handlers.answer(entry.question, $0, entry.query) }
        entry.deliver(replacement ?? reply, true)
    }

    private func orderedServers() -> [String] {
        let servers = handlers.servers()
        guard let preferred, let index = servers.firstIndex(of: preferred), index > 0 else { return servers }
        return Array(servers[index...] + servers[..<index])
    }

    private func finish(_ fd: Int32) {
        pending.removeValue(forKey: fd)?.source.cancel()
        if pending.isEmpty { timer?.cancel(); timer = nil }
    }

    private func retry(_ fd: Int32, _ entry: Pending, _ problem: String) {
        finish(fd)
        problems[entry.server] = problem
        if preferred == entry.server { preferred = nil }
        forward(entry.query, entry.question, attempt: entry.attempt + 1, refusal: entry.refusal, deliver: entry.deliver)
    }

    /// Starts again with the first resolver, after the network or the settings changed.
    func forgetHealth() { (preferred, problems) = (nil, [:]) }

    /// One timer covers all waiting queries, and it exists only while there are any.
    private func startTimer() {
        guard timer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250), leeway: .milliseconds(100))
        timer.setEventHandler { [unowned self] in
            let now = DispatchTime.now()
            for (fd, entry) in pending where entry.deadline <= now { retry(fd, entry, "no answer") }
        }
        timer.resume()
        self.timer = timer
    }

    // MARK: TCP

    /// TCP is rare (large answers only), so a blocking worker per connection is the simplest correct choice.
    private func acceptConnections(_ tcp: Int32) {
        while true {
            let client = accept(tcp, nil, nil)
            guard client >= 0 else { return }
            guard tcpConnections < Self.maximumTCP else { close(client); continue }
            tcpConnections += 1
            Sockets.setBlocking(client)
            UnixSocket.setTimeout(client, seconds: 5)
            tcpQueue.async { [self] in
                serve(client)
                close(client)
                queue.async { self.tcpConnections -= 1 }
            }
        }
    }

    private func serve(_ client: Int32) {
        #if canImport(Darwin)
        var on: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, 4)
        #endif
        while let query = Sockets.readMessage(client) {
            let reply: [UInt8]? = query.withUnsafeBufferPointer { bytes in
                guard let question = DNSMessage.parseQuery(bytes) else { return nil }
                switch queue.sync(execute: { handlers.query(question, bytes) }) {
                case .reply(let reply): return reply
                case .forward:
                    guard let answer = exchange(query) else { return DNSMessage.failureReply(to: bytes, question: question) }
                    return answer.withUnsafeBufferPointer { answerBytes in
                        guard DNSMessage.parseQuestion(answerBytes) == question else {
                            return DNSMessage.failureReply(to: bytes, question: question)
                        }
                        return queue.sync { handlers.answer(question, answerBytes, query) } ?? answer
                    }
                }
            }
            guard let reply, Sockets.writeMessage(client, reply) else { return }
        }
    }

    private func exchange(_ query: [UInt8]) -> [UInt8]? {
        for server in queue.sync(execute: orderedServers).prefix(2) {
            guard let fd = queue.sync(execute: { Privileges.asRoot { Sockets.connect(to: server, tcp: true) } }) else { continue }
            defer { close(fd) }
            guard Sockets.waitForConnection(fd, seconds: 4) else { continue }
            if Sockets.writeMessage(fd, query), let reply = Sockets.readMessage(fd),
               reply.count >= DNSMessage.headerSize, reply[0] == query[0], reply[1] == query[1] { return reply }
        }
        return nil
    }
}
