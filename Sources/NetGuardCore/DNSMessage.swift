import Foundation

/// The small part of the DNS wire format that NetGuard needs (RFC 1035, RFC 2308).
/// Everything else in a message is forwarded byte for byte.
public enum DNSMessage {
    public struct Question: Equatable {
        public var name: [UInt8]
        public var type: UInt16
        public var qclass: UInt16
        /// Offset of the first byte after the question section.
        public var end: Int

        public var nameString: String { String(decoding: name, as: UTF8.self) }
    }

    public static let typeA: UInt16 = 1
    public static let typeCNAME: UInt16 = 5
    public static let typeAAAA: UInt16 = 28
    public static let headerSize = 12

    public static func typeName(_ type: UInt16) -> String {
        switch type {
        case 1: return "A"
        case 2: return "NS"
        case 5: return "CNAME"
        case 6: return "SOA"
        case 12: return "PTR"
        case 15: return "MX"
        case 16: return "TXT"
        case 28: return "AAAA"
        case 33: return "SRV"
        case 64: return "SVCB"
        case 65: return "HTTPS"
        default: return "TYPE\(type)"
        }
    }

    /// Parses a standard query that has exactly one question.
    public static func parseQuery(_ message: UnsafeBufferPointer<UInt8>) -> Question? {
        guard message.count >= headerSize, message[2] & 0xF8 == 0 else { return nil }
        return parseQuestion(message)
    }

    public static func parseQuestion(_ message: UnsafeBufferPointer<UInt8>) -> Question? {
        guard message.count >= headerSize, read16(message, 4) == 1,
              let (name, end) = readName(message, at: headerSize), end + 4 <= message.count else { return nil }
        return Question(name: name, type: read16(message, end), qclass: read16(message, end + 2), end: end + 4)
    }

    /// Alias targets in the answer section. Trackers use these to hide behind a first-party name.
    public static func cnameTargets(_ message: UnsafeBufferPointer<UInt8>, after question: Question) -> [[UInt8]] {
        guard message.count >= headerSize else { return [] }
        var targets: [[UInt8]] = []
        var offset = question.end
        for _ in 0..<min(Int(read16(message, 6)), 64) {
            guard let nameEnd = skipName(message, at: offset), nameEnd + 10 <= message.count else { break }
            let type = read16(message, nameEnd)
            let dataStart = nameEnd + 10
            let dataEnd = dataStart + Int(read16(message, nameEnd + 8))
            guard dataEnd <= message.count else { break }
            if type == typeCNAME, let (target, _) = readName(message, at: dataStart) { targets.append(target) }
            offset = dataEnd
        }
        return targets
    }

    /// Reads a name, following compression pointers. The returned offset is the byte after the name.
    static func readName(_ message: UnsafeBufferPointer<UInt8>, at start: Int) -> ([UInt8], Int)? {
        var name: [UInt8] = []
        var offset = start
        var end: Int?
        var jumps = 0
        while offset < message.count {
            let length = Int(message[offset])
            if length == 0 { return (name, end ?? offset + 1) }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < message.count, jumps < 32 else { return nil }
                if end == nil { end = offset + 2 }
                offset = (length & 0x3F) << 8 | Int(message[offset + 1])
                jumps += 1
                continue
            }
            guard length < 64, offset + 1 + length <= message.count, name.count + length + 1 <= 254 else { return nil }
            if !name.isEmpty { name.append(UInt8(ascii: ".")) }
            for index in (offset + 1)...(offset + length) {
                let byte = message[index]
                name.append(byte >= 65 && byte <= 90 ? byte | 0x20 : byte)
            }
            offset += length + 1
        }
        return nil
    }

    private static func skipName(_ message: UnsafeBufferPointer<UInt8>, at start: Int) -> Int? {
        var offset = start
        while offset < message.count {
            let length = Int(message[offset])
            if length == 0 { return offset + 1 }
            if length & 0xC0 == 0xC0 { return offset + 2 }
            offset += length + 1
        }
        return nil
    }

    // MARK: Replies

    /// "No such domain" with a synthetic SOA. The SOA limits negative caching to one second,
    /// so an allow rule takes effect at once.
    public static func blockedReply(to query: UnsafeBufferPointer<UInt8>, question: Question) -> [UInt8] {
        var reply = replyHeader(query, question: question, rcode: 3, answers: 0, authority: 1)
        let ttl: [UInt8] = [0, 0, 0, 1]
        let label = Array("netguard".utf8)
        var data: [UInt8] = [UInt8(label.count)] + label + [0]
        data += [0]                                       // responsible mailbox: root
        data += [0, 0, 0, 1] + [0, 0, 0x0E, 0x10] + [0, 0, 0x03, 0x84] + [0, 0x01, 0x51, 0x80] + ttl
        reply += [0xC0, 0x0C, 0, 6, 0, 1] + ttl + [UInt8(data.count >> 8), UInt8(data.count & 0xFF)] + data
        return reply
    }

    public static func addressReply(
        to query: UnsafeBufferPointer<UInt8>, question: Question, address: [UInt8]
    ) -> [UInt8] {
        guard question.type == typeA else {
            return replyHeader(query, question: question, rcode: 0, answers: 0, authority: 0)
        }
        return replyHeader(query, question: question, rcode: 0, answers: 1, authority: 0)
            + [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4] + address
    }

    /// True when a resolver answered "server failure", "not implemented" or "refused". "No such domain" is a normal answer.
    public static func isRefusal(_ reply: [UInt8]) -> Bool { [2, 4, 5].contains(reply[3] & 0x0F) }

    public static func failureReply(to query: UnsafeBufferPointer<UInt8>, question: Question) -> [UInt8] {
        replyHeader(query, question: question, rcode: 2, answers: 0, authority: 0)
    }

    private static func replyHeader(
        _ query: UnsafeBufferPointer<UInt8>, question: Question, rcode: UInt8, answers: UInt8, authority: UInt8
    ) -> [UInt8] {
        var reply = Array(query[0..<question.end])
        reply[2] = 0x80 | (query[2] & 0x01)               // response, copy "recursion desired"
        reply[3] = 0x80 | rcode                           // recursion available
        reply.replaceSubrange(6..<12, with: [0, answers, 0, authority, 0, 0])
        return reply
    }

    /// Builds a simple query. Used by diagnostics and tests.
    public static func query(name: String, type: UInt16 = typeA, id: UInt16) -> [UInt8] {
        var message: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") {
            message.append(UInt8(label.utf8.count))
            message += Array(label.utf8)
        }
        return message + [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
    }

    @inline(__always)
    static func read16(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }
}
