import XCTest
@testable import NetGuardCore

final class DNSMessageTests: XCTestCase {
    func testQueryRoundTrip() throws {
        let query = DNSMessage.query(name: "WWW.Example.com", type: 28, id: 0xABCD)
        let question = try XCTUnwrap(query.withUnsafeBufferPointer(DNSMessage.parseQuery))
        XCTAssertEqual(question.nameString, "www.example.com")
        XCTAssertEqual(question.type, 28)
        XCTAssertEqual(question.end, query.count)
    }

    func testBlockedReply() throws {
        let query = DNSMessage.query(name: "ads.example.com", id: 7)
        let reply = try query.withUnsafeBufferPointer { bytes in
            DNSMessage.blockedReply(to: bytes, question: try XCTUnwrap(DNSMessage.parseQuery(bytes)))
        }
        XCTAssertEqual(Array(reply[0..<2]), [0, 7])
        XCTAssertEqual(reply[2] & 0x80, 0x80)
        XCTAssertEqual(reply[3] & 0x0F, 3)
        XCTAssertEqual(reply[9], 1)
        // The SOA data length must match the bytes that follow.
        let length = Int(reply[query.count + 10]) << 8 | Int(reply[query.count + 11])
        XCTAssertEqual(query.count + 12 + length, reply.count)
    }

    func testCNAMETargetsWithCompression() throws {
        var message = DNSMessage.query(name: "shop.example.com", id: 1)
        message[2] = 0x81
        message[7] = 1
        // shop.example.com CNAME track.example.com, where "example.com" is a pointer to offset 17.
        let data: [UInt8] = [5] + Array("track".utf8) + [0xC0, 17]
        message += [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(data.count)] + data
        let targets = message.withUnsafeBufferPointer { DNSMessage.cnameTargets($0, after: DNSMessage.parseQuestion($0)!) }
        XCTAssertEqual(targets.map { String(decoding: $0, as: UTF8.self) }, ["track.example.com"])
    }

    func testMalformedMessagesAreIgnored() {
        let loop: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1]
        XCTAssertNil(loop.withUnsafeBufferPointer(DNSMessage.parseQuery))
        for _ in 0..<20_000 {
            var bytes = (0..<Int.random(in: 0...80)).map { _ in UInt8.random(in: 0...255) }
            if bytes.count > 12 { bytes.replaceSubrange(4..<8, with: [0, 1, 0, 3]) }
            bytes.withUnsafeBufferPointer {
                if let question = DNSMessage.parseQuestion($0) { _ = DNSMessage.cnameTargets($0, after: question) }
            }
        }
    }
}
