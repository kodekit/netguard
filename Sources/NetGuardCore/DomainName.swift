import Foundation

/// Helpers for lowercase ASCII host names, stored as bytes to avoid String work on every DNS query.
public enum DomainName {
    /// Returns the normalised name, or nil when `text` is not a plain ASCII host name.
    /// Underscores are accepted because real DNS names use them.
    public static func normalize<S: StringProtocol>(_ text: S) -> String? {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(text.utf8.count)
        var labelLength = 0
        for byte in text.utf8 {
            switch byte {
            case UInt8(ascii: "."):
                if labelLength == 0 { return nil }
                labelLength = 0
                bytes.append(byte)
            case UInt8(ascii: "A")...UInt8(ascii: "Z"):
                labelLength += 1
                bytes.append(byte | 0x20)
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: "-"), UInt8(ascii: "_"):
                labelLength += 1
                bytes.append(byte)
            default:
                return nil
            }
            if labelLength > 63 { return nil }
        }
        if bytes.last == UInt8(ascii: ".") { bytes.removeLast() }
        guard !bytes.isEmpty, bytes.count <= 253 else { return nil }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// 64-bit FNV-1a with a final mix, so the low bits spread well across the table.
    @inline(__always)
    public static func hash(_ bytes: UnsafeBufferPointer<UInt8>, from start: Int = 0) -> UInt64 {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for index in start..<bytes.count {
            hash = (hash ^ UInt64(bytes[index])) &* 0x0000_0100_0000_01b3
        }
        hash ^= hash >> 32
        hash = hash &* 0x9e37_79b9_7f4a_7c15
        hash ^= hash >> 29
        // Zero marks an empty slot in the table.
        return hash == 0 ? 1 : hash
    }

    public static func hash(_ name: String) -> UInt64 {
        Array(name.utf8).withUnsafeBufferPointer { hash($0) }
    }

    /// The name and each parent domain: a.b.com, b.com, com.
    public static func suffixes(of name: String) -> [String] {
        let labels = name.split(separator: ".")
        return labels.indices.map { labels[$0...].joined(separator: ".") }
    }

    /// Calls `body` for the name and each parent domain: a.b.com, b.com, com. Stops when `body` returns false.
    @inline(__always)
    public static func forEachSuffix(
        _ bytes: UnsafeBufferPointer<UInt8>, _ body: (_ start: Int, _ hash: UInt64) -> Bool
    ) {
        var start = 0
        while start < bytes.count {
            if !body(start, hash(bytes, from: start)) { return }
            while start < bytes.count, bytes[start] != UInt8(ascii: ".") { start += 1 }
            start += 1
        }
    }
}
