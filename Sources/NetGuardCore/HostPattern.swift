import Foundation

/// A host rule with wildcards or a partial name, such as `||ads*.example.com^` or `.example.com^`.
public struct HostPattern: Equatable {
    enum Anchor: UInt8 { case none = 0, start = 1, label = 2 }

    var anchor: Anchor
    var matchesEnd: Bool
    /// Literal parts between the wildcards. Empty parts at the edges mean a leading or trailing `*`.
    var parts: [[UInt8]]

    /// Returns nil when the pattern refers to more than a host name.
    public init?(_ pattern: String) {
        var body = Substring(pattern)
        if body.hasPrefix("||") { anchor = .label; body = body.dropFirst(2) }
        else if body.hasPrefix("|") { anchor = .start; body = body.dropFirst() }
        else { anchor = .none }
        if body.hasPrefix("://") { anchor = .start; body = body.dropFirst(3) }

        matchesEnd = false
        if body.hasSuffix("^|") { matchesEnd = true; body = body.dropLast(2) }
        else if body.hasSuffix("^") || body.hasSuffix("|") { matchesEnd = true; body = body.dropLast() }

        let bytes = Array(body.lowercased().utf8)
        let allowed = bytes.allSatisfy { byte in
            (byte >= 97 && byte <= 122) || (byte >= 48 && byte <= 57) || byte == 45 || byte == 46 || byte == 95 || byte == 42
        }
        let literals = bytes.filter { $0 != UInt8(ascii: "*") && $0 != UInt8(ascii: ".") }
        guard allowed, literals.count >= 3 else { return nil }
        // Without an anchor or a dot this could be a URL path fragment, not a host.
        guard anchor != .none || (bytes.contains(UInt8(ascii: ".")) && matchesEnd) else { return nil }
        parts = bytes.split(separator: UInt8(ascii: "*"), omittingEmptySubsequences: false).map(Array.init)
    }

    init(anchor: Anchor, matchesEnd: Bool, parts: [[UInt8]]) {
        self.anchor = anchor
        self.matchesEnd = matchesEnd
        self.parts = parts
    }

    /// The first two bytes that a label must start with, when the pattern is anchored to one.
    /// Lets a rule set skip nearly all patterns for a given name.
    var indexKey: UInt16? {
        guard anchor == .label, let first = parts.first, first.count >= 2 else { return nil }
        return UInt16(first[0]) << 8 | UInt16(first[1])
    }

    public func matches(_ name: UnsafeBufferPointer<UInt8>) -> Bool {
        switch anchor {
        case .start:
            return matches(name, from: 0)
        case .none:
            // Equivalent to a leading wildcard.
            return Self.match(name, 0, parts[...], floating: true, matchesEnd: matchesEnd)
        case .label:
            var start = 0
            while start < name.count {
                if matches(name, from: start) { return true }
                while start < name.count, name[start] != UInt8(ascii: ".") { start += 1 }
                start += 1
            }
            return false
        }
    }

    private func matches(_ name: UnsafeBufferPointer<UInt8>, from start: Int) -> Bool {
        Self.match(name, start, parts[...], floating: false, matchesEnd: matchesEnd)
    }

    /// Greedy glob match. The first part is fixed at `start` unless `floating`; each later part follows a `*`.
    private static func match(
        _ name: UnsafeBufferPointer<UInt8>, _ start: Int, _ parts: ArraySlice<[UInt8]>, floating: Bool, matchesEnd: Bool
    ) -> Bool {
        var position = start
        var floats = floating
        for (index, part) in zip(parts.indices, parts) {
            let isLast = index == parts.endIndex - 1
            if isLast && matchesEnd {
                let tail = name.count - part.count
                guard tail >= position, floats || tail == position else { return false }
                return equal(name, tail, part)
            }
            if floats {
                var candidate = position
                while candidate + part.count <= name.count, !equal(name, candidate, part) { candidate += 1 }
                guard candidate + part.count <= name.count else { return false }
                position = candidate + part.count
            } else {
                guard position + part.count <= name.count, equal(name, position, part) else { return false }
                position += part.count
            }
            floats = true
        }
        return true
    }

    @inline(__always)
    private static func equal(_ name: UnsafeBufferPointer<UInt8>, _ offset: Int, _ part: [UInt8]) -> Bool {
        for index in 0..<part.count where name[offset + index] != part[index] { return false }
        return true
    }

    /// The rule as text, for the log.
    public var text: String {
        let prefix = anchor == .label ? "||" : anchor == .start ? "|" : ""
        return prefix + parts.map { String(decoding: $0, as: UTF8.self) }.joined(separator: "*") + (matchesEnd ? "^" : "")
    }
}
