import Foundation

/// Read-only views of the files that `ChromeCompiler` writes. Both files stay on disk and are mapped, not loaded.
final class ChromeRules {
    struct List: Codable { var name: String; var category: FilterCategory }
    struct Header: Codable { var revision: String; var blockCount: Int; var allowCount: Int; var lists: [List] }

    let header: Header
    private let data: Data
    /// Where each line starts, plus the end of the file.
    private let lines: [UInt32]
    var count: Int { lines.count - 1 }

    init(contentsOf url: URL) throws {
        data = try Data(contentsOf: url, options: .alwaysMapped)
        let newline = UInt8(ascii: "\n")
        lines = data.withUnsafeBytes { raw in
            var starts: [UInt32] = []
            for (index, byte) in raw.enumerated() where byte == newline { starts.append(UInt32(index + 1)) }
            return starts
        }
        guard let first = lines.first else { throw CocoaError(.fileReadCorruptFile) }
        header = try JSONDecoder().decode(Header.self, from: data[0..<Int(first)])
        guard count == header.blockCount + header.allowCount else { throw CocoaError(.fileReadCorruptFile) }
    }

    private func fields(_ line: Int) -> [Data.SubSequence] {
        data[Int(lines[line])..<Int(lines[line + 1]) - 1].split(separator: UInt8(ascii: "\t"), maxSplits: 2, omittingEmptySubsequences: false)
    }

    /// Joins rules from `start` on until the text reaches `limit` bytes. Returns the next position, or nil at the end.
    func jsonChunk(from start: Int, limit: Int) -> (json: Data, next: Int?) {
        var json = Data("[".utf8)
        var line = max(start, 0)
        while line < count {
            let rule = fields(line)[2]
            if json.count > 1 && json.count + rule.count > limit { break }
            if json.count > 1 { json.append(UInt8(ascii: ",")) }
            json.append(rule)
            line += 1
        }
        json.append(UInt8(ascii: "]"))
        return (json, line < count ? line : nil)
    }

    /// The list and the text of a rule that Chrome reports by its ID.
    func origin(of id: Int, host: String) -> (list: List, text: String)? {
        let line = id >= NetRequestRule.FirstID.allow ? id - NetRequestRule.FirstID.allow + header.blockCount : id - NetRequestRule.FirstID.block
        guard line >= 0, line < count else { return nil }
        let fields = fields(line)
        guard let index = Int(String(decoding: fields[0], as: UTF8.self)), header.lists.indices.contains(index) else { return nil }
        var text = String(decoding: fields[1], as: UTF8.self)
        if text.isEmpty {
            // One rule for many hosts: name the one that matched.
            let match = DomainName.suffixes(of: host).first { fields[2].range(of: Data("\"\($0)\"".utf8)) != nil }
            text = "||\(match ?? host)^"
        }
        return (header.lists[index], text)
    }
}

/// Answers which elements to hide on a page. See `ElementIndexBuilder` for the format.
final class ElementIndex {
    private let data: Data

    init(contentsOf url: URL) throws { data = try Data(contentsOf: url, options: .alwaysMapped) }
    init(data: Data) { self.data = data }

    func values(for key: String) -> [String] {
        let prefix = Array(key.utf8) + [UInt8(ascii: "\t")]
        return data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            let newline = UInt8(ascii: "\n")
            func lineStart(_ position: Int) -> Int {
                var start = position
                while start > 0, bytes[start - 1] != newline { start -= 1 }
                return start
            }
            func lineEnd(_ position: Int) -> Int {
                var end = position
                while end < bytes.count, bytes[end] != newline { end += 1 }
                return end
            }
            /// Compares the start of a line with the prefix: below zero when the line sorts first, zero when it matches.
            func compare(_ start: Int) -> Int {
                for (offset, byte) in prefix.enumerated() {
                    guard start + offset < bytes.count else { return -1 }
                    if bytes[start + offset] != byte { return Int(bytes[start + offset]) - Int(byte) }
                }
                return 0
            }
            var low = 0, high = bytes.count
            while low < high {
                let start = lineStart((low + high) / 2)
                if compare(start) < 0 { low = lineEnd(start) + 1 } else { high = start }
            }
            var result: [String] = []
            while low < bytes.count, compare(low) == 0 {
                let end = lineEnd(low)
                result.append(String(decoding: bytes[(low + prefix.count)..<end], as: UTF8.self))
                low = end + 1
            }
            return result
        }
    }

    func contains(_ key: String) -> Bool { !values(for: key).isEmpty }
}
