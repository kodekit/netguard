import Foundation

public struct RuleFlags: OptionSet {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }
    public static let blockExact = RuleFlags(rawValue: 1)
    public static let blockTree = RuleFlags(rawValue: 2)      // the domain and all subdomains
    public static let allowExact = RuleFlags(rawValue: 4)
    public static let allowTree = RuleFlags(rawValue: 8)
    public static let important = RuleFlags(rawValue: 16)
    /// A privacy list names this domain as a tracker. It affects the category in statistics, never the decision.
    public static let tracker = RuleFlags(rawValue: 32)
}

/// Identifies a list inside a compiled rule set.
public struct RuleSource: Codable, Equatable {
    public var id: String
    public var name: String
    public var category: FilterCategory

    public init(id: String, name: String, category: FilterCategory) {
        self.id = id
        self.name = name
        self.category = category
    }
}

/// Collects domain rules and writes them as one flat file that the DNS service can map into memory.
///
/// Layout, little endian:
/// `magic u32 · capacity u32 · ruleCount u32 · patternCount u32 · patternBytes u32 · sourceBytes u32 · 8 reserved bytes`
/// `hashes [u64; capacity] · values [u32; capacity] · patterns · sources (JSON)`
///
/// The table uses open addressing with linear probing. A lookup touches one or two cache lines per label,
/// and the pages stay file backed, so they do not count as dirty memory.
public final class DNSRuleSetBuilder {
    static let magic: UInt32 = 0x3252_474E                    // "NGR2"
    static let headerSize = 32

    private var entries: [UInt64: UInt32] = [:]
    private var patterns: [(HostPattern, RuleFlags, UInt8)] = []
    private var sources: [RuleSource] = []
    public private(set) var ruleCount = 0

    public init() { entries.reserveCapacity(1 << 18) }

    public func beginSource(_ source: RuleSource) {
        precondition(sources.count < 255)
        sources.append(source)
    }

    public func add(domain: String, flags: RuleFlags) {
        let key = DomainName.hash(domain)
        let index = UInt32(sources.count)                     // 1-based, 0 means "none"
        var value = entries[key] ?? 0
        value |= flags.rawValue
        if !flags.isDisjoint(with: [.blockExact, .blockTree]) {
            let current = Int(value >> 8 & 0xFF)
            // The most serious category wins: security, then privacy, then ads.
            if current == 0 || sources.last!.category.severity > sources[current - 1].category.severity {
                value = value & ~0xFF00 | index << 8
            }
        }
        if !flags.isDisjoint(with: [.allowExact, .allowTree]), value >> 16 & 0xFF == 0 { value |= index << 16 }
        entries[key] = value
        if flags != .tracker { ruleCount += 1 }
    }

    public func add(pattern: HostPattern, flags: RuleFlags) {
        patterns.append((pattern, flags, UInt8(sources.count)))
        ruleCount += 1
    }

    public func serialized() throws -> Data {
        // At most half full, which keeps probe sequences short.
        var capacity = 1024
        while capacity < entries.count * 2 { capacity *= 2 }
        var hashes = [UInt64](repeating: 0, count: capacity)
        var values = [UInt32](repeating: 0, count: capacity)
        for (key, value) in entries {
            var slot = Int(truncatingIfNeeded: key) & (capacity - 1)
            while hashes[slot] != 0 { slot = (slot + 1) & (capacity - 1) }
            hashes[slot] = key
            values[slot] = value
        }

        var patternData = Data()
        for (pattern, flags, source) in patterns {
            let body = Array(pattern.parts.joined(separator: [UInt8(ascii: "*")]))
            patternData.append(contentsOf: [
                UInt8(flags.rawValue), source, pattern.anchor.rawValue, pattern.matchesEnd ? 1 : 0, UInt8(body.count),
            ])
            patternData.append(contentsOf: body)
        }
        let sourceData = try JSONEncoder().encode(sources)

        var data = Data(capacity: Self.headerSize + capacity * 12 + patternData.count + sourceData.count)
        for field in [Self.magic, UInt32(capacity), UInt32(ruleCount), UInt32(patterns.count),
                      UInt32(patternData.count), UInt32(sourceData.count), 0, 0] {
            withUnsafeBytes(of: field.littleEndian) { data.append(contentsOf: $0) }
        }
        hashes.withUnsafeBytes { data.append(contentsOf: $0) }
        values.withUnsafeBytes { data.append(contentsOf: $0) }
        data.append(patternData)
        data.append(sourceData)
        return data
    }
}

/// Read-only view of a compiled rule file.
public final class DNSRuleSet {
    public struct Match {
        public var flags: RuleFlags
        public var rule: String
        public var source: RuleSource?
        public var isTracker: Bool
    }

    private let data: Data
    private let capacity: Int
    public let ruleCount: Int
    private let patterns: [(HostPattern, RuleFlags, Int)]
    /// Pattern positions by `HostPattern.indexKey`, and those that have no key.
    private let patternIndex: [UInt16: [Int]]
    private let unindexedPatterns: [Int]
    public let sources: [RuleSource]

    public convenience init(contentsOf url: URL) throws {
        try self.init(data: Data(contentsOf: url, options: .alwaysMapped))
    }

    /// Checks every size before use, because a damaged file must not crash the DNS service.
    public init(data: Data) throws {
        struct Damaged: Error {}
        let header = DNSRuleSetBuilder.headerSize
        guard data.count >= header else { throw Damaged() }
        let fields = data.withUnsafeBytes { raw in
            (0..<6).map { Int(UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: $0 * 4, as: UInt32.self))) }
        }
        let capacity = fields[1], patternBytes = fields[4], sourceBytes = fields[5]
        guard fields[0] == Int(DNSRuleSetBuilder.magic), capacity > 0, capacity & (capacity - 1) == 0,
              data.count == header + capacity * 12 + patternBytes + sourceBytes else { throw Damaged() }

        var offset = data.startIndex + header + capacity * 12
        let end = offset + patternBytes
        var patterns: [(HostPattern, RuleFlags, Int)] = []
        while offset + 5 <= end {
            let length = Int(data[offset + 4])
            guard offset + 5 + length <= end, let anchor = HostPattern.Anchor(rawValue: data[offset + 2]) else { throw Damaged() }
            let body = [UInt8](data[(offset + 5)..<(offset + 5 + length)])
            let parts = body.split(separator: UInt8(ascii: "*"), omittingEmptySubsequences: false).map(Array.init)
            patterns.append((HostPattern(anchor: anchor, matchesEnd: data[offset + 3] == 1, parts: parts),
                             RuleFlags(rawValue: UInt32(data[offset])), Int(data[offset + 1])))
            offset += 5 + length
        }
        guard patterns.count == fields[3] else { throw Damaged() }
        self.data = data
        self.capacity = capacity
        self.ruleCount = fields[2]
        self.patterns = patterns
        patternIndex = Dictionary(grouping: patterns.indices.filter { patterns[$0].0.indexKey != nil }) { patterns[$0].0.indexKey! }
        unindexedPatterns = patterns.indices.filter { patterns[$0].0.indexKey == nil }
        self.sources = try JSONDecoder().decode([RuleSource].self, from: Data(data[end...]))
    }

    /// Finds the rule that decides `name`, or nil. Order: important block, allow, block.
    public func match(_ name: UnsafeBufferPointer<UInt8>) -> Match? {
        var best: (rank: Int, flags: RuleFlags, start: Int, exact: Bool, source: Int)?
        var isTracker = false

        func consider(_ rank: Int, _ flags: RuleFlags, _ start: Int, _ exact: Bool, _ source: Int) {
            if best == nil || rank > best!.rank { best = (rank, flags, start, exact, source) }
        }

        data.withUnsafeBytes { raw in
            let hashes = raw.baseAddress! + DNSRuleSetBuilder.headerSize
            let values = hashes + capacity * 8
            DomainName.forEachSuffix(name) { start, hash in
                var slot = Int(truncatingIfNeeded: hash) & (capacity - 1)
                var probes = 0
                while probes < capacity {
                    let stored = hashes.loadUnaligned(fromByteOffset: slot * 8, as: UInt64.self)
                    if stored == 0 { break }
                    if stored == hash {
                        let value = values.loadUnaligned(fromByteOffset: slot * 4, as: UInt32.self)
                        let flags = RuleFlags(rawValue: value & 0xFF)
                        if flags.contains(.tracker) { isTracker = true }
                        let blocks = flags.contains(.blockTree) || (start == 0 && flags.contains(.blockExact))
                        let allows = flags.contains(.allowTree) || (start == 0 && flags.contains(.allowExact))
                        if blocks {
                            consider(flags.contains(.important) ? 3 : 1, flags, start,
                                     !flags.contains(.blockTree), Int(value >> 8 & 0xFF))
                        }
                        if allows { consider(2, flags, start, !flags.contains(.allowTree), Int(value >> 16 & 0xFF)) }
                        break
                    }
                    slot = (slot + 1) & (capacity - 1)
                    probes += 1
                }
                return true
            }
        }

        var matchedPattern: Int?
        func tryPattern(_ index: Int) {
            let (pattern, flags, source) = patterns[index]
            let isAllow = !flags.isDisjoint(with: [.allowExact, .allowTree])
            let rank = isAllow ? 2 : flags.contains(.important) ? 3 : 1
            if rank > (best?.rank ?? 0), pattern.matches(name) {
                best = (rank, flags, 0, false, source)
                matchedPattern = index
            }
        }
        unindexedPatterns.forEach(tryPattern)
        if !patternIndex.isEmpty {
            for start in 0..<max(name.count - 1, 0) where start == 0 || name[start - 1] == UInt8(ascii: ".") {
                patternIndex[UInt16(name[start]) << 8 | UInt16(name[start + 1])]?.forEach(tryPattern)
            }
        }

        guard let best else { return nil }
        let source = best.source > 0 && best.source <= sources.count ? sources[best.source - 1] : nil
        let text: String
        if let matchedPattern {
            text = patterns[matchedPattern].0.text
        } else {
            let domain = String(decoding: name[best.start...], as: UTF8.self)
            text = best.exact ? domain : "||\(domain)^"
        }
        let isAllow = best.rank == 2
        return Match(
            flags: isAllow ? .allowTree : .blockTree,
            rule: (isAllow ? "@@" : "") + text + (best.rank == 3 ? "$important" : ""),
            source: source, isTracker: isTracker)
    }
}
