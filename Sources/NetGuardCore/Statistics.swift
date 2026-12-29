import Foundation

public struct LogEntry: Codable, Identifiable, Equatable {
    public var id: UInt64
    public var time: Date
    public var domain: String
    public var type: String
    public var decision: Decision
    /// Set when an alias led to the decision.
    public var alias: String?
    /// The browser that blocked the request, or nil for DNS.
    public var browser: String?

    public init(id: UInt64, time: Date, domain: String, type: String, decision: Decision, alias: String?, browser: String? = nil) {
        self.id = id
        self.time = time
        self.domain = domain
        self.type = type
        self.decision = decision
        self.alias = alias
        self.browser = browser
    }
}

/// A request that page filtering stopped inside a browser.
public struct BrowserBlock: Codable, Equatable {
    public var domain: String
    public var type: String
    public var decision: Decision
    public var browser: String
}

/// Fixed-size log that lives in memory only. It disappears when the service stops.
public struct RequestLog {
    public let capacity: Int
    private var entries: [LogEntry] = []
    private var next = 0
    private var lastID: UInt64 = 0

    public init(capacity: Int = 4000) { self.capacity = capacity }

    public mutating func append(_ domain: String, _ type: String, _ decision: Decision, alias: String?, browser: String? = nil, at time: Date) {
        lastID += 1
        let entry = LogEntry(id: lastID, time: time, domain: domain, type: type, decision: decision, alias: alias, browser: browser)
        if entries.count < capacity { entries.append(entry) } else { entries[next] = entry }
        next = (next + 1) % capacity
    }

    /// Entries with an ID above `id`, oldest first.
    public func entries(after id: UInt64, limit: Int) -> [LogEntry] {
        let ordered = entries.count < capacity ? entries[...] : entries[next...] + entries[..<next]
        return Array(ordered.drop { $0.id <= id }.suffix(limit))
    }

    /// IDs keep growing after a clear, so a reader's position stays valid.
    public mutating func clear() {
        entries.removeAll()
        next = 0
    }
}

/// Real counters for the dashboard: one bucket per hour for 30 days, plus the most blocked domains.
public struct Statistics: Codable, Equatable {
    public struct Bucket: Codable, Equatable {
        public var queries = 0, ads = 0, trackers = 0, threats = 0, other = 0
        public var blocked: Int { ads + trackers + threats + other }
        public init() {}

        public static func + (a: Bucket, b: Bucket) -> Bucket {
            var sum = a
            sum.queries += b.queries
            sum.ads += b.ads
            sum.trackers += b.trackers
            sum.threats += b.threats
            sum.other += b.other
            return sum
        }
    }

    public var since = Date()
    /// Keyed by hours since 1970.
    public private(set) var hours: [Int: Bucket] = [:]
    public private(set) var domains: [String: Int] = [:]

    static let retainedHours = 30 * 24
    static let domainLimit = 1000

    public init() {}

    public static func hour(_ date: Date) -> Int { Int(date.timeIntervalSince1970 / 3600) }

    public mutating func record(_ domain: String, _ decision: Decision, countsQuery: Bool = true, at time: Date) {
        let hour = Self.hour(time)
        if hours[hour] == nil { hours = hours.filter { $0.key > hour - Self.retainedHours } }
        var bucket = hours[hour] ?? Bucket()
        if countsQuery { bucket.queries += 1 }
        if decision.action == .blocked {
            switch decision.category {
            case .security: bucket.threats += 1
            case .privacy: bucket.trackers += 1
            case .ads: bucket.ads += 1
            default: bucket.other += 1
            }
            domains[domain, default: 0] += 1
            if domains.count > Self.domainLimit { trimDomains() }
        }
        hours[hour] = bucket
    }

    private mutating func trimDomains() {
        let kept = domains.sorted { $0.value > $1.value }.prefix(Self.domainLimit / 2)
        domains = Dictionary(uniqueKeysWithValues: Array(kept))
    }

    public func total(lastHours count: Int, now: Date = Date()) -> Bucket {
        let hour = Self.hour(now)
        return hours.filter { $0.key > hour - count && $0.key <= hour }.values.reduce(Bucket(), +)
    }

    /// Blocked queries in `count` equal steps of `size` hours, oldest first.
    public func series(count: Int, size: Int, now: Date = Date()) -> [Bucket] {
        let hour = Self.hour(now)
        var result = [Bucket](repeating: Bucket(), count: count)
        for (key, bucket) in hours {
            let age = hour - key
            guard age >= 0, age / size < count else { continue }
            result[count - 1 - age / size] = result[count - 1 - age / size] + bucket
        }
        return result
    }

    public func topDomains(_ count: Int) -> [(domain: String, count: Int)] {
        domains.sorted { $0.value == $1.value ? $0.key < $1.key : $0.value > $1.value }
            .prefix(count).map { (domain: $0.key, count: $0.value) }
    }
}
