import Foundation

public enum FilterCategory: String, Codable, CaseIterable, Identifiable {
    case ads, privacy, annoyances, security, regional, custom
    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .ads: return "Ads"
        case .privacy: return "Privacy and tracking"
        case .annoyances: return "Annoyances"
        case .security: return "Security"
        case .regional: return "Regional"
        case .custom: return "Custom"
        }
    }

    /// Decides which category is reported when several lists block the same domain.
    var severity: Int {
        switch self {
        case .security: return 3
        case .privacy: return 2
        default: return 1
        }
    }
}

/// The filtering layers a list feeds.
public struct FilterLayers: OptionSet, Codable, Hashable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }
    public static let dns = FilterLayers(rawValue: 1)
    /// Page filtering in Chromium browsers.
    public static let browser = FilterLayers(rawValue: 2)
}

public struct FilterList: Codable, Identifiable, Hashable {
    public var id: String
    public var name: String
    /// An https address, or a file URL for a list imported from disk.
    public var url: URL
    public var category: FilterCategory
    public var layers: FilterLayers
    public var enabled: Bool

    public init(id: String, name: String, url: URL, category: FilterCategory, layers: FilterLayers, enabled: Bool) {
        self.id = id
        self.name = name
        self.url = url
        self.category = category
        self.layers = layers
        self.enabled = enabled
    }

    public var isBuiltIn: Bool { FilterCatalog.lists.contains { $0.id == id } }
}

/// What the updater knows about a downloaded list. Kept apart from the settings because only the updater writes it.
public struct FilterListState: Codable, Equatable {
    public var lastChecked: Date?
    public var lastUpdated: Date?
    public var etag: String?
    public var lastModified: String?
    public var byteCount = 0
    public var ruleCount = 0
    public var unsupported: [String: Int] = [:]
    public var error: String?
    public init() {}
    public var unsupportedCount: Int { unsupported.values.reduce(0, +) }
}

public struct UserRule: Codable, Identifiable, Hashable {
    public var id: UUID
    public var text: String
    public var enabled: Bool
    public var modified: Date

    public init(id: UUID = UUID(), text: String, enabled: Bool = true, modified: Date = Date()) {
        self.id = id
        self.text = text
        self.enabled = enabled
        self.modified = modified
    }

    /// Explains why a rule cannot be used, or returns nil when it is valid.
    public static func problem(in text: String) -> String? {
        switch FilterParser.parse(Substring(text)) {
        case .empty: return "This is empty or a comment."
        case .unsupported(let reason): return "Not supported: \(reason)."
        case .hosts, .cosmetic: return nil
        case .network(let rule):
            if rule.isBadFilter { return "Not supported: option badfilter." }
            return nil
        }
    }

    /// Where the rule takes effect, in words.
    public var scope: String {
        switch FilterParser.parse(Substring(text)) {
        case .hosts: return "DNS and browser"
        case .cosmetic: return "Browser"
        case .network(let rule): return DNSRuleCompiler.target(of: rule) == nil ? "Browser" : "DNS and browser"
        default: return "None"
        }
    }

    public var kind: String {
        switch FilterParser.parse(Substring(text)) {
        case .hosts: return "Block"
        case .cosmetic(let rule): return rule.isException ? "Unhide" : "Hide element"
        case .network(let rule): return rule.isException ? "Allow" : "Block"
        default: return "Invalid"
        }
    }
}

public struct AllowlistEntry: Codable, Identifiable, Hashable {
    public enum Scope: String, Codable, CaseIterable, Identifiable {
        /// Lets the host resolve. Other hosts on the same page are still filtered.
        case dns
        /// Turns off page filtering in the browser on this site.
        case site
        case both
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .dns: return "Host in DNS"
            case .site: return "Pages in browser"
            case .both: return "DNS and browser"
            }
        }
    }

    public var id: UUID
    public var domain: String
    public var includeSubdomains: Bool
    public var scope: Scope
    public var expires: Date?

    public init(id: UUID = UUID(), domain: String, includeSubdomains: Bool = false, scope: Scope = .both, expires: Date? = nil) {
        self.id = id
        self.domain = domain
        self.includeSubdomains = includeSubdomains
        self.scope = scope
        self.expires = expires
    }

    public func isActive(at date: Date = Date()) -> Bool { expires.map { $0 > date } ?? true }

    /// True when the entry turns off page filtering on `host`.
    public func coversPages(of host: String) -> Bool {
        scope != .dns && isActive() && (host == domain || (includeSubdomains && host.hasSuffix("." + domain)))
    }
}

public struct Settings: Codable, Equatable {
    public var protectionEnabled = true
    public var dnsEnabled = true
    public var browserEnabled = true
    /// Set once the extension connects. Until then its rules are not compiled, which saves time and disk space.
    public var browserInUse = false
    public var lists: [FilterList] = FilterCatalog.lists
    public var userRules: [UserRule] = []
    public var allowlist: [AllowlistEntry] = []
    /// Empty means "use the resolver that the network provides".
    public var upstreamServers: [String] = []
    /// Tells Firefox not to switch to its own encrypted DNS, which would bypass NetGuard.
    public var blockFirefoxDoH = true
    /// Makes iCloud Private Relay unavailable, because traffic inside it bypasses local DNS.
    public var blockPrivateRelay = false
    /// Blocks first-party names that are aliases of a blocked tracker.
    public var blockCNAMETrackers = true
    public var logEnabled = true
    public var updateIntervalHours = 24

    public init() {}

    /// Missing keys fall back to defaults, so files from older versions keep loading.
    public init(from decoder: Decoder) throws {
        self.init()
        let box = try decoder.container(keyedBy: CodingKeys.self)
        func read<T: Decodable>(_ key: CodingKeys, into value: inout T) throws {
            if let stored = try box.decodeIfPresent(T.self, forKey: key) { value = stored }
        }
        try read(.protectionEnabled, into: &protectionEnabled)
        try read(.dnsEnabled, into: &dnsEnabled)
        try read(.browserEnabled, into: &browserEnabled)
        try read(.browserInUse, into: &browserInUse)
        try read(.lists, into: &lists)
        try read(.userRules, into: &userRules)
        try read(.allowlist, into: &allowlist)
        try read(.upstreamServers, into: &upstreamServers)
        try read(.blockFirefoxDoH, into: &blockFirefoxDoH)
        try read(.blockPrivateRelay, into: &blockPrivateRelay)
        try read(.blockCNAMETrackers, into: &blockCNAMETrackers)
        try read(.logEnabled, into: &logEnabled)
        try read(.updateIntervalHours, into: &updateIntervalHours)
        updateIntervalHours = min(max(updateIntervalHours, 1), 24 * 14)
        // Add lists that a newer version of the catalogue introduced.
        for list in FilterCatalog.lists where !lists.contains(where: { $0.id == list.id }) { lists.append(list) }
    }
}

/// Lists offered out of the box. They are downloaded from their publishers and never bundled,
/// so each list keeps its own licence and update schedule.
public enum FilterCatalog {
    public static let lists: [FilterList] = [
        list("adguard-dns", "AdGuard DNS filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", .ads, .dns, true),
        list("easylist", "EasyList", "https://easylist.to/easylist/easylist.txt", .ads, .browser, true),
        list("easyprivacy", "EasyPrivacy", "https://easylist.to/easylist/easyprivacy.txt", .privacy, .browser, true),
        list("urlhaus", "URLhaus malicious sites", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt", .security, .dns, true),
        list("apple-telemetry", "HaGeZi Apple telemetry", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.apple.txt", .privacy, .dns, false),
        list("easylist-cookies", "EasyList Cookie notices", "https://ublockorigin.github.io/uAssetsCDN/thirdparties/easylist-cookies.txt", .annoyances, .browser, false),
    ]

    /// Copies of the same lists by their publishers or on a public mirror of the publisher's repository.
    static let mirrors: [String: [URL]] = [
        "adguard-dns": ["https://filters.adtidy.org/dns/filter_1.txt"],
        "easylist": ["https://easylist-downloads.adblockplus.org/easylist.txt"],
        "easyprivacy": ["https://easylist-downloads.adblockplus.org/easyprivacy.txt"],
        "urlhaus": ["https://filters.adtidy.org/dns/filter_11.txt"],
        "apple-telemetry": ["https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.apple.txt"],
    ].mapValues { $0.map { URL(string: $0)! } }

    private static func list(
        _ id: String, _ name: String, _ url: String, _ category: FilterCategory, _ layers: FilterLayers, _ enabled: Bool
    ) -> FilterList {
        FilterList(id: id, name: name, url: URL(string: url)!, category: category, layers: layers, enabled: enabled)
    }
}
