import Foundation

public struct Decision: Codable, Equatable {
    public enum Action: String, Codable { case blocked, allowed, passed }

    public var action: Action
    public var rule: String?
    public var source: String?
    public var category: FilterCategory?

    public static let passed = Decision(action: .passed)

    public init(action: Action, rule: String? = nil, source: String? = nil, category: FilterCategory? = nil) {
        self.action = action
        self.rule = rule
        self.source = source
        self.category = category
    }
}

/// Decides what happens to a host name in the DNS layer.
///
/// Precedence, highest first: allowlist, user allow rule, user block rule, privacy option, filter lists.
/// A user's choice therefore always wins over a downloaded list. A choice for one exact host wins over one that includes subdomains.
public final class Policy {
    private struct UserEntry {
        var flags: RuleFlags
        var text: String
        var source: String
        var expires: Date?
    }

    private var userEntries: [UInt64: [UserEntry]] = [:]
    private var userPatterns: [(HostPattern, UserEntry)] = []
    private let ruleSet: DNSRuleSet?

    public init(settings: Settings, ruleSet: DNSRuleSet?) {
        self.ruleSet = ruleSet
        for entry in settings.allowlist where entry.scope != .site && entry.isActive() {
            add(domain: entry.domain, UserEntry(
                flags: entry.includeSubdomains ? .allowTree : .allowExact,
                text: entry.domain, source: "Allowlist", expires: entry.expires))
        }
        for rule in settings.userRules where rule.enabled {
            DNSRuleCompiler.forEachTarget(in: FilterParser.parse(Substring(rule.text))) { target, flags in
                let entry = UserEntry(flags: flags, text: rule.text, source: "My Rules", expires: nil)
                switch target {
                case .domain(let name): add(domain: name, entry)
                case .pattern(let pattern): userPatterns.append((pattern, entry))
                }
            }
        }
        if settings.blockFirefoxDoH {
            // https://support.mozilla.org/kb/canary-domain-use-application-dnsnet
            addOption("use-application-dns.net", "Keep Firefox on system DNS")
        }
        if settings.blockPrivateRelay {
            // https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/
            addOption("mask.icloud.com", "Block iCloud Private Relay")
            addOption("mask-h2.icloud.com", "Block iCloud Private Relay")
        }
    }

    private func add(domain: String, _ entry: UserEntry) {
        userEntries[DomainName.hash(domain), default: []].append(entry)
    }

    private func addOption(_ domain: String, _ title: String) {
        add(domain: domain, UserEntry(flags: [.blockTree, .tracker], text: domain, source: title, expires: nil))
    }

    public func decide(_ name: [UInt8], now: Date = Date()) -> Decision {
        name.withUnsafeBufferPointer { bytes in
            if let decision = userDecision(bytes, now) { return decision }
            guard let match = ruleSet?.match(bytes) else { return .passed }
            if match.flags.contains(.allowTree) {
                return Decision(action: .allowed, rule: match.rule, source: match.source?.name)
            }
            let category = match.source?.category
            return Decision(
                action: .blocked, rule: match.rule, source: match.source?.name,
                category: match.isTracker && category != .security ? .privacy : category)
        }
    }

    public func decide(_ name: String) -> Decision { decide(Array(name.lowercased().utf8)) }

    private func userDecision(_ name: UnsafeBufferPointer<UInt8>, _ now: Date) -> Decision? {
        if userEntries.isEmpty && userPatterns.isEmpty { return nil }
        var best: UserEntry?
        var bestRank = 0
        func consider(_ entry: UserEntry, isWholeName: Bool) {
            if let expires = entry.expires, expires <= now { return }
            let rank: Int
            if isWholeName && entry.flags.contains(.allowExact) {
                rank = 5
            } else if isWholeName && entry.flags.contains(.blockExact) {
                rank = 4
            } else if entry.flags.contains(.allowTree) {
                rank = 3
            } else if entry.flags.contains(.blockTree) {
                rank = entry.flags.contains(.tracker) ? 1 : 2
            } else {
                return
            }
            if rank > bestRank { (best, bestRank) = (entry, rank) }
        }
        DomainName.forEachSuffix(name) { start, hash in
            userEntries[hash]?.forEach { consider($0, isWholeName: start == 0) }
            return true
        }
        for (pattern, entry) in userPatterns where pattern.matches(name) { consider(entry, isWholeName: true) }
        guard let best else { return nil }
        let isAllowed = bestRank == 5 || bestRank == 3
        return Decision(
            action: isAllowed ? .allowed : .blocked, rule: best.text, source: best.source,
            category: isAllowed ? nil : bestRank == 1 ? .privacy : .custom)
    }
}

/// Turns parsed lines into DNS rules. Lines that depend on a page or a URL path are left to the browser layer.
public enum DNSRuleCompiler {
    public enum Target { case domain(String), pattern(HostPattern) }

    public static func target(of rule: NetworkRule) -> Target? {
        guard rule.isPlainHostRule, !rule.isBadFilter else { return nil }
        if let domain = rule.anchoredDomain { return .domain(domain) }
        return HostPattern(rule.pattern).map(Target.pattern)
    }

    public static func forEachTarget(in line: FilterLine, _ body: (Target, RuleFlags) -> Void) {
        switch line {
        case .hosts(let names):
            // A hosts entry covers one name only.
            names.forEach { body(.domain($0), .blockExact) }
        case .network(let rule):
            if rule.isPlainHostRule, let host = rule.exactHost {
                body(.domain(host), rule.isException ? .allowExact : rule.isImportant ? [.blockExact, .important] : .blockExact)
                return
            }
            guard let target = target(of: rule) else { return }
            body(target, rule.isException ? .allowTree : rule.isImportant ? [.blockTree, .important] : .blockTree)
        default:
            return
        }
    }

    /// Adds one list and returns its number of usable rules and the reasons others were skipped.
    public static func compile(_ text: String, into builder: DNSRuleSetBuilder) -> (rules: Int, skipped: [String: Int]) {
        var rules = 0
        var skipped: [String: Int] = [:]
        let disabled = disabledRules(in: text)
        for raw in FilterParser.lines(in: text) {
            let line = FilterParser.parse(raw)
            switch line {
            case .empty: continue
            case .unsupported(let reason): skipped[reason, default: 0] += 1; continue
            case .network(let rule) where rule.isBadFilter: continue
            default: break
            }
            if !disabled.isEmpty, disabled.contains(raw.trimmingCharacters(in: .whitespaces)) { continue }
            var used = false
            forEachTarget(in: line) { target, flags in
                used = true
                switch target {
                case .domain(let name): builder.add(domain: name, flags: flags)
                case .pattern(let pattern): builder.add(pattern: pattern, flags: flags)
                }
            }
            if used { rules += 1 } else { skipped["not a host rule", default: 0] += 1 }
        }
        return (rules, skipped)
    }

    /// Marks domains that a privacy list treats as trackers, so the statistics can name the category.
    public static func addTrackerHints(from text: String, into builder: DNSRuleSetBuilder) {
        for raw in FilterParser.lines(in: text) where raw.hasPrefix("||") {
            guard case .network(let rule) = FilterParser.parse(raw), rule.thirdParty != false,
                  !rule.hasExplicitTypes, rule.includeDomains.isEmpty, let domain = rule.anchoredDomain else { continue }
            builder.add(domain: domain, flags: .tracker)
        }
    }

    /// `$badfilter` cancels the rule that has the same text without that option.
    static func disabledRules(in text: String) -> Set<String> {
        guard text.contains("badfilter") else { return [] }
        return Set(FilterParser.lines(in: text).filter { $0.contains("badfilter") }.map {
            $0.trimmingCharacters(in: .whitespaces)
                .replacingOccurrences(of: ",badfilter", with: "")
                .replacingOccurrences(of: "$badfilter,", with: "$")
                .replacingOccurrences(of: "$badfilter", with: "")
        })
    }
}
