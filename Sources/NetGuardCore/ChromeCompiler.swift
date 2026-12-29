import Foundation

/// One rule in the format of Chrome's declarativeNetRequest API.
/// Reference: https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest
struct NetRequestRule: Encodable, Equatable {
    struct Action: Encodable, Equatable { var type: String }
    struct Condition: Encodable, Equatable {
        var urlFilter: String?
        var isUrlFilterCaseSensitive: Bool?
        var requestDomains: [String]?
        var initiatorDomains: [String]?
        var excludedInitiatorDomains: [String]?
        var resourceTypes: [String]?
        var domainType: String?
    }

    var id = 0
    var priority: Int
    var action: Action
    var condition: Condition

    /// Chrome applies the matching rule with the highest priority.
    enum Priority {
        static let block = 1, allow = 2, important = 3
        static let userBlock = 4, userAllow = 5, userBlockExact = 6, userAllowExact = 7, allowedSite = 8, off = 100
    }

    /// The range of an ID tells blocking rules from exceptions, and lists from the user's own rules.
    enum FirstID {
        static let block = 1, allow = 500_000, userBlock = 1_000_000, userAllow = 1_500_000
    }

    static let pageTypes = ["main_frame", "sub_frame"]
    static let allTypes = [
        "main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest", "ping",
        "csp_report", "media", "websocket", "webtransport", "webbundle", "other",
    ]

    init(_ action: String, priority: Int, _ condition: Condition) {
        self.priority = priority
        self.action = Action(type: action)
        self.condition = condition
    }

    /// Blocks or allows whole hosts. Chrome finds a host in a long list with a binary search, so one rule serves many.
    init(_ action: String, priority: Int, hosts: [String], thirdParty: Bool? = nil) {
        self.init(action, priority: priority, Condition(requestDomains: hosts, domainType: Self.domainType(thirdParty)))
    }

    /// Rules for one host without its subdomains. `requestDomains` always includes those, so the start of the address decides.
    static func exact(_ action: String, priority: Int, host: String, types: [String]) -> [NetRequestRule] {
        let schemes = types == pageTypes ? ["http", "https"] : ["http", "https", "ws", "wss"]
        return schemes.map { NetRequestRule(action, priority: priority, Condition(urlFilter: "|\($0)://\(host)^", resourceTypes: types)) }
    }

    /// Turns filtering off for the pages of an allowlist entry, including the frames inside them.
    static func allowedPages(_ entry: AllowlistEntry) -> [NetRequestRule] {
        guard entry.includeSubdomains else {
            return exact("allowAllRequests", priority: Priority.allowedSite, host: entry.domain, types: pageTypes)
        }
        return [NetRequestRule("allowAllRequests", priority: Priority.allowedSite, Condition(requestDomains: [entry.domain], resourceTypes: pageTypes))]
    }

    /// Returns nil when Chrome cannot express the rule.
    init?(_ rule: NetworkRule, isUser: Bool) {
        var condition = Condition()
        if rule.isException && rule.hasExplicitTypes && rule.types.contains(.document) {
            condition.resourceTypes = Self.pageTypes
            action = Action(type: "allowAllRequests")
        } else {
            if rule.hasExplicitTypes {
                let types = Self.resourceTypes(rule.types)
                guard !types.isEmpty else { return nil }
                condition.resourceTypes = types
            }
            action = Action(type: rule.isException ? "allow" : "block")
        }
        // Chrome rejects a filter that starts with "||*". A lone "*" means the same as no filter.
        var pattern = rule.pattern[...]
        while pattern.hasPrefix("||*") { pattern = pattern.dropFirst(2) }
        if !pattern.allSatisfy({ $0 == "*" }) { condition.urlFilter = String(pattern) }
        if rule.matchCase { condition.isUrlFilterCaseSensitive = true }
        if !rule.includeDomains.isEmpty { condition.initiatorDomains = rule.includeDomains }
        if !rule.excludeDomains.isEmpty { condition.excludedInitiatorDomains = rule.excludeDomains }
        condition.domainType = Self.domainType(rule.thirdParty)
        self.condition = condition
        priority = switch (isUser, rule.isException) {
        case (true, true): Priority.userAllow
        case (true, false): Priority.userBlock
        case (false, true): Priority.allow
        case (false, false): rule.isImportant ? Priority.important : Priority.block
        }
    }

    private static func domainType(_ thirdParty: Bool?) -> String? { thirdParty.map { $0 ? "thirdParty" : "firstParty" } }

    private static func resourceTypes(_ types: ResourceTypes) -> [String] {
        let names: [(ResourceTypes, [String])] = [
            (.script, ["script"]), (.image, ["image"]), (.stylesheet, ["stylesheet"]), (.font, ["font"]), (.media, ["media"]),
            (.fetch, ["xmlhttprequest"]), (.websocket, ["websocket"]), (.ping, ["ping"]), (.subdocument, ["sub_frame"]),
            (.document, ["main_frame"]), (.other, ["object", "csp_report", "other"]),
        ]
        return names.filter { types.contains($0.0) }.flatMap(\.1)
    }
}

/// Converts filter lists for the Chrome extension: request rules, and an index of elements to hide.
/// The extension keeps no lists. It gets the request rules once per compile and asks for hidden elements page by page.
final class ChromeCompiler {
    /// Chrome accepts 30,000 dynamic rules per extension. The rest is left for the user's own rules.
    static let ruleLimit = 28_000
    /// Keeps each rule far below the 1 MB limit of a native message.
    static let hostsPerRule = 20_000

    struct Result {
        var rules: Data
        var elements: Data
        var ruleCount: Int
        var omitted: Int
    }

    private struct Entry { var rule: NetRequestRule; var list: Int; var text: String }
    private struct HostKey: Hashable { var list: Int; var isException: Bool; var isImportant: Bool; var thirdParty: Bool? }

    private var blocks: [Entry] = []
    private var allows: [Entry] = []
    private var hosts: [HostKey: [String]] = [:]
    private var lists: [ChromeRules.List] = []
    private var elements = ElementIndexBuilder()
    /// Requests to these hosts never leave the Mac, so rules about them would only cost memory.
    private let isBlockedByDNS: (String) -> Bool

    init(isBlockedByDNS: @escaping (String) -> Bool) { self.isBlockedByDNS = isBlockedByDNS }

    func add(list text: String, name: String, category: FilterCategory) -> (rules: Int, skipped: [String: Int]) {
        var rules = 0
        var skipped: [String: Int] = [:]
        let index = lists.count
        lists.append(ChromeRules.List(name: name, category: category))
        let disabled = DNSRuleCompiler.disabledRules(in: text)
        for raw in FilterParser.lines(in: text) {
            let line = FilterParser.parse(raw)
            if !disabled.isEmpty, disabled.contains(raw.trimmingCharacters(in: .whitespaces)) { continue }
            var problem: String?
            switch line {
            case .empty: continue
            case .unsupported(let reason): problem = reason
            case .hosts(let names):
                hosts[HostKey(list: index, isException: false, isImportant: false), default: []] += names.filter { !isBlockedByDNS($0) }
            case .cosmetic(let rule): elements.add(rule)
            case .network(let rule) where rule.isBadFilter: continue
            case .network(let rule): problem = add(rule, list: index, text: raw)
            }
            if let problem { skipped[problem, default: 0] += 1 } else { rules += 1 }
        }
        return (rules, skipped)
    }

    private func add(_ rule: NetworkRule, list: Int, text: Substring) -> String? {
        if rule.hidesAll || rule.hidesGenericOnly { return elements.add(pageException: rule) ? nil : "pattern" }
        if !rule.isException, let host = rule.exactHost ?? Self.host(of: rule.pattern), isBlockedByDNS(host) { return nil }
        if rule.isPlainHostRule, let host = rule.exactHost {
            // Lists use this form for DNS. Here the DNS layer has not covered it.
            let action = rule.isException ? "allow" : "block"
            let types = NetRequestRule.allTypes.filter { $0 != "main_frame" }
            let priority = rule.isException ? NetRequestRule.Priority.allow : NetRequestRule.Priority.block
            for converted in NetRequestRule.exact(action, priority: priority, host: host, types: types) {
                let entry = Entry(rule: converted, list: list, text: text.trimmingCharacters(in: .whitespaces))
                if rule.isException { allows.append(entry) } else { blocks.append(entry) }
            }
            return nil
        }
        if let host = rule.anchoredDomain, !rule.hasExplicitTypes, rule.includeDomains.isEmpty, rule.excludeDomains.isEmpty {
            let key = HostKey(list: list, isException: rule.isException, isImportant: rule.isImportant, thirdParty: rule.thirdParty)
            hosts[key, default: []].append(host)
            return nil
        }
        guard let converted = NetRequestRule(rule, isUser: false) else { return "option popup" }
        let entry = Entry(rule: converted, list: list, text: text.trimmingCharacters(in: .whitespaces))
        if rule.isException { allows.append(entry) } else { blocks.append(entry) }
        return nil
    }

    /// The host in `||example.com^` or `||example.com/path`, or nil when the pattern does not fix the host.
    static func host(of pattern: String) -> String? {
        guard pattern.hasPrefix("||") else { return nil }
        let body = pattern.dropFirst(2)
        guard let end = body.firstIndex(where: { $0 == "/" || $0 == "^" }) else { return nil }
        return DomainName.normalize(body[..<end])
    }

    func compile() throws -> Result {
        for (key, names) in hosts.sorted(by: { "\($0.key)" < "\($1.key)" }) {
            let names = Array(Set(names)).sorted()
            for start in stride(from: 0, to: names.count, by: Self.hostsPerRule) {
                let priority = key.isException ? NetRequestRule.Priority.allow : key.isImportant ? NetRequestRule.Priority.important : NetRequestRule.Priority.block
                let rule = NetRequestRule(
                    key.isException ? "allow" : "block", priority: priority,
                    hosts: Array(names[start..<min(start + Self.hostsPerRule, names.count)]), thirdParty: key.thirdParty)
                // Host rules come first, so the limit never drops them. The text is empty because the rule covers many lines.
                let entry = Entry(rule: rule, list: key.list, text: "")
                if key.isException { allows.insert(entry, at: 0) } else { blocks.insert(entry, at: 0) }
            }
        }
        // Exceptions prevent breakage, so only blocking rules are dropped, starting with the last list.
        let total = blocks.count + allows.count
        allows = Array(allows.prefix(Self.ruleLimit))
        blocks = Array(blocks.prefix(Self.ruleLimit - allows.count))
        let count = blocks.count + allows.count

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes, .sortedKeys]
        var body = Data()
        func write(_ entries: [Entry], firstID: Int) throws {
            for (offset, entry) in entries.enumerated() {
                var rule = entry.rule
                rule.id = firstID + offset
                body.append(contentsOf: "\(entry.list)\t\(entry.text.replacingOccurrences(of: "\t", with: " "))\t".utf8)
                body.append(try encoder.encode(rule))
                body.append(UInt8(ascii: "\n"))
            }
        }
        try write(blocks, firstID: NetRequestRule.FirstID.block)
        try write(allows, firstID: NetRequestRule.FirstID.allow)

        let revision = String(body.withUnsafeBytes { DomainName.hash($0.bindMemory(to: UInt8.self)) }, radix: 36)
        let header = ChromeRules.Header(revision: revision, blockCount: blocks.count, allowCount: allows.count, lists: lists)
        return Result(
            rules: try encoder.encode(header) + Data("\n".utf8) + body, elements: elements.build(),
            ruleCount: count, omitted: total - count)
    }
}

/// Collects element hiding rules in a sorted text file that is searched in place. One line holds a key, a tab and a value:
///
///     .ad-box        selector that can only match an element with this class (or #id)
///     *              selector that every page needs
///     s:example.com  selector for this site
///     e:example.com  selector that must not be applied on this site
///     g:example.com  no general selectors on this site; a: means no hiding at all
struct ElementIndexBuilder {
    private var rules: [CosmeticRule] = []
    private var exceptions: [String: Set<String>] = [:]       // selector -> sites, "" for everywhere
    private var pages: Set<String> = []

    mutating func add(_ rule: CosmeticRule) {
        guard rule.isException else { rules.append(rule); return }
        exceptions[rule.selector, default: []].formUnion(rule.includeDomains.isEmpty ? [""] : rule.includeDomains)
    }

    /// `$generichide` and `$elemhide`. A path is ignored, so the exception can cover more pages of the same site.
    mutating func add(pageException rule: NetworkRule) -> Bool {
        let sites = ChromeCompiler.host(of: rule.pattern).map { [$0] } ?? rule.includeDomains
        for site in sites { pages.insert((rule.hidesAll ? "a:" : "g:") + site + "\t") }
        return !sites.isEmpty
    }

    func build() -> Data {
        var lines = pages
        for rule in rules {
            let excluded = exceptions[rule.selector] ?? []
            if excluded.contains("") { continue }
            if rule.includeDomains.isEmpty {
                lines.insert(Self.key(of: rule.selector) + "\t" + rule.selector)
            } else {
                for site in rule.includeDomains where !excluded.contains(site) { lines.insert("s:" + site + "\t" + rule.selector) }
            }
            for site in rule.excludeDomains + excluded { lines.insert("e:" + site + "\t" + rule.selector) }
        }
        let sorted = lines.map { Array($0.utf8) }.sorted { $0.lexicographicallyPrecedes($1) }
        var data = Data()
        for line in sorted { data.append(contentsOf: line + [UInt8(ascii: "\n")]) }
        return data
    }

    /// The class or ID that an element must have, or "*" when the selector does not start with one.
    static func key(of selector: String) -> String {
        guard let first = selector.first, first == "." || first == "#", !selector.contains(","), !selector.contains("\\") else { return "*" }
        let name = selector.dropFirst().prefix { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
        return name.isEmpty ? "*" : String(first) + name
    }
}
