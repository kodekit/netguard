import Foundation

/// Converts filter lists to the JSON format of WebKit content blockers.
/// Reference: https://developer.apple.com/documentation/safariservices/creating-a-content-blocker
///
/// WebKit applies rules in order, and `ignore-previous-rules` cancels the ones before it. The order below matters:
/// network blocks, page load exemption, popups, generic hiding, `$generichide`, site hiding, `$elemhide`,
/// network exceptions, `$important`, user rules, and finally the allowlist.
public final class SafariCompiler {
    /// Safari rejects a content blocker that has more rules than this.
    public static let ruleLimit = 150_000
    /// An empty rule list is an error in Safari, so this harmless rule stands for "off".
    public static let disabledJSON = Data(#"[{"trigger":{"url-filter":"^netguard-off:"},"action":{"type":"block"}}]"#.utf8)

    public struct Result {
        public var json: Data
        public var ruleCount: Int
        /// Rules left out because of Safari's limit.
        public var omitted: Int
    }

    private enum Stage: Int, CaseIterable {
        case block, pageLoad, popup, hideGeneric, genericHideException, hideSite, hideException, allow, important
        case userHide, userBlock, userAllow, allowlist
    }

    private var stages = [[String]](repeating: [], count: Stage.allCases.count)
    private var genericSelectors: [String] = []
    private var siteSelectors: [String: [String]] = [:]       // trigger condition -> selectors
    private var siteOrder: [String] = []
    /// Selector -> sites on which it must not apply. "" means everywhere.
    private var selectorExceptions: [String: Set<String>] = [:]
    private var pendingCosmetics: [CosmeticRule] = []

    public init() {}

    // MARK: Input

    public func add(list text: String) -> (rules: Int, skipped: [String: Int]) {
        var rules = 0
        var skipped: [String: Int] = [:]
        let disabled = DNSRuleCompiler.disabledRules(in: text)
        for raw in FilterParser.lines(in: text) {
            let line = FilterParser.parse(raw)
            if !disabled.isEmpty, disabled.contains(raw.trimmingCharacters(in: .whitespaces)) { continue }
            switch line {
            case .empty:
                continue
            case .unsupported(let reason):
                skipped[reason, default: 0] += 1
            case .hosts(let names):
                names.forEach { append(.block, blockHost($0)) }
                rules += 1
            case .cosmetic(let rule):
                if let reason = add(cosmetic: rule) { skipped[reason, default: 0] += 1 } else { rules += 1 }
            case .network(let rule) where rule.isBadFilter:
                continue
            case .network(let rule):
                if let reason = add(network: rule, isUser: false) { skipped[reason, default: 0] += 1 } else { rules += 1 }
            }
        }
        return (rules, skipped)
    }

    public func add(userRule text: String) {
        switch FilterParser.parse(Substring(text)) {
        case .hosts(let names): names.forEach { append(.userBlock, blockHost($0)) }
        case .cosmetic(let rule):
            if rule.isException { _ = add(cosmetic: rule); return }
            guard let condition = Self.siteCondition(rule.includeDomains, rule.excludeDomains) else { return }
            append(.userHide, Self.hideRule([rule.selector], condition: condition))
        case .network(let rule): _ = add(network: rule, isUser: true)
        default: break
        }
    }

    public func add(allowlistEntry entry: AllowlistEntry) {
        guard entry.scope != .dns, entry.isActive() else { return }
        let domain = (entry.includeSubdomains ? "*" : "") + entry.domain
        append(.allowlist, #"{"trigger":{"url-filter":".*","if-domain":[\#(Self.quote(domain))]},"action":{"type":"ignore-previous-rules"}}"#)
    }

    // MARK: Output

    public func compile() -> Result {
        // The page itself always loads. Without this, opening a listed site from a link shows an error page.
        stages[Stage.pageLoad.rawValue] = [
            #"{"trigger":{"url-filter":".*","resource-type":["document"],"load-context":["top-frame"]},"action":{"type":"ignore-previous-rules"}}"#,
        ]
        resolveCosmetics()

        let total = stages.reduce(0) { $0 + $1.count }
        var omitted = max(0, total - Self.ruleLimit)
        // Exceptions prevent breakage, so only blocking and hiding rules are dropped, starting with the least specific.
        for stage in [Stage.hideSite, .block] where omitted > 0 {
            let removed = min(omitted, stages[stage.rawValue].count)
            stages[stage.rawValue].removeLast(removed)
            omitted -= removed
        }
        var json = Data("[".utf8)
        json.reserveCapacity(total * 120)
        var isFirst = true
        for rule in stages.joined() {
            if !isFirst { json.append(contentsOf: [UInt8(ascii: ","), UInt8(ascii: "\n")]) }
            isFirst = false
            json.append(contentsOf: rule.utf8)
        }
        json.append(UInt8(ascii: "]"))
        let count = min(total, Self.ruleLimit)
        return Result(json: json, ruleCount: count, omitted: total - count)
    }

    private func append(_ stage: Stage, _ rule: String) { stages[stage.rawValue].append(rule) }

    // MARK: Network rules

    private func blockHost(_ name: String) -> String {
        let filter = "^[a-z]+://" + Self.escape(name) + "[/:]"
        return #"{"trigger":{"url-filter":\#(Self.quote(filter))},"action":{"type":"block"}}"#
    }

    private func add(network rule: NetworkRule, isUser: Bool) -> String? {
        if rule.isException && (rule.types.contains(.document) || rule.hidesAll || rule.hidesGenericOnly) {
            return add(pageException: rule, isUser: isUser)
        }
        guard let filter = Self.urlFilter(rule.pattern) else { return "pattern" }
        guard let condition = Self.siteCondition(rule.includeDomains, rule.excludeDomains) else {
            return "mixed domain conditions"
        }
        var common = #""url-filter":\#(Self.quote(filter))"# + condition
        if rule.matchCase { common += #","url-filter-is-case-sensitive":true"# }
        if let thirdParty = rule.thirdParty { common += #","load-type":["\#(thirdParty ? "third-party" : "first-party")"]"# }

        let action = rule.isException ? "ignore-previous-rules" : "block"
        let stage: Stage
        if isUser { stage = rule.isException ? .userAllow : .userBlock }
        else if rule.isException { stage = .allow }
        else if rule.isImportant { stage = .important }
        else { stage = .block }

        func emit(_ stage: Stage, _ types: [String], childFrame: Bool = false) {
            var trigger = common
            if !types.isEmpty { trigger += #","resource-type":["# + types.map { "\"\($0)\"" }.joined(separator: ",") + "]" }
            if childFrame { trigger += #","load-context":["child-frame"]"# }
            append(stage, #"{"trigger":{\#(trigger)},"action":{"type":"\#(action)"}}"#)
        }

        if stage == .block && !rule.hasExplicitTypes {
            // The page load stage that follows exempts the main document, so one rule is enough here.
            emit(.block, [])
            return nil
        }
        let subresources = Self.webKitTypes(rule.types)
        if !subresources.isEmpty { emit(stage, subresources) }
        if rule.types.contains(.subdocument) { emit(stage, ["document"], childFrame: true) }
        if rule.types.contains(.popup) { emit(rule.isException || isUser ? stage : .popup, ["popup"]) }
        if rule.types.contains(.document) { emit(isUser ? stage : .popup, ["document"]) }
        return nil
    }

    /// Exceptions that apply to a whole page.
    private func add(pageException rule: NetworkRule, isUser: Bool) -> String? {
        if rule.types.contains(.document) && rule.hasExplicitTypes {
            guard let domain = rule.anchoredDomain else { return "page exception with a path" }
            append(isUser ? .userAllow : .allow,
                   #"{"trigger":{"url-filter":".*","if-domain":[\#(Self.quote("*" + domain))]},"action":{"type":"ignore-previous-rules"}}"#)
            return nil
        }
        guard let filter = Self.urlFilter(rule.pattern),
              let condition = Self.siteCondition(rule.includeDomains, rule.excludeDomains) else { return "pattern" }
        // WebKit collects hiding rules when the document loads, so cancelling them for that load is enough.
        append(rule.hidesAll ? .hideException : .genericHideException,
               #"{"trigger":{"url-filter":\#(Self.quote(filter))\#(condition),"resource-type":["document"]},"action":{"type":"ignore-previous-rules"}}"#)
        return nil
    }

    private static func webKitTypes(_ types: ResourceTypes) -> [String] {
        var names: [String] = []
        if types.contains(.script) { names.append("script") }
        if types.contains(.image) { names += ["image", "svg-document"] }
        if types.contains(.stylesheet) { names.append("style-sheet") }
        if types.contains(.font) { names.append("font") }
        if types.contains(.media) { names.append("media") }
        if types.contains(.fetch) { names.append("fetch") }
        if types.contains(.websocket) { names.append("websocket") }
        if types.contains(.ping) { names.append("ping") }
        if types.contains(.other) { names += ["other", "csp-report"] }
        return names
    }

    // MARK: Cosmetic rules

    private func add(cosmetic rule: CosmeticRule) -> String? {
        if rule.isException {
            guard rule.excludeDomains.isEmpty else { return "mixed domain conditions" }
            selectorExceptions[rule.selector, default: []].formUnion(rule.includeDomains.isEmpty ? [""] : rule.includeDomains)
            return nil
        }
        guard rule.includeDomains.isEmpty || rule.excludeDomains.isEmpty else { return "mixed domain conditions" }
        pendingCosmetics.append(rule)
        return nil
    }

    /// Runs after all lists are read, because an exception can come from a later list.
    private func resolveCosmetics() {
        for rule in pendingCosmetics {
            let exceptions = selectorExceptions[rule.selector] ?? []
            if exceptions.contains("") { continue }
            if !rule.includeDomains.isEmpty {
                let domains = rule.includeDomains.filter { !exceptions.contains($0) }
                guard !domains.isEmpty, let condition = Self.siteCondition(domains, []) else { continue }
                addSite(rule.selector, condition)
            } else if exceptions.isEmpty && rule.excludeDomains.isEmpty {
                genericSelectors.append(rule.selector)
            } else if let condition = Self.siteCondition([], rule.excludeDomains + exceptions.sorted()) {
                append(.hideGeneric, Self.hideRule([rule.selector], condition: condition))
            }
        }
        // Many selectors share one rule, which saves room under Safari's limit and speeds up matching.
        // Groups stay small so that one selector WebKit rejects cannot disable many others.
        for start in stride(from: 0, to: genericSelectors.count, by: 50) {
            let group = genericSelectors[start..<min(start + 50, genericSelectors.count)]
            append(.hideGeneric, Self.hideRule(group, condition: ""))
        }
        for condition in siteOrder {
            let selectors = siteSelectors[condition]!
            for start in stride(from: 0, to: selectors.count, by: 50) {
                append(.hideSite, Self.hideRule(selectors[start..<min(start + 50, selectors.count)], condition: condition))
            }
        }
        pendingCosmetics = []
    }

    private func addSite(_ selector: String, _ condition: String) {
        if siteSelectors[condition] == nil { siteOrder.append(condition) }
        siteSelectors[condition, default: []].append(selector)
    }

    private static func hideRule<C: Collection>(_ selectors: C, condition: String) -> String where C.Element == String {
        // Limited to document loads. Otherwise every image on a page applies the rule again, after an exception
        // for the page has cancelled it (https://bugs.webkit.org/show_bug.cgi?id=167423).
        #"{"trigger":{"url-filter":"^https?://"\#(condition),"resource-type":["document"]},"action":{"type":"css-display-none","selector":\#(quote(selectors.joined(separator: ", ")))}}"#
    }

    // MARK: Helpers

    /// Returns the JSON for the site condition. WebKit cannot combine an include and an exclude list.
    private static func siteCondition(_ include: [String], _ exclude: [String]) -> String? {
        if include.isEmpty && exclude.isEmpty { return "" }
        guard include.isEmpty || exclude.isEmpty else { return nil }
        let names = (include.isEmpty ? exclude : include).map { quote("*" + $0) }.joined(separator: ",")
        return #","\#(include.isEmpty ? "unless-domain" : "if-domain")":[\#(names)]"#
    }

    /// Translates a filter pattern to the regular expression subset that WebKit supports.
    static func urlFilter(_ pattern: String) -> String? {
        var body = Substring(pattern)
        var filter = ""
        if body.hasPrefix("||") {
            filter = "^[^:]+://+([^:/]+\\.)?"
            body = body.dropFirst(2)
        } else if body.hasPrefix("|") {
            filter = "^"
            body = body.dropFirst()
        }
        let matchesEnd = body.hasSuffix("|")
        if matchesEnd { body = body.dropLast() }
        while filter.isEmpty, body.hasPrefix("*") { body = body.dropFirst() }
        while !matchesEnd, body.hasSuffix("*") { body = body.dropLast() }
        guard !body.contains("|") else { return nil }
        if body.isEmpty { return filter.isEmpty ? ".*" : nil }

        let isHostOnly = pattern.hasPrefix("||") && !body.contains("/")
        for index in body.indices {
            let character = body[index]
            switch character {
            case "*": filter += ".*"
            case "^":
                let isLast = body.index(after: index) == body.endIndex
                // A URL always continues after its host, so the simple form is exact there and compiles faster.
                if isLast { filter += isHostOnly ? "[/:]" : matchesEnd ? "[^a-zA-Z0-9_.%-]?" : "([^a-zA-Z0-9_.%-].*)?$" }
                else { filter += "[^a-zA-Z0-9_.%-]" }
            default: filter += escape(String(character))
            }
        }
        return matchesEnd ? filter + "$" : filter
    }

    private static func escape(_ text: String) -> String {
        var result = ""
        for character in text {
            if ".+?$()[]{}\\|^*".contains(character) { result += "\\" }
            result.append(character)
        }
        return result
    }

    private static func quote(_ text: String) -> String {
        var result = "\""
        for scalar in text.unicodeScalars {
            switch scalar {
            case "\"": result += "\\\""
            case "\\": result += "\\\\"
            case _ where scalar.value < 32: result += String(format: "\\u%04x", scalar.value)
            default: result.unicodeScalars.append(scalar)
            }
        }
        return result + "\""
    }
}
