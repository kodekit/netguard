import Foundation

/// A message from the Chrome extension. `Extension/README.md` describes the exchange.
public struct ChromeRequest: Decodable {
    public enum Kind: String, Decodable {
        case hello, rules, page, names, site, setSite, setDomain, hideElement, blocked, openApp
    }
    public struct Blocked: Decodable {
        public var rule: Int
        public var host: String
        public var type: String
    }

    public var id: Int
    public var type: Kind
    public var browser: String?
    public var version: String?
    /// Position in the rule file.
    public var from: Int?
    /// The host of the frame that asks, and the host of the page around it.
    public var host: String?
    public var page: String?
    /// Classes (".name") and IDs ("#name") found in the page.
    public var names: [String]?
    public var hosts: [String]?
    public var isOn: Bool?
    public var action: DomainChoice?
    public var selector: String?
    public var blocked: [Blocked]?
}

/// Everything the extension must know before it handles a page.
struct ChromeState: Encodable, Equatable {
    var version = NetGuardInfo.version
    var isFiltering = false
    var isAppOpen = false
    /// Changes when the compiled rules change.
    var revision = ""
    var ruleCount = 0
    /// The user's own rules, the allowlist and the main switch.
    var userRules: [NetRequestRule] = []
    var prunesVideoAds = false
}

struct SiteReport: Encodable {
    struct Host: Encodable {
        var host: String
        var action: Decision.Action
        var source: String?
        var isUserChoice: Bool
    }
    var host: String
    var isFiltering: Bool
    var hosts: [Host]
}

struct ChromeResponse: Encodable {
    var id: Int?
    var state: ChromeState?
    var css: String?
    /// Whether the page that asked is filtered at all.
    var isFiltering: Bool?
    /// Hosts from the request that are blocked for the whole Mac.
    var blockedHosts: [String]?
    var site: SiteReport?
    var error: String?
}

/// Does the work behind the Chrome extension, so that the extension holds no lists, rules or settings of its own.
/// `netguardd` connects it to Chrome's native messaging. All calls must come from one queue.
public final class ChromeHost {
    /// Chrome refuses messages above 1 MB. https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
    static let chunkLimit = 900_000

    private let store: DataStore
    private var settings = Settings()
    private var policy = Policy(settings: Settings(), ruleSet: nil)
    private var rules: ChromeRules?
    private var elements: ElementIndex?
    private var userElements: [CosmeticRule] = []
    private var state = ChromeState()
    private var userRuleTexts: [Int: String] = [:]
    public private(set) var browser: (name: String, version: String)?
    /// When a pause or an allowlist entry ends. Call `reload` then.
    public private(set) var nextChange: Date?

    /// Called after the user changed something in the extension.
    public var settingsChanged: () -> Void = {}
    /// Called when Chrome connects for the first time and no rules exist for it yet.
    public var needsRules: () -> Void = {}
    public var requestsBlocked: ([BrowserBlock]) -> Void = { _ in }
    public var openApp: () -> Void = {}

    public init(store: DataStore) {
        self.store = store
        reload()
    }

    // MARK: State

    /// Reads settings and rules again. Returns true when the extension must be told.
    @discardableResult
    public func reload() -> Bool {
        settings = store.loadSettings()
        policy = Policy(settings: settings, ruleSet: try? DNSRuleSet(contentsOf: store.dnsRulesURL))
        rules = try? ChromeRules(contentsOf: store.browserRulesURL)
        elements = try? ElementIndex(contentsOf: store.browserElementsURL)
        let pausedUntil = store.loadPause()
        nextChange = ([pausedUntil] + settings.allowlist.filter { $0.isActive() }.map(\.expires)).compactMap(\.self).min()

        var new = ChromeState()
        new.isAppOpen = AppPresence.isAppOpen(store)
        new.isFiltering = new.isAppOpen && settings.protectionEnabled && settings.browserEnabled && pausedUntil == nil
        new.revision = rules?.header.revision ?? ""
        new.ruleCount = rules?.count ?? 0
        new.prunesVideoAds = new.isFiltering && !isAllowed("www.youtube.com")
        (new.userRules, userRuleTexts) = Self.userRules(settings, isFiltering: new.isFiltering)
        userElements = settings.userRules.filter(\.enabled).compactMap {
            if case .cosmetic(let rule) = FilterParser.parse(Substring($0.text)) { return rule } else { return nil }
        }
        let hasOpened = new.isAppOpen && !state.isAppOpen
        defer {
            state = new
            if hasOpened, browser != nil { requestMissingRules() }
        }
        return new != state
    }

    /// Converts the user's rules and allowlist. They reach Chrome without a compile, so a change works at once.
    static func userRules(_ settings: Settings, isFiltering: Bool) -> (rules: [NetRequestRule], texts: [Int: String]) {
        guard isFiltering else {
            let off = NetRequestRule.Condition(resourceTypes: NetRequestRule.allTypes)
            var rule = NetRequestRule("allow", priority: NetRequestRule.Priority.off, off)
            rule.id = NetRequestRule.FirstID.userAllow
            return ([rule], [:])
        }
        var rules: [NetRequestRule] = []
        var texts: [Int: String] = [:]
        var nextBlock = NetRequestRule.FirstID.userBlock, nextAllow = NetRequestRule.FirstID.userAllow
        func add(_ rule: NetRequestRule, _ text: String) {
            guard rules.count < 1500 else { return }
            var rule = rule
            if rule.action.type == "block" { rule.id = nextBlock; nextBlock += 1 } else { rule.id = nextAllow; nextAllow += 1 }
            rules.append(rule)
            texts[rule.id] = text
        }
        // A block by the user covers pages too. DNS alone would still open a site whose address the browser remembers.
        func addExact(_ action: String, _ host: String, _ text: String) {
            let priority = action == "block" ? NetRequestRule.Priority.userBlockExact : NetRequestRule.Priority.userAllowExact
            NetRequestRule.exact(action, priority: priority, host: host, types: NetRequestRule.allTypes).forEach { add($0, text) }
        }
        func addTree(_ action: String, _ host: String, _ text: String) {
            let priority = action == "block" ? NetRequestRule.Priority.userBlock : NetRequestRule.Priority.userAllow
            add(NetRequestRule(action, priority: priority, .init(requestDomains: [host], resourceTypes: NetRequestRule.allTypes)), text)
        }
        for entry in settings.allowlist where entry.isActive() {
            if entry.scope != .dns { NetRequestRule.allowedPages(entry).forEach { add($0, entry.domain) } }
            if entry.scope != .site { entry.includeSubdomains ? addTree("allow", entry.domain, entry.domain) : addExact("allow", entry.domain, entry.domain) }
        }
        for rule in settings.userRules where rule.enabled {
            switch FilterParser.parse(Substring(rule.text)) {
            case .hosts(let names): names.forEach { addExact("block", $0, rule.text) }
            case .network(let network) where network.isPlainHostRule && network.exactHost != nil:
                addExact(network.isException ? "allow" : "block", network.exactHost!, rule.text)
            case .network(let network) where network.isPlainHostRule && network.anchoredDomain != nil:
                addTree(network.isException ? "allow" : "block", network.anchoredDomain!, rule.text)
            case .network(let network) where !network.hidesAll && !network.hidesGenericOnly:
                if let converted = NetRequestRule(network, isUser: true) { add(converted, rule.text) }
            default: continue
            }
        }
        return (rules, texts)
    }

    private func requestMissingRules() {
        if state.isAppOpen, !settings.browserInUse || rules == nil { needsRules() }
    }

    private func isAllowed(_ page: String) -> Bool { settings.allowlist.contains { $0.coversPages(of: page) } }

    /// The current state as a message that no request asked for.
    public func stateMessage() -> Data { encode(ChromeResponse(state: state)) }

    // MARK: Requests

    public func respond(to message: Data) -> Data {
        guard let request = try? JSONDecoder().decode(ChromeRequest.self, from: message) else {
            return encode(ChromeResponse(error: "This version of the extension does not match NetGuard."))
        }
        if request.type == .rules { return ruleChunk(request) }
        var response = respond(to: request)
        response.id = request.id
        return encode(response)
    }

    private func encode(_ response: ChromeResponse) -> Data { (try? DataStore.encoder.encode(response)) ?? Data("{}".utf8) }

    /// Written by hand, because the rules are JSON already.
    private func ruleChunk(_ request: ChromeRequest) -> Data {
        let chunk = rules?.jsonChunk(from: request.from ?? 0, limit: Self.chunkLimit) ?? (json: Data("[]".utf8), next: nil)
        return Data("{\"id\":\(request.id),\"revision\":\"\(state.revision)\",\"next\":\(chunk.next.map(String.init) ?? "null"),\"rules\":".utf8)
            + chunk.json + Data("}".utf8)
    }

    private func respond(to request: ChromeRequest) -> ChromeResponse {
        let host = request.host.flatMap(DomainName.normalize) ?? ""
        switch request.type {
        case .hello:
            browser = (String((request.browser ?? "Chrome").prefix(40)), String((request.version ?? "").prefix(20)))
            requestMissingRules()
            return ChromeResponse(state: state)
        case .page:
            let page = request.page ?? host
            return ChromeResponse(css: css(for: host, page: page, names: nil), isFiltering: state.isFiltering && !isAllowed(page))
        case .names:
            let blocked = (request.hosts ?? []).prefix(500).filter { policy.decide($0).action == .blocked }
            return ChromeResponse(
                css: css(for: host, page: request.page ?? host, names: request.names ?? []),
                blockedHosts: state.isFiltering && settings.dnsEnabled ? Array(blocked) : [])
        case .site:
            return ChromeResponse(site: report(host, request.hosts ?? []))
        case .setSite:
            guard !host.isEmpty, let isOn = request.isOn else { break }
            return change(host, request) { settings in
                settings.allowlist.removeAll { $0.coversPages(of: host) }
                if !isOn { settings.allowlist.insert(AllowlistEntry(domain: host), at: 0) }
            }
        case .setDomain:
            guard !host.isEmpty, let action = request.action else { break }
            return change(request.page ?? host, request) { $0.choose(action, for: host) }
        case .hideElement:
            guard !host.isEmpty, let selector = request.selector, !selector.contains(where: \.isNewline) else { break }
            let rule = "\(host)##\(selector)"
            if let problem = UserRule.problem(in: rule) { return ChromeResponse(error: problem) }
            return change(host, request) { settings in
                if !settings.userRules.contains(where: { $0.text == rule }) { settings.userRules.insert(UserRule(text: rule), at: 0) }
            }
        case .blocked:
            requestsBlocked((request.blocked ?? []).prefix(100).compactMap(describe))
            return ChromeResponse()
        case .openApp:
            openApp()
            return ChromeResponse()
        case .rules: break
        }
        return ChromeResponse(error: "Invalid request")
    }

    private func change(_ page: String, _ request: ChromeRequest, _ edit: (inout Settings) -> Void) -> ChromeResponse {
        do { try store.editSettings(edit) } catch { return ChromeResponse(error: "NetGuard could not save the change.") }
        reload()
        settingsChanged()
        return ChromeResponse(state: state, site: report(DomainName.normalize(page) ?? "", request.hosts ?? []))
    }

    private func report(_ page: String, _ hosts: [String]) -> SiteReport {
        SiteReport(host: page, isFiltering: state.isFiltering && !isAllowed(page), hosts: hosts.prefix(200).compactMap { name in
            guard let host = DomainName.normalize(name) else { return nil }
            let decision = policy.decide(host)
            return SiteReport.Host(
                host: host, action: decision.action, source: decision.source,
                isUserChoice: decision.source == "My Rules" || decision.source == "Allowlist")
        })
    }

    private func describe(_ request: ChromeRequest.Blocked) -> BrowserBlock? {
        guard let host = DomainName.normalize(request.host) else { return nil }
        let decision: Decision
        if let text = userRuleTexts[request.rule] {
            decision = Decision(action: .blocked, rule: text, source: "My Rules", category: .custom)
        } else if let origin = rules?.origin(of: request.rule, host: host) {
            decision = Decision(action: .blocked, rule: origin.text, source: origin.list.name, category: origin.list.category)
        } else {
            return nil
        }
        return BrowserBlock(domain: host, type: String(request.type.prefix(20)), decision: decision, browser: browser?.name ?? "Chrome")
    }

    // MARK: Hidden elements

    /// The style sheet for a new page, or the additions for classes and IDs that appeared later.
    private func css(for host: String, page: String, names: [String]?) -> String {
        guard state.isFiltering, !isAllowed(page), !isAllowed(host) else { return "" }
        let sites = DomainName.suffixes(of: host)
        guard let elements, !sites.contains(where: { elements.contains("a:" + $0) }) else {
            return names == nil ? Self.style(userSelectors(for: host)) : ""
        }
        var selectors: [String] = []
        if names == nil { selectors = sites.flatMap { elements.values(for: "s:" + $0) } }
        if !sites.contains(where: { elements.contains("g:" + $0) }) {
            selectors += (names?.prefix(5000).filter { $0.hasPrefix(".") || $0.hasPrefix("#") } ?? ["*"]).flatMap(elements.values)
        }
        if !selectors.isEmpty {
            let exceptions = Set(sites.flatMap { elements.values(for: "e:" + $0) })
                .union(userElements.filter { $0.isException && Self.applies($0, to: host) }.map(\.selector))
            selectors.removeAll { exceptions.contains($0) }
        }
        return Self.style(names == nil ? selectors + userSelectors(for: host) : selectors)
    }

    private func userSelectors(for host: String) -> [String] {
        userElements.filter { !$0.isException && Self.applies($0, to: host) }.map(\.selector)
    }

    private static func applies(_ rule: CosmeticRule, to host: String) -> Bool {
        func covers(_ domain: String) -> Bool { host == domain || host.hasSuffix("." + domain) }
        return !rule.excludeDomains.contains(where: covers) && (rule.includeDomains.isEmpty || rule.includeDomains.contains(where: covers))
    }

    /// One style rule per selector, so that a selector Chrome does not know cannot disable the others.
    private static func style(_ selectors: [String]) -> String {
        selectors.map { $0 + "{display:none!important}" }.joined(separator: "\n")
    }
}

/// Writes the file that lets Chrome start `netguardd`, and keeps track of connected browsers.
public enum ChromeConnection {
    public struct Info: Codable, Equatable {
        public var browser: String
        public var extensionVersion: String
        public init(browser: String, extensionVersion: String) {
            self.browser = browser
            self.extensionVersion = extensionVersion
        }
    }

    public static let hostName = "io.github.kodekit.netguard"
    /// Follows from the public key in the extension's manifest.
    public static let extensionID = "dbgmdighjheajlbejomneagphdgjokmp"
    public static var origin: String { "chrome-extension://\(extensionID)/" }

    /// Folders of browsers that load Chrome extensions, relative to "Application Support" on macOS and to ".config" on Linux.
    #if canImport(Darwin)
    static let browserFolders = [
        "Google/Chrome", "Google/Chrome Beta", "Google/Chrome Dev", "Google/Chrome Canary", "Google/ChromeForTesting", "Chromium",
        "BraveSoftware/Brave-Browser", "Microsoft Edge", "Vivaldi", "com.operasoftware.Opera", "Arc/User Data",
    ]
    static let applicationSupport = "Library/Application Support"
    #else
    static let browserFolders = ["google-chrome", "google-chrome-for-testing", "chromium"]
    static let applicationSupport = ".config"
    #endif

    /// Registers `binary` for Chrome and for the other browsers this user has. Needs no administrator rights.
    public static func register(_ binary: URL, home: URL = FileManager.default.homeDirectoryForCurrentUser) throws {
        struct Manifest: Encodable {
            var name = ChromeConnection.hostName
            var description = "Connects the NetGuard extension to the NetGuard app"
            var path: String
            var type = "stdio"
            var allowed_origins = [ChromeConnection.origin]
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(Manifest(path: binary.path))
        for folder in folders(home) {
            let file = folder.appendingPathComponent("NativeMessagingHosts/\(hostName).json")
            guard (try? Data(contentsOf: file)) != data else { continue }
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: file, options: .atomic)
        }
    }

    public static func unregister(home: URL = FileManager.default.homeDirectoryForCurrentUser) {
        for folder in folders(home) { try? FileManager.default.removeItem(at: folder.appendingPathComponent("NativeMessagingHosts/\(hostName).json")) }
    }

    private static func folders(_ home: URL) -> [URL] {
        browserFolders.map { home.appendingPathComponent(applicationSupport).appendingPathComponent($0) }
            .filter { $0.path.hasSuffix(browserFolders[0]) || FileManager.default.fileExists(atPath: $0.path) }
    }

    /// Browsers connected now. Files of processes that ended without cleaning up are removed.
    public static func active(in store: DataStore) -> [Info] {
        let files = (try? FileManager.default.contentsOfDirectory(at: store.connectionsURL, includingPropertiesForKeys: nil)) ?? []
        return files.compactMap { file in
            guard let process = Int32(file.deletingPathExtension().lastPathComponent) else { return nil }
            guard kill(process, 0) == 0 else { try? FileManager.default.removeItem(at: file); return nil }
            return store.load(Info.self, from: file)
        }
    }

    public static func setActive(_ info: Info?, in store: DataStore) {
        let file = store.connectionsURL.appendingPathComponent("\(getpid()).json")
        guard let info else { try? FileManager.default.removeItem(at: file); return }
        try? FileManager.default.createDirectory(at: store.connectionsURL, withIntermediateDirectories: true)
        try? store.save(info, to: file)
    }
}
