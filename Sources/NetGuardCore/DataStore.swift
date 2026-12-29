import Foundation

/// Files in the user's NetGuard folder. The app and the DNS service run as the same user, so no wider access is needed.
public struct DataStore: Sendable {
    public let root: URL

    public init(root: URL) { self.root = root }

    public static var standard: DataStore {
        DataStore(root: FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/NetGuard", isDirectory: true))
    }

    public var settingsURL: URL { root.appendingPathComponent("settings.json") }
    public var listStateURL: URL { root.appendingPathComponent("lists.json") }
    public var statisticsURL: URL { root.appendingPathComponent("statistics.json") }
    public var dnsRulesURL: URL { root.appendingPathComponent("dns.rules") }
    public var safariRulesURL: URL { root.appendingPathComponent("safari.json") }
    public var compileReportURL: URL { root.appendingPathComponent("compile.json") }
    public var controlSocketURL: URL { root.appendingPathComponent("control.sock") }
    public func listURL(_ id: String) -> URL { root.appendingPathComponent("lists/\(id).txt") }
    /// The version before the last update, used to undo a bad one.
    public func previousListURL(_ id: String) -> URL { root.appendingPathComponent("lists/\(id).previous.txt") }

    public func createFolders() throws {
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent("lists"), withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
    }

    public func loadSettings() -> Settings { load(Settings.self, from: settingsURL) ?? Settings() }
    public func save(_ settings: Settings) throws { try save(settings, to: settingsURL) }
    public func loadListStates() -> [String: FilterListState] { load([String: FilterListState].self, from: listStateURL) ?? [:] }

    public func load<T: Decodable>(_ type: T.Type, from url: URL) -> T? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? Self.decoder.decode(type, from: data)
    }

    public func save<T: Encodable>(_ value: T, to url: URL) throws {
        try Self.encoder.encode(value).write(to: url, options: .atomic)
    }

    public static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    public static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return decoder
    }()
}

public struct CompileReport: Codable, Equatable {
    public var date = Date()
    public var dnsRules = 0
    public var safariRules = 0
    public var safariOmitted = 0
    public init() {}
}

/// Builds the rule files for both layers from the downloaded lists and the user's settings.
public enum RuleCompiler {
    /// New files replace the old ones atomically, and only after they pass a load test.
    @discardableResult
    public static func compile(_ store: DataStore, settings: Settings) throws -> CompileReport {
        let builder = DNSRuleSetBuilder()
        let safari = SafariCompiler()
        var states = store.loadListStates()

        for list in settings.lists where list.enabled {
            guard let data = try? Data(contentsOf: store.listURL(list.id)) else { continue }
            let text = String(decoding: data, as: UTF8.self)
            var state = states[list.id] ?? FilterListState()
            state.ruleCount = 0
            state.unsupported = [:]
            if !list.layers.isDisjoint(with: .dns) || list.category == .privacy {
                builder.beginSource(RuleSource(id: list.id, name: list.name, category: list.category))
            }
            if list.layers.contains(.dns) {
                let result = DNSRuleCompiler.compile(text, into: builder)
                state.ruleCount = result.rules
                state.unsupported = result.skipped
            }
            if list.category == .privacy { DNSRuleCompiler.addTrackerHints(from: text, into: builder) }
            if list.layers.contains(.safari) {
                let result = safari.add(list: text)
                if result.rules >= state.ruleCount {
                    state.ruleCount = result.rules
                    state.unsupported = result.skipped
                }
            }
            states[list.id] = state
        }
        for rule in settings.userRules where rule.enabled { safari.add(userRule: rule.text) }
        for entry in settings.allowlist { safari.add(allowlistEntry: entry) }

        let dnsData = try builder.serialized()
        _ = try DNSRuleSet(data: dnsData)
        let safariResult = safari.compile()
        let safariIsOn = settings.protectionEnabled && settings.safariEnabled
        try dnsData.write(to: store.dnsRulesURL, options: .atomic)
        try (safariIsOn ? safariResult.json : SafariCompiler.disabledJSON).write(to: store.safariRulesURL, options: .atomic)
        try store.save(states, to: store.listStateURL)

        var report = CompileReport()
        report.dnsRules = builder.ruleCount
        report.safariRules = safariIsOn ? safariResult.ruleCount : 0
        report.safariOmitted = safariIsOn ? safariResult.omitted : 0
        try store.save(report, to: store.compileReportURL)
        return report
    }
}
