import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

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
    public var chromeRulesURL: URL { root.appendingPathComponent("chrome.rules") }
    public var chromeElementsURL: URL { root.appendingPathComponent("chrome.elements") }
    /// Holds the end of a pause, so that the browsers pause together with DNS.
    public var pauseURL: URL { root.appendingPathComponent("pause.json") }
    /// One file per connected browser, named after the process that serves it.
    public var connectionsURL: URL { root.appendingPathComponent("connections", isDirectory: true) }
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

    /// Changes the settings on disk. The app and the browser connection both do this, so a lock keeps one from undoing the other.
    @discardableResult
    public func editSettings(_ change: (inout Settings) -> Void) throws -> Settings {
        let lock = open(root.appendingPathComponent("settings.lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard lock >= 0 else { throw CocoaError(.fileWriteUnknown) }
        defer { close(lock) }                                 // also releases the lock
        flock(lock, LOCK_EX)
        var settings = Settings()
        // An unreadable file is an error here. Falling back to the defaults would delete the user's rules.
        if FileManager.default.fileExists(atPath: settingsURL.path) {
            settings = try Self.decoder.decode(Settings.self, from: Data(contentsOf: settingsURL))
        }
        let before = settings
        change(&settings)
        if settings != before || !FileManager.default.fileExists(atPath: settingsURL.path) { try save(settings) }
        return settings
    }

    public func loadPause() -> Date? { load(Date.self, from: pauseURL).flatMap { $0 > Date() ? $0 : nil } }

    public func savePause(until date: Date?) {
        if let date { try? save(date, to: pauseURL) } else { try? FileManager.default.removeItem(at: pauseURL) }
    }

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
    public var chromeRules = 0
    public var chromeOmitted = 0
    public init() {}

    /// Missing keys mean zero, so a report from an older version still loads.
    public init(from decoder: Decoder) throws {
        let box = try decoder.container(keyedBy: CodingKeys.self)
        func count(_ key: CodingKeys) throws -> Int { try box.decodeIfPresent(Int.self, forKey: key) ?? 0 }
        date = try box.decodeIfPresent(Date.self, forKey: .date) ?? Date()
        dnsRules = try count(.dnsRules)
        safariRules = try count(.safariRules)
        safariOmitted = try count(.safariOmitted)
        chromeRules = try count(.chromeRules)
        chromeOmitted = try count(.chromeOmitted)
    }
}

/// Builds the rule files for all layers from the downloaded lists and the user's settings.
public enum RuleCompiler {
    /// New files replace the old ones atomically, and only after they pass a load test.
    /// Browser rules are compiled only for browsers in use. `forBrowsers` compiles them anyway, for tests.
    @discardableResult
    public static func compile(_ store: DataStore, settings: Settings, forBrowsers: Bool = false) throws -> CompileReport {
        let lists = settings.lists.filter(\.enabled).compactMap { list in
            (try? Data(contentsOf: store.listURL(list.id))).map { (list, String(decoding: $0, as: UTF8.self)) }
        }
        var states = store.loadListStates()
        for (list, _) in lists {
            states[list.id, default: FilterListState()].ruleCount = 0
            states[list.id]?.unsupported = [:]
        }
        /// A list can feed several layers. The one that uses most of its rules describes it best.
        func note(_ list: FilterList, _ result: (rules: Int, skipped: [String: Int])) {
            guard result.rules >= states[list.id]?.ruleCount ?? 0 else { return }
            states[list.id]?.ruleCount = result.rules
            states[list.id]?.unsupported = result.skipped
        }
        var report = CompileReport()

        let builder = DNSRuleSetBuilder()
        for (list, text) in lists where list.layers.contains(.dns) || list.category == .privacy {
            builder.beginSource(RuleSource(id: list.id, name: list.name, category: list.category))
            if list.layers.contains(.dns) { note(list, DNSRuleCompiler.compile(text, into: builder)) }
            if list.category == .privacy { DNSRuleCompiler.addTrackerHints(from: text, into: builder) }
        }
        let dnsData = try builder.serialized()
        let ruleSet = try DNSRuleSet(data: dnsData)
        report.dnsRules = builder.ruleCount

        let browserLists = lists.filter { $0.0.layers.contains(.browser) }
        if forBrowsers || settings.chromeInUse {
            let chrome = ChromeCompiler(isBlockedByDNS: { name in
                settings.dnsEnabled && Array(name.utf8).withUnsafeBufferPointer { ruleSet.match($0)?.flags.contains(.blockTree) ?? false }
            })
            for (list, text) in browserLists { note(list, chrome.add(list: text, name: list.name, category: list.category)) }
            let result = try chrome.compile()
            try result.elements.write(to: store.chromeElementsURL, options: .atomic)
            try result.rules.write(to: store.chromeRulesURL, options: .atomic)
            report.chromeRules = result.ruleCount
            report.chromeOmitted = result.omitted
        }
        if forBrowsers || (settings.safariInUse && settings.safariEnabled && settings.protectionEnabled) {
            let safari = SafariCompiler()
            for (list, text) in browserLists { note(list, safari.add(list: text)) }
            for rule in settings.userRules where rule.enabled { safari.add(userRule: rule.text) }
            for entry in settings.allowlist { safari.add(allowlistEntry: entry) }
            let result = safari.compile()
            try result.json.write(to: store.safariRulesURL, options: .atomic)
            report.safariRules = result.ruleCount
            report.safariOmitted = result.omitted
        } else if (try? Data(contentsOf: store.safariRulesURL, options: .alwaysMapped)) != SafariCompiler.disabledJSON {
            try SafariCompiler.disabledJSON.write(to: store.safariRulesURL, options: .atomic)
        }

        try dnsData.write(to: store.dnsRulesURL, options: .atomic)
        try store.save(states, to: store.listStateURL)
        try store.save(report, to: store.compileReportURL)
        return report
    }
}
