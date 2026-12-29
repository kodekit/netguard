#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import NetGuardCore

final class StoreTests: XCTestCase {
    private var store: DataStore!

    override func setUpWithError() throws {
        store = DataStore(root: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
        try store.createFolders()
    }

    override func tearDown() { try? FileManager.default.removeItem(at: store.root) }

    func testSettingsRoundTripAndMissingKeys() throws {
        var settings = Settings()
        settings.allowlist = [AllowlistEntry(domain: "a.example")]
        settings.updateIntervalHours = 6
        try store.save(settings)
        XCTAssertEqual(store.loadSettings().allowlist, settings.allowlist)
        try Data(#"{"dnsEnabled":false,"updateIntervalHours":-4}"#.utf8).write(to: store.settingsURL)
        let loaded = store.loadSettings()
        XCTAssertFalse(loaded.dnsEnabled)
        XCTAssertTrue(loaded.protectionEnabled)
        XCTAssertEqual(loaded.updateIntervalHours, 1)
        XCTAssertEqual(loaded.lists.count, FilterCatalog.lists.count)
    }

    func testBadDownloadsKeepTheOldList() throws {
        let updater = FilterUpdater(store: store)
        let good = Data((0..<1000).map { "||a\($0).example^\n" }.joined().utf8)
        try updater.install(good, for: "x")
        XCTAssertThrowsError(try updater.install(Data("<html>login</html>".utf8), for: "x"))
        XCTAssertThrowsError(try updater.install(Data("||one.example^\n".utf8), for: "x"))
        XCTAssertThrowsError(try updater.install(Data([0, 1, 2]), for: "x"))
        XCTAssertEqual(try Data(contentsOf: store.listURL("x")), good)

        try updater.install(good + Data("||new.example^\n".utf8), for: "x")
        try FilterUpdater.rollBack("x", in: store)
        XCTAssertEqual(try Data(contentsOf: store.listURL("x")), good)
    }

    func testPlainHTTPIsRefused() async throws {
        let list = FilterList(id: "h", name: "H", url: URL(string: "http://example.com/l.txt")!, category: .custom, layers: .dns, enabled: true)
        let changed = try await FilterUpdater(store: store).update([list], intervalHours: 24, force: true)
        XCTAssertFalse(changed)
        XCTAssertNotNil(store.loadListStates()["h"]?.error)
    }

    func testImportedFileCompilesForBothLayers() async throws {
        let file = store.root.appendingPathComponent("mine.txt")
        try Data("||ads.example^\nsite.example##.promo\n".utf8).write(to: file)
        var settings = Settings()
        settings.lists = [FilterList(id: "mine", name: "Mine", url: file, category: .custom, layers: [.dns, .browser], enabled: true)]
        settings.browserInUse = true
        _ = try await FilterUpdater(store: store).update(settings.lists, intervalHours: 24, force: false)
        let report = try RuleCompiler.compile(store, settings: settings)
        XCTAssertEqual(report.dnsRules, 1)
        XCTAssertEqual(report.browserRules, 0, "DNS blocks this host already")
        XCTAssertEqual(try ElementIndex(contentsOf: store.browserElementsURL).values(for: "s:site.example"), [".promo"])
        XCTAssertEqual(try DNSRuleSet(contentsOf: store.dnsRulesURL).ruleCount, 1)
    }

    func testStatistics() {
        var statistics = Statistics()
        let now = Date()
        statistics.record("a.example", Decision(action: .blocked, category: .ads), at: now)
        statistics.record("a.example", Decision(action: .blocked, category: .privacy), at: now)
        statistics.record("b.example", .passed, at: now)
        statistics.record("c.example", Decision(action: .blocked, category: .ads), at: now.addingTimeInterval(-26 * 3600))
        XCTAssertEqual(statistics.total(lastHours: 24, now: now).queries, 3)
        XCTAssertEqual(statistics.total(lastHours: 24, now: now).blocked, 2)
        XCTAssertEqual(statistics.series(count: 7, size: 24, now: now).map(\.blocked), [0, 0, 0, 0, 0, 1, 2])
        XCTAssertEqual(statistics.topDomains(1).first?.domain, "a.example")
    }

    func testLogWrapsAndResumes() {
        var log = RequestLog(capacity: 3)
        for index in 1...5 { log.append("d\(index)", "A", .passed, alias: nil, at: Date()) }
        XCTAssertEqual(log.entries(after: 0, limit: 10).map(\.domain), ["d3", "d4", "d5"])
        XCTAssertEqual(log.entries(after: 4, limit: 10).map(\.domain), ["d5"])
        log.clear()
        log.append("d6", "A", .passed, alias: nil, at: Date())
        XCTAssertEqual(log.entries(after: 5, limit: 10).map(\.id), [6])
    }

    func testResolverAddresses() {
        XCTAssertEqual(ResolverAddress.split("9.9.9.9")?.port, 53)
        XCTAssertEqual(ResolverAddress.split("[2620:fe::fe]:5353")?.port, 5353)
        XCTAssertEqual(ResolverAddress.split("2620:fe::fe")?.host, "2620:fe::fe")
        for bad in ["", "dns.example", "1.2.3", "9.9.9.9:0", "9.9.9.9:x", "[::1"] { XCTAssertNil(ResolverAddress.split(bad), bad) }
        XCTAssertFalse(ResolverAddress.isUsable("127.0.0.1"))
        XCTAssertTrue(ResolverAddress.isUsable("127.0.0.1:5300"))
    }

    func testAChoiceReplacesEveryEarlierOneForTheHost() {
        var settings = Settings()
        settings.userRules = ["||ads.example^", "@@|ads.example^", "||other.example^"].map { UserRule(text: $0) }
        settings.allowlist = [AllowlistEntry(domain: "ads.example", scope: .dns), AllowlistEntry(domain: "ads.example", scope: .site)]
        settings.choose(.block, for: "ads.example")
        XCTAssertEqual(settings.userRules.map(\.text), ["|ads.example^", "||other.example^"])
        XCTAssertEqual(settings.allowlist.map(\.scope), [.site])
        settings.choose(.allow, for: "ads.example")
        XCTAssertEqual(settings.userRules.map(\.text), ["@@|ads.example^", "||other.example^"])
        settings.choose(.reset, for: "ads.example")
        XCTAssertEqual(settings.userRules.map(\.text), ["||other.example^"])
    }

    func testARefusedDownloadNamesTheLikelyCause() {
        let refused = URLError(.cannotConnectToHost)
        XCTAssertEqual(FilterUpdater.explain(refused, host: "192.0.2.1") as? FilterUpdater.Failure, .blockedOnMac("192.0.2.1"))
        XCTAssertEqual(FilterUpdater.explain(refused, host: "0.0.0.0") as? FilterUpdater.Failure, .blockedByDNS("0.0.0.0"))
        XCTAssertEqual((FilterUpdater.explain(URLError(.timedOut), host: "192.0.2.1") as? URLError)?.code, .timedOut)
    }
}
