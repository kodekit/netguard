import XCTest
@testable import NetGuardCore

final class ChromeTests: XCTestCase {
    private var folder: URL!
    private var store: DataStore!
    private var app: AppPresence?

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("netguard-\(UUID().uuidString)")
        store = DataStore(root: folder)
        try store.createFolders()
        app = AppPresence(holding: store)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: folder) }

    func testNothingIsFilteredWhileTheAppIsClosed() throws {
        let host = try host(browser: "||ads.example^\n")
        XCTAssertTrue(String(decoding: host.stateMessage(), as: UTF8.self).contains("\"isFiltering\":true"))
        let closed = expectation(description: "the app closed")
        AppPresence.whenAppCloses(store, on: .main) { closed.fulfill() }
        app = nil
        wait(for: [closed], timeout: 5)
        XCTAssertTrue(host.reload())
        XCTAssertTrue(String(decoding: host.stateMessage(), as: UTF8.self).contains("\"isFiltering\":false"))
        app = AppPresence(holding: store)
        XCTAssertTrue(AppPresence.isAppOpen(store))
        XCTAssertTrue(host.reload())
    }

    private func rule(_ text: String, isUser: Bool = false) -> NetRequestRule? {
        guard case .network(let rule) = FilterParser.parse(Substring(text)) else { return nil }
        return NetRequestRule(rule, isUser: isUser)
    }

    /// Compiles one browser list and one DNS list and returns a connected host.
    private func host(browser: String, dns: String = "||dns-blocked.example^\n", _ edit: (inout Settings) -> Void = { _ in }) throws -> ChromeHost {
        try store.editSettings { settings in
            settings.browserInUse = true
            settings.lists = [
                FilterList(id: "b", name: "Browser list", url: URL(string: "https://x.example/b")!, category: .ads, layers: .browser, enabled: true),
                FilterList(id: "d", name: "DNS list", url: URL(string: "https://x.example/d")!, category: .ads, layers: .dns, enabled: true),
            ]
            edit(&settings)
        }
        try Data(browser.utf8).write(to: store.listURL("b"))
        try Data(dns.utf8).write(to: store.listURL("d"))
        try RuleCompiler.compile(store, settings: store.loadSettings())
        return ChromeHost(store: store)
    }

    private func ask(_ host: ChromeHost, _ fields: [String: Any]) throws -> [String: Any] {
        var fields = fields
        fields["id"] = 7
        let answer = host.respond(to: try JSONSerialization.data(withJSONObject: fields))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: answer) as? [String: Any])
    }

    func testRequestRules() throws {
        let path = try XCTUnwrap(rule("||example.com/ads/*$script,third-party,domain=a.com|~b.a.com"))
        XCTAssertEqual(path.action.type, "block")
        XCTAssertEqual(path.condition.urlFilter, "||example.com/ads/*")
        XCTAssertEqual(path.condition.resourceTypes, ["script"])
        XCTAssertEqual(path.condition.domainType, "thirdParty")
        XCTAssertEqual(path.condition.initiatorDomains, ["a.com"])
        XCTAssertEqual(path.condition.excludedInitiatorDomains, ["b.a.com"])

        XCTAssertEqual(rule("@@||example.com^$document")?.action.type, "allowAllRequests")
        XCTAssertNil(rule("*$domain=a.com,script")?.condition.urlFilter)
        XCTAssertEqual(rule("||*/ads.js")?.condition.urlFilter, "*/ads.js")
        XCTAssertNil(rule("||example.com^$popup"), "Chrome has no rule type for pop-ups")
    }

    func testFileNamesAreNotHosts() {
        for text in ["-banner.js", "ad-loader.js", "adframe.html"] {
            guard case .network(let rule) = FilterParser.parse(Substring(text)) else { XCTFail(text); continue }
            XCTAssertEqual(rule.pattern, text)
        }
        XCTAssertEqual(FilterParser.parse("ads.example.com"), .hosts(["ads.example.com"]))
    }

    func testUserRulesWinOverLists() {
        let list = rule("||a.com/x^$important")!, block = rule("||a.com^", isUser: true)!, allow = rule("@@||a.com^", isUser: true)!
        XCTAssertLessThan(list.priority, block.priority)
        XCTAssertLessThan(block.priority, allow.priority)
    }

    func testCompileLeavesOutWhatDNSBlocks() throws {
        let list = """
            ||dns-blocked.example^
            ||dns-blocked.example/path.js
            ||third.example^$third-party
            ||also.example^$third-party
            /banner/ad.js
            @@||good.example/banner/ad.js
            ||popup.example^$popup
            """
        let host = try host(browser: list)
        let state = try XCTUnwrap(ask(host, ["type": "hello", "browser": "Chrome", "version": "1"])["state"] as? [String: Any])
        XCTAssertEqual(state["ruleCount"] as? Int, 3)
        let rules = try XCTUnwrap(ask(host, ["type": "rules", "from": 0])["rules"] as? [[String: Any]])
        XCTAssertEqual(rules.map { $0["id"] as? Int }, [1, 2, 500_000])
        XCTAssertEqual((rules[0]["condition"] as? [String: Any])?["requestDomains"] as? [String], ["also.example", "third.example"])
        XCTAssertEqual(store.loadListStates()["b"]?.unsupported, ["option popup": 1])

        // Without DNS filtering the browser has to block these hosts itself.
        let alone = try self.host(browser: list) { $0.dnsEnabled = false }
        XCTAssertEqual((try ask(alone, ["type": "rules"])["rules"] as? [Any])?.count, 5)
    }

    func testRulesArriveInChunks() throws {
        let host = try host(browser: (0..<9000).map { "||example.com/some/longer/path/to/make/the/file/bigger/advertisement-number-\($0).js" }.joined(separator: "\n"))
        var count = 0, next: Int? = 0, messages = 0
        while let from = next {
            let data = host.respond(to: Data(#"{"id":1,"type":"rules","from":\#(from)}"#.utf8))
            XCTAssertLessThan(data.count, 1 << 20)
            let answer = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            count += (answer["rules"] as? [Any])?.count ?? 0
            next = answer["next"] as? Int
            messages += 1
        }
        XCTAssertEqual(count, 9000)
        XCTAssertGreaterThan(messages, 1)
    }

    func testHiddenElements() throws {
        let host = try host(browser: """
            ##.ad-box
            ##.ad-boxes
            ###sidebar-ad > div
            ##[data-ad]
            ##.kept
            #@#.kept
            news.example##.promo
            news.example,~blog.news.example##.partner
            shop.example#@#.ad-box
            quiet.example##.own
            @@||quiet.example^$generichide
            @@||off.example^$elemhide
            """)
        func css(_ name: String, _ names: [String]? = nil) throws -> String {
            try XCTUnwrap(ask(host, ["type": names == nil ? "page" : "names", "host": name, "page": name, "names": names ?? []])["css"] as? String)
        }
        let hide = "{display:none!important}"
        XCTAssertEqual(try css("other.example"), "[data-ad]" + hide)
        XCTAssertEqual(try css("www.news.example").components(separatedBy: "\n").sorted(), ["[data-ad]", ".partner", ".promo"].map { $0 + hide }.sorted())
        XCTAssertFalse(try css("blog.news.example").contains(".partner"))
        XCTAssertEqual(try css("other.example", [".ad-box", "#sidebar-ad", ".unknown", ".kept"]), ".ad-box\(hide)\n#sidebar-ad > div\(hide)")
        XCTAssertEqual(try css("shop.example", [".ad-box", ".ad-boxes"]), ".ad-boxes" + hide)
        XCTAssertEqual(try css("quiet.example"), ".own" + hide)
        XCTAssertEqual(try css("quiet.example", [".ad-box"]), "")
        XCTAssertEqual(try css("off.example"), "")
    }

    func testSiteSwitchIsStoredInTheApp() throws {
        let host = try host(browser: "##[data-ad]")
        var changes = 0
        host.settingsChanged = { changes += 1 }
        let off = try XCTUnwrap(ask(host, ["type": "setSite", "host": "www.news.example", "isOn": false])["site"] as? [String: Any])
        XCTAssertEqual(off["isFiltering"] as? Bool, false)
        XCTAssertEqual(store.loadSettings().allowlist.map(\.domain), ["www.news.example"])
        XCTAssertEqual(store.loadSettings().allowlist.first?.includeSubdomains, false)
        XCTAssertNotEqual(try ask(host, ["type": "page", "host": "news.example"])["css"] as? String, "", "Other hosts of the site stay filtered")
        XCTAssertEqual(try ask(host, ["type": "page", "host": "frame.example", "page": "www.news.example"])["css"] as? String, "")
        XCTAssertTrue(ChromeHost.userRules(store.loadSettings(), isFiltering: true).rules.contains { $0.action.type == "allowAllRequests" })

        _ = try ask(host, ["type": "setSite", "host": "www.news.example", "isOn": true])
        XCTAssertTrue(store.loadSettings().allowlist.isEmpty)
        XCTAssertEqual(changes, 2)
    }

    func testBlockAndAllowADomain() throws {
        let host = try host(browser: "")
        func set(_ name: String, _ action: String) throws -> [String: Any] {
            let answer = try ask(host, ["type": "setDomain", "host": name, "page": "news.example", "action": action, "hosts": [name]])
            return try XCTUnwrap(((answer["site"] as? [String: Any])?["hosts"] as? [[String: Any]])?.first)
        }
        XCTAssertEqual(try set("cdn.example", "block")["action"] as? String, "blocked")
        XCTAssertEqual(try set("cdn.example", "allow")["action"] as? String, "allowed")
        XCTAssertEqual(store.loadSettings().userRules.map(\.text), ["@@|cdn.example^"], "The new choice replaces the old one")
        XCTAssertEqual(try set("cdn.example", "reset")["isUserChoice"] as? Bool, false)
        XCTAssertEqual(try set("dns-blocked.example", "allow")["action"] as? String, "allowed")
        XCTAssertEqual(try set("dns-blocked.example", "reset")["action"] as? String, "blocked")

        // A rule from version 0.2 covered subdomains. The new choice replaces it.
        try store.editSettings { $0.userRules = [UserRule(text: "||old.example^")] }
        host.reload()
        XCTAssertEqual(try set("old.example", "allow")["action"] as? String, "allowed")
        XCTAssertEqual(store.loadSettings().userRules.map(\.text), ["@@|old.example^"])
    }

    func testExactRulesInTheBrowser() {
        var settings = Settings()
        settings.userRules = [UserRule(text: "|news.example^")]
        settings.allowlist = [AllowlistEntry(domain: "shop.example", scope: .site), AllowlistEntry(domain: "all.example", includeSubdomains: true, scope: .site)]
        let rules = ChromeHost.userRules(settings, isFiltering: true).rules
        XCTAssertEqual(rules.filter { $0.action.type == "block" }.compactMap(\.condition.urlFilter),
                       ["|http://news.example^", "|https://news.example^", "|ws://news.example^", "|wss://news.example^"])
        XCTAssertTrue(rules.filter { $0.action.type == "block" }.allSatisfy { $0.condition.resourceTypes!.contains("main_frame") })
        let pages = rules.filter { $0.action.type == "allowAllRequests" }
        XCTAssertEqual(pages.compactMap(\.condition.urlFilter), ["|http://shop.example^", "|https://shop.example^"])
        XCTAssertEqual(pages.compactMap(\.condition.requestDomains), [["all.example"]])
        XCTAssertEqual(Set(rules.map(\.id)).count, rules.count)
    }

    func testHideElementRejectsBadSelectors() throws {
        let host = try host(browser: "")
        XCTAssertNotNil(try ask(host, ["type": "hideElement", "host": "news.example", "selector": "a{} body"])["error"])
        XCTAssertNotNil(try ask(host, ["type": "hideElement", "host": "news.example", "selector": "a\nb"])["error"])
        XCTAssertNil(try ask(host, ["type": "hideElement", "host": "news.example", "selector": "#top > div:nth-of-type(2)"])["error"])
        XCTAssertEqual(store.loadSettings().userRules.map(\.text), ["news.example###top > div:nth-of-type(2)"])
        XCTAssertEqual(try ask(host, ["type": "page", "host": "news.example"])["css"] as? String, "#top > div:nth-of-type(2){display:none!important}")
    }

    func testBlockedRequestsNameTheirRule() throws {
        let host = try host(browser: "||third.example^$third-party\n/banner/ad.js\n") { $0.userRules = [UserRule(text: "||mine.example^")] }
        _ = try ask(host, ["type": "hello", "version": "1"])
        var blocks: [BrowserBlock] = []
        host.requestsBlocked = { blocks = $0 }
        _ = try ask(host, ["type": "blocked", "blocked": [
            ["rule": 1, "host": "cdn.third.example", "type": "script"], ["rule": 2, "host": "news.example", "type": "script"],
            ["rule": 1_000_000, "host": "mine.example", "type": "image"], ["rule": 99, "host": "x.example", "type": "image"],
        ]])
        XCTAssertEqual(blocks.map(\.decision.rule), ["||third.example^", "/banner/ad.js", "||mine.example^"])
        XCTAssertEqual(blocks.map(\.decision.source), ["Browser list", "Browser list", "My Rules"])
    }

    func testPauseAndSwitchReachTheBrowser() throws {
        let host = try host(browser: "##[data-ad]")
        store.savePause(until: Date(timeIntervalSinceNow: 60))
        XCTAssertTrue(host.reload())
        XCTAssertEqual(try ask(host, ["type": "page", "host": "a.example"])["css"] as? String, "")
        store.savePause(until: nil)
        XCTAssertTrue(host.reload())
        XCTAssertFalse(host.reload(), "Nothing changed")
        XCTAssertNotEqual(try ask(host, ["type": "page", "host": "a.example"])["css"] as? String, "")
    }

    func testDamagedSettingsAreNotOverwritten() throws {
        try Data("{broken".utf8).write(to: store.settingsURL)
        XCTAssertThrowsError(try store.editSettings { $0.dnsEnabled = false })
        XCTAssertEqual(try String(contentsOf: store.settingsURL, encoding: .utf8), "{broken")
    }

    func testExtensionHasTheVersionOfTheApp() throws {
        let file = URL(fileURLWithPath: #filePath).appendingPathComponent("../../../Extension/manifest.json").standardized
        let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        XCTAssertEqual(manifest["version"] as? String, NetGuardInfo.version, "A mismatch makes the extension reload itself")
    }

    func testRegistration() throws {
        let browser = folder.appendingPathComponent(ChromeConnection.applicationSupport).appendingPathComponent(ChromeConnection.browserFolders[0])
        try FileManager.default.createDirectory(at: browser, withIntermediateDirectories: true)
        try ChromeConnection.register(URL(fileURLWithPath: "/Applications/NetGuard.app/Contents/MacOS/netguardd"), home: folder)
        let file = browser.appendingPathComponent("NativeMessagingHosts/io.github.kodekit.netguard.json")
        let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        XCTAssertEqual(manifest["path"] as? String, "/Applications/NetGuard.app/Contents/MacOS/netguardd")
        XCTAssertEqual(manifest["allowed_origins"] as? [String], [ChromeConnection.origin])
        ChromeConnection.unregister(home: folder)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }
}
