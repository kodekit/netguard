import XCTest
@testable import NetGuardCore

final class RuleTests: XCTestCase {
    private func policy(_ list: String, category: FilterCategory = .ads, trackers: String? = nil, settings: Settings = Settings()) throws -> Policy {
        let builder = DNSRuleSetBuilder()
        builder.beginSource(RuleSource(id: "test", name: "Test list", category: category))
        _ = DNSRuleCompiler.compile(list, into: builder)
        if let trackers {
            builder.beginSource(RuleSource(id: "privacy", name: "Privacy list", category: .privacy))
            DNSRuleCompiler.addTrackerHints(from: trackers, into: builder)
        }
        return Policy(settings: settings, ruleSet: try DNSRuleSet(data: builder.serialized()))
    }

    func testDomainRuleCoversSubdomainsOnly() throws {
        let policy = try policy("||ads.example.com^")
        XCTAssertEqual(policy.decide("ads.example.com").action, .blocked)
        XCTAssertEqual(policy.decide("a.b.ads.example.com").action, .blocked)
        XCTAssertEqual(policy.decide("example.com").action, .passed)
        XCTAssertEqual(policy.decide("badads.example.com").action, .passed)
        XCTAssertEqual(policy.decide("ads.example.com.evil.net").action, .passed)
    }

    func testHostsEntryCoversOneName() throws {
        let policy = try policy("0.0.0.0 tracker.example.net # note\n127.0.0.1 localhost\nplain.example.org\r\n")
        XCTAssertEqual(policy.decide("tracker.example.net").action, .blocked)
        XCTAssertEqual(policy.decide("sub.tracker.example.net").action, .passed)
        XCTAssertEqual(policy.decide("plain.example.org").action, .blocked)
        XCTAssertEqual(policy.decide("localhost").action, .passed)
    }

    func testExceptionAndImportant() throws {
        let policy = try policy("||example.com^\n@@||good.example.com^\n||bad.good.example.com^$important")
        XCTAssertEqual(policy.decide("x.example.com").action, .blocked)
        XCTAssertEqual(policy.decide("good.example.com").action, .allowed)
        XCTAssertEqual(policy.decide("bad.good.example.com").action, .blocked)
        XCTAssertEqual(policy.decide("bad.good.example.com").rule, "||bad.good.example.com^$important")
    }

    func testBadfilterCancelsRule() throws {
        let policy = try policy("||a.example^\n||b.example^\n||a.example^$badfilter")
        XCTAssertEqual(policy.decide("a.example").action, .passed)
        XCTAssertEqual(policy.decide("b.example").action, .blocked)
    }

    func testWildcards() throws {
        let policy = try policy("||adx-*.example.\n||aan.shop.*^\n.tracked.example^\n||cdn*.ads.net^")
        XCTAssertEqual(policy.decide("adx-eu.example.com").action, .blocked)
        XCTAssertEqual(policy.decide("aan.shop.co.uk").action, .blocked)
        XCTAssertEqual(policy.decide("aan.shop.example.com").action, .blocked)
        XCTAssertEqual(policy.decide("x.tracked.example").action, .blocked)
        XCTAssertEqual(policy.decide("tracked.example").action, .passed)
        XCTAssertEqual(policy.decide("cdn7.ads.net").action, .blocked)
        XCTAssertEqual(policy.decide("cdn7.ads.net.example.org").action, .passed)
    }

    func testExactRulesLeaveSubdomainsAlone() throws {
        var settings = Settings()
        settings.userRules = [UserRule(text: "|news.example^"), UserRule(text: "@@|ads.shop.example^")]
        settings.allowlist = [AllowlistEntry(domain: "www.shop.example")]
        let policy = try policy("||shop.example^\n|listed.example^", settings: settings)
        XCTAssertEqual(policy.decide("news.example").action, .blocked)
        XCTAssertEqual(policy.decide("sub.news.example").action, .passed)
        XCTAssertEqual(policy.decide("example").action, .passed)
        XCTAssertEqual(policy.decide("ads.shop.example").action, .allowed)
        XCTAssertEqual(policy.decide("x.ads.shop.example").action, .blocked)
        XCTAssertEqual(policy.decide("www.shop.example").action, .allowed)
        XCTAssertEqual(policy.decide("shop.example").action, .blocked)
        XCTAssertEqual(policy.decide("listed.example").action, .blocked)
        XCTAssertEqual(policy.decide("sub.listed.example").action, .passed)
    }

    func testAnExactChoiceWinsOverABroadOne() throws {
        var settings = Settings()
        settings.userRules = ["@@||a.example^", "|x.a.example^", "||b.example^", "@@|x.b.example^"].map { UserRule(text: $0) }
        let policy = try policy("", settings: settings)
        XCTAssertEqual(["x.a.example", "y.a.example", "x.b.example", "y.b.example"].map { policy.decide($0).action }, [.blocked, .allowed, .allowed, .blocked])
    }

    func testRulesThatNeedAPageAreLeftToTheBrowser() throws {
        let policy = try policy("||a.example^$third-party\n||b.example/ads.js\n||c.example^$domain=x.example\n/banner/ads/\n##.ad")
        for name in ["a.example", "b.example", "c.example"] { XCTAssertEqual(policy.decide(name).action, .passed, name) }
    }

    func testCategoryUsesPrivacyListWithoutChangingDecision() throws {
        let policy = try policy("||t.example^\n||ad.example^", trackers: "||t.example^$third-party\n||only-hint.example^$third-party")
        XCTAssertEqual(policy.decide("t.example").category, .privacy)
        XCTAssertEqual(policy.decide("ad.example").category, .ads)
        XCTAssertEqual(policy.decide("only-hint.example").action, .passed)
    }

    func testUserChoicesWin() throws {
        var settings = Settings()
        settings.userRules = [UserRule(text: "||blocked.example^"), UserRule(text: "@@||ads.example^"),
                              UserRule(text: "||off.example^", enabled: false)]
        settings.allowlist = [
            AllowlistEntry(domain: "exact.list.example", includeSubdomains: false),
            AllowlistEntry(domain: "old.list.example", expires: Date(timeIntervalSinceNow: -5)),
            AllowlistEntry(domain: "page.list.example", scope: .site),
        ]
        let policy = try policy("||ads.example^$important\n||list.example^", settings: settings)
        XCTAssertEqual(policy.decide("blocked.example").source, "My Rules")
        XCTAssertEqual(policy.decide("ads.example").action, .allowed)
        XCTAssertEqual(policy.decide("off.example").action, .passed)
        XCTAssertEqual(policy.decide("exact.list.example").action, .allowed)
        XCTAssertEqual(policy.decide("sub.exact.list.example").action, .blocked)
        XCTAssertEqual(policy.decide("old.list.example").action, .blocked)
        XCTAssertEqual(policy.decide("page.list.example").action, .blocked)
    }

    func testAllowlistEntryExpiresWhileRunning() throws {
        var settings = Settings()
        settings.allowlist = [AllowlistEntry(domain: "a.example", expires: Date(timeIntervalSinceNow: 60))]
        let policy = try policy("||a.example^", settings: settings)
        XCTAssertEqual(policy.decide(Array("a.example".utf8)).action, .allowed)
        XCTAssertEqual(policy.decide(Array("a.example".utf8), now: Date(timeIntervalSinceNow: 61)).action, .blocked)
    }

    func testPrivacyOptions() throws {
        var settings = Settings()
        XCTAssertEqual(try policy("", settings: settings).decide("use-application-dns.net").action, .blocked)
        XCTAssertEqual(try policy("", settings: settings).decide("mask.icloud.com").action, .passed)
        settings.blockPrivateRelay = true
        settings.blockFirefoxDoH = false
        XCTAssertEqual(try policy("", settings: settings).decide("mask.icloud.com").action, .blocked)
        XCTAssertEqual(try policy("", settings: settings).decide("use-application-dns.net").action, .passed)
    }

    func testValidationReportsReason() {
        XCTAssertNil(UserRule.problem(in: "||example.com^"))
        XCTAssertNil(UserRule.problem(in: "example.com##.ad"))
        XCTAssertNotNil(UserRule.problem(in: "! comment"))
        XCTAssertNotNil(UserRule.problem(in: "/ads[0-9]+/"))
        XCTAssertNotNil(UserRule.problem(in: "example.com##+js(noop)"))
        XCTAssertNotNil(UserRule.problem(in: "||example.com^$redirect=noop.js"))
        XCTAssertNotNil(UserRule.problem(in: "*"))
    }

    func testDamagedRuleFilesAreRejected() throws {
        let builder = DNSRuleSetBuilder()
        builder.beginSource(RuleSource(id: "a", name: "A", category: .ads))
        _ = DNSRuleCompiler.compile("||a.example^\n||x*.b.example^", into: builder)
        let data = try builder.serialized()
        XCTAssertThrowsError(try DNSRuleSet(data: Data()))
        XCTAssertThrowsError(try DNSRuleSet(data: data.dropLast(1)))
        // No flipped byte may crash the loader or a lookup.
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<500 {
            var copy = data
            let index = Bool.random() ? Int.random(in: 0..<32, using: &generator) : Int.random(in: (data.count - 80)..<data.count)
            copy[index] = UInt8.random(in: 0...255, using: &generator)
            if let set = try? DNSRuleSet(data: copy) {
                _ = Array("x1.b.example".utf8).withUnsafeBufferPointer { set.match($0) }
            }
        }
    }

    func testRandomTableAgainstReference() throws {
        var blocked = Set<String>()
        for index in 0..<20_000 { blocked.insert("d\(index * 7).example\(index % 13).com") }
        let policy = try policy(blocked.map { "||\($0)^" }.joined(separator: "\n"))
        for index in 0..<40_000 {
            let name = "d\(index).example\(index % 13).com"
            XCTAssertEqual(policy.decide("www." + name).action == .blocked, blocked.contains(name), name)
        }
    }
}
