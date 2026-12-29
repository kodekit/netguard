import XCTest
@testable import NetGuardCore

final class SafariCompilerTests: XCTestCase {
    private func compile(_ list: String, user: [String] = [], allow: [AllowlistEntry] = []) throws -> [[String: [String: Any]]] {
        let compiler = SafariCompiler()
        _ = compiler.add(list: list)
        user.forEach(compiler.add(userRule:))
        allow.forEach(compiler.add(allowlistEntry:))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: compiler.compile().json) as? [[String: [String: Any]]])
    }

    private func matches(_ pattern: String, _ url: String) throws -> Bool {
        let filter = try XCTUnwrap(SafariCompiler.urlFilter(pattern))
        return url.range(of: filter, options: [.regularExpression, .caseInsensitive]) != nil
    }

    func testURLFilters() throws {
        XCTAssertTrue(try matches("||ads.com^", "https://x.ads.com/a.js"))
        XCTAssertTrue(try matches("||ads.com^", "http://ads.com:8080/"))
        XCTAssertFalse(try matches("||ads.com^", "https://ads.community/"))
        XCTAssertFalse(try matches("||ads.com^", "https://badads.com/"))
        XCTAssertFalse(try matches("||ads.com^", "https://good.example/?u=ads.com/"))
        XCTAssertTrue(try matches("/banner/*/img^", "https://x.example/banner/1/img?x=1"))
        XCTAssertTrue(try matches("/banner/*/img^", "https://x.example/banner/1/img"))
        XCTAssertFalse(try matches("/banner/*/img^", "https://x.example/banner/1/images"))
        XCTAssertTrue(try matches("|https://a.example/x.gif|", "https://a.example/x.gif"))
        XCTAssertFalse(try matches("|https://a.example/x.gif|", "https://a.example/x.gif2"))
    }

    func testOrderKeepsExceptionsAfterBlocks() throws {
        let rules = try compile("@@||ok.example^\n||ads.example^\n##.ad\n||vip.example^$important",
                                allow: [AllowlistEntry(domain: "site.example")])
        let types = rules.compactMap { $0["action"]?["type"] as? String }
        XCTAssertEqual(types, ["block", "ignore-previous-rules", "css-display-none", "ignore-previous-rules",
                               "ignore-previous-rules", "block", "block", "ignore-previous-rules"])
        XCTAssertEqual(rules.last?["trigger"]?["if-domain"] as? [String], ["*site.example"])
    }

    func testCosmeticExceptions() throws {
        let rules = try compile("##.ad\n##.banner\n#@#.ad\nx.example#@#.banner\ny.example##.promo\ny.example##.sponsor")
        let hiding = rules.filter { $0["action"]?["type"] as? String == "css-display-none" }
        XCTAssertEqual(hiding.count, 2)
        XCTAssertEqual(hiding[0]["action"]?["selector"] as? String, ".banner")
        XCTAssertEqual(hiding[0]["trigger"]?["unless-domain"] as? [String], ["*x.example"])
        XCTAssertEqual(hiding[1]["action"]?["selector"] as? String, ".promo, .sponsor")
    }

    func testOptions() throws {
        let rule = try XCTUnwrap(compile("||a.example/x$script,third-party,domain=b.example|c.example").first?["trigger"])
        XCTAssertEqual(rule["resource-type"] as? [String], ["script"])
        XCTAssertEqual(rule["load-type"] as? [String], ["third-party"])
        XCTAssertEqual(rule["if-domain"] as? [String], ["*b.example", "*c.example"])
    }

    func testUnsupportedRulesAreCounted() {
        let result = SafariCompiler().add(list: "||a.example^\nx.example##+js(a)\n/re[0-9]/\n||b.example^$csp=x")
        XCTAssertEqual(result.rules, 1)
        XCTAssertEqual(result.skipped.values.reduce(0, +), 3)
    }

    func testDisabledRulesAreValidJSON() throws {
        XCTAssertNotNil(try JSONSerialization.jsonObject(with: SafariCompiler.disabledJSON) as? [[String: Any]])
    }
}
