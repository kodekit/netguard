import Foundation
import NetGuardCore

enum Benchmark {
    static func run(_ store: DataStore) {
        let clock = ContinuousClock()
        guard let ruleSet = try? DNSRuleSet(contentsOf: store.dnsRulesURL) else { fail("no compiled rules") }
        let loadTime = clock.measure { _ = try? DNSRuleSet(contentsOf: store.dnsRulesURL) }
        let policy = Policy(settings: store.loadSettings(), ruleSet: ruleSet)
        let names = ["ad.doubleclick.net", "www.example.com", "static.cdn.assets.example.org", "apple.com", "google-analytics.com"]
            .map { Array($0.utf8) }
        let rounds = 40_000
        var blocked = 0
        let time = clock.measure {
            for _ in 0..<rounds { for name in names where policy.decide(name).action == .blocked { blocked += 1 } }
        }
        let perLookup = Double(time.components.attoseconds) / 1e15 + Double(time.components.seconds) * 1e3
        print("rules: \(ruleSet.ruleCount)")
        print("load: \(loadTime)")
        print(String(format: "decision: %.2f microseconds", perLookup * 1000 / Double(rounds * names.count)))
        print("blocked: \(blocked / rounds) of \(names.count)")
    }
}
