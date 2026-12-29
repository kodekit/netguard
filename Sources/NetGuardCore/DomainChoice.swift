import Foundation

/// What Block, Allow and Reset do, both in the app and in the browser extension.
public enum DomainChoice: String, Codable { case block, allow, reset }

extension Settings {
    /// Writes a rule for exactly this host. It replaces every earlier choice for the host.
    public mutating func choose(_ choice: DomainChoice, for host: String) {
        let earlier: Set = [
            host, NetworkRule.text(blocking: host), NetworkRule.text(allowing: host),
            NetworkRule.text(blocking: host, includesSubdomains: true), NetworkRule.text(allowing: host, includesSubdomains: true),
        ]
        userRules.removeAll { earlier.contains($0.text) }
        allowlist.removeAll { $0.scope == .dns && $0.domain == host }
        switch choice {
        case .block: userRules.insert(UserRule(text: NetworkRule.text(blocking: host)), at: 0)
        case .allow: userRules.insert(UserRule(text: NetworkRule.text(allowing: host)), at: 0)
        case .reset: break
        }
    }
}
