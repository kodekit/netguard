import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// A resolver address as the user types it: `9.9.9.9`, `9.9.9.9:5353`, `2620:fe::fe` or `[2620:fe::fe]:53`.
public enum ResolverAddress {
    public static func split(_ text: String) -> (host: String, port: UInt16)? {
        if text.hasPrefix("["), let close = text.firstIndex(of: "]") {
            let host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(after: close)...]
            guard isIPv6(host) else { return nil }
            if rest.isEmpty { return (host, 53) }
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0 else { return nil }
            return (host, port)
        }
        if isIPv6(text) { return (text, 53) }
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard let host = parts.first.map(String.init), isIPv4(host), parts.count <= 2 else { return nil }
        if parts.count == 1 { return (host, 53) }
        guard let port = UInt16(parts[1]), port > 0 else { return nil }
        return (host, port)
    }

    /// False for addresses that would send queries straight back to NetGuard.
    public static func isUsable(_ text: String) -> Bool {
        guard let (host, port) = split(text) else { return false }
        return !(port == 53 && (host.hasPrefix("127.") || host == "::1" || host == "0.0.0.0" || host == "::"))
    }

    private static func isIPv4(_ text: String) -> Bool {
        var address = in_addr()
        return inet_pton(AF_INET, text, &address) == 1
    }

    private static func isIPv6(_ text: String) -> Bool {
        var address = in6_addr()
        // A link-local address can carry a zone, such as fe80::1%en0.
        let bare = text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
        return inet_pton(AF_INET6, bare, &address) == 1
    }
}
