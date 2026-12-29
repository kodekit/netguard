import Foundation
import NetGuardCore
#if canImport(SystemConfiguration)
import SystemConfiguration
#endif

/// Knows which upstream resolvers to use, and follows network changes.
final class Resolvers {
    private(set) var servers: [String] = []
    private(set) var origin = ""
    var onChange: (() -> Void)?

    /// Used only when the network offers no resolver, for example on an IPv6-only link. The app shows when this happens.
    private static let fallback = ["1.1.1.1", "9.9.9.9"]
    private var custom: [String] = []

    #if canImport(SystemConfiguration)
    private var dynamicStore: SCDynamicStore?
    #endif

    func use(custom servers: [String]) {
        custom = servers.filter(ResolverAddress.isUsable)
        refresh()
    }

    func refresh() {
        if !custom.isEmpty {
            (servers, origin) = (custom, "Custom")
        } else if let manual = networkServers(manual: true), !manual.isEmpty {
            (servers, origin) = (manual, "Your earlier network setting")
        } else if let automatic = networkServers(manual: false), !automatic.isEmpty {
            (servers, origin) = (automatic, "Network")
        } else {
            (servers, origin) = (Self.fallback, "Fallback (Cloudflare, Quad9)")
        }
        onChange?()
    }

    #if canImport(SystemConfiguration)
    /// Where the install script stores the resolvers that were set before NetGuard: one "service<TAB>servers" per line.
    private static let previousDNS = "/Library/Application Support/NetGuard/previous-dns.tsv"

    /// Watches for a new primary network or a new DHCP lease. There is no polling.
    func watch(on queue: DispatchQueue) {
        var context = SCDynamicStoreContext(
            version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        dynamicStore = SCDynamicStoreCreate(nil, "NetGuard" as CFString, { _, _, info in
            Unmanaged<Resolvers>.fromOpaque(info!).takeUnretainedValue().refresh()
        }, &context)
        guard let dynamicStore else { return }
        SCDynamicStoreSetNotificationKeys(
            dynamicStore, ["State:/Network/Global/IPv4"] as CFArray, ["State:/Network/Service/.*/DHCP"] as CFArray)
        SCDynamicStoreSetDispatchQueue(dynamicStore, queue)
    }

    private func value(_ key: String) -> [String: Any]? {
        SCDynamicStoreCopyValue(dynamicStore, key as CFString) as? [String: Any]
    }

    private func networkServers(manual: Bool) -> [String]? {
        guard let service = value("State:/Network/Global/IPv4")?["PrimaryService"] as? String else { return nil }
        if manual {
            guard let name = value("Setup:/Network/Service/\(service)")?["UserDefinedName"] as? String,
                  let text = try? String(contentsOfFile: Self.previousDNS, encoding: .utf8) else { return nil }
            for line in text.split(separator: "\n") {
                let fields = line.split(separator: "\t")
                if fields.count == 2, fields[0] == name {
                    return fields[1].split(separator: " ").map(String.init).filter(ResolverAddress.isUsable)
                }
            }
            return nil
        }
        // macOS keeps the DHCP answer even while a manual DNS setting overrides it. Option 6 lists the resolvers.
        guard let data = value("State:/Network/Service/\(service)/DHCP")?["Option_6"] as? Data else { return nil }
        let bytes = [UInt8](data)
        return stride(from: 0, to: bytes.count - 3, by: 4)
            .map { bytes[$0..<($0 + 4)].map(String.init).joined(separator: ".") }
            .filter(ResolverAddress.isUsable)
    }
    #else
    func watch(on queue: DispatchQueue) {}
    private func networkServers(manual: Bool) -> [String]? { nil }
    #endif
}
