import Foundation
import NetGuardCore
#if canImport(SystemConfiguration)
import SystemConfiguration
#endif

/// Knows which upstream resolvers to use, and follows network changes.
final class Resolvers {
    /// The user's choice in NetGuard, their earlier macOS setting, or what the network offers, in this order.
    private(set) var servers: [String] = []
    private(set) var origin = ""
    var onChange: () -> Void = {}

    /// Used only when there is no resolver at all. The app shows when this happens.
    private static let fallback = ["1.1.1.1", "9.9.9.9"]
    private var custom: [String] = []

    #if canImport(SystemConfiguration)
    private var dynamicStore: SCDynamicStore?
    #endif

    func use(custom servers: [String]) {
        custom = servers.filter(ResolverAddress.isUsable)
        refresh()
    }

    private func refresh() {
        let before = servers
        if !custom.isEmpty {
            (servers, origin) = (custom, "Your choice in NetGuard")
        } else if case let manual = manualServers(), !manual.isEmpty {
            (servers, origin) = (manual, "Your macOS setting")
        } else if case let automatic = automaticServers(), !automatic.isEmpty {
            (servers, origin) = (automatic, "Network")
        } else {
            (servers, origin) = (Self.fallback, "Fallback (Cloudflare, Quad9)")
        }
        if before != servers { onChange() }
    }

    #if canImport(SystemConfiguration)
    /// Where the install script stores the resolvers that were set before NetGuard: one "service<TAB>servers" per line.
    private static let previousDNS = "/Library/Application Support/NetGuard/previous-dns.tsv"

    /// Watches for a new primary network and for new resolvers. There is no polling.
    func watch(on queue: DispatchQueue) {
        var context = SCDynamicStoreContext(
            version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        dynamicStore = SCDynamicStoreCreate(nil, "NetGuard" as CFString, { _, _, info in
            Unmanaged<Resolvers>.fromOpaque(info!).takeUnretainedValue().refresh()
        }, &context)
        guard let dynamicStore else { return }
        SCDynamicStoreSetNotificationKeys(
            dynamicStore, ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] as CFArray,
            ["State:/Network/Service/.*/(DHCP|DNS)"] as CFArray)
        SCDynamicStoreSetDispatchQueue(dynamicStore, queue)
    }

    private func value(_ key: String) -> [String: Any]? {
        SCDynamicStoreCopyValue(dynamicStore, key as CFString) as? [String: Any]
    }

    private var primaryService: String? {
        (value("State:/Network/Global/IPv4") ?? value("State:/Network/Global/IPv6"))?["PrimaryService"] as? String
    }

    private func manualServers() -> [String] {
        guard let service = primaryService, let name = value("Setup:/Network/Service/\(service)")?["UserDefinedName"] as? String,
              let text = try? String(contentsOfFile: Self.previousDNS, encoding: .utf8) else { return [] }
        for line in text.split(separator: "\n") {
            let fields = line.split(separator: "\t")
            if fields.count == 2, fields[0] == name { return fields[1].split(separator: " ").map(String.init).filter(ResolverAddress.isUsable) }
        }
        return []
    }

    /// Resolvers from DHCP, IPv6 router advertisements or a VPN. macOS keeps them while a manual setting overrides them.
    private func automaticServers() -> [String] {
        // What macOS uses right now. After the installation this is NetGuard itself, which `isUsable` leaves out.
        var found = value("State:/Network/Global/DNS")?["ServerAddresses"] as? [String] ?? []
        if let service = primaryService {
            found += value("State:/Network/Service/\(service)/DNS")?["ServerAddresses"] as? [String] ?? []
            if let data = value("State:/Network/Service/\(service)/DHCP")?["Option_6"] as? Data {
                let bytes = [UInt8](data)
                found += stride(from: 0, to: bytes.count - 3, by: 4).map { bytes[$0..<($0 + 4)].map(String.init).joined(separator: ".") }
            }
        }
        var seen: Set<String> = []
        return found.filter { ResolverAddress.isUsable($0) && seen.insert($0).inserted }
    }
    #else
    func watch(on queue: DispatchQueue) {}
    private func manualServers() -> [String] { [] }
    private func automaticServers() -> [String] { [] }
    #endif
}
