import NetGuardCore
import SwiftUI

struct AllowlistView: View {
    enum Lifetime: Double, CaseIterable, Identifiable {
        case always = 0, hour = 3600, day = 86_400, week = 604_800
        var id: Double { rawValue }
        var title: String { self == .always ? "Always" : self == .hour ? "1 hour" : self == .day ? "1 day" : "7 days" }
    }

    @Environment(AppModel.self) private var model
    @State private var domain = ""
    @State private var includeSubdomains = false
    @State private var scope = AllowlistEntry.Scope.both
    @State private var lifetime = Lifetime.always
    @State private var selection: Set<UUID> = []
    @State private var overridden: [UUID: String] = [:]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "Allowlist", subtitle: "Trusted domains. Each entry shows where it applies and what it overrides.") {
                Button("Remove") { remove(selection) }.disabled(selection.isEmpty)
            }
            Card(padding: 12) {
                HStack(spacing: 12) {
                    TextField("Domain", text: $domain, prompt: Text("example.com")).textFieldStyle(.roundedBorder).onSubmit(add)
                    Toggle("Subdomains", isOn: $includeSubdomains).toggleStyle(.checkbox)
                    Picker("Applies to", selection: $scope) { ForEach(AllowlistEntry.Scope.allCases) { Text($0.title).tag($0) } }.labelsHidden().fixedSize()
                    Picker("For", selection: $lifetime) { ForEach(Lifetime.allCases) { Text($0.title).tag($0) } }.labelsHidden().fixedSize()
                    Button("Allow", action: add).buttonStyle(.borderedProminent).disabled(host == nil)
                }
            }
            if let host, !host.contains(".") {
                Text("This allows every domain that ends in “\(host)”.").foregroundStyle(Theme.orange)
            }
            Table(model.settings.allowlist, selection: $selection) {
                TableColumn("Domain") { Text(($0.includeSubdomains ? "*." : "") + $0.domain).font(.body.monospaced()) }
                TableColumn("Applies to") { Text($0.scope.title) }.width(120)
                TableColumn("Overrides") { Text(overridden[$0.id] ?? "Nothing at the moment").foregroundStyle(Theme.secondary).lineLimit(1) }
                TableColumn("Until") { Text($0.expires?.formatted(date: .abbreviated, time: .shortened) ?? "Always").foregroundStyle(Theme.secondary) }.width(175)
            }
            .contextMenu(forSelectionType: UUID.self) { ids in Button("Remove", role: .destructive) { remove(ids) } }
            .onDeleteCommand { remove(selection) }
            .panelTable()
            .overlay {
                if model.settings.allowlist.isEmpty {
                    ContentUnavailableView("Nothing allowed yet", systemImage: "checkmark.circle", description: Text("Add a domain when a site does not work."))
                }
            }
        }
        .task(id: model.settings.allowlist) { findOverridden() }
    }

    private var host: String? { DomainName.normalize(domain.trimmingCharacters(in: .whitespaces)) }

    private func add() {
        guard let host else { return }
        model.allow(AllowlistEntry(
            domain: host, includeSubdomains: includeSubdomains, scope: scope,
            expires: lifetime == .always ? nil : Date(timeIntervalSinceNow: lifetime.rawValue)))
        domain = ""
    }

    private func remove(_ ids: Set<UUID>) { model.update(compiles: true) { $0.allowlist.removeAll { ids.contains($0.id) } } }

    /// Asks the lists alone, without the user's choices, what they would do.
    private func findOverridden() {
        guard let ruleSet = try? DNSRuleSet(contentsOf: model.store.dnsRulesURL) else { return }
        var result: [UUID: String] = [:]
        for entry in model.settings.allowlist where entry.scope != .site {
            Array(entry.domain.utf8).withUnsafeBufferPointer { name in
                if let match = ruleSet.match(name), !match.flags.isDisjoint(with: [.blockTree, .blockExact]) {
                    result[entry.id] = "\(match.rule)  (\(match.source?.name ?? "list"))"
                }
            }
        }
        overridden = result
    }
}
