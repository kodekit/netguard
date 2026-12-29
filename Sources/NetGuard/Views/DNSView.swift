import NetGuardCore
import SwiftUI

struct DNSView: View {
    /// Providers that also answer plain DNS. Encrypted transport is planned for a later version.
    private static let providers: [(name: String, servers: [String])] = [
        ("Network default", []),
        ("Quad9", ["9.9.9.9", "149.112.112.112"]),
        ("Cloudflare", ["1.1.1.1", "1.0.0.1"]),
    ]

    @Environment(AppModel.self) private var model
    @State private var servers = ""
    @State private var testDomain = "doubleclick.net"
    @State private var testResult: Decision?
    @State private var diagnosis: String?
    @State private var isConfirmingRemoval = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "DNS Protection", subtitle: "Filters the domain names that all apps on this Mac look up.")
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Card { status }
                    Card { resolver }
                    Card { test }
                    Text("DNS sees domain names only. It cannot hide page elements or block ads that come from the same domain as the page. The browser extension covers those in Chrome, Edge, Brave and other Chromium browsers.")
                        .font(.callout).foregroundStyle(Theme.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .onAppear { servers = model.settings.upstreamServers.joined(separator: ", ") }
        .confirmationDialog("Remove DNS protection?", isPresented: $isConfirmingRemoval) {
            Button("Remove", role: .destructive) { model.removeService() }
        } message: { Text("Your earlier DNS settings come back. Rules and lists are kept.") }
    }

    private var status: some View {
        VStack(alignment: .leading, spacing: 0) {
            SettingToggle(title: "DNS filtering", detail: "When off, queries still pass through NetGuard but nothing is blocked.",
                          isOn: model.settings.dnsEnabled) { isOn in model.update(compiles: true) { $0.dnsEnabled = isOn } }
            Divider()
            SettingRow(title: "Service", detail: model.isInstalled
                       ? (model.status == nil ? "Installed, but not running." : "Running with \(model.status!.rules.formatted()) rules.") : "Not installed.") {
                if model.isInstalled { Button("Remove…") { isConfirmingRemoval = true } }
                Button(model.isInstalled ? "Reinstall" : "Set Up") { model.setUp() }
            }
            .disabled(model.activity != nil)
            Divider()
            SettingRow(title: "macOS uses NetGuard", detail: model.systemUsesNetGuard
                       ? "Verified with a real system lookup." : "System lookups do not reach NetGuard.") {
                Image(systemName: model.systemUsesNetGuard ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(model.systemUsesNetGuard ? Theme.green : Theme.orange)
            }
        }
    }

    private var resolver: some View {
        VStack(alignment: .leading, spacing: 10) {
            SettingRow(title: "Resolver", detail: model.status.map { "Now using \($0.upstreams.joined(separator: ", ")). Source: \($0.upstreamOrigin)." }
                       ?? "Answers the queries that NetGuard does not block.") {
                Picker("Resolver", selection: Binding(get: { selectedProvider }, set: choose)) {
                    ForEach(Self.providers, id: \.name) { Text($0.name).tag($0.name) }
                    if selectedProvider == "Custom" { Text("Custom").tag("Custom") }
                }
                .labelsHidden().fixedSize()
            }
            HStack {
                TextField("Servers", text: $servers, prompt: Text("Custom addresses, separated by commas")).textFieldStyle(.roundedBorder).onSubmit(applyServers)
                Button("Apply", action: applyServers).disabled(entered == model.settings.upstreamServers || invalid != nil)
            }
            if let invalid { Text("“\(invalid)” is not a usable IP address.").foregroundStyle(Theme.orange) }
            HStack {
                Button("Run Diagnostics", action: diagnose)
                if let diagnosis { Text(diagnosis).foregroundStyle(Theme.secondary) }
            }
        }
    }

    private var test: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle("Test a Domain")
            HStack {
                TextField("Domain", text: $testDomain).textFieldStyle(.roundedBorder).frame(maxWidth: 320).onSubmit(runTest)
                Button("Test", action: runTest).disabled(DomainName.normalize(testDomain) == nil)
                if let testResult {
                    Label(testResult.action.rawValue.capitalized, systemImage: testResult.action.symbol).foregroundStyle(testResult.action.color)
                    Text([testResult.rule, testResult.source].compactMap { $0 }.joined(separator: "  •  ")).foregroundStyle(Theme.secondary).lineLimit(1)
                }
                Spacer(minLength: 0)
            }
        }
    }

    // MARK: Actions

    private var entered: [String] { servers.split(whereSeparator: { ", ".contains($0) }).map(String.init) }
    private var invalid: String? { entered.first { !ResolverAddress.isUsable($0) } }

    private var selectedProvider: String {
        Self.providers.first { $0.servers == model.settings.upstreamServers }?.name ?? "Custom"
    }

    private func choose(_ name: String) {
        guard let provider = Self.providers.first(where: { $0.name == name }) else { return }
        servers = provider.servers.joined(separator: ", ")
        model.update { $0.upstreamServers = provider.servers }
    }

    private func applyServers() {
        guard invalid == nil else { return }
        let entered = entered
        model.update { $0.upstreamServers = entered }
    }

    private func runTest() {
        guard let name = DomainName.normalize(testDomain) else { return }
        testResult = Policy(settings: model.settings, ruleSet: try? DNSRuleSet(contentsOf: model.store.dnsRulesURL)).decide(name)
    }

    private func diagnose() {
        diagnosis = "Checking…"
        Task {
            await model.refresh(checkSystem: true)
            let time = await SystemDNS.resolve("example.com")
            diagnosis = time.map { "example.com resolved in \(Int($0 / .milliseconds(1))) ms." } ?? "example.com did not resolve."
            if !model.systemUsesNetGuard { diagnosis! += " System lookups bypass NetGuard." }
        }
    }
}
