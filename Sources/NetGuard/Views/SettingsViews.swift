import NetGuardCore
import SwiftUI

struct PrivacyView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let settings = model.settings
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "Privacy", subtitle: "Extra protection against tracking and against ways around the filter.")
            Card {
                VStack(spacing: 0) {
                    SettingToggle(title: "Block hidden trackers", detail: "Blocks a site’s own subdomain when it is only an alias (CNAME) of a known tracker.",
                                  isOn: settings.blockCNAMETrackers) { isOn in model.update { $0.blockCNAMETrackers = isOn } }
                    Divider()
                    listToggle("apple-telemetry", "Block Apple telemetry", "Uses the HaGeZi Apple list. Some system suggestions and analytics stop working.")
                    Divider()
                    listToggle("easylist-cookies", "Hide cookie notices in the browser", "Uses the EasyList Cookie list. A few sites may need the notice to work.")
                    Divider()
                    SettingToggle(title: "Keep Firefox on system DNS", detail: "Asks Firefox not to switch to its own encrypted DNS, which bypasses NetGuard.",
                                  isOn: settings.blockFirefoxDoH) { isOn in model.update { $0.blockFirefoxDoH = isOn } }
                    Divider()
                    SettingToggle(title: "Block iCloud Private Relay", detail: "Private Relay hides lookups from NetGuard. macOS will say that it is unavailable.",
                                  isOn: settings.blockPrivateRelay) { isOn in model.update { $0.blockPrivateRelay = isOn } }
                }
            }
            Card {
                VStack(alignment: .leading, spacing: 6) {
                    SectionTitle("What leaves this Mac")
                    Text("NetGuard downloads the filter lists you turn on, and sends DNS queries to the resolver you choose. There is no account, no analytics and no NetGuard server.")
                        .foregroundStyle(Theme.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Spacer()
        }
    }

    @ViewBuilder private func listToggle(_ id: String, _ title: String, _ detail: String) -> some View {
        if let list = model.settings.lists.first(where: { $0.id == id }) {
            SettingToggle(title: title, detail: detail, isOn: list.enabled) { model.setList(list, enabled: $0) }
        }
    }
}

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var startsAtLogin = false

    var body: some View {
        let settings = model.settings
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "Settings", subtitle: "NetGuard \(NetGuardInfo.version)")
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Card {
                        VStack(spacing: 0) {
                            SettingToggle(title: "Open at login", detail: "NetGuard protects this Mac only while it is open. Closing the window keeps it in the menu bar.", isOn: startsAtLogin) {
                                model.setStartsAtLogin($0)
                                startsAtLogin = model.startsAtLogin
                            }
                            Divider()
                            SettingRow(title: "Update filters", detail: "The DNS service checks for new versions by itself.") {
                                Picker("Update filters", selection: Binding(
                                    get: { settings.updateIntervalHours }, set: { hours in model.update { $0.updateIntervalHours = hours } })) {
                                    Text("Every 6 hours").tag(6)
                                    Text("Every 12 hours").tag(12)
                                    Text("Every day").tag(24)
                                    Text("Every 3 days").tag(72)
                                    Text("Every week").tag(168)
                                }
                                .labelsHidden().fixedSize()
                            }
                        }
                    }
                    Card {
                        VStack(spacing: 0) {
                            SettingToggle(title: "Browser page filtering", detail: browserDetail, isOn: settings.browserEnabled) { isOn in
                                model.update { $0.browserEnabled = isOn }
                            }
                            HStack {
                                Button(settings.browserInUse ? "Show Setup…" : "Set Up Browser…") { model.setUpBrowser() }
                                if settings.browserInUse { Button("Remove") { model.removeBrowser() } }
                                Spacer()
                            }
                            .padding(.bottom, 9)
                        }
                    }
                    Card {
                        VStack(spacing: 0) {
                            SettingToggle(title: "Keep a log", detail: "The last 4,000 queries, in memory only.", isOn: settings.logEnabled) { isOn in
                                model.update { $0.logEnabled = isOn }
                            }
                            Divider()
                            SettingRow(title: "Counters", detail: "Counting since \(model.statistics.since.formatted(date: .abbreviated, time: .shortened)). Hourly counts for 30 days and the names of the most blocked domains, stored on this Mac.") {
                                Button("Reset") { model.resetStatistics() }
                            }
                            Divider()
                            SettingRow(title: "All settings", detail: "Lists, rules, allowlist and options in one file.") {
                                Button("Import…") { model.importSettings() }
                                Button("Export…") { model.exportSettings() }
                            }
                            Divider()
                            SettingRow(title: "Diagnostics", detail: "Copies versions and states. It contains no domains that you visited.") {
                                Button("Copy") { model.copyDiagnostics() }
                            }
                        }
                    }
                }
            }
        }
        .onAppear { startsAtLogin = model.startsAtLogin }
    }

    private var browserDetail: String {
        guard model.settings.browserInUse else { return "A small extension hides ads inside pages. It uses the lists and rules from here." }
        return "\(model.browserTitle). \((model.report?.browserRules ?? 0).formatted()) rules."
    }
}

/// Explains the steps that only the user can do, because browsers do not let other apps install extensions.
struct BrowserSetupView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SectionTitle("Set Up Your Browser")
            Text("For Chrome, Edge, Brave, Vivaldi and other Chromium browsers.").foregroundStyle(Theme.secondary)
            step(1, "Open this address in the browser", "chrome://extensions") {
                Button("Copy Address") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString("chrome://extensions", forType: .string)
                }
            }
            step(2, "Turn on Developer mode", "The switch is at the top right of that page.") {}
            step(3, "Drag the folder onto the page", "“NetGuard for Chrome”. The browser loads it from there, so leave it in place.") {
                Button("Show Folder") { NSWorkspace.shared.activateFileViewerSelecting([ExtensionInstaller.folder(model.store)]) }
            }
            Divider()
            HStack(spacing: 8) {
                if let browser = model.browserConnections.first?.browser {
                    Image(systemName: "checkmark.circle").foregroundStyle(Theme.green)
                    Text("\(browser) is connected")
                } else {
                    ProgressView().controlSize(.small)
                    Text("Waiting for the extension").foregroundStyle(Theme.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 500)
    }

    private func step<Control: View>(_ number: Int, _ title: String, _ detail: String, @ViewBuilder _ control: () -> Control) -> some View {
        HStack(spacing: 12) {
            Text("\(number)").fontWeight(.bold).frame(width: 26, height: 26).background(Theme.raised, in: .circle)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                Text(detail).font(.callout).foregroundStyle(Theme.secondary).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            control()
        }
    }
}
