import NetGuardCore
import SwiftUI

struct LogView: View {
    enum Filter: String, CaseIterable, Identifiable {
        case all = "All", blocked = "Blocked", allowed = "Allowed", passed = "Passed"
        var id: String { rawValue }
        var action: Decision.Action? { self == .all ? nil : self == .blocked ? .blocked : self == .allowed ? .allowed : .passed }
    }

    @Environment(AppModel.self) private var model
    @State private var filter = Filter.all
    @State private var type = "All types"
    @State private var selection: UInt64?

    var body: some View {
        @Bindable var model = model
        let rows = rows
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "Blocking Log", subtitle: "Kept in memory on this Mac, and gone when the service restarts.") {
                Button(model.isLogLive ? "Pause" : "Continue", systemImage: model.isLogLive ? "pause.fill" : "play.fill") { model.isLogLive.toggle() }
                Button("Clear") { model.clearLog() }
            }
            HStack(spacing: 10) {
                TextField("Search domain, rule or list", text: $model.logSearch).textFieldStyle(.roundedBorder).frame(maxWidth: 320)
                Picker("Decision", selection: $filter) { ForEach(Filter.allCases) { Text($0.rawValue).tag($0) } }
                    .pickerStyle(.segmented).labelsHidden().fixedSize()
                Picker("Type", selection: $type) { ForEach(["All types", "Browser", "A", "AAAA", "HTTPS", "TXT", "PTR", "SRV"], id: \.self) { Text($0) } }
                    .labelsHidden().fixedSize()
                Spacer()
                Text("\(rows.count.formatted()) entries").foregroundStyle(Theme.secondary).monospacedDigit()
            }
            Table(rows, selection: $selection) {
                TableColumn("Time") { Text($0.time.formatted(date: .omitted, time: .standard)).monospacedDigit().foregroundStyle(Theme.secondary) }.width(84)
                TableColumn("Domain") { Text($0.domain).lineLimit(1).truncationMode(.middle).help($0.domain) }
                TableColumn("Type") { Text($0.type).foregroundStyle(Theme.secondary) }.width(min: 56, ideal: 90, max: 110)
                TableColumn("Decision") { entry in
                    Label(entry.decision.action.rawValue.capitalized, systemImage: entry.decision.action.symbol)
                        .foregroundStyle(entry.decision.action.color)
                }
                .width(90)
                TableColumn("Reason") { Text($0.decision.source ?? "No rule matched").foregroundStyle(Theme.secondary).lineLimit(1) }.width(min: 120, ideal: 170)
            }
            .panelTable()
            .overlay {
                if rows.isEmpty {
                    ContentUnavailableView("No entries", systemImage: "list.bullet.rectangle", description: Text(
                        model.settings.logEnabled ? "DNS queries and requests blocked in the browser appear here as they happen." : "Logging is turned off in Settings."))
                }
            }
            if let entry = model.log.first(where: { $0.id == selection }) { LogDetail(entry: entry) }
        }
    }

    private var rows: [LogEntry] {
        let search = model.logSearch.lowercased()
        return model.log.reversed().filter { entry in
            (filter.action == nil || entry.decision.action == filter.action)
                && (type == "All types" || (type == "Browser" ? entry.browser != nil : entry.type == type))
                && (search.isEmpty || entry.domain.contains(search) || entry.decision.rule?.lowercased().contains(search) == true
                    || entry.decision.source?.lowercased().contains(search) == true)
        }
    }
}

private struct LogDetail: View {
    @Environment(AppModel.self) private var model
    var entry: LogEntry

    var body: some View {
        Card {
            HStack(alignment: .top, spacing: 20) {
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 5) {
                    row("Domain", entry.domain)
                    if let alias = entry.alias { row("Alias of", alias) }
                    row("Rule", entry.decision.rule ?? "None")
                    row("Source", entry.decision.source ?? "None")
                    row("Layer", entry.browser.map { "\($0), page filtering" } ?? "System DNS")
                }
                .textSelection(.enabled)
                Spacer()
                VStack(alignment: .trailing, spacing: 6) {
                    if entry.decision.action == .blocked {
                        Button("Allow This Domain") { model.choose(.allow, for: entry.domain) }
                        Button("Allow for 1 Hour") { allow(3600) }
                    } else {
                        Button("Block This Domain") { model.choose(.block, for: entry.domain) }
                    }
                    if entry.decision.source == "My Rules" { Button("Show Rule") { model.page = .rules } }
                    else if entry.decision.source == "Allowlist" { Button("Show Entry") { model.page = .allowlist } }
                    else if entry.decision.source != nil { Button("Show List") { model.page = .filters } }
                    Text("Exactly this name, in all apps").font(.caption).foregroundStyle(Theme.secondary)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func allow(_ seconds: Double) {
        // For an alias, the tracker name behind it decides, but the user means the name they saw.
        model.allow(AllowlistEntry(domain: entry.domain, scope: .dns, expires: Date(timeIntervalSinceNow: seconds)))
    }

    private func row(_ title: String, _ value: String) -> some View {
        GridRow {
            Text(title).foregroundStyle(Theme.secondary)
            Text(value).lineLimit(1).truncationMode(.middle)
        }
    }
}

extension Decision.Action {
    var color: Color { self == .blocked ? Theme.red : self == .allowed ? Theme.green : Theme.secondary }
    var symbol: String { self == .blocked ? "nosign" : self == .allowed ? "checkmark" : "arrow.right" }
}
