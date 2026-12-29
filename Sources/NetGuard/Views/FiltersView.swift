import NetGuardCore
import SwiftUI

struct FiltersView: View {
    @Environment(AppModel.self) private var model
    @State private var isAdding = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "Filters", subtitle: summary) {
                Button("Add List…") { isAdding = true }
                Button("Update All") { model.updateFilters() }.buttonStyle(.borderedProminent).disabled(model.activity != nil)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(FilterCategory.allCases) { category in
                        let lists = model.settings.lists.filter { $0.category == category }
                        if !lists.isEmpty {
                            VStack(alignment: .leading, spacing: 6) {
                                SectionTitle(category.title)
                                Card(padding: 0) {
                                    VStack(spacing: 0) {
                                        ForEach(lists) { list in
                                            if list.id != lists.first?.id { Rectangle().fill(Theme.border).frame(height: 1) }
                                            FilterRow(list: list)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        .sheet(isPresented: $isAdding) { AddListView() }
    }

    private var summary: String {
        let report = model.report ?? CompileReport()
        var parts = ["\(report.dnsRules.formatted()) DNS rules"]
        if report.chromeRules > 0 { parts.append("\(report.chromeRules.formatted()) Chrome rules") }
        if report.safariRules > 0 { parts.append("\(report.safariRules.formatted()) Safari rules") }
        let omitted = report.chromeOmitted + report.safariOmitted
        return parts.formatted(.list(type: .and)) + "." + (omitted > 0 ? " \(omitted.formatted()) rules exceed a browser’s limit and are left out." : "")
    }
}

private struct FilterRow: View {
    @Environment(AppModel.self) private var model
    var list: FilterList

    var body: some View {
        let state = model.listStates[list.id]
        HStack(spacing: 14) {
            Toggle(list.name, isOn: Binding(get: { list.enabled }, set: { model.setList(list, enabled: $0) }))
                .toggleStyle(.checkbox).labelsHidden()
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(list.name).fontWeight(.medium)
                    Text(layers).font(.caption).foregroundStyle(Theme.secondary)
                        .padding(.horizontal, 7).padding(.vertical, 1).background(Theme.raised, in: .capsule)
                }
                Text(list.url.isFileURL ? list.url.path : list.url.absoluteString)
                    .font(.caption).foregroundStyle(Theme.secondary).lineLimit(1).truncationMode(.middle)
                if let error = state?.error { Text(error).font(.caption).foregroundStyle(Theme.orange) }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                Text(model.ruleCount(of: list)).monospacedDigit()
                Text(detail(state)).font(.caption).foregroundStyle(Theme.secondary)
                    .help(unsupported(state))
            }
            Menu {
                Button("Update Now") { model.updateFilters(only: list.id) }.disabled(!list.enabled)
                Button("Restore Earlier Version") { model.rollBack(list) }
                    .disabled(!FileManager.default.fileExists(atPath: model.store.previousListURL(list.id).path))
                Button("Copy Address") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(list.url.absoluteString, forType: .string)
                }
                if !list.isBuiltIn {
                    Divider()
                    Button("Remove", role: .destructive) { model.removeList(list) }
                }
            } label: { Image(systemName: "ellipsis") }
                .menuStyle(.button).menuIndicator(.hidden).buttonStyle(.borderless).fixedSize()
                .accessibilityLabel("Actions for \(list.name)")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var layers: String {
        list.layers == [.dns, .browser] ? "DNS and browser" : list.layers.contains(.dns) ? "DNS" : "Browser"
    }

    private func detail(_ state: FilterListState?) -> String {
        guard let state, let updated = state.lastUpdated else { return "Not downloaded" }
        let size = ByteCountFormatter.string(fromByteCount: Int64(state.byteCount), countStyle: .file)
        let skipped = state.unsupportedCount > 0 ? ", \(state.unsupportedCount.formatted()) not supported" : ""
        return "\(size)\(skipped), updated \(updated.formatted(.relative(presentation: .named)))"
    }

    private func unsupported(_ state: FilterListState?) -> String {
        (state?.unsupported ?? [:]).sorted { $0.value > $1.value }.map { "\($0.value) × \($0.key)" }.joined(separator: "\n")
    }
}

private struct AddListView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var address = ""
    @State private var category = FilterCategory.custom
    @State private var layers: FilterLayers = [.dns, .browser]
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SectionTitle("Add Filter List")
            Form {
                TextField("Address", text: $address, prompt: Text("https://example.com/list.txt"))
                TextField("Name", text: $name, prompt: Text("Optional"))
                Picker("Category", selection: $category) { ForEach(FilterCategory.allCases) { Text($0.title).tag($0) } }
                Picker("Used by", selection: $layers) {
                    Text("DNS and browser").tag(FilterLayers([.dns, .browser]))
                    Text("DNS").tag(FilterLayers.dns)
                    Text("Browser").tag(FilterLayers.browser)
                }
            }
            if let problem { Text(problem).foregroundStyle(Theme.orange) }
            HStack {
                Button("Choose File…", action: chooseFile)
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add", action: add).keyboardShortcut(.defaultAction).disabled(address.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    private func add() {
        let text = address.trimmingCharacters(in: .whitespaces)
        guard let url = text.hasPrefix("/") ? URL(fileURLWithPath: text) : URL(string: text) else { problem = "Enter an https address."; return }
        problem = model.addList(name: name, url: url, category: category, layers: layers)
        if problem == nil { dismiss() }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.plainText]
        if panel.runModal() == .OK, let url = panel.url { address = url.path }
    }
}
