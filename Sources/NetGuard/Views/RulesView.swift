import NetGuardCore
import SwiftUI

enum RuleKind: String, CaseIterable, Identifiable {
    case block, allow, hide, raw
    var id: String { rawValue }
    var title: String {
        switch self {
        case .block: return "Block a domain"
        case .allow: return "Allow a domain"
        case .hide: return "Hide a page element"
        case .raw: return "Write a rule"
        }
    }
}

struct RulesView: View {
    @Environment(AppModel.self) private var model
    @State private var search = ""
    @State private var selection: Set<UUID> = []
    @State private var editing: UserRule?

    var body: some View {
        @Bindable var model = model
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "My Rules", subtitle: "Your rules win over every filter list.") {
                TextField("Search", text: $search).textFieldStyle(.roundedBorder).frame(width: 170)
                Button("Undo") { model.undoRuleEdit() }.disabled(!model.canUndo)
                Menu("More") {
                    Button("Import…") { model.importRules() }
                    Button("Export…") { model.exportRules() }.disabled(model.settings.userRules.isEmpty)
                    Divider()
                    Button("Remove All", role: .destructive) { model.editRules { $0 = [] } }.disabled(model.settings.userRules.isEmpty)
                }
                .fixedSize()
                Button("New Rule") { model.newRuleKind = .block }.buttonStyle(.borderedProminent)
            }
            Table(rules, selection: $selection) {
                TableColumn("On") { rule in
                    Toggle("On", isOn: Binding(get: { rule.enabled }, set: { change(rule.id, enabled: $0) }))
                        .toggleStyle(.checkbox).labelsHidden()
                }
                .width(28)
                TableColumn("Rule") { Text($0.text).font(.body.monospaced()).lineLimit(1).help($0.text) }
                TableColumn("Type") { Text($0.kind) }.width(90)
                TableColumn("Works in") { Text($0.scope).foregroundStyle(Theme.secondary) }.width(110)
                TableColumn("Changed") { Text($0.modified.formatted(date: .abbreviated, time: .shortened)).foregroundStyle(Theme.secondary) }.width(175)
            }
            .contextMenu(forSelectionType: UUID.self) { ids in
                if ids.count == 1, let rule = model.settings.userRules.first(where: { ids.contains($0.id) }) {
                    Button("Edit…") { editing = rule }
                }
                if !ids.isEmpty { Button("Delete", role: .destructive) { remove(ids) } }
            } primaryAction: { ids in
                editing = model.settings.userRules.first { ids.contains($0.id) }
            }
            .onDeleteCommand { remove(selection) }
            .panelTable()
            .overlay {
                if model.settings.userRules.isEmpty {
                    ContentUnavailableView("No rules yet", systemImage: "checklist", description: Text("Create a rule, or make one from an entry in the Blocking Log."))
                }
            }
        }
        .sheet(item: $model.newRuleKind) { RuleEditor(kind: $0) }
        .sheet(item: $editing) { RuleEditor(kind: .raw, rule: $0) }
    }

    private var rules: [UserRule] {
        search.isEmpty ? model.settings.userRules : model.settings.userRules.filter { $0.text.localizedCaseInsensitiveContains(search) }
    }

    private func change(_ id: UUID, enabled: Bool) {
        model.editRules { rules in
            guard let index = rules.firstIndex(where: { $0.id == id }) else { return }
            rules[index].enabled = enabled
            rules[index].modified = Date()
        }
    }

    private func remove(_ ids: Set<UUID>) {
        guard !ids.isEmpty else { return }
        model.editRules { $0.removeAll { ids.contains($0.id) } }
    }
}

struct RuleEditor: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State var kind: RuleKind
    /// The rule to change, or nil for a new one.
    var rule: UserRule?
    @State private var domain = ""
    @State private var includesSubdomains = false
    @State private var selector = ""
    @State private var raw = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SectionTitle(rule == nil ? "New Rule" : "Edit Rule")
            Form {
                if rule == nil {
                    Picker("Action", selection: $kind) { ForEach(RuleKind.allCases) { Text($0.title).tag($0) } }
                }
                switch kind {
                case .block, .allow:
                    TextField("Domain", text: $domain, prompt: Text("ads.example.com"))
                    Toggle("Include subdomains", isOn: $includesSubdomains)
                case .hide:
                    TextField("Website", text: $domain, prompt: Text("example.com"))
                    TextField("CSS selector", text: $selector, prompt: Text(".sponsored"))
                case .raw:
                    TextField("Rule", text: $raw, prompt: Text("|ads.example.com^"), axis: .vertical).font(.body.monospaced())
                }
            }
            Group {
                if let problem, !isEmpty { Text(problem).foregroundStyle(Theme.orange) }
                else if !text.isEmpty { Text("\(text)   (\(UserRule(text: text).scope))").font(.callout.monospaced()).foregroundStyle(Theme.secondary) }
                else { Text(kind == .hide ? "Hiding works in browsers with the NetGuard extension." : includesSubdomains ? "Applies to this name and every name that ends in it." : "Applies to exactly this name.").foregroundStyle(Theme.secondary) }
            }
            .lineLimit(2)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save", action: save).keyboardShortcut(.defaultAction).disabled(isEmpty || problem != nil)
            }
        }
        .padding(20)
        .frame(width: 480)
        .onAppear { raw = rule?.text ?? "" }
    }

    private var isEmpty: Bool {
        switch kind {
        case .block, .allow: return domain.isEmpty
        case .hide: return domain.isEmpty || selector.isEmpty
        case .raw: return raw.isEmpty
        }
    }

    private var host: String? { DomainName.normalize(domain.trimmingCharacters(in: .whitespaces)) }

    private var text: String {
        switch kind {
        case .block: return host.map { NetworkRule.text(blocking: $0, includesSubdomains: includesSubdomains) } ?? ""
        case .allow: return host.map { NetworkRule.text(allowing: $0, includesSubdomains: includesSubdomains) } ?? ""
        case .hide: return selector.isEmpty ? "" : host.map { "\($0)##\(selector.trimmingCharacters(in: .whitespaces))" } ?? ""
        case .raw: return raw.trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }

    private var problem: String? {
        if kind != .raw {
            guard let host else { return "Enter a domain without https:// or a path." }
            if !host.contains("."), includesSubdomains { return "This would affect every domain that ends in “\(host)”." }
        }
        return UserRule.problem(in: text)
    }

    private func save() {
        if let rule {
            model.editRules { rules in
                guard let index = rules.firstIndex(where: { $0.id == rule.id }) else { return }
                rules[index].text = text
                rules[index].modified = Date()
            }
        } else {
            model.addRule(text)
        }
        dismiss()
    }
}
