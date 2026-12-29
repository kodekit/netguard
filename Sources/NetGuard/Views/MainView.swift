import NetGuardCore
import SwiftUI

struct MainView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        HStack(spacing: 0) {
            Sidebar().padding(8)
            page
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .padding(.leading, 16)
                .padding(.trailing, 24)
                .padding(.top, 30)
                .padding(.bottom, 20)
        }
        .background(Theme.background)
        .ignoresSafeArea()
        .alert("NetGuard", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("OK") {}
        } message: {
            Text(model.errorMessage ?? "")
        }
        .sheet(isPresented: $model.isBrowserSetupOpen) { BrowserSetupView() }
        .onChange(of: model.page) { Task { await model.refresh() } }
    }

    @ViewBuilder private var page: some View {
        switch model.page {
        case .dashboard: DashboardView()
        case .filters: FiltersView()
        case .rules: RulesView()
        case .allowlist: AllowlistView()
        case .log: LogView()
        case .dns: DNSView()
        case .privacy: PrivacyView()
        case .settings: SettingsView()
        }
    }
}

private struct Sidebar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                Image(systemName: "shield.lefthalf.filled").font(.system(size: 26)).foregroundStyle(.white)
                VStack(alignment: .leading, spacing: 0) {
                    Text("NetGuard").font(.system(size: 17, weight: .bold))
                    Text("Ad & Tracker Blocker").font(.caption).foregroundStyle(Theme.secondary)
                }
            }
            .padding(.leading, 10)
            .padding(.top, 48)
            .padding(.bottom, 18)

            ForEach(Page.allCases) { page in
                let isSelected = model.page == page
                Button { model.page = page } label: {
                    HStack(spacing: 12) {
                        Image(systemName: page.symbol).frame(width: 20).foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(Theme.accent))
                        Text(page.title)
                        Spacer()
                    }
                    .font(.system(size: 14))
                    .padding(.horizontal, 12)
                    .frame(height: 34)
                    .foregroundStyle(.white)
                    .background(isSelected ? Theme.accent : .clear, in: .rect(cornerRadius: 10))
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
            Spacer()
            if let activity = model.activity {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(activity).font(.callout).foregroundStyle(Theme.secondary)
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 6)
            }
            status
        }
        .padding(12)
        .frame(width: 236)
        .background(Theme.sidebar, in: .rect(cornerRadius: 18))
        .overlay { RoundedRectangle(cornerRadius: 18).strokeBorder(Theme.border) }
    }

    private var status: some View {
        Card(padding: 12, fill: Theme.raised) {
            HStack(spacing: 10) {
                Circle().fill(model.stateColor).frame(width: 10, height: 10)
                VStack(alignment: .leading, spacing: 1) {
                    Text(model.shortTitle).fontWeight(.semibold).lineLimit(1)
                    Text(model.state == .protected ? "System DNS active" : "See Dashboard")
                        .font(.caption).foregroundStyle(Theme.secondary)
                }
                Spacer(minLength: 0)
                MasterSwitch().controlSize(.small)
            }
        }
    }
}

struct MasterSwitch: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Toggle("Protection", isOn: Binding(
            get: { model.isInstalled && model.settings.protectionEnabled }, set: { model.setProtection($0) }))
            .toggleStyle(.switch)
            .labelsHidden()
            .tint(Theme.green)
            .disabled(model.activity != nil)
    }
}

extension AppModel {
    /// Browser lists are compiled only once a browser uses them, so a count of zero would look like a failure.
    func ruleCount(of list: FilterList) -> String {
        guard list.enabled else { return "Off" }
        if list.layers == .browser && !settings.browserInUse { return "Waits for a browser" }
        return "\((listStates[list.id]?.ruleCount ?? 0).formatted()) rules"
    }

    var stateColor: Color {
        switch state {
        case .protected: return Theme.green
        case .attention, .paused, .starting: return Theme.orange
        case .off, .notSetUp: return Theme.red
        }
    }

    /// Fits the sidebar and the menu bar panel.
    var shortTitle: String {
        switch state {
        case .protected: return "Protection is on"
        case .starting: return "Starting"
        case .paused: return "Paused"
        case .attention: return "Attention"
        case .off: return "Protection is off"
        case .notSetUp: return "Not set up"
        }
    }

    var stateSymbol: String {
        switch state {
        case .protected: return "checkmark.shield"
        case .attention: return "exclamationmark.shield"
        case .starting: return "shield"
        case .paused: return "pause.circle"
        case .off, .notSetUp: return "shield.slash"
        }
    }
}
