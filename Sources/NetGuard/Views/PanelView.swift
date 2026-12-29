import NetGuardCore
import SwiftUI

/// The compact panel under the menu bar item.
struct PanelView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let today = model.statistics.total(lastHours: 24)
        VStack(spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: "shield.lefthalf.filled").font(.system(size: 26)).foregroundStyle(Theme.accent)
                VStack(alignment: .leading, spacing: 0) {
                    Text("NetGuard").font(.system(size: 17, weight: .bold))
                    Text("Web Protection").font(.callout).foregroundStyle(Theme.secondary)
                }
                Spacer()
                Menu {
                    Button("Open NetGuard") { model.openMainWindow() }
                    Button("Settings") { model.page = .settings; model.openMainWindow() }
                    Divider()
                    Button("Pause DNS for 30 seconds") { model.pause(seconds: 30) }
                    Button("Pause DNS for 5 minutes") { model.pause(seconds: 300) }
                    Divider()
                    // The DNS service is separate, so filtering continues after the app quits.
                    Button("Quit (protection stays on)") { NSApp.terminate(nil) }
                } label: {
                    Image(systemName: "gearshape").font(.system(size: 15))
                }
                .menuStyle(.button).menuIndicator(.hidden).fixedSize()
                .accessibilityLabel("Options")
            }

            Button(action: power) {
                VStack(spacing: 8) {
                    Image(systemName: "power").font(.system(size: 34, weight: .medium)).foregroundStyle(Theme.accent)
                    Text(title).font(.system(size: 14, weight: .semibold))
                    Circle().fill(model.stateColor).frame(width: 9, height: 9)
                }
                .frame(width: 148, height: 148)
                .background(Theme.panel, in: .circle)
                .overlay { Circle().strokeBorder(model.state == .protected ? Theme.accent : Theme.border, lineWidth: 6) }
                .contentShape(.circle)
            }
            .buttonStyle(.plain)
            .disabled(model.activity != nil)

            if case .attention(let reason) = model.state {
                Text(reason).font(.callout).foregroundStyle(Theme.orange).multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 8) {
                metric("Ads", today.ads + today.other, "nosign", Theme.pink)
                metric("Trackers", today.trackers, "eye.slash", Theme.blue)
                metric("Threats", today.threats, "exclamationmark.shield", Theme.orange)
            }
            HStack(spacing: 14) {
                BarChart(values: model.statistics.series(count: 24, size: 1).map(\.blocked), showsGrid: false).frame(height: 54)
                Rectangle().fill(Theme.border).frame(width: 1, height: 54)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Last 24 hours").font(.callout).foregroundStyle(Theme.secondary)
                    Text(today.blocked.formatted()).font(.system(size: 20, weight: .bold)).monospacedDigit()
                }
                .fixedSize()
            }
        }
        .padding(18)
        .frame(width: 330)
        .background(Theme.background)
        .tint(Theme.accent)
    }

    private var title: String {
        switch model.state {
        case .protected: return "Protection On"
        case .paused: return "Paused"
        case .attention: return "Attention"
        case .off: return "Protection Off"
        case .notSetUp: return "Set Up"
        }
    }

    private func power() {
        switch model.state {
        case .paused: model.resume()
        case .notSetUp, .off: model.setProtection(true)
        case .protected: model.setProtection(false)
        case .attention: model.openMainWindow()
        }
    }

    private func metric(_ title: String, _ value: Int, _ symbol: String, _ color: Color) -> some View {
        Card(padding: 11) {
            VStack(alignment: .leading, spacing: 4) {
                Image(systemName: symbol).foregroundStyle(color).font(.system(size: 16)).frame(height: 18)
                Text(value.formatted(.number.notation(.compactName))).font(.system(size: 17, weight: .bold)).monospacedDigit()
                Text(title).font(.caption).foregroundStyle(Theme.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
