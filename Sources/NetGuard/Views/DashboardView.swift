import NetGuardCore
import SwiftUI

struct DashboardView: View {
    enum Range: String, CaseIterable, Identifiable {
        case day = "24h", week = "7d", month = "30d"
        var id: String { rawValue }
        var hours: Int { self == .day ? 24 : self == .week ? 168 : 720 }
        /// Number of bars and hours per bar.
        var bars: (count: Int, size: Int) { self == .day ? (24, 1) : self == .week ? (28, 6) : (30, 24) }
        var title: String { self == .day ? "last 24 hours" : self == .week ? "last 7 days" : "last 30 days" }
    }

    @Environment(AppModel.self) private var model
    @State private var range = Range.day

    var body: some View {
        VStack(spacing: 14) {
            PageHeader(title: "Dashboard", subtitle: "Ad, tracker and malicious domain blocking for this Mac.") {
                Text("Counts for the \(range.title)").font(.callout).foregroundStyle(Theme.secondary)
            }
            banner
            metrics
            HStack(spacing: 14) {
                activity.frame(maxWidth: .infinity)
                topDomains.frame(width: 300)
            }
            .frame(maxHeight: .infinity)
            HStack(spacing: 14) {
                lists.frame(maxWidth: .infinity)
                actions.frame(width: 348)
            }
            .frame(height: 194)
        }
    }

    // MARK: Banner

    private var banner: some View {
        HStack(spacing: 18) {
            Image(systemName: model.stateSymbol).font(.system(size: 40)).foregroundStyle(model.stateColor)
            VStack(alignment: .leading, spacing: 3) {
                Text(model.stateTitle).font(.system(size: 19, weight: .bold))
                if model.state == .protected { Text(model.activeCategories.joined(separator: "  •  ")) }
                Text(model.stateDetail).foregroundStyle(Theme.secondary).lineLimit(2)
            }
            Spacer()
            switch model.state {
            case .notSetUp:
                Button("Set Up Protection") { model.setUp() }.buttonStyle(.borderedProminent).controlSize(.large).disabled(model.activity != nil)
            case .attention:
                Button("Repair") { model.setUp() }.disabled(model.activity != nil)
                MasterSwitch()
            case .paused:
                Button("Resume") { model.resume() }
                MasterSwitch()
            case .protected:
                if !model.settings.chromeInUse { Button("Set Up Chrome") { model.setUpChrome() } }
                Menu("Pause") {
                    Button("30 seconds") { model.pause(seconds: 30) }
                    Button("5 minutes") { model.pause(seconds: 300) }
                    Button("1 hour") { model.pause(seconds: 3600) }
                }
                .fixedSize()
                MasterSwitch()
            case .off:
                MasterSwitch()
            }
        }
        .padding(.horizontal, 22)
        .frame(height: 86)
        .background {
            RoundedRectangle(cornerRadius: 12).fill(LinearGradient(
                colors: [model.stateColor.opacity(0.28), Theme.panel, Theme.accentDeep.opacity(0.8)], startPoint: .leading, endPoint: .trailing))
        }
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Theme.border) }
    }

    // MARK: Metrics

    private var metrics: some View {
        let total = model.statistics.total(lastHours: range.hours)
        return HStack(spacing: 14) {
            metric("Ads blocked", total.ads + total.other, "nosign", Theme.pink)
            metric("Trackers blocked", total.trackers, "scope", Theme.blue)
            metric("Threats blocked", total.threats, "exclamationmark.triangle", Theme.orange)
            metric("DNS queries", total.queries, "arrow.left.arrow.right", Theme.green)
            metric("Active rules", (model.report?.dnsRules ?? 0) + (model.report?.chromeRules ?? 0) + (model.report?.safariRules ?? 0), "bolt", Theme.accent)
        }
        .help("Blocked counts are DNS queries and requests blocked in Chrome. Safari does not report what it blocks.")
    }

    private func metric(_ title: String, _ value: Int, _ symbol: String, _ color: Color) -> some View {
        Card(padding: 14) {
            VStack(alignment: .leading, spacing: 5) {
                Image(systemName: symbol).font(.system(size: 18)).foregroundStyle(color).frame(height: 22)
                Text(value.formatted()).font(.system(size: 21, weight: .bold)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.7)
                Text(title).foregroundStyle(Theme.secondary).lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: Activity

    private var activity: some View {
        let bars = range.bars
        let values = model.statistics.series(count: bars.count, size: bars.size).map(\.blocked)
        return Card {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    SectionTitle("Blocking Activity")
                    Spacer()
                    Picker("Range", selection: $range) { ForEach(Range.allCases) { Text($0.rawValue).tag($0) } }
                        .pickerStyle(.segmented).labelsHidden().fixedSize()
                }
                BarChart(values: values, label: { label($0, bars) })
                    .overlay {
                        if values.allSatisfy({ $0 == 0 }) { Text("Nothing blocked in this period").foregroundStyle(Theme.secondary) }
                    }
                HStack {
                    ForEach([0, bars.count / 4, bars.count / 2, bars.count * 3 / 4], id: \.self) { index in
                        Text(label(index, bars))
                        Spacer()
                    }
                    Text("Now")
                }
                .font(.caption).foregroundStyle(Theme.secondary).padding(.leading, 28)
            }
        }
    }

    private func label(_ index: Int, _ bars: (count: Int, size: Int)) -> String {
        let hour = Statistics.hour(Date()) - (bars.count - 1 - index) * bars.size - (bars.size - 1)
        let date = Date(timeIntervalSince1970: Double(hour) * 3600)
        return range == .day ? date.formatted(date: .omitted, time: .shortened) : date.formatted(.dateTime.day().month(.abbreviated))
    }

    private var topDomains: some View {
        let top = model.statistics.topDomains(5)
        return Card {
            VStack(alignment: .leading, spacing: 9) {
                Button { model.logSearch = ""; model.page = .log } label: {
                    HStack {
                        SectionTitle("Top Blocked Domains")
                        Spacer()
                        Image(systemName: "chevron.right").foregroundStyle(Theme.secondary)
                    }
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                if top.isEmpty { Text("Blocked domains appear here.").foregroundStyle(Theme.secondary) }
                ForEach(top, id: \.domain) { item in
                    HStack {
                        Text(item.domain).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(item.count.formatted()).monospacedDigit().foregroundStyle(Theme.secondary)
                    }
                    .contextMenu { Button("Allow \(item.domain)") { model.allow(AllowlistEntry(domain: item.domain, scope: .dns)) } }
                }
                Spacer(minLength: 0)
            }
            .help("Since \(model.statistics.since.formatted(date: .abbreviated, time: .shortened))")
        }
    }

    // MARK: Lists and actions

    private var lists: some View {
        let lists = model.settings.lists
        return Card {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    SectionTitle("Active Filter Lists")
                    Text("\(lists.filter(\.enabled).count)/\(lists.count)")
                        .font(.callout).padding(.horizontal, 8).padding(.vertical, 1).background(Theme.raised, in: .capsule)
                    Spacer()
                    Button("Manage") { model.page = .filters }
                }
                ScrollView {
                    VStack(spacing: 5) {
                        ForEach(lists) { list in
                            HStack {
                                Toggle(list.name, isOn: Binding(get: { list.enabled }, set: { model.setList(list, enabled: $0) }))
                                    .toggleStyle(.checkbox)
                                Spacer()
                                Text(model.ruleCount(of: list))
                                    .monospacedDigit().foregroundStyle(Theme.secondary)
                            }
                        }
                    }
                    .padding(.trailing, 4)
                }
                .scrollIndicators(.never)
            }
        }
    }

    private var actions: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                SectionTitle("Quick Actions")
                Grid(horizontalSpacing: 10, verticalSpacing: 10) {
                    GridRow {
                        tile("Hide Element", "rectangle.dashed") { model.newRuleKind = .hide; model.page = .rules }
                        tile("Create Rule", "plus") { model.newRuleKind = .block; model.page = .rules }
                        tile("Open Log", "list.bullet") { model.page = .log }
                    }
                    GridRow {
                        tile("Test Domain", "arrow.up.right.square") { model.page = .dns }
                        tile("Update Filters", "arrow.triangle.2.circlepath") { model.updateFilters() }
                        tile("Report Issue", "flag") { NSWorkspace.shared.open(URL(string: "https://github.com/kodekit/netguard/issues")!) }
                    }
                }
            }
        }
    }

    private func tile(_ title: String, _ symbol: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 7) {
                Image(systemName: symbol).font(.system(size: 17)).frame(height: 20)
                Text(title).font(.callout).lineLimit(1)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.raised, in: .rect(cornerRadius: 9))
            .overlay { RoundedRectangle(cornerRadius: 9).strokeBorder(Theme.border) }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}
