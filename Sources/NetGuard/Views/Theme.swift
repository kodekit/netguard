import NetGuardCore
import SwiftUI

/// Colours and shared building blocks. Everything is a flat fill or one static gradient: no blur, shadow or animation.
enum Theme {
    static let background = Color(red: 0.043, green: 0.047, blue: 0.090)
    static let sidebar = Color(red: 0.063, green: 0.063, blue: 0.129)
    static let panel = Color(red: 0.078, green: 0.086, blue: 0.145)
    static let raised = Color(red: 0.110, green: 0.118, blue: 0.192)
    static let border = Color(red: 0.176, green: 0.184, blue: 0.286)
    static let accent = Color(red: 0.545, green: 0.361, blue: 0.965)
    static let accentDeep = Color(red: 0.255, green: 0.176, blue: 0.510)
    static let secondary = Color(red: 0.690, green: 0.702, blue: 0.796)
    static let green = Color(red: 0.204, green: 0.827, blue: 0.392)
    static let pink = Color(red: 0.984, green: 0.443, blue: 0.522)
    static let blue = Color(red: 0.302, green: 0.690, blue: 0.984)
    static let orange = Color(red: 0.980, green: 0.659, blue: 0.231)
}

struct Card<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(padding)
            .background(Theme.panel, in: .rect(cornerRadius: 12))
            .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Theme.border) }
    }
}

/// Title, one line of explanation and page actions.
struct PageHeader<Actions: View>: View {
    var title: String
    var subtitle: String
    @ViewBuilder var actions: Actions

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 22, weight: .bold))
                Text(subtitle).foregroundStyle(Theme.secondary)
            }
            Spacer()
            actions
        }
    }
}

extension PageHeader where Actions == EmptyView {
    init(title: String, subtitle: String) { self.init(title: title, subtitle: subtitle) { EmptyView() } }
}

struct SettingRow<Control: View>: View {
    var title: String
    var detail: String
    @ViewBuilder var control: Control

    var body: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                Text(detail).font(.callout).foregroundStyle(Theme.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            control
        }
        .padding(.vertical, 9)
    }
}

struct SettingToggle: View {
    var title: String
    var detail: String
    var isOn: Bool
    var change: (Bool) -> Void

    var body: some View {
        SettingRow(title: title, detail: detail) {
            Toggle(title, isOn: Binding(get: { isOn }, set: change)).toggleStyle(.switch).labelsHidden()
        }
    }
}

extension View {
    /// Gives tables the same surface as cards.
    func panelTable() -> some View {
        scrollContentBackground(.hidden)
            .alternatingRowBackgrounds(.disabled)
            .background(Theme.panel)
            .clipShape(.rect(cornerRadius: 12))
            .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Theme.border) }
    }
}

struct SectionTitle: View {
    var text: String
    init(_ text: String) { self.text = text }
    var body: some View { Text(text).font(.headline) }
}

/// Bars drawn in one pass. This avoids loading the Charts framework for a single simple chart.
struct BarChart: View {
    var values: [Int]
    var showsGrid = true
    @State private var hovered: Int?
    var label: (Int) -> String = { _ in "" }

    var body: some View {
        let top = Self.axisTop(values.max() ?? 0)
        HStack(spacing: 8) {
            if showsGrid {
                VStack(alignment: .trailing) {
                    ForEach(Array(stride(from: 4, through: 0, by: -1)), id: \.self) { step in
                        Text((top * step / 4).formatted(.number.notation(.compactName)))
                            .font(.caption).monospacedDigit().foregroundStyle(Theme.secondary)
                        if step > 0 { Spacer(minLength: 0) }
                    }
                }
                .padding(.vertical, -6)
            }
            Canvas { context, size in
                if showsGrid {
                    for step in 0...4 {
                        let y = (size.height * CGFloat(step) / 4).rounded() - 0.5
                        context.fill(Path(CGRect(x: 0, y: y, width: size.width, height: 1)), with: .color(Theme.border))
                    }
                }
                let slot = size.width / CGFloat(max(values.count, 1))
                for (index, value) in values.enumerated() where value > 0 {
                    let height = max(2, size.height * CGFloat(value) / CGFloat(top))
                    let bar = CGRect(x: slot * CGFloat(index) + slot * 0.17, y: size.height - height, width: slot * 0.66, height: height)
                    context.fill(
                        Path(roundedRect: bar, cornerRadii: .init(topLeading: 3, topTrailing: 3)),
                        with: .color(hovered == index ? Theme.accent.mix(with: .white, by: 0.3) : Theme.accent))
                }
            }
            .overlay(alignment: .topTrailing) {
                if let hovered, values.indices.contains(hovered), showsGrid {
                    Text("\(label(hovered)): \(values[hovered].formatted()) blocked")
                        .font(.caption).padding(.horizontal, 8).padding(.vertical, 4)
                        .background(Theme.raised, in: .rect(cornerRadius: 6))
                }
            }
            .overlay {
                GeometryReader { proxy in
                    Color.clear.contentShape(.rect).onContinuousHover { phase in
                        guard case .active(let point) = phase, !values.isEmpty else { hovered = nil; return }
                        hovered = min(max(Int(point.x / proxy.size.width * CGFloat(values.count)), 0), values.count - 1)
                    }
                }
            }
        }
        .accessibilityElement()
        .accessibilityLabel("Blocked queries over time, \(values.reduce(0, +)) in total")
    }

    /// The next value of the form 4, 8, 20, 40, 80, 200 … so that four grid steps give round numbers.
    static func axisTop(_ value: Int) -> Int {
        var scale = 1
        while true {
            for step in [4, 8, 20] where step * scale >= value { return step * scale }
            scale *= 10
        }
    }
}
