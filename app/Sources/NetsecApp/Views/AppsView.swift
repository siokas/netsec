import Charts
import NetsecKit
import SwiftUI

struct AppsView: View {
    @Environment(NetworkStore.self) private var store
    @State private var sortOrder = [KeyPathComparator(\AppStats.totalBytes, order: .reverse)]
    @State private var selection: Set<String> = []
    @SceneStorage("apps.inspector") private var showInspector = true

    private var apps: [AppStats] { store.apps.values.sorted(using: sortOrder) }

    var body: some View {
        let apps = apps
        Group {
            if apps.isEmpty {
                ContentUnavailableView("No App Traffic Yet", systemImage: "square.grid.2x2", description: Text("Per-app totals appear once traffic is attributed to a process."))
            } else {
                VStack(spacing: 0) {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 20) {
                            SummaryCards(apps: apps)
                            ThroughputChart(apps: apps, highlighted: selection)
                            TopTalkersChart(apps: apps)
                        }
                        .padding(20)
                    }
                    .frame(maxHeight: 520)
                    Divider()
                    appsTable(apps)
                }
            }
        }
        .navigationTitle("Apps")
        .toolbar {
            ToolbarItem {
                Button {
                    showInspector.toggle()
                } label: {
                    Label("Details", systemImage: "sidebar.trailing")
                }
                .help("Show or hide app details")
            }
        }
        .inspector(isPresented: $showInspector) {
            Group {
                if selection.count == 1, let key = selection.first, let stats = store.apps[key] {
                    AppInspector(stats: stats)
                } else {
                    ContentUnavailableView(
                        selection.count > 1 ? "\(selection.count) Apps Selected"
                            : selection.count == 1 ? "App No Longer Listed" : "No App Selected",
                        systemImage: "square.grid.2x2"
                    )
                }
            }
            .inspectorColumnWidth(min: 260, ideal: 320, max: 460)
        }
    }

    private func appsTable(_ apps: [AppStats]) -> some View {
        Table(apps, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("App", value: \.app.name) { a in
                HStack(spacing: 6) {
                    Image(nsImage: AppIcons.icon(for: a.app)).resizable().frame(width: 16, height: 16).accessibilityHidden(true)
                    Text(a.app.name)
                }
                .help(a.app.exePath ?? a.key)
            }
            TableColumn("Signature", value: \.app.signing.status.label) { a in
                Label(a.app.signing.status.label, systemImage: a.app.signing.status.symbol)
                    .foregroundStyle(.secondary)
                    .help(a.app.signing.signingId ?? "")
            }
            .width(min: 90, ideal: 110)
            TableColumn("Active", value: \.flowsActive) { a in Text("\(a.flowsActive)").monospacedDigit() }
                .width(min: 50, ideal: 60).alignment(.trailing)
            TableColumn("Flows", value: \.flowsTotal) { a in Text("\(a.flowsTotal)").monospacedDigit() }
                .width(min: 50, ideal: 60).alignment(.trailing)
            TableColumn("Received", value: \.bytesIn) { a in Text(Fmt.bytes(a.bytesIn)).monospacedDigit() }
                .width(min: 70, ideal: 90).alignment(.trailing)
            TableColumn("Sent", value: \.bytesOut) { a in Text(Fmt.bytes(a.bytesOut)).monospacedDigit() }
                .width(min: 70, ideal: 90).alignment(.trailing)
        }
    }
}

extension AppStats {
    var totalBytes: UInt64 { bytesIn + bytesOut }
}

/// Three headline numbers. Glass groups them as one floating overview.
private struct SummaryCards: View {
    @Environment(NetworkStore.self) private var store
    let apps: [AppStats]

    var body: some View {
        GlassEffectContainer(spacing: 12) {
            HStack(spacing: 12) {
                card("Apps with traffic", value: "\(apps.count)", symbol: "square.grid.2x2")
                card("Active flows", value: "\(store.status?.flowsActive ?? apps.reduce(0) { $0 + $1.flowsActive })", symbol: "arrow.left.arrow.right")
                card("Received", value: Fmt.bytes(apps.reduce(0) { $0 + $1.bytesIn }), symbol: "arrow.down")
                card("Sent", value: Fmt.bytes(apps.reduce(0) { $0 + $1.bytesOut }), symbol: "arrow.up")
            }
        }
    }

    private func card(_ title: String, value: String, symbol: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: symbol).font(.callout).foregroundStyle(.secondary)
            Text(value).font(.title2.weight(.semibold)).monospacedDigit()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .glassEffect(.regular, in: .rect(cornerRadius: 14))
        .accessibilityElement(children: .combine)
    }
}

/// Throughput (in + out) of the busiest apps over the last 10 minutes.
private struct ThroughputChart: View {
    let apps: [AppStats]
    let highlighted: Set<String>

    private struct Point: Identifiable {
        let app: String
        let time: Date
        let rate: Double
        var id: String { "\(app)-\(time.timeIntervalSince1970)" }
    }

    private var points: [Point] {
        let cutoff = Int64(Date().addingTimeInterval(-600).timeIntervalSince1970 * 1000)
        let top = apps.sorted { recent($0, cutoff) > recent($1, cutoff) }.prefix(5)
        return top.flatMap { a in
            a.series.filter { $0.tMs >= cutoff }.map {
                Point(app: a.app.name, time: Date(timeIntervalSince1970: Double($0.tMs) / 1000), rate: Double($0.bytesIn + $0.bytesOut) / 10)
            }
        }
    }

    private func recent(_ a: AppStats, _ cutoff: Int64) -> UInt64 {
        a.series.filter { $0.tMs >= cutoff }.reduce(0) { $0 + $1.bytesIn + $1.bytesOut }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Throughput, last 10 minutes").font(.headline)
            Chart(points) { p in
                LineMark(x: .value("Time", p.time), y: .value("Rate", p.rate))
                    .foregroundStyle(by: .value("App", p.app))
                    .interpolationMethod(.monotone)
            }
            .chartYAxis {
                AxisMarks { v in
                    AxisGridLine()
                    AxisValueLabel { if let d = v.as(Double.self) { Text(Fmt.rate(d)) } }
                }
            }
            .frame(height: 180)
            .accessibilityLabel("Throughput of the five busiest apps")
        }
    }
}

/// Total traffic per app since the daemon started.
private struct TopTalkersChart: View {
    let apps: [AppStats]

    var body: some View {
        let top = Array(apps.sorted { $0.totalBytes > $1.totalBytes }.prefix(8))
        VStack(alignment: .leading, spacing: 8) {
            Text("Top apps by traffic").font(.headline)
            Chart(top) { a in
                BarMark(x: .value("Received", Double(a.bytesIn)), y: .value("App", a.app.name))
                    .foregroundStyle(by: .value("Direction", "Received"))
                BarMark(x: .value("Sent", Double(a.bytesOut)), y: .value("App", a.app.name))
                    .foregroundStyle(by: .value("Direction", "Sent"))
            }
            .chartXAxis {
                AxisMarks { v in
                    AxisGridLine()
                    AxisValueLabel { if let d = v.as(Double.self) { Text(Fmt.bytes(UInt64(d))) } }
                }
            }
            .frame(height: CGFloat(max(top.count, 1)) * 28 + 30)
        }
    }
}
