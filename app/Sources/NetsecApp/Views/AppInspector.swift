import Charts
import NetsecKit
import SwiftUI

/// Inspector content for one app on the Apps page.
struct AppInspector: View {
    @Environment(NetworkStore.self) private var store
    let stats: AppStats

    var body: some View {
        Form {
            // The app's identity comes from its latest process, so are the details.
            Section("Latest Process (PID \(String(stats.app.pid)))") {
                ProcessRows(app: stats.app, showPID: false)
            }
            Section("Totals") {
                LabeledContent("Received") { Text(Fmt.bytes(stats.bytesIn)).monospacedDigit() }
                LabeledContent("Sent") { Text(Fmt.bytes(stats.bytesOut)).monospacedDigit() }
                LabeledContent("Active flows") { Text("\(stats.flowsActive)").monospacedDigit() }
                LabeledContent("Flows") { Text("\(stats.flowsTotal)").monospacedDigit() }
            }
            Section("Throughput, last 10 minutes") {
                AppThroughputChart(series: stats.series, appName: stats.app.name)
            }
            AppTalkingToSection(key: stats.key)
            alerts
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
    }

    @ViewBuilder private var alerts: some View {
        let list = store.findings.values
            .filter { $0.app?.statsKey == stats.key }
            .sorted { $0.latestMs > $1.latestMs }
        if !list.isEmpty {
            Section("Alerts") {
                ForEach(list) { AlertLine(finding: $0) }
            }
        }
    }
}

/// Received and sent rate of one app, same window and rate as the Apps page chart.
private struct AppThroughputChart: View {
    let series: [SeriesPoint]
    let appName: String

    private struct Point: Identifiable {
        let direction: String
        let time: Date
        let rate: Double
        var id: String { "\(direction)-\(time.timeIntervalSince1970)" }
    }

    private var points: [Point] {
        let cutoff = Int64(Date().addingTimeInterval(-600).timeIntervalSince1970 * 1000)
        return series.filter { $0.tMs >= cutoff }.flatMap { p in
            let t = Date(ms: p.tMs)
            return [
                Point(direction: "Received", time: t, rate: Double(p.bytesIn) / 10),
                Point(direction: "Sent", time: t, rate: Double(p.bytesOut) / 10),
            ]
        }
    }

    var body: some View {
        Chart(points) { p in
            LineMark(x: .value("Time", p.time), y: .value("Rate", p.rate))
                .foregroundStyle(by: .value("Direction", p.direction))
                .interpolationMethod(.monotone)
        }
        .chartYAxis {
            AxisMarks { v in
                AxisGridLine()
                AxisValueLabel { if let d = v.as(Double.self) { Text(Fmt.rate(d)) } }
            }
        }
        .frame(height: 140)
        .padding(.vertical, 4)
        .accessibilityLabel("Throughput of \(appName), received and sent")
    }
}

/// Hosts this app has active flows with, grouped by name (or address), busiest first.
private struct AppTalkingToSection: View {
    @Environment(NetworkStore.self) private var store
    @Environment(AppRouter.self) private var router
    let key: String

    private struct Host: Identifiable {
        let host: String
        var bytes: UInt64
        var flows: Int
        /// The most recently seen flow, opened in Live Flows on click.
        var flowId: FlowID
        var lastSeenMs: Int64
        var id: String { host }
    }

    private var hosts: [Host] {
        var byHost: [String: Host] = [:]
        for f in store.flows.values where f.state == .active && f.app?.statsKey == key {
            let name = f.remoteName.name ?? f.remote.ip
            var h = byHost[name] ?? Host(host: name, bytes: 0, flows: 0, flowId: f.id, lastSeenMs: f.lastSeenMs)
            h.bytes += f.bytesIn + f.bytesOut
            h.flows += 1
            if f.lastSeenMs > h.lastSeenMs {
                h.flowId = f.id
                h.lastSeenMs = f.lastSeenMs
            }
            byHost[name] = h
        }
        return byHost.values.sorted { ($0.bytes, $1.host) > ($1.bytes, $0.host) }
    }

    var body: some View {
        let hosts = hosts
        Section("Talking To Now") {
            if hosts.isEmpty {
                Text("No active connections.").foregroundStyle(.secondary)
            } else {
                ForEach(hosts) { h in
                    Button {
                        router.showFlow(h.flowId)
                    } label: {
                        HStack {
                            Text(h.host).lineLimit(1).truncationMode(.middle)
                            if h.flows > 1 {
                                Text("×\(h.flows)").font(.caption).foregroundStyle(.secondary).monospacedDigit()
                            }
                            Spacer(minLength: 8)
                            Text(Fmt.bytes(h.bytes)).monospacedDigit().foregroundStyle(.secondary)
                        }
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .help("Show this connection in Live Flows")
                    .accessibilityHint("Shows this connection in Live Flows")
                }
            }
        }
    }
}
