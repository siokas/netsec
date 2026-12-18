import NetsecKit
import SwiftUI

enum AlertFilter: String, CaseIterable, Identifiable {
    case all, unread
    var id: Self { self }
    var title: String { self == .all ? "All" : "Unacknowledged" }
}

struct AlertsView: View {
    @Environment(NetworkStore.self) private var store
    @Environment(AppRouter.self) private var router
    @SceneStorage("alerts.filter") private var filter: AlertFilter = .all
    @SceneStorage("alerts.inspector") private var showInspector = true
    @State private var selection: Set<UInt64> = []
    @State private var search = ""

    private var items: [Finding] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return store.findings.values
            .filter { filter == .all || !$0.isAcknowledged }
            .filter { f in
                q.isEmpty || f.title.lowercased().contains(q) || f.detail.lowercased().contains(q)
            }
            .sorted { ($0.latestMs, $0.findingId) > ($1.latestMs, $1.findingId) }
    }

    private var selected: Finding? {
        guard selection.count == 1, let id = selection.first else { return nil }
        return store.findings[id]
    }

    var body: some View {
        let items = items
        List(selection: $selection) {
            ForEach(items) { f in
                AlertRow(finding: f).tag(f.findingId)
            }
        }
        .contextMenu(forSelectionType: UInt64.self) { ids in
            let list = Array(ids)
            if list.contains(where: { store.findings[$0]?.isAcknowledged == false }) {
                Button("Acknowledge") { store.acknowledge(list) }
            }
            if list.count == 1, let f = store.findings[list[0]] {
                Button("Copy Details") { copy("\(f.title)\n\(f.detail)") }
                if let rid = f.ruleId, let rule = store.rules.first(where: { $0.ruleId == rid }) {
                    Button("Edit Rule “\(rule.name)”…") { router.edit(rule) }
                }
            }
            Divider()
            Button("Delete", role: .destructive) { delete(list) }
        } primaryAction: { ids in
            store.acknowledge(Array(ids))
        }
        .onDeleteCommand { delete(Array(selection)) }
        .overlay { if items.isEmpty { emptyState } }
        .searchable(text: $search, placement: .toolbar, prompt: "Search alerts")
        .navigationTitle("Alerts")
        .navigationSubtitle(store.unacknowledgedCount == 0 ? "All acknowledged" : "\(store.unacknowledgedCount) unacknowledged")
        .toolbar {
            ToolbarItem {
                Picker("Show", selection: $filter) {
                    ForEach(AlertFilter.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu)
                .help("Show all alerts or only unacknowledged ones")
            }
            ToolbarItem {
                Button {
                    if selection.isEmpty { store.acknowledgeAll() } else { store.acknowledge(Array(selection)) }
                } label: {
                    Label(selection.isEmpty ? "Acknowledge All" : "Acknowledge", systemImage: "checkmark.circle")
                }
                .help(selection.isEmpty ? "Mark every alert as seen" : "Mark the selected alerts as seen")
                .disabled(store.unacknowledgedCount == 0)
            }
            ToolbarSpacer()
            ToolbarItem {
                Button {
                    showInspector.toggle()
                } label: {
                    Label("Details", systemImage: "sidebar.trailing")
                }
                .help("Show or hide alert details")
            }
        }
        .inspector(isPresented: $showInspector) {
            Group {
                if let f = selected {
                    AlertDetail(finding: f)
                } else {
                    ContentUnavailableView(
                        selection.isEmpty ? "No Alert Selected" : "\(selection.count) Alerts Selected",
                        systemImage: "exclamationmark.triangle"
                    )
                }
            }
            .inspectorColumnWidth(min: 260, ideal: 320, max: 460)
        }
    }

    @ViewBuilder private var emptyState: some View {
        if !store.client.state.isConnected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("Alerts appear once the netsecd daemon is running."))
        } else if !search.isEmpty {
            ContentUnavailableView.search(text: search)
        } else if filter == .unread && !store.findings.isEmpty {
            ContentUnavailableView("All Caught Up", systemImage: "checkmark.circle",
                                   description: Text("Every alert has been acknowledged."))
        } else {
            ContentUnavailableView("No Alerts", systemImage: "checkmark.shield",
                                   description: Text("Network scans aimed at this Mac and matches of your rules appear here."))
        }
    }

    private func delete(_ ids: [UInt64]) {
        guard !ids.isEmpty else { return }
        store.deleteFindings(ids)
        selection.subtract(ids)
    }

    private func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
}

struct AlertRow: View {
    let finding: Finding

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            SeverityLabel(severity: finding.severity, showText: false)
                .labelStyle(.iconOnly)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(finding.title)
                        .fontWeight(finding.isAcknowledged ? .regular : .semibold)
                        .lineLimit(1)
                    if finding.occurrences > 1 {
                        Text("×\(finding.occurrences)")
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                            .help("Happened \(finding.occurrences) times")
                    }
                }
                Text(finding.detail)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 8)
            Text(Date(ms: finding.latestMs), format: .relative(presentation: .named))
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
        .accessibilityValue(finding.isAcknowledged ? "Acknowledged" : "New")
    }
}

/// Inspector content for one alert.
struct AlertDetail: View {
    let finding: Finding

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    SeverityLabel(severity: finding.severity)
                        .font(.callout)
                    Text(finding.title).font(.headline)
                    Text(finding.detail).foregroundStyle(.secondary).textSelection(.enabled)
                }
                .padding(.vertical, 4)
            }
            Section {
                LabeledContent("First seen", value: Date(ms: finding.tsMs), format: .dateTime)
                LabeledContent("Last seen", value: Date(ms: finding.latestMs), format: .dateTime)
                LabeledContent("Occurrences", value: "\(finding.occurrences)")
                LabeledContent("Source", value: toolName)
                if let app = finding.app {
                    LabeledContent("App") {
                        HStack(spacing: 6) {
                            Image(nsImage: AppIcons.icon(for: app)).resizable().frame(width: 16, height: 16)
                            Text(app.name)
                        }
                    }
                }
            }
            if !facts.isEmpty {
                Section("Details") {
                    ForEach(facts, id: \.0) { k, v in
                        LabeledContent(k) {
                            Text(v).textSelection(.enabled).multilineTextAlignment(.trailing)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private var toolName: String {
        switch finding.toolId {
        case "scan.detect": "Scan detection"
        case "rules": "Rule"
        case "devices.scan": "Devices"
        case "intel.match": "Threat intel"
        default: finding.toolId
        }
    }

    private var facts: [(String, String)] {
        guard let d = finding.data else { return [] }
        var out: [(String, String)] = []
        func add(_ label: String, _ key: String) {
            if let v = d[key], v != .null { out.append((label, v.display)) }
        }
        switch finding.toolId {
        case "scan.detect":
            let kinds = ["port_scan": "Port scan", "host_sweep": "Host sweep", "arp_sweep": "ARP sweep", "ping_sweep": "Ping sweep"]
            if let k = d["kind"]?.string { out.append(("Type", kinds[k] ?? k)) }
            add("Source address", "source_ip")
            add("Source hardware", "source_mac")
            add("Count", "count")
            if let w = d["window_secs"]?.number { out.append(("Window", "\(Int(w)) s")) }
            add("Probes", "probe_types")
            if let s = d["sample"] {
                if let t = s["target"] { out.append(("Target", t.display)) }
                if let p = s["ports"] { out.append(("Ports (sample)", p.display)) }
                if let t = s["targets"] { out.append(("Targets (sample)", t.display)) }
            }
        case "rules":
            add("Rule", "rule_name")
            if let a = d["action"]?.string { out.append(("Action", a.capitalized)) }
            if d["action"]?.string == "block", let e = d["enforced"]?.bool {
                out.append(("Enforced", e ? "Yes" : "No"))
            }
            add("Host", "host")
            add("Address", "remote_ip")
            add("Port", "remote_port")
            add("Blocked", "target")
            add("Addresses", "addresses")
        case "devices.scan":
            add("Address", "ip")
            add("Port", "port")
            add("Evidence", "evidence")
            add("What to do", "remediation")
        case "intel.match":
            add("Listed", "indicator")
            add("List", "feed_name")
            add("Threat", "threat")
            add("First seen", "first_seen")
            add("Host", "host")
            add("Address", "remote_ip")
            add("Port", "remote_port")
            if let ms = d["list_updated_ms"]?.number {
                out.append(("List updated", Date(timeIntervalSince1970: ms / 1000).formatted(date: .abbreviated, time: .shortened)))
            }
        default:
            if case .object(let o) = d {
                for k in o.keys.sorted() { out.append((k, o[k]!.display)) }
            }
        }
        return out
    }
}
