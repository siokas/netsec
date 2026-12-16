import NetsecKit
import SwiftUI

/// One table row: an event with a stable id.
struct DnsRow: Identifiable, Hashable {
    let event: DnsEvent
    let id: String
    var status: DnsEventStatus { DnsEventStatus(event) }
    var appName: String { event.app?.name ?? "—" }

    static func rows(_ events: [DnsEvent]) -> [DnsRow] {
        var seen: [String: Int] = [:]
        return events.map { e in
            let base = e.seq.map { "r\($0)" } ?? "c\(e.tsMs)|\(e.query)|\(e.qtype)"
            let n = seen[base, default: 0]
            seen[base] = n + 1
            return DnsRow(event: e, id: n == 0 ? base : "\(base)#\(n)")
        }
    }
}

@MainActor
enum DnsText {
    /// What turning the resolver on does (spec 7.9).
    static let offExplanation = "Turn this on and the Mac’s DNS queries go through netsec, which forwards them to your network’s own DNS servers, shows them here and can block domains from your rules. Nothing is changed in the saved network settings. If netsec stops, DNS goes straight back to normal."
    static let unsupported = "This version of netsecd has no resolver."

    static func server(_ e: Endpoint) -> String { e.port == 53 ? e.ip : FlowActions.endpoint(e) }

    static func time(_ ms: Int64) -> String {
        Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .omitted, time: .standard)
    }
}

struct DNSView: View {
    @Environment(NetworkStore.self) private var store
    @Environment(AppRouter.self) private var router
    @State private var search = ""
    @SceneStorage("dns.blockedOnly") private var blockedOnly = false
    @SceneStorage("dns.inspector") private var showInspector = true
    @State private var selection: Set<String> = []

    private var dns: DnsModel { store.dns }

    var body: some View {
        let rows = DnsRow.rows(dns.filtered(text: search, blockedOnly: blockedOnly))
        content(rows)
            .searchable(text: $search, placement: .toolbar, prompt: "Domain name")
            .navigationTitle("DNS")
            .navigationSubtitle(subtitle)
            .toolbar {
                ToolbarItemGroup {
                    resolverToggle
                    Toggle(isOn: $blockedOnly) {
                        Label("Blocked Only", systemImage: "hand.raised")
                    }
                    .help("Show only queries a block rule matched")
                }
                ToolbarSpacer()
                ToolbarItem {
                    Button {
                        showInspector.toggle()
                    } label: {
                        Label("Details", systemImage: "sidebar.trailing")
                    }
                    .help("Show or hide top domains and query details")
                }
            }
            .inspector(isPresented: $showInspector) {
                DnsInspector(selected: selectedEvent(rows))
                    .inspectorColumnWidth(min: 260, ideal: 300, max: 420)
            }
            .alert("Couldn’t Change the Resolver",
                   isPresented: Binding(get: { dns.changeError != nil }, set: { if !$0 { dns.clearChangeError() } })) {
                Button("OK") {}
            } message: {
                Text(dns.changeError ?? "")
            }
    }

    private var subtitle: String {
        switch dns.pageState {
        case .on: "\(dns.queryCount) queries"
        default: ""
        }
    }

    private func selectedEvent(_ rows: [DnsRow]) -> DnsEvent? {
        guard selection.count == 1, let id = selection.first else { return nil }
        return rows.first { $0.id == id }?.event
    }

    // MARK: Content

    @ViewBuilder private func content(_ rows: [DnsRow]) -> some View {
        switch dns.pageState {
        case .unsupported:
            ContentUnavailableView("No Resolver", systemImage: "globe.badge.chevron.backward",
                                   description: Text(DnsText.unsupported))
        case .loading:
            if store.client.state.isConnected {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                       description: Text("Netsec shows DNS queries once the netsecd daemon is running."))
            }
        case .notAllowed(let reason):
            VStack(spacing: 0) {
                ContentUnavailableView("Resolver Unavailable", systemImage: "globe.badge.chevron.backward",
                                       description: Text(reason))
                    .frame(maxHeight: rows.isEmpty ? .infinity : 260)
                if !rows.isEmpty { Divider(); table(rows) }
            }
        case .off:
            VStack(spacing: 0) {
                ContentUnavailableView {
                    Label("Resolver Is Off", systemImage: "globe")
                } description: {
                    Text(DnsText.offExplanation)
                } actions: {
                    Button("Turn On") { dns.setEnabled(true) }
                        .buttonStyle(.borderedProminent)
                        .disabled(dns.isChanging || !store.client.state.isConnected)
                        .help("Send the Mac’s DNS queries through netsec")
                }
                .frame(maxHeight: rows.isEmpty ? .infinity : 260)
                if !rows.isEmpty {
                    Divider()
                    Text("Seen on the network")
                        .font(.caption).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.top, 8)
                    table(rows)
                }
            }
        case .on:
            table(rows)
                .safeAreaInset(edge: .top, spacing: 0) { summary }
                .overlay { if rows.isEmpty { emptyState } }
        }
    }

    private var summary: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(summaryLine).monospacedDigit()
            if dns.notRunningText == nil, let m = dns.status?.message {
                Label(m, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16).padding(.vertical, 8)
        .background(.bar)
    }

    private var summaryLine: String {
        let servers = (dns.status?.upstream ?? []).map(DnsText.server)
        let using = dns.notRunningText
            ?? (servers.isEmpty ? "No DNS servers on this network" : "Using \(servers.joined(separator: ", "))")
        return "\(using) · \(dns.queryCount.formatted()) queries · \(dns.blockedCount.formatted()) blocked"
    }

    @ViewBuilder private var emptyState: some View {
        if search.isEmpty && !blockedOnly {
            ContentUnavailableView("No Queries Yet", systemImage: "globe",
                                   description: Text("Queries appear here as soon as an app looks up a name."))
        } else {
            ContentUnavailableView.search(text: search)
        }
    }

    private func table(_ rows: [DnsRow]) -> some View {
        Table(rows, selection: $selection) {
            TableColumn("Time") { row in
                Text(DnsText.time(row.event.tsMs)).monospacedDigit().foregroundStyle(.secondary)
            }
            .width(min: 70, ideal: 85)

            TableColumn("Name") { row in
                Text(row.event.query).lineLimit(1).textSelection(.enabled)
            }
            .width(min: 160, ideal: 260)

            TableColumn("Type") { row in
                Text(row.event.qtype).foregroundStyle(.secondary)
            }
            .width(min: 40, ideal: 50)

            TableColumn("Result") { row in
                Text(row.event.resultText).lineLimit(1).help(row.event.resultText)
            }
            .width(min: 90, ideal: 180)

            TableColumn("App") { row in
                HStack(spacing: 6) {
                    if row.event.app != nil {
                        Image(nsImage: AppIcons.icon(for: row.event.app))
                            .resizable().frame(width: 16, height: 16).accessibilityHidden(true)
                    }
                    Text(row.appName).lineLimit(1)
                }
                .help(row.event.app?.exePath ?? "No process found")
            }
            .width(min: 90, ideal: 130)

            TableColumn("Status") { row in
                Label(row.status.title, systemImage: row.status.symbol)
                    .foregroundStyle(statusStyle(row.status))
                    .help(statusHelp(row))
            }
            .width(min: 110, ideal: 140)
        }
        .contextMenu(forSelectionType: String.self) { ids in
            if let id = ids.first, let row = rows.first(where: { $0.id == id }) {
                Button("Block This Domain…") {
                    router.newRule(RuleSpec(name: "Block \(row.event.query)", action: .block,
                                            match: RuleMatch(host: row.event.query)))
                }
                if let rule = row.event.blockedBy {
                    Button("Show Rule") { router.showRule(rule) }
                }
                Button("Copy Name") { FlowActions.copy(row.event.query) }
            }
        }
    }

    private func statusStyle(_ s: DnsEventStatus) -> HierarchicalShapeStyle {
        switch s {
        case .allowed, .seenOnNetwork: .secondary
        case .blocked, .wouldBlock: .primary
        }
    }

    private func statusHelp(_ row: DnsRow) -> String {
        var s = row.status.help
        if let id = row.event.blockedBy {
            let name = store.rules.first { $0.ruleId == id }?.name
            s += name.map { " (rule: \($0))" } ?? " (rule \(id))"
        }
        return s
    }

    // MARK: Toolbar

    private var resolverToggle: some View {
        let s = dns.status
        let on = s?.enabled ?? false
        let running = s?.active ?? false
        let label = !on ? "Resolver: Off" : running ? "Resolver: On" : "Resolver: Not Running"
        let symbol = !on ? "circle" : running ? "checkmark.circle.fill" : "exclamationmark.triangle"
        let usable = (dns.pageState == .on || dns.pageState == .off) && !dns.isChanging
        return Toggle(isOn: Binding(get: { on }, set: { dns.setEnabled($0) })) {
            Label(label, systemImage: symbol)
        }
        .disabled(!usable)
        .help(on ? "Turn the resolver off: the Mac’s DNS goes straight back to the network"
                 : "Turn the resolver on: the Mac’s DNS goes through netsec")
    }
}

// MARK: Inspector

private struct DnsInspector: View {
    @Environment(NetworkStore.self) private var store
    @Environment(AppRouter.self) private var router
    let selected: DnsEvent?

    var body: some View {
        Form {
            if let e = selected { querySection(e) }
            Section("Top Domains") {
                let top = store.dns.topDomains(limit: 15)
                if top.isEmpty {
                    Text("No queries yet").foregroundStyle(.secondary)
                } else {
                    ForEach(top, id: \.name) { d in
                        HStack {
                            Text(d.name).lineLimit(1).truncationMode(.middle)
                            Spacer()
                            if d.blocked > 0 {
                                Label("\(d.blocked)", systemImage: "hand.raised.fill")
                                    .labelStyle(.titleAndIcon).foregroundStyle(.secondary)
                                    .help("\(d.blocked) blocked")
                            }
                            Text("\(d.count)").monospacedDigit().foregroundStyle(.secondary)
                                .help("\(d.count) queries")
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
    }

    @ViewBuilder private func querySection(_ e: DnsEvent) -> some View {
        let status = DnsEventStatus(e)
        Section("Query") {
            LabeledContent("Name", value: e.query)
            LabeledContent("Type", value: e.qtype)
            LabeledContent("Result", value: e.resultText)
            LabeledContent("Status") { Label(status.title, systemImage: status.symbol) }
            if let id = e.blockedBy {
                LabeledContent("Rule") {
                    HStack {
                        Text(store.rules.first { $0.ruleId == id }?.name ?? "Rule \(id)")
                        Button("Show Rule") { router.showRule(id) }
                            .help("Show this rule on the Rules page")
                    }
                }
            }
            if let u = e.upstream { LabeledContent("Answered by", value: DnsText.server(u)) }
            if let d = e.durationMs { LabeledContent("Took", value: "\(d) ms") }
            if let a = e.app { LabeledContent("App", value: a.name) }
        }
    }
}
