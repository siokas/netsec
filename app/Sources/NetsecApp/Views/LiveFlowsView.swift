import NetsecKit
import SwiftUI

/// One table row, with sortable plain values.
struct FlowRow: Identifiable, Hashable {
    let flow: Flow
    var id: FlowID { flow.id }
    var appName: String { flow.app?.name ?? "—" }
    var host: String { flow.remoteName.name ?? flow.remote.ip }
    var proto: String {
        var s = flow.proto.rawValue.uppercased()
        if let v = flow.tls?.version { s += " · TLS \(v)" }
        if let a = flow.tls?.alpn.first { s += " · \(a)" }
        return s
    }
    var bytesIn: UInt64 { flow.bytesIn }
    var bytesOut: UInt64 { flow.bytesOut }
    var durationMs: Int64 { flow.lastSeenMs - flow.firstSeenMs }
    var lastSeen: Int64 { flow.lastSeenMs }
}

enum ProtoFilter: String, CaseIterable, Identifiable {
    case all, tcp, udp, other
    var id: Self { self }
    var title: String { self == .all ? "All Protocols" : rawValue.uppercased() }

    func matches(_ p: L4Proto) -> Bool {
        switch self {
        case .all: true
        case .tcp: p == .tcp
        case .udp: p == .udp
        case .other: p == .icmp || p == .other
        }
    }
}

struct LiveFlowsView: View {
    @Environment(NetworkStore.self) private var store
    @Environment(AppRouter.self) private var router
    @State private var search = ""
    @SceneStorage("flows.proto") private var protoFilter: ProtoFilter = .all
    @SceneStorage("flows.activeOnly") private var activeOnly = false
    @SceneStorage("flows.inspector") private var showInspector = true
    @State private var selection: Set<FlowID> = []
    @State private var sortOrder = [KeyPathComparator(\FlowRow.lastSeen, order: .reverse)]

    private var rows: [FlowRow] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return store.flows.values
            .filter { protoFilter.matches($0.proto) }
            .filter { !activeOnly || $0.state == .active }
            .filter { f in
                q.isEmpty
                    || (f.app?.name.lowercased().contains(q) ?? false)
                    || (f.remoteName.name?.lowercased().contains(q) ?? false)
                    || f.remote.ip.contains(q)
            }
            .map(FlowRow.init)
            .sorted(using: sortOrder)
    }

    var body: some View {
        let rows = rows
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Process", value: \.appName) { row in
                HStack(spacing: 6) {
                    Image(nsImage: AppIcons.icon(for: row.flow.app))
                        .resizable()
                        .frame(width: 16, height: 16)
                        .accessibilityHidden(true)
                    Text(row.appName)
                        .foregroundStyle(row.flow.state == .closed ? .secondary : .primary)
                }
                .help(row.flow.app?.exePath ?? "No process found")
            }
            .width(min: 120, ideal: 160)

            TableColumn("Remote Host", value: \.host) { row in
                VStack(alignment: .leading, spacing: 0) {
                    Text(row.host).lineLimit(1)
                    if row.flow.remoteName.name != nil {
                        Text("\(row.flow.remote.ip):\(row.flow.remote.port)")
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    } else {
                        Text("port \(row.flow.remote.port)").font(.caption).foregroundStyle(.secondary)
                    }
                }
                .help(nameSourceHelp(row.flow))
            }
            .width(min: 180, ideal: 260)

            TableColumn("Protocol", value: \.proto) { row in
                Text(row.proto).foregroundStyle(.secondary)
            }
            .width(min: 80, ideal: 150)

            TableColumn("Received", value: \.bytesIn) { row in
                Text(Fmt.bytes(row.bytesIn)).monospacedDigit()
            }
            .width(min: 70, ideal: 90)
            .alignment(.trailing)

            TableColumn("Sent", value: \.bytesOut) { row in
                Text(Fmt.bytes(row.bytesOut)).monospacedDigit()
            }
            .width(min: 70, ideal: 90)
            .alignment(.trailing)

            TableColumn("Duration", value: \.durationMs) { row in
                Text(Fmt.duration(ms: row.durationMs)).monospacedDigit().foregroundStyle(.secondary)
            }
            .width(min: 60, ideal: 80)
            .alignment(.trailing)
        }
        .contextMenu(forSelectionType: FlowID.self) { ids in
            if let id = ids.first, let f = store.flows[id] {
                let actions = FlowActions.list(for: f, router: router)
                ForEach(actions.filter { !$0.isRule }) { a in
                    Button(a.title, action: a.perform)
                }
                Divider()
                ForEach(actions.filter(\.isRule)) { a in
                    Button(a.title, action: a.perform)
                }
            }
        }
        .overlay {
            if rows.isEmpty {
                emptyState
            }
        }
        .safeAreaInset(edge: .bottom) {
            FlowSummaryBar(rows: rows)
                .padding(.bottom, 12)
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Process, host or address")
        .navigationTitle("Live Flows")
        .navigationSubtitle(store.isPaused ? "Paused" : "\(rows.count) flows")
        .toolbar {
            ToolbarItemGroup {
                Picker("Protocol", selection: $protoFilter) {
                    ForEach(ProtoFilter.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu)
                .help("Show only one protocol")

                Toggle(isOn: $activeOnly) {
                    Label("Active Only", systemImage: "bolt.horizontal")
                }
                .help("Hide flows that have closed")
            }
            ToolbarSpacer()
            ToolbarItem {
                Button {
                    togglePause(store)
                } label: {
                    Label(store.isPaused ? "Resume" : "Pause", systemImage: store.isPaused ? "play.fill" : "pause.fill")
                }
                .help(store.isPaused ? "Resume live updates (⇧⌘P)" : "Pause live updates (⇧⌘P)")
            }
            ToolbarSpacer()
            ToolbarItem {
                Button {
                    showInspector.toggle()
                } label: {
                    Label("Details", systemImage: "sidebar.trailing")
                }
                .help("Show or hide flow details")
            }
        }
        .inspector(isPresented: $showInspector) {
            inspector
                .inspectorColumnWidth(min: 260, ideal: 320, max: 460)
        }
        // A host clicked in the Apps inspector: select its flow if it is still listed.
        .onChange(of: router.focusFlow, initial: true) { _, id in
            guard let id else { return }
            if store.flows[id] != nil { selection = [id] }
            router.focusFlow = nil
        }
    }

    @ViewBuilder private var inspector: some View {
        if selection.count == 1, let id = selection.first {
            if let f = store.flows[id] {
                FlowInspector(flow: f)
            } else {
                ContentUnavailableView("Flow Closed", systemImage: "xmark.circle",
                                       description: Text("This connection ended and is no longer listed."))
            }
        } else {
            ContentUnavailableView(
                selection.isEmpty ? "No Flow Selected" : "\(selection.count) Flows Selected",
                systemImage: "arrow.left.arrow.right"
            )
        }
    }

    @ViewBuilder private var emptyState: some View {
        if !store.client.state.isConnected {
            ContentUnavailableView(
                "Not Connected",
                systemImage: "bolt.horizontal.circle",
                description: Text("Netsec shows traffic once the netsecd daemon is running. Install it with `sudo make install`.")
            )
        } else if search.isEmpty && protoFilter == .all && !activeOnly {
            ContentUnavailableView("No Traffic Yet", systemImage: "arrow.left.arrow.right", description: Text("Connections appear here as soon as they start."))
        } else {
            ContentUnavailableView.search(text: search)
        }
    }

    private func nameSourceHelp(_ f: Flow) -> String {
        switch f.remoteName.source {
        case .sni: "Name from the TLS handshake (SNI)"
        case .dns: "Name from an earlier DNS answer"
        case .none: "No name known for this address"
        }
    }
}

/// One action on a flow, shared by the Live Flows context menu and the flow inspector.
struct FlowAction: Identifiable {
    let id: String
    /// Menu title, e.g. "Block example.com…".
    let title: String
    /// Short title for the inspector's buttons.
    let shortTitle: String
    let symbol: String
    /// Creates a rule (shown after a divider in the menu).
    let isRule: Bool
    let perform: @MainActor () -> Void
}

@MainActor
enum FlowActions {
    /// The actions that apply to `f`, in menu order.
    static func list(for f: Flow, router: AppRouter) -> [FlowAction] {
        var out: [FlowAction] = []
        let address = endpoint(f.remote)
        out.append(FlowAction(id: "copyAddress", title: "Copy Remote Address", shortTitle: "Copy Address",
                              symbol: "doc.on.doc", isRule: false) { copy(address) })
        if let name = f.remoteName.name {
            out.append(FlowAction(id: "copyHost", title: "Copy Host Name", shortTitle: "Copy Host Name",
                                  symbol: "textformat", isRule: false) { copy(name) })
        }
        if let path = f.app?.exePath {
            out.append(FlowAction(id: "finder", title: "Show Process in Finder", shortTitle: "Show in Finder",
                                  symbol: "folder", isRule: false) {
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
            })
        }
        if let ja4 = f.tls?.ja4 {
            out.append(FlowAction(id: "copyJA4", title: "Copy JA4 Fingerprint", shortTitle: "Copy JA4",
                                  symbol: "touchid", isRule: false) { copy(ja4) })
        }
        let host = f.tls?.sni ?? f.remoteName.name
        let target = host ?? f.remote.ip
        out.append(FlowAction(id: "block", title: "Block \(target)…", shortTitle: "Block…",
                              symbol: "hand.raised", isRule: true) {
            router.newRule(RuleSpec(
                name: "Block \(target)",
                action: .block,
                match: host != nil ? RuleMatch(host: host) : RuleMatch(ip: f.remote.ip)
            ))
        })
        if let app = f.app, app.pid != 0 {
            out.append(FlowAction(id: "alert", title: "Alert When \(app.name) Connects Here…", shortTitle: "Alert When…",
                                  symbol: "bell.badge", isRule: true) {
                router.newRule(RuleSpec(
                    name: "\(app.name) → \(target)",
                    action: .alert,
                    match: RuleMatch(app: app.name, host: host, ip: host == nil ? f.remote.ip : nil)
                ))
            })
        }
        return out
    }

    /// "ip:port", with IPv6 in brackets.
    static func endpoint(_ e: Endpoint) -> String {
        e.ip.contains(":") ? "[\(e.ip)]:\(e.port)" : "\(e.ip):\(e.port)"
    }

    static func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
}

/// Floating summary over the bottom of the table (a control-layer element, so it gets glass).
struct FlowSummaryBar: View {
    @Environment(NetworkStore.self) private var store
    let rows: [FlowRow]

    var body: some View {
        let inBytes = rows.reduce(0) { $0 + $1.bytesIn }
        let outBytes = rows.reduce(0) { $0 + $1.bytesOut }
        let dropped = (store.status?.counters.droppedRing ?? 0) + (store.status?.counters.droppedKernel ?? 0)
        HStack(spacing: 16) {
            Label("\(rows.count)", systemImage: "arrow.left.arrow.right").help("Flows shown")
            Label(Fmt.bytes(inBytes), systemImage: "arrow.down").help("Received by the flows shown")
            Label(Fmt.bytes(outBytes), systemImage: "arrow.up").help("Sent by the flows shown")
            if dropped > 0 {
                Label("\(dropped) dropped", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                    .help("Packets the daemon could not keep up with")
            }
        }
        .font(.callout)
        .monospacedDigit()
        .labelStyle(.titleAndIcon)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .glassEffect(.regular, in: .capsule)
    }
}
