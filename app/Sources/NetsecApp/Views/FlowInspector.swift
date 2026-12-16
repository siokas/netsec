import NetsecKit
import SwiftUI

/// Inspector content for one flow: everything netsec knows about the process
/// and the remote host, to judge whether the connection is legitimate.
struct FlowInspector: View {
    let flow: Flow

    var body: some View {
        Form {
            FlowProcessSection(app: flow.app)
            FlowConnectionSection(flow: flow)
            FlowRemoteHostSection(flow: flow)
            if let tls = flow.tls {
                FlowTLSSection(tls: tls)
            }
            FlowAlertsSection(flowId: flow.id)
            FlowActionsSection(flow: flow)
        }
        .formStyle(.grouped)
    }
}

// MARK: Process

private struct FlowProcessSection: View {
    let app: AppRef?

    var body: some View {
        Section("Process") {
            if let app, app.pid != 0 {
                ProcessRows(app: app, showPID: true)
            } else {
                Label {
                    Text("netsec couldn't find which process owns this connection. Usually the connection closed before it could be checked, or it belongs to macOS itself (the kernel).")
                        .foregroundStyle(.secondary)
                } icon: {
                    Image(systemName: "questionmark.app.dashed")
                        .accessibilityHidden(true)
                }
                .padding(.vertical, 2)
            }
        }
    }
}

/// Identity, signature and process details of an app. Shared by the flow and app inspectors.
struct ProcessRows: View {
    let app: AppRef
    let showPID: Bool

    var body: some View {
        HStack(spacing: 8) {
            Image(nsImage: AppIcons.icon(for: app))
                .resizable()
                .frame(width: 32, height: 32)
                .accessibilityHidden(true)
            Text(app.name).font(.headline).textSelection(.enabled)
        }
        .padding(.vertical, 2)
        if showPID {
            LabeledContent("PID") { Text(String(app.pid)).monospacedDigit().textSelection(.enabled) }
        }
        if let path = app.exePath {
            ValueRow("Path", path)
        }
        if let bundle = app.bundlePath {
            ValueRow("Bundle", bundle)
        }
        LabeledContent("Signature") {
            Label(app.signing.status.label, systemImage: app.signing.status.symbol)
        }
        if let team = app.signing.teamId {
            ValueRow("Team ID", team)
        }
        if let sid = app.signing.signingId {
            ValueRow("Signing ID", sid)
        }
        LabeledContent("Apple system binary", value: app.signing.platformBinary ? "Yes" : "No")
        if let d = app.details {
            ValueRow("Parent", "\(d.parentName ?? "Unknown") (\(d.ppid))")
            ValueRow("User", "\(d.user ?? "Unknown") (\(d.uid))")
            if d.startMs > 0 {
                LabeledContent("Started") {
                    Text(Date(ms: d.startMs), format: .dateTime).textSelection(.enabled)
                }
            }
            if let args = d.args, !args.isEmpty {
                CommandLineRow(args: args)
            }
        }
    }
}

private struct CommandLineRow: View {
    let args: [String]

    private var hasHidden: Bool {
        args.contains { $0 == "•••" || $0.contains("=•••") }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Command line")
            Text(args.joined(separator: " "))
                .font(.callout.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if hasHidden {
                Text("Values after names like token or password are hidden.")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 2)
    }
}

/// A labeled, selectable value that wraps instead of truncating.
struct ValueRow: View {
    let label: String
    let value: String

    init(_ label: String, _ value: String) {
        self.label = label
        self.value = value
    }

    var body: some View {
        LabeledContent(label) {
            Text(value)
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
        }
    }
}

// MARK: Connection

private struct FlowConnectionSection: View {
    let flow: Flow

    private var direction: String {
        switch flow.direction {
        case .outbound: "Outgoing"
        case .inbound: "Incoming"
        case .unknown: "Unknown"
        }
    }

    var body: some View {
        Section("Connection") {
            LabeledContent("Protocol", value: flow.proto.rawValue.uppercased())
            LabeledContent("Direction", value: direction)
            ValueRow("Local", FlowActions.endpoint(flow.local))
            ValueRow("Remote", FlowActions.endpoint(flow.remote))
            ValueRow("Interface", flow.iface)
            LabeledContent("State", value: flow.state == .active ? "Active" : "Closed")
            LabeledContent("First seen") { Text(Date(ms: flow.firstSeenMs), format: .dateTime) }
            LabeledContent("Last seen") { Text(Date(ms: flow.lastSeenMs), format: .dateTime) }
            LabeledContent("Duration") {
                Text(Fmt.duration(ms: flow.lastSeenMs - flow.firstSeenMs)).monospacedDigit()
            }
            LabeledContent("Received") {
                Text("\(Fmt.bytes(flow.bytesIn)) · \(flow.pktsIn) packets").monospacedDigit()
            }
            LabeledContent("Sent") {
                Text("\(Fmt.bytes(flow.bytesOut)) · \(flow.pktsOut) packets").monospacedDigit()
            }
        }
    }
}

// MARK: Remote host

private struct FlowRemoteHostSection: View {
    @Environment(NetworkStore.self) private var store
    let flow: Flow

    private var gateway: String? {
        store.status?.interfaces.first { $0.name == flow.iface }?.gateway
    }

    private var nameSource: String? {
        switch flow.remoteName.source {
        case .sni: "from TLS (SNI)"
        case .dns: "from an earlier DNS answer"
        case .none: nil
        }
    }

    /// The service port: the remote one for outgoing flows, the local one for incoming.
    private var servicePort: UInt16 {
        flow.direction == .inbound ? flow.local.port : flow.remote.port
    }

    /// Other active flows to the same address (not this one).
    private var others: [Flow] {
        store.flows.values.filter {
            $0.remote.ip == flow.remote.ip && $0.id != flow.id && $0.state == .active
        }
    }

    var body: some View {
        let kind = AddressFacts.kind(flow.remote.ip, gateway: gateway)
        Section("Remote Host") {
            LabeledContent("Name") {
                if let name = flow.remoteName.name {
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(name).textSelection(.enabled).multilineTextAlignment(.trailing)
                        if let nameSource {
                            Text(nameSource).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                } else {
                    Text("No name seen").foregroundStyle(.secondary)
                }
            }
            VStack(alignment: .leading, spacing: 4) {
                LabeledContent("Address kind", value: kind.label)
                Text(kind.explanation)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            LabeledContent("Service") {
                if let service = AddressFacts.service(port: servicePort, proto: flow.proto) {
                    Text("\(service) (port \(String(servicePort)))")
                } else {
                    Text("Port \(String(servicePort))").foregroundStyle(.secondary)
                }
            }
            if ![.loopback, .multicast, .broadcast].contains(kind) {
                ReverseDNSRow(ip: flow.remote.ip)
            }
            othersRow
        }
    }

    @ViewBuilder private var othersRow: some View {
        let others = others
        LabeledContent("Other flows to this IP now") {
            if others.isEmpty {
                Text("None").foregroundStyle(.secondary)
            } else {
                let names = Array(Set(others.map { $0.app?.name ?? "Unknown" })).sorted().prefix(5)
                VStack(alignment: .trailing, spacing: 2) {
                    Text("\(others.count)").monospacedDigit()
                    Text(names.joined(separator: ", "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                }
            }
        }
    }
}

private struct ReverseDNSRow: View {
    let ip: String
    @State private var result: String??

    var body: some View {
        LabeledContent("Reverse DNS") {
            switch result {
            case .none:
                Text("Looking up…").foregroundStyle(.secondary)
            case .some(.none):
                Text("No name").foregroundStyle(.secondary)
            case .some(.some(let name)):
                Text(name).textSelection(.enabled).multilineTextAlignment(.trailing)
            }
        }
        .help("Name from the system resolver (PTR record)")
        .task(id: ip) {
            result = ReverseDNS.shared.cached(ip)
            if result == nil {
                let name = await ReverseDNS.shared.name(for: ip)
                if !Task.isCancelled { result = .some(name) }
            }
        }
    }
}

// MARK: TLS

private struct FlowTLSSection: View {
    let tls: TlsInfo

    var body: some View {
        Section("TLS") {
            if let sni = tls.sni { ValueRow("SNI", sni) }
            if let v = tls.version { LabeledContent("Version", value: v) }
            if !tls.alpn.isEmpty { ValueRow("ALPN", tls.alpn.joined(separator: ", ")) }
            if let ja4 = tls.ja4 {
                LabeledContent("JA4") {
                    Text(ja4).font(.callout.monospaced()).textSelection(.enabled)
                }
                .help("TLS client fingerprint")
            }
        }
    }
}

// MARK: Alerts

private struct FlowAlertsSection: View {
    @Environment(NetworkStore.self) private var store
    let flowId: FlowID

    var body: some View {
        let alerts = store.findings.values.filter { $0.flowId == flowId }.sorted { $0.latestMs > $1.latestMs }
        if !alerts.isEmpty {
            Section("Alerts") {
                ForEach(alerts) { AlertLine(finding: $0) }
            }
        }
    }
}

/// One alert as severity icon plus title. Shared by the flow and app inspectors.
struct AlertLine: View {
    let finding: Finding

    var body: some View {
        HStack(spacing: 6) {
            SeverityLabel(severity: finding.severity, showText: false)
                .labelStyle(.iconOnly)
            Text(finding.title).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: Actions

private struct FlowActionsSection: View {
    @Environment(AppRouter.self) private var router
    let flow: Flow

    var body: some View {
        let actions = FlowActions.list(for: flow, router: router)
        // Two rows so the buttons fit the narrowest inspector width.
        Section("Actions") {
            HStack(spacing: 8) {
                ForEach(actions.filter { !$0.isRule }) { a in
                    Button(action: a.perform) {
                        Label(a.shortTitle, systemImage: a.symbol)
                    }
                    .labelStyle(.iconOnly)
                    .help(a.title)
                    .accessibilityLabel(a.title)
                }
            }
            HStack(spacing: 8) {
                ForEach(actions.filter(\.isRule)) { a in
                    Button(action: a.perform) {
                        Label(a.shortTitle, systemImage: a.symbol)
                    }
                    .help(a.title)
                }
            }
        }
        .buttonStyle(.bordered)
    }
}
