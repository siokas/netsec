import NetsecKit
import SwiftUI

/// Sheet for creating or editing a rule. The daemon validates and saves it;
/// its error text is shown inline and the sheet stays open.
struct RuleEditor: View {
    @Environment(NetworkStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    let original: RuleSpec
    @State private var name: String
    @State private var action: RuleAction
    @State private var severity: Severity
    @State private var enabled: Bool
    @State private var app: String
    @State private var host: String
    @State private var ip: String
    @State private var port: String
    @State private var proto: L4Proto?
    @State private var direction: Direction?
    @State private var ja4: String
    @State private var error: String?
    @State private var saving = false

    init(spec: RuleSpec) {
        original = spec
        _name = State(initialValue: spec.name)
        _action = State(initialValue: spec.action)
        _severity = State(initialValue: spec.severity.forRule)
        _enabled = State(initialValue: spec.enabled)
        _app = State(initialValue: spec.match.app ?? "")
        _host = State(initialValue: spec.match.host ?? "")
        _ip = State(initialValue: spec.match.ip ?? "")
        _port = State(initialValue: spec.match.port.map(String.init) ?? "")
        _proto = State(initialValue: spec.match.proto)
        _direction = State(initialValue: spec.match.direction)
        _ja4 = State(initialValue: spec.match.ja4 ?? "")
    }

    private func trimmed(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespaces)
        return t.isEmpty ? nil : t
    }

    private var portValue: UInt16? { trimmed(port).flatMap { UInt16($0) } }
    private var portInvalid: Bool { trimmed(port) != nil && (portValue == nil || portValue == 0) }

    private var match: RuleMatch {
        RuleMatch(app: trimmed(app), host: trimmed(host), ip: trimmed(ip), port: portValue,
                  proto: proto, direction: direction, ja4: trimmed(ja4))
    }

    private var hasCondition: Bool {
        let m = match
        return m.app != nil || m.host != nil || m.ip != nil || m.port != nil || m.ja4 != nil
    }

    private var canSave: Bool { trimmed(name) != nil && hasCondition && !portInvalid && !saving }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("Name", text: $name, prompt: Text("Block ad tracker"))
                    Picker("Action", selection: $action) {
                        Text("Alert").tag(RuleAction.alert)
                        Text("Block").tag(RuleAction.block)
                    }
                    .pickerStyle(.segmented)
                    Picker("Severity", selection: $severity) {
                        ForEach(Severity.allCases, id: \.self) { s in
                            Text(s.label).tag(s)
                        }
                    }
                    Toggle("Enabled", isOn: $enabled)
                } footer: {
                    Text(action == .block
                         ? "Blocks the remote address with pf and raises an alert. Domain rules also block the addresses in DNS answers, before the first connection."
                         : "Raises an alert when a connection matches. Nothing is blocked.")
                        .foregroundStyle(.secondary)
                }

                Section {
                    TextField("App", text: $app, prompt: Text("Name, signing ID or path"))
                        .help("For example Safari, com.apple.Safari or /usr/bin/curl")
                    TextField("Domain", text: $host, prompt: Text("example.com"))
                        .help("Matches the domain and all its subdomains")
                    TextField("Address", text: $ip, prompt: Text("203.0.113.7 or 198.51.100.0/24"))
                    TextField("Port", text: $port, prompt: Text("Any"))
                        .help("Remote port, 1–65535")
                    Picker("Protocol", selection: $proto) {
                        Text("Any").tag(L4Proto?.none)
                        Text("TCP").tag(L4Proto?.some(.tcp))
                        Text("UDP").tag(L4Proto?.some(.udp))
                    }
                    Picker("Direction", selection: $direction) {
                        Text("Any").tag(Direction?.none)
                        Text("Outgoing").tag(Direction?.some(.outbound))
                        Text("Incoming").tag(Direction?.some(.inbound))
                    }
                    TextField("JA4", text: $ja4, prompt: Text("TLS client fingerprint"))
                        .font(.body.monospaced())
                } header: {
                    Text("Match")
                } footer: {
                    if portInvalid {
                        Label("The port must be a number from 1 to 65535.", systemImage: "exclamationmark.circle")
                            .foregroundStyle(.red)
                    } else if !hasCondition {
                        Text("Fill in at least an app, domain, address, port or JA4. Every field you fill in must match.")
                            .foregroundStyle(.secondary)
                    } else if action == .block && match.app != nil {
                        Text("pf cannot tell apps apart: the rule blocks the exact address and port the app used, for every app.")
                            .foregroundStyle(.secondary)
                    }
                }

                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(original.ruleId == nil ? "Add Rule" : "Save") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
            }
            .padding(20)
        }
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func save() {
        guard let n = trimmed(name) else { return }
        saving = true
        error = nil
        let spec = RuleSpec(ruleId: original.ruleId, name: n, enabled: enabled, action: action,
                            severity: severity, match: match)
        store.save(spec) { result in
            saving = false
            switch result {
            case .success: dismiss()
            case .failure(let e): error = e.message
            }
        }
    }
}
