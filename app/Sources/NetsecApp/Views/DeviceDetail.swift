import NetsecKit
import SwiftUI

/// Inspector content for one device. The summary row shows at once; the full
/// detail (ports, risks, names) arrives from `get_device`.
struct DeviceInspector: View {
    let summary: DeviceSummary
    let detail: DeviceDetail?
    let error: RequestError?
    let fullScan: ScanAvailability
    let onRetry: () -> Void
    let onFullScan: () -> Void

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text(summary.displayName).font(.headline).textSelection(.enabled)
                    if let r = summary.topRisk {
                        SeverityLabel(severity: r).font(.callout)
                    } else {
                        Label("No risks found", systemImage: "checkmark.circle")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Button("Full Port Scan…", action: onFullScan)
                        .disabled(!fullScan.canScan)
                        .help(fullScan.canScan ? "Check all 65,535 ports of this device" : fullScan.help)
                        .padding(.top, 4)
                }
                .padding(.vertical, 4)
            }

            if let error {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("Couldn’t load the details", systemImage: "exclamationmark.triangle")
                            .fontWeight(.medium)
                        Text(ScanText.requestError(error)).foregroundStyle(.secondary)
                        Button("Retry", action: onRetry)
                    }
                    .padding(.vertical, 4)
                }
            } else if let d = detail {
                content(d)
            } else {
                Section {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Loading details…").foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder private func content(_ d: DeviceDetail) -> some View {
        if d.answersAllPorts {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    AnswersAllPortsLabel()
                    Text("Many ports accepted a connection. A firewall or proxy can cause this.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
            }
        }

        Section("Device") {
            Fact("IP address", d.summary.ip, mono: true)
            Fact("Hardware address", d.summary.macLabel, mono: d.summary.hardwareAddress != nil)
            if !d.summary.makerLabel.isEmpty { Fact("Maker", d.summary.makerLabel) }
            if let n = d.names.mdns { Fact("Bonjour name", n) }
            if let n = d.names.netbios {
                Fact("NetBIOS name", d.names.workgroup.map { "\(n) (\($0))" } ?? n)
            }
            if let n = d.names.rdns { Fact("Reverse DNS", n) }
            if let m = d.names.model { Fact("Model", m) }
            if !d.names.services.isEmpty { Fact("Bonjour services", d.names.services.joined(separator: ", ")) }
            LabeledContent("Last scan") {
                Label(d.summary.online ? "Answered" : "Didn’t answer",
                      systemImage: d.summary.online ? "circle.fill" : "circle")
                    .foregroundStyle(d.summary.online ? .green : .secondary)
            }
            LabeledContent("First seen", value: Date(ms: d.summary.firstSeenMs), format: .dateTime)
            LabeledContent("Last seen", value: Date(ms: d.summary.lastSeenMs), format: .dateTime)
        }

        if let os = d.summary.osGuess {
            Section("Operating System") {
                Fact("Guess", os)
                ForEach(Array(d.osEvidence.enumerated()), id: \.offset) { _, e in
                    Text(e).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
        }

        if !d.fingerprints.isEmpty {
            Section {
                ForEach(Array(d.fingerprints.enumerated()), id: \.offset) { _, f in
                    FingerprintRow(evidence: f)
                }
            } header: {
                Text("Fingerprint")
            } footer: {
                Text("Heard from traffic this device sent on its own. Nothing was sent to it.")
            }
        }

        let (current, resolved) = RiskList.split(d.risks)
        Section("Risks") {
            if current.isEmpty {
                Text("None of the checks found a risk.").foregroundStyle(.secondary)
            }
            ForEach(current) { RiskRow(risk: $0) }
        }
        if !resolved.isEmpty {
            Section("Resolved") {
                ForEach(resolved) { RiskRow(risk: $0) }
            }
        }

        Section("Open Ports") {
            if d.ports.isEmpty {
                Text("No open ports were found.").foregroundStyle(.secondary)
            }
            ForEach(d.ports) { PortRow(port: $0) }
        }
    }
}

/// One piece of passive evidence: where it came from, what it points to, the
/// raw value and when it was last heard. Device data is shown as text only.
struct FingerprintRow: View {
    let evidence: FingerprintEvidence

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(alignment: .firstTextBaseline) {
                Text(evidence.sourceLabel)
                Spacer()
                Text(Date(ms: evidence.seenMs), format: .relative(presentation: .named))
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            if let guess = evidence.guess {
                Text(guess).font(.callout).textSelection(.enabled)
            }
            Text(evidence.text)
                .font(.callout.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

/// Marker for a host that answers on every port it was asked about.
struct AnswersAllPortsLabel: View {
    var body: some View {
        Label("Answers on every port", systemImage: "rectangle.stack")
            .help("Many ports accepted a connection. A firewall or proxy can cause this. Only the lowest 256 were inspected.")
    }
}

/// One label and a selectable value. Device data is shown as text only.
struct Fact: View {
    let label: String
    let value: String
    var mono = false

    init(_ label: String, _ value: String, mono: Bool = false) {
        self.label = label
        self.value = value
        self.mono = mono
    }

    var body: some View {
        LabeledContent(label) {
            Text(value)
                .font(mono ? .body.monospaced() : .body)
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
        }
    }
}

struct RiskRow: View {
    let risk: DeviceRisk

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                SeverityLabel(severity: risk.severity, showText: false)
                Text(risk.title).fontWeight(.semibold)
                Spacer(minLength: 4)
                if let p = risk.port {
                    Text("Port \(p)").font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
            }
            HStack(spacing: 6) {
                Text(risk.severity.label)
                if risk.state == "acknowledged" { Text("· Acknowledged") }
                if risk.state == "resolved" {
                    Text("· Last seen \(Date(ms: risk.lastSeenMs), format: .relative(presentation: .named))")
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            Text(risk.evidence)
                .font(.callout)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if !risk.remediation.isEmpty {
                Label {
                    Text(risk.remediation).fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "wrench.adjustable")
                }
                .font(.callout)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

/// An open port; the disclosure shows what read-only inspection found.
struct PortRow: View {
    let port: PortDetail

    var body: some View {
        DisclosureGroup {
            VStack(alignment: .leading, spacing: 6) {
                details
            }
            .padding(.vertical, 4)
        } label: {
            HStack(spacing: 8) {
                Text("\(port.port)").monospacedDigit().frame(minWidth: 44, alignment: .leading)
                Text(port.service)
                if let v = port.version {
                    Text(v).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail).help(v)
                }
            }
        }
    }

    @ViewBuilder private var details: some View {
        let empty = port.banner == nil && port.http == nil && port.tls == nil && port.smb == nil
            && port.rdp == nil && port.redis == nil
        if empty {
            Text("Nothing more was read from this port.").foregroundStyle(.secondary)
        }
        if let b = port.banner, !b.isEmpty {
            Text("Banner").font(.caption).foregroundStyle(.secondary)
            Text(b)
                .font(.callout.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let h = port.http {
            Fact("HTTP status", "\(h.status)")
            if let s = h.server { Fact("Server", s) }
            if let t = h.title { Fact("Page title", t) }
            if let a = h.authScheme { Fact("Login", "\(a) authentication") }
            if h.passwordForm { Fact("Login", "Password form") }
            if let l = h.location { Fact("Redirects to", l) }
        }
        if let t = port.tls {
            Fact("TLS", "\(t.version), \(t.cipher)")
            Fact("Subject", t.subject)
            if !t.sans.isEmpty { Fact("Names", t.sans.joined(separator: ", ")) }
            Fact("Issuer", t.selfSigned ? "\(t.issuer) (self-signed)" : t.issuer)
            LabeledContent("Valid from", value: Date(ms: t.notBeforeMs), format: .dateTime.year().month().day())
            LabeledContent("Valid until") {
                let until = Date(ms: t.notAfterMs)
                if until < .now {
                    Label("Expired \(until.formatted(.dateTime.year().month().day()))",
                          systemImage: "exclamationmark.triangle")
                } else {
                    Text(until, format: .dateTime.year().month().day())
                }
            }
            Fact("Key", PortText.key(t.key, bits: t.rsaBits))
            Fact("SHA-256", t.sha256, mono: true)
        }
        if let s = port.smb {
            Fact("SMB versions", s.dialects.map(PortText.smbDialect).joined(separator: ", "))
            Fact("SMB1", s.smb1 ? "Accepted" : "Not accepted")
            Fact("Signing", s.signingRequired ? "Required" : "Not required")
            if let g = s.guid { Fact("Server ID", g, mono: true) }
        }
        if let r = port.rdp { Fact("Remote Desktop", PortText.rdp(r)) }
        if let r = port.redis { Fact("Redis", PortText.redis(r)) }
    }
}
