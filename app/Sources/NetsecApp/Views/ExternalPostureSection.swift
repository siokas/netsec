import NetsecKit
import SwiftUI

/// The External posture card of an engagement: run and cancel, one row per source, the
/// open findings and the hostnames from certificate logs. Shown only when the daemon has
/// the `external` capability.
struct ExternalPostureSection: View {
    @Environment(NetworkStore.self) private var store
    let engagement: Engagement

    private var model: ExternalModel { store.external }
    /// The posture of this engagement only (the model may still hold another's for a moment).
    private var posture: ExternalPosture? {
        model.posture?.engagementId == engagement.id ? model.posture : nil
    }

    var body: some View {
        if model.supported == true {
            Section {
                if let p = posture, let started = p.startedMs, !p.running {
                    LabeledContent("Last run") {
                        Text("\(Date(ms: started).formatted(date: .abbreviated, time: .shortened))\(Self.stateSuffix(p.state))")
                    }
                }
                controls
                ForEach(ExternalText.sourceRows(posture), id: \.name) { row in
                    LabeledContent {
                        Text(row.state)
                    } label: {
                        Text(row.name)
                        if let d = row.detail { Text(d).textSelection(.enabled) }
                    }
                }
                findings
                hostnames
            } header: {
                Text("External posture")
            } footer: {
                Text(ExternalText.sentLine).foregroundStyle(.secondary)
            }
        }
    }

    private static func stateSuffix(_ state: String?) -> String {
        switch state {
        case "cancelled": " (cancelled)"
        case "failed": " (stopped: the audit log could not be written)"
        default: ""
        }
    }

    // MARK: Run

    @ViewBuilder private var controls: some View {
        let running = posture?.running == true
        let blocked = model.runBlockedReason(engagement)
        HStack {
            if running {
                Button("Cancel External Run") { model.cancel() }
            } else {
                Button("Run External Checks") { model.start(engagement) }
                    .disabled(blocked != nil || model.isStarting)
                    .help(blocked ?? "Looks up the domains and public addresses at third parties")
            }
        }
        if running {
            HStack {
                ProgressView().controlSize(.small)
                Text(ExternalText.progress(posture?.progress ?? "starting")).foregroundStyle(.secondary)
            }
        } else if let why = blocked, model.supported == true {
            Label(why, systemImage: "info.circle").foregroundStyle(.secondary)
        }
        if let err = model.runError, err != blocked {
            Label(err, systemImage: "exclamationmark.triangle").foregroundStyle(.red).textSelection(.enabled)
        }
        if let err = model.actionError {
            Label(err, systemImage: "exclamationmark.triangle").foregroundStyle(.red).textSelection(.enabled)
        }
    }

    // MARK: Findings

    @ViewBuilder private var findings: some View {
        let open = posture == nil ? [] : model.openFindings
        if !open.isEmpty {
            ForEach(open) { f in ExternalFindingRow(finding: f) }
        } else if let p = posture, p.startedMs != nil, !p.running {
            Text("No open external findings.").foregroundStyle(.secondary)
        }
    }

    // MARK: Hostnames

    @ViewBuilder private var hostnames: some View {
        ForEach(posture?.hostnames ?? [], id: \.domain) { h in
            DisclosureGroup("Hostnames of \(h.domain) (\(h.names.count))") {
                VStack(alignment: .leading, spacing: 4) {
                    Text(h.names.joined(separator: "\n"))
                        .monospaced()
                        .textSelection(.enabled)
                    if h.truncated {
                        Text("This list is shortened. The report shows up to 500 hostnames per domain.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

/// One external finding: severity, title and target, with the evidence and the steps
/// in a popover. External findings cannot be acknowledged.
struct ExternalFindingRow: View {
    let finding: ExternalFinding
    @State private var showDetail = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            SeverityLabel(severity: finding.severity)
                .frame(width: 92, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title).fontWeight(.semibold)
                Text(finding.target).monospaced().font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 8)
            Button { showDetail = true } label: { Label("Details", systemImage: "info.circle") }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .help("Show the evidence and what to do")
                .popover(isPresented: $showDetail, arrowEdge: .trailing) {
                    ExternalFindingDetail(finding: finding)
                        .frame(width: 400, height: 420)
                }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .contain)
    }
}

/// The evidence and numbered steps of one external finding, laid out like `FindingInspector`.
struct ExternalFindingDetail: View {
    let finding: ExternalFinding

    var body: some View {
        let f = finding
        Form {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    SeverityLabel(severity: f.severity).font(.callout)
                    Text(f.title).font(.headline)
                }
                .padding(.vertical, 4)
            }
            Section {
                LabeledContent("Target", value: f.target)
                LabeledContent("Check", value: f.checkId)
                if f.firstSeenMs > 0 { LabeledContent("First seen", value: Date(ms: f.firstSeenMs), format: .dateTime) }
                if f.lastSeenMs > 0 { LabeledContent("Last seen", value: Date(ms: f.lastSeenMs), format: .dateTime) }
            }
            if !f.evidence.isEmpty {
                Section("Evidence") { Text(f.evidence).textSelection(.enabled) }
            }
            if !f.remediationSteps.isEmpty {
                Section("What to do") {
                    let steps = f.remediationSteps
                    if steps.count == 1 {
                        Text(steps[0]).textSelection(.enabled)
                    } else {
                        ForEach(Array(steps.enumerated()), id: \.offset) { i, step in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text("\(i + 1).").monospacedDigit().foregroundStyle(.secondary)
                                Text(step).textSelection(.enabled)
                            }
                            .accessibilityElement(children: .combine)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }
}
