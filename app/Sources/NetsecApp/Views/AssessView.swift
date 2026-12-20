import NetsecKit
import SwiftUI

extension AssessConfidence {
    var label: String {
        switch self {
        case .confirmed: "Confirmed"
        case .likely: "Likely"
        case .potential: "Potential"
        }
    }

    var symbol: String {
        switch self {
        case .confirmed: "checkmark.seal.fill"
        case .likely: "checkmark.circle"
        case .potential: "questionmark.circle"
        }
    }

    var help: String {
        switch self {
        case .confirmed: "Verified on the device"
        case .likely: "The software version matches a known vulnerability"
        case .potential: "Might apply: needs confirming on the device"
        }
    }
}

struct AssessView: View {
    @Environment(NetworkStore.self) private var store
    @State private var showEditor = false
    /// The engagement whose external scope is being edited.
    @State private var scopeEditing: Engagement?
    @State private var confirmClose = false
    @State private var selection: String?
    @SceneStorage("assess.inspector") private var showInspector = true
    /// Optional NVD API key. Memory only: not saved, not logged; sent with "Update" and cleared.
    @State private var nvdKey = ""
    @State private var report: ReportContent?
    @State private var fetchingReport = false

    private var model: AssessModel { store.assess }

    struct ReportContent: Identifiable {
        let id = UUID()
        let html: String
        let client: String
    }

    var body: some View {
        content
            .navigationTitle("Assessment")
            .navigationSubtitle(model.selectedEngagement?.client ?? "")
            .toolbar {
                ToolbarItemGroup {
                    Button { showEditor = true } label: { Label("New Engagement", systemImage: "plus") }
                        .help("Record who authorised an assessment and what is in scope")
                        .disabled(model.supported != true || !store.client.state.isConnected)
                    Button { openReport() } label: { Label("View / Save Report", systemImage: "doc.richtext") }
                        .help("View the report and save it as PDF or HTML")
                        .disabled(model.selectedEngagement == nil || fetchingReport)
                }
                ToolbarSpacer()
                ToolbarItem {
                    Button { showInspector.toggle() } label: { Label("Details", systemImage: "sidebar.trailing") }
                        .help("Show or hide finding details")
                }
            }
            .inspector(isPresented: $showInspector) {
                FindingInspector(finding: selectedFinding)
                    .inspectorColumnWidth(min: 260, ideal: 320, max: 460)
            }
            .sheet(isPresented: $showEditor) { EngagementEditor() }
            .sheet(item: $scopeEditing) { e in ExternalScopeEditor(engagement: e) }
            .sheet(item: $report) { r in ReportSheet(html: r.html, client: r.client) }
            .alert("Assessment", isPresented: Binding(get: { model.actionError != nil }, set: { if !$0 { model.clearErrors() } })) {
                Button("OK") {}
            } message: {
                Text(model.actionError ?? "")
            }
            .confirmationDialog("Close this engagement?", isPresented: $confirmClose, titleVisibility: .visible) {
                Button("Close Engagement", role: .destructive) {
                    if let id = model.selectedEngagementID { model.closeEngagement(id) }
                }
            } message: {
                Text("A closed engagement can’t be assessed again. Its findings and report stay available.")
            }
            .task(id: store.client.state.isConnected) {
                if store.client.state.isConnected, model.supported == true { model.refresh() }
            }
            .task(id: externalLoadKey) {
                if store.client.state.isConnected, store.external.supported == true, let id = model.selectedEngagementID {
                    store.external.load(id)
                }
            }
    }

    /// Changes when the external posture card must ask for the selected engagement's posture.
    private var externalLoadKey: String {
        "\(model.selectedEngagementID ?? "")|\(store.client.state.isConnected)|\(store.external.supported == true)"
    }

    private var selectedFinding: AssessFinding? {
        (model.confirmedAndLikely + model.potential).first { $0.id == selection }
    }

    // MARK: Content

    @ViewBuilder private var content: some View {
        if model.supported == false {
            ContentUnavailableView("No Assessment", systemImage: "checklist.unchecked",
                                   description: Text(AssessText.unsupported))
        } else if !store.client.state.isConnected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("BACKLOG netsec runs assessments once the netsecd daemon is running."))
        } else {
            HStack(spacing: 0) {
                engagementList
                    .frame(width: 240)
                Divider()
                detail
            }
        }
    }

    private var engagementList: some View {
        List(selection: Binding(get: { model.selectedEngagementID }, set: { model.select($0); selection = nil })) {
            Section("Engagements") {
                ForEach(model.engagements) { e in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(e.client).fontWeight(.semibold).lineLimit(1)
                        Label(e.state == .active ? "Active" : "Closed",
                              systemImage: e.state == .active ? "play.circle" : "lock.circle")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .tag(e.id)
                }
            }
        }
        .overlay {
            if model.engagements.isEmpty {
                ContentUnavailableView {
                    Label("No Engagements", systemImage: "doc.badge.plus")
                } description: {
                    Text("An engagement records who authorised the assessment, the scope and the time window.")
                } actions: {
                    Button("New Engagement…") { showEditor = true }
                }
            }
        }
    }

    @ViewBuilder private var detail: some View {
        if let e = model.selectedEngagement {
            Form {
                engagementSection(e)
                cveSection
                runSection(e)
                findingsSections
                ExternalPostureSection(engagement: e)
                ImportedResultsSection(engagement: e)
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Engagement Selected", systemImage: "checklist",
                                   description: Text("Choose an engagement, or create one."))
        }
    }

    // MARK: Engagement

    private func engagementSection(_ e: Engagement) -> some View {
        Section {
            LabeledContent("Client", value: e.client)
            LabeledContent("Scope") {
                Text(e.scope.isEmpty ? "None" : e.scope.joined(separator: ", ")).monospaced().textSelection(.enabled)
            }
            if !e.domains.isEmpty {
                LabeledContent("Domains") { Text(e.domains.joined(separator: ", ")).monospaced().textSelection(.enabled) }
            }
            if !e.publicAddresses.isEmpty {
                LabeledContent("Public addresses") {
                    Text(e.publicAddresses.joined(separator: ", ")).monospaced().textSelection(.enabled)
                }
            }
            LabeledContent("Authorised by", value: e.authorisedBy)
            if let n = e.authorisationNote, !n.isEmpty { LabeledContent("Note", value: n) }
            LabeledContent("Window") {
                Text("\(Date(ms: e.startsMs).formatted(date: .abbreviated, time: .shortened)) – \(Date(ms: e.endsMs).formatted(date: .abbreviated, time: .shortened))")
            }
            if e.state == .active {
                IntrusiveChecksList(selected: Binding(
                    get: { Set(e.intrusive) },
                    set: { new in model.setIntrusive(e.id, checks: IntrusiveCheck.known.map(\.id).filter { new.contains($0) }) }))
                if store.external.supported == true {
                    Button("Edit External Scope…") { scopeEditing = e }
                        .help("Change the domains and public addresses of this engagement")
                }
                Button("Close Engagement…", role: .destructive) { confirmClose = true }
                    .help("Ends the engagement: it can’t be assessed again")
            } else {
                Label("This engagement is closed.", systemImage: "lock.circle").foregroundStyle(.secondary)
            }
        } header: {
            Text("Engagement")
        } footer: {
            if e.state == .active {
                Text("Intrusive checks are off unless you turn them on here. They send traffic to the devices.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: CVE database

    private var cveSection: some View {
        Section {
            if let db = model.cveDb {
                LabeledContent("Status") {
                    if db.updating {
                        Label("Updating", systemImage: "arrow.triangle.2.circlepath")
                    } else if db.cves == 0 {
                        Label("Empty", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                    } else {
                        Label("Ready", systemImage: "checkmark.circle")
                    }
                }
                LabeledContent("Vulnerabilities", value: db.cves.formatted())
                LabeledContent("Known exploited (CISA KEV)", value: db.kev.formatted())
                LabeledContent("EPSS scores", value: db.epss == 0 ? "Not loaded" : db.epss.formatted())
                LabeledContent("EPSS updated") {
                    if let ms = db.epssLastMs { Text(Date(ms: ms), format: .dateTime) } else { Text("Never") }
                }
                if let error = db.epssError {
                    Text("EPSS update failed: \(error)").font(.caption).foregroundStyle(.secondary)
                }
                LabeledContent("Last updated") {
                    if let ms = db.nvdLastMs { Text(Date(ms: ms), format: .dateTime) } else { Text("Never") }
                }
                if db.updating {
                    VStack(alignment: .leading, spacing: 4) {
                        if let f = AssessText.updateFraction(db), db.progress?.hasPrefix("NVD") == true {
                            ProgressView(value: f)
                        } else {
                            ProgressView().progressViewStyle(.linear)
                        }
                        if let detail = AssessText.updateDetail(db) {
                            Text(detail).font(.caption).foregroundStyle(.secondary).monospacedDigit()
                        }
                    }
                }
            } else {
                HStack { ProgressView().controlSize(.small); Text("Reading the CVE database…") }
            }
            SecureField("NVD API key (optional)", text: $nvdKey)
                .help("Optional. NVD works without a key, only slower. The key is sent for this update only and isn’t saved.")
                .autocorrectionDisabled()
            HStack {
                if model.cveDb?.updating == true {
                    Button("Cancel Update") { model.cancelCveUpdate() }
                } else {
                    Button("Update CVE Database") {
                        model.updateCveDb(nvdApiKey: nvdKey)
                        nvdKey = ""
                    }
                    .help("Downloads the NVD and CISA KEV data. Needs internet access.")
                }
            }
        } header: {
            Text("CVE database")
        } footer: {
            Text("The NVD API key is optional. Without one NVD still works, only slower. The key is used for this update and is not saved.")
                .foregroundStyle(.secondary)
        }
    }

    // MARK: Run

    private func runSection(_ e: Engagement) -> some View {
        Section {
            if let s = model.status, s.engagementId == e.id {
                LabeledContent("Status") {
                    switch s.state {
                    case "running": Label("Running", systemImage: "dot.radiowaves.left.and.right")
                    case "cancelled": Label("Cancelled", systemImage: "xmark.circle")
                    default: Label("Done", systemImage: "checkmark.circle")
                    }
                }
                if s.isRunning {
                    ProgressView(value: Double(s.deviceDone), total: Double(max(s.deviceTotal, 1))) {
                        Text("\(s.deviceDone) of \(s.deviceTotal) devices, \(s.findingCount) findings so far")
                            .monospacedDigit()
                    }
                } else {
                    LabeledContent("Devices", value: "\(s.deviceDone) of \(s.deviceTotal)")
                    LabeledContent("Findings", value: "\(s.findingCount)")
                }
            }
            HStack {
                if model.isRunning {
                    Button("Cancel Assessment") { model.cancelAssessment() }
                } else {
                    Button("Run Assessment") { model.startAssessment() }
                        .disabled(model.runBlockedReason != nil || model.isStarting)
                }
            }
            if let why = model.runBlockedReason, !model.isRunning {
                Label(why, systemImage: "info.circle").foregroundStyle(.secondary)
            }
            if let err = model.runError, err != model.runBlockedReason {
                Label(err, systemImage: "exclamationmark.triangle").foregroundStyle(.red).textSelection(.enabled)
            }
        } header: {
            Text("Assessment")
        } footer: {
            Text("Runs on the network you are connected to now, against the devices from the latest scan on the Devices page. It stops if you leave that network.")
                .foregroundStyle(.secondary)
        }
    }

    // MARK: Findings

    @ViewBuilder private var findingsSections: some View {
        let sure = model.confirmedAndLikely
        let maybe = model.potential
        if sure.isEmpty, maybe.isEmpty {
            Section("Findings") {
                Text(model.status?.engagementId == model.selectedEngagementID && model.status?.isRunning == false
                     ? "No findings. This is only as complete as the CVE database."
                     : "No findings yet. Run an assessment.")
                    .foregroundStyle(.secondary)
            }
        } else {
            if !sure.isEmpty {
                Section("Confirmed and likely") { findingRows(sure) }
            }
            if !maybe.isEmpty {
                Section {
                    findingRows(maybe)
                } header: {
                    Text("Potential — needs confirmation")
                } footer: {
                    Text("These might apply. netsec could not verify them on the device.")
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func findingRows(_ items: [AssessFinding]) -> some View {
        ForEach(items) { f in
            FindingRow(finding: f, selected: selection == f.id) { model.acknowledge(f) }
                .contentShape(Rectangle())
                .onTapGesture { selection = f.id }
        }
    }

    // MARK: Report

    private func openReport() {
        guard let e = model.selectedEngagement else { return }
        fetchingReport = true
        model.fetchReport(e.id) { result in
            fetchingReport = false
            switch result {
            case .success(let html): report = ReportContent(html: html, client: e.client)
            case .failure(let err): model.reportFailed(err.message)
            }
        }
    }
}

struct FindingRow: View {
    let finding: AssessFinding
    let selected: Bool
    let onAcknowledge: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                SeverityLabel(severity: finding.severity)
                if let label = finding.sourceLabel { SourceCapsule(label: label) }
            }
            .frame(width: 92, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title)
                    .fontWeight(finding.isAcknowledged ? .regular : .semibold)
                    .foregroundStyle(finding.isAcknowledged ? .secondary : .primary)
                // Each item stays whole; when the line is too narrow, whole items move to the next line.
                WrappingRow(spacing: 8, lineSpacing: 2) {
                    Text(finding.port.map { "\(finding.deviceIp):\($0)" } ?? finding.deviceIp).monospaced()
                    if let cve = finding.cveId { Text(cve).monospaced() }
                    if finding.kev {
                        Label("Known exploited", systemImage: "flame.fill")
                            .foregroundStyle(.red)
                            .help("Listed in CISA’s Known Exploited Vulnerabilities catalogue")
                    }
                    if let label = finding.epssLabel {
                        Text(label).monospacedDigit()
                            .help("Probability of exploitation in the next 30 days (EPSS, FIRST.org)")
                    }
                    Label(finding.confidence.label, systemImage: finding.confidence.symbol)
                        .help(finding.confidence.help)
                }
                .lineLimit(1)
                .font(.callout)
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            if finding.isAcknowledged {
                Label("Acknowledged", systemImage: "checkmark").font(.callout).foregroundStyle(.secondary)
            } else {
                Button("Acknowledge", action: onAcknowledge)
                    .help("Mark this finding as seen. It stays in the report as acknowledged.")
            }
        }
        .padding(.vertical, 2)
        .listRowBackground(selected ? Color.accentColor.opacity(0.12) : nil)
        .accessibilityElement(children: .contain)
    }
}

/// Which imported tool reported a finding, as a small capsule next to the severity.
struct SourceCapsule: View {
    let label: String

    var body: some View {
        Text(label)
            .font(.caption2)
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(.quaternary, in: Capsule())
            .help("Reported by \(label) in an imported file. netsec did not check it.")
    }
}

/// Lays items out left to right at their ideal width and starts a new line when the next
/// item does not fit, so no item is ever squeezed into breaking mid-word.
struct WrappingRow: Layout {
    var spacing: CGFloat = 8
    var lineSpacing: CGFloat = 2

    private func lines(_ subviews: Subviews, width: CGFloat) -> [[(index: Int, size: CGSize)]] {
        var lines: [[(index: Int, size: CGSize)]] = [[]]
        var x: CGFloat = 0
        for (i, v) in subviews.enumerated() {
            let size = v.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width {
                lines.append([])
                x = 0
            }
            lines[lines.count - 1].append((i, size))
            x += size.width + spacing
        }
        return lines
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let ls = lines(subviews, width: proposal.width ?? .infinity)
        let widths = ls.map { $0.reduce(0) { $0 + $1.size.width } + spacing * CGFloat(max($0.count - 1, 0)) }
        let heights = ls.map { $0.map(\.size.height).max() ?? 0 }
        return CGSize(width: widths.max() ?? 0,
                      height: heights.reduce(0, +) + lineSpacing * CGFloat(max(ls.count - 1, 0)))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for line in lines(subviews, width: bounds.width) {
            let height = line.map(\.size.height).max() ?? 0
            var x = bounds.minX
            for item in line {
                // An item wider than the whole line is clipped to it (and truncates) instead of overflowing.
                let w = min(item.size.width, bounds.width)
                subviews[item.index].place(at: CGPoint(x: x, y: y + (height - item.size.height) / 2),
                                           proposal: ProposedViewSize(width: w, height: item.size.height))
                x += w + spacing
            }
            y += height + lineSpacing
        }
    }
}

struct FindingInspector: View {
    let finding: AssessFinding?

    var body: some View {
        if let f = finding {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            SeverityLabel(severity: f.severity).font(.callout)
                            if let label = f.sourceLabel { SourceCapsule(label: label) }
                        }
                        Text(f.title).font(.headline)
                    }
                    .padding(.vertical, 4)
                }
                Section {
                    LabeledContent("Device", value: f.deviceIp)
                    if let p = f.port { LabeledContent("Port", value: "\(p)") }
                    if let c = f.cveId { LabeledContent("CVE", value: c) }
                    if !f.cves.isEmpty {
                        LabeledContent("CVEs") { Text(f.cves.joined(separator: ", ")).monospaced().textSelection(.enabled) }
                    }
                    if let s = f.cvss { LabeledContent("CVSS", value: String(format: "%.1f", s)) }
                    LabeledContent("Confidence", value: f.confidence.label)
                    if f.kev { LabeledContent("Known exploited", value: "Yes") }
                    if f.fixFirst { LabeledContent("Priority", value: "Fix first") }
                    if let detail = f.epssDetail { LabeledContent("EPSS", value: detail) }
                    if !f.sources.isEmpty { LabeledContent("Sources", value: f.sources.joined(separator: ", ")) }
                    LabeledContent("First seen", value: Date(ms: f.firstSeenMs), format: .dateTime)
                    LabeledContent("Last seen", value: Date(ms: f.lastSeenMs), format: .dateTime)
                }
                if !f.evidence.isEmpty {
                    Section("Evidence") { Text(f.evidence).textSelection(.enabled) }
                }
                if !f.remediationSteps.isEmpty {
                    Section {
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
                    } header: {
                        Text("What to do")
                    } footer: {
                        if f.remediationSteps.count > 1 {
                            Text("General hardening steps. netsec does not sign in to devices, so check each step against the device.")
                        }
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Finding Selected", systemImage: "checklist",
                                   description: Text("Choose a finding to see the evidence and what to do."))
        }
    }
}
