import NetsecKit
import SwiftUI

/// A coloured status label. The text is always shown; colour only adds to it.
struct Nis2StatusBadge: View {
    let status: String

    private var color: Color {
        switch status {
        case "met": .green
        case "partly_met": .yellow
        case "not_met": .red
        default: .gray
        }
    }

    var body: some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(Nis2Text.statusLabel(status)).font(.caption).fontWeight(.medium)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(color.opacity(0.18), in: Capsule())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Status: \(Nis2Text.statusLabel(status))")
    }
}

struct Nis2View: View {
    @Environment(NetworkStore.self) private var store
    @State private var engagementID: String?
    @State private var selection: String?
    @SceneStorage("nis2.inspector") private var showInspector = true
    @State private var report: ReportContent?
    @State private var fetchingReport = false
    @State private var reportError: String?

    private var model: Nis2Model { store.nis2 }

    struct ReportContent: Identifiable {
        let id = UUID()
        let html: String
        let client: String
    }

    private var engagement: Engagement? {
        store.assess.engagements.first { $0.id == engagementID }
    }

    private var selectedControl: Nis2Control? {
        model.snapshot?.controls.first { $0.id == selection }
    }

    private var loadKey: String {
        "\(engagementID ?? "")|\(store.client.state.isConnected)|\(model.supported == true)"
    }

    var body: some View {
        content
            .navigationTitle("NIS2")
            .navigationSubtitle(engagement?.client ?? "")
            .toolbar {
                ToolbarItemGroup {
                    Button { openReport() } label: { Label("Export NIS2 Report…", systemImage: "doc.richtext") }
                        .help("View the NIS2 readiness report and save it as PDF or HTML")
                        .disabled(engagement == nil || fetchingReport || model.snapshot == nil)
                }
                ToolbarSpacer()
                ToolbarItem {
                    Button { showInspector.toggle() } label: { Label("Details", systemImage: "sidebar.trailing") }
                        .help("Show or hide control details")
                }
            }
            .inspector(isPresented: $showInspector) {
                Nis2Inspector(control: selectedControl)
                    .inspectorColumnWidth(min: 300, ideal: 360, max: 480)
            }
            .sheet(item: $report) { r in ReportSheet(html: r.html, client: r.client, kind: "NIS2-Readiness") }
            .task(id: store.client.state.isConnected) {
                if store.client.state.isConnected, store.assess.supported == true { store.assess.refresh() }
            }
            .task(id: loadKey) {
                guard model.supported == true, store.client.state.isConnected else { return }
                if engagementID == nil || engagement == nil {
                    engagementID = store.assess.selectedEngagementID ?? store.assess.engagements.first?.id
                }
                if let id = engagementID { model.load(id) }
            }
            .onChange(of: store.assess.engagements) { _, list in
                if engagementID == nil { engagementID = store.assess.selectedEngagementID ?? list.first?.id }
            }
            .onChange(of: engagementID) { selection = nil; model.clearError() }
            .onChange(of: selection) { model.clearError() }
            .alert("Couldn’t create the NIS2 report",
                   isPresented: Binding(get: { reportError != nil }, set: { if !$0 { reportError = nil } })) {
                Button("OK") {}
            } message: {
                Text(reportError ?? "")
            }
    }

    @ViewBuilder private var content: some View {
        if model.supported != true {
            ContentUnavailableView("No NIS2 Page", systemImage: "checkmark.seal",
                                   description: Text("This daemon doesn’t offer NIS2 readiness, or it is turned off."))
        } else if !store.client.state.isConnected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("BACKLOG netsec shows NIS2 readiness once the netsecd daemon is running."))
        } else if store.assess.engagements.isEmpty {
            ContentUnavailableView("No Engagements", systemImage: "checkmark.seal",
                                   description: Text("Create an engagement on the Assessment page first."))
        } else {
            VStack(spacing: 0) {
                header
                Divider()
                if let snapshot = model.snapshot, snapshot.engagementId == engagementID {
                    list(snapshot)
                } else if let error = model.actionError {
                    ContentUnavailableView("Couldn’t Load NIS2", systemImage: "exclamationmark.triangle",
                                           description: Text(error))
                } else {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Picker("Engagement", selection: $engagementID) {
                    ForEach(store.assess.engagements) { e in Text(e.client).tag(Optional(e.id)) }
                }
                .frame(maxWidth: 320)
                Spacer()
            }
            if model.snapshot?.draft == true {
                Label("Draft catalogue: control wording has not been legally reviewed.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.yellow.opacity(0.18), in: RoundedRectangle(cornerRadius: 8))
            }
            if model.snapshot != nil { summary }
        }
        .padding(12)
    }

    private var summary: some View {
        let counts = model.counts
        return HStack(spacing: 8) {
            ForEach(["met", "partly_met", "not_met", "not_applicable", "not_assessed", "not_answered"], id: \.self) { s in
                if let n = counts[s], n > 0 {
                    HStack(spacing: 4) {
                        Text("\(n)").fontWeight(.semibold).monospacedDigit()
                        Nis2StatusBadge(status: s)
                    }
                }
            }
            Spacer()
        }
        .accessibilityElement(children: .contain)
    }

    private func list(_ snapshot: Nis2Snapshot) -> some View {
        List(selection: $selection) {
            ForEach(snapshot.measures) { m in
                let rows = model.controls(in: m.id)
                if !rows.isEmpty {
                    Section("\(m.article) \(m.title)") {
                        ForEach(rows) { c in Nis2Row(control: c).tag(c.id) }
                    }
                }
            }
        }
    }

    private func openReport() {
        guard let e = engagement else { return }
        fetchingReport = true
        model.report { result in
            fetchingReport = false
            switch result {
            case .success(let html): report = ReportContent(html: html, client: e.client)
            case .failure(let err): reportError = err.message
            }
        }
    }
}

struct Nis2Row: View {
    let control: Nis2Control

    var body: some View {
        HStack(spacing: 8) {
            Text(control.title).lineLimit(2)
            if control.kind == "auto" {
                tag("Auto")
                if control.answer != nil { tag("Override") }
            }
            Spacer()
            Nis2StatusBadge(status: control.effective)
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }

    private func tag(_ text: String) -> some View {
        Text(text)
            .font(.caption2)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .overlay(Capsule().stroke(.secondary.opacity(0.5)))
    }
}

struct Nis2Inspector: View {
    let control: Nis2Control?

    private static let gapStatuses: Set<String> = ["not_met", "partly_met", "not_answered", "not_assessed"]

    var body: some View {
        if let control {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(control.title).font(.headline)
                    Nis2StatusBadge(status: control.effective)
                    if Self.gapStatuses.contains(control.effective) {
                        Text("Gap priority: \(Nis2Text.priorityLabel(control))")
                            .font(.callout).foregroundStyle(.secondary)
                            .help("The gap register is ordered by this priority. Unanswered automatic controls take it from their computed status.")
                    }
                    if control.kind == "auto" {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Checked automatically").font(.subheadline).fontWeight(.semibold)
                            Text(control.question).foregroundStyle(.secondary)
                            HStack {
                                Text("Computed status:").foregroundStyle(.secondary)
                                Nis2StatusBadge(status: control.auto?.status ?? "not_assessed")
                            }
                            if let auto = control.auto, !auto.evidence.isEmpty {
                                // Lines can repeat (two findings with the same text): identified by position.
                                ForEach(Array(auto.evidence.enumerated()), id: \.offset) { _, line in
                                    Text("• \(line)").font(.callout).textSelection(.enabled)
                                }
                            } else {
                                Text("No stored results to check yet.").font(.callout).foregroundStyle(.secondary)
                            }
                            if let ms = control.auto?.asOfMs {
                                Text("As of \(Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .shortened))")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    } else {
                        Text(control.question)
                    }
                    if let guidance = control.guidance {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Guidance").font(.subheadline).fontWeight(.semibold)
                            Text(guidance).foregroundStyle(.secondary)
                        }
                    }
                    Divider()
                    Nis2AnswerForm(control: control)
                        .id("\(control.id)|\(control.answer?.updatedMs ?? 0)|\(control.answer == nil)")
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } else {
            ContentUnavailableView("No Control Selected", systemImage: "checkmark.seal",
                                   description: Text("Choose a control to see what was checked and to record an answer."))
        }
    }
}
