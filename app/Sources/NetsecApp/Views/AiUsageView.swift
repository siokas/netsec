import NetsecKit
import SwiftUI

/// The AI Usage page: an engagement's timed samples of which devices used which AI services.
/// (`AiUsagePage`, as `AiUsageView` is the daemon's reply.)
struct AiUsagePage: View {
    private enum Sheet: Identifiable {
        case start(Engagement)
        case export(Engagement, sampleID: String)
        case report(html: String, client: String)

        var id: String {
            switch self {
            case .start: "start"
            case .export: "export"
            case .report: "report"
            }
        }
    }

    private struct Deletion {
        let engagementID: String
        let sampleID: String
    }

    @Environment(NetworkStore.self) private var store
    @State private var engagementID: String?
    /// The selected table row: a service id, or a device and service id.
    @State private var selection: String?
    @State private var grouping = AiGrouping.device
    @SceneStorage("aiUsage.inspector") private var showInspector = true
    @State private var sheet: Sheet?
    @State private var confirmStop = false
    @State private var deleting: Deletion?
    @State private var fetchingReport = false
    @State private var reportError: String?

    private var model: AiUsageModel { store.aiUsage }

    private var engagement: Engagement? {
        store.assess.engagements.first { $0.id == engagementID }
    }

    /// The reply for the engagement on screen.
    private var shown: AiUsageView? {
        model.view?.engagementId == engagementID ? model.view : nil
    }

    private var sample: AiSample? { shown == nil ? nil : model.selectedSample }

    private var loadKey: String {
        "\(engagementID ?? "")|\(store.client.state.isConnected)|\(model.supported == true)"
    }

    private var selectedServiceID: String? {
        selection.map { AiTableRow.serviceID(of: $0) }
    }

    private func isRunning(_ s: AiSample) -> Bool {
        s.state == "running" || s.id == model.view?.running?.sampleId
    }

    var body: some View {
        content
            .navigationTitle("AI Usage")
            .navigationSubtitle(engagement?.client ?? "")
            .toolbar {
                ToolbarItemGroup {
                    Button { if let e = engagement { sheet = .start(e) } } label: {
                        Label("Start Sample…", systemImage: "play")
                    }
                    .help("Start a timed sample on a switch mirror port")
                    .disabled(engagement == nil || shown == nil || shown?.unavailable != nil
                              || shown?.running != nil)
                    Button { askDelete() } label: { Label("Delete Sample…", systemImage: "trash") }
                        .help("Delete the selected sample. A running sample has to be stopped first.")
                        .disabled(sample.map(isRunning) ?? true)
                    Button {
                        if let e = engagement, let s = sample { sheet = .export(e, sampleID: s.id) }
                    } label: { Label("Export AI Usage Report…", systemImage: "doc.richtext") }
                        .help("View the report of the selected sample and save it as PDF or HTML")
                        .disabled(sample == nil || fetchingReport || shown?.unavailable != nil)
                }
                ToolbarSpacer()
                ToolbarItem {
                    Button { showInspector.toggle() } label: { Label("Details", systemImage: "sidebar.trailing") }
                        .help("Show or hide service details")
                }
            }
            .inspector(isPresented: $showInspector) {
                AiServiceInspector(view: shown, sample: sample, serviceID: selectedServiceID)
                    .inspectorColumnWidth(min: 260, ideal: 300, max: 420)
            }
            .sheet(item: $sheet) { sheet in
                switch sheet {
                case .start(let e): AiSampleSheet(engagement: e)
                case .export(let e, let sampleID):
                    AiExportSheet { names in export(e, sampleID: sampleID, showDeviceNames: names) }
                case .report(let html, let client): ReportSheet(html: html, client: client, kind: "AI-Usage")
                }
            }
            .confirmationDialog("Stop the running sample?", isPresented: $confirmStop, titleVisibility: .visible) {
                Button("Stop Sample", role: .destructive) { model.stop() }
            } message: {
                Text("What was counted is kept. A stopped sample can’t be resumed.")
            }
            .confirmationDialog("Delete this sample?",
                                isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                                titleVisibility: .visible, presenting: deleting) { d in
                Button("Delete Sample", role: .destructive) {
                    model.delete(engagement: d.engagementID, sampleId: d.sampleID)
                }
            } message: { _ in
                Text("Its counts are removed, and this can’t be undone.")
            }
            .alert("Couldn’t create the AI usage report",
                   isPresented: Binding(get: { reportError != nil }, set: { if !$0 { reportError = nil } })) {
                Button("OK") {}
            } message: {
                Text(reportError ?? "")
            }
            .task(id: store.client.state.isConnected) {
                if store.client.state.isConnected, store.assess.supported == true { store.assess.refresh() }
            }
            .task(id: loadKey) {
                guard model.supported == true, store.client.state.isConnected else { return }
                if engagementID == nil || engagement == nil {
                    engagementID = store.assess.selectedEngagementID ?? store.assess.engagements.first?.id
                }
                if let id = engagementID { model.load(engagement: id) }
            }
            // Reloads a running sample; cancelled when the page goes away.
            .task { await model.poll() }
            .onChange(of: store.assess.engagements) { _, list in
                if engagementID == nil { engagementID = store.assess.selectedEngagementID ?? list.first?.id }
            }
            .onChange(of: engagementID) { selection = nil; model.clearError() }
            .onChange(of: model.selectedSampleID) { selection = nil }
            .onChange(of: grouping) { selection = nil }
    }

    // MARK: Content

    @ViewBuilder private var content: some View {
        if model.supported != true {
            ContentUnavailableView("No AI Usage Page", systemImage: "sparkles",
                                   description: Text("This daemon doesn’t offer AI usage samples, or they are turned off."))
        } else if !store.client.state.isConnected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("BACKLOG netsec samples AI usage once the netsecd daemon is running."))
        } else if store.assess.engagements.isEmpty {
            ContentUnavailableView("No Engagements", systemImage: "sparkles",
                                   description: Text("Create an engagement on the Assessment page first."))
        } else if let why = shown?.unavailable {
            ContentUnavailableView("AI Usage Unavailable", systemImage: "exclamationmark.triangle",
                                   description: Text(why))
        } else {
            VStack(spacing: 0) {
                header
                Divider()
                if let shown {
                    samples(shown)
                } else if let error = model.actionError {
                    ContentUnavailableView("Couldn’t Load AI Usage", systemImage: "exclamationmark.triangle",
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
                if fetchingReport {
                    ProgressView().controlSize(.small).accessibilityLabel("Creating the report")
                }
            }
            if let shown, shown.catalogueStatus == "draft" {
                Label("The AI service list is a draft (version \(shown.catalogueVersion)).",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.yellow.opacity(0.18), in: RoundedRectangle(cornerRadius: 8))
            }
            if shown != nil, let error = model.actionError {
                HStack {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .textSelection(.enabled)
                    Spacer()
                    Button("Dismiss") { model.clearError() }
                }
                .font(.callout)
                .padding(8)
                .background(Color.red.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
            }
            if let running = shown?.running { runningCard(running) }
            if shown != nil { limits }
        }
        .padding(12)
    }

    /// The same lines as in the report.
    private var limits: some View {
        DisclosureGroup("Limits") {
            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(AiUsageModel.limits, id: \.self) { line in
                        Label(line, systemImage: "info.circle")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }
            .frame(height: 160)
        }
        .font(.callout)
    }

    private func runningCard(_ r: AiRunning) -> some View {
        let client = store.assess.engagements.first { $0.id == r.engagementId }?.client
        return GroupBox {
            HStack(alignment: .top, spacing: 20) {
                figure("Interface", r.interface)
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let now = Int64(context.date.timeIntervalSince1970 * 1000)
                    HStack(spacing: 20) {
                        figure("Elapsed", AiUsageModel.timeText(ms: now - r.startedMs))
                        figure("Remaining", AiUsageModel.timeText(ms: r.plannedEndMs - now))
                    }
                }
                figure("Devices", r.totals.devices.formatted())
                figure("Matched connections", r.totals.connectionsMatched.formatted())
                figure("Dropped packets", r.totals.captureDropped.formatted())
                Spacer()
                Button("Stop…") { confirmStop = true }
                    .help("Stop the running sample")
                    .disabled(model.isBusy)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(4)
        } label: {
            Label(r.engagementId == engagementID
                  ? "Sample running" : "Sample running for \(client ?? "another engagement")",
                  systemImage: "dot.radiowaves.left.and.right")
        }
    }

    private func figure(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).fontWeight(.semibold).monospacedDigit()
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func samples(_ view: AiUsageView) -> some View {
        if view.samples.isEmpty {
            ContentUnavailableView {
                Label("No Samples", systemImage: "sparkles")
            } description: {
                Text("A sample counts which devices used which AI services, from a switch mirror port.")
            } actions: {
                Button("Start Sample…") { if let e = engagement { sheet = .start(e) } }
                    .disabled(engagement == nil || view.running != nil)
            }
        } else {
            sampleTable(view.samples)
                .frame(height: 140)
            Divider()
            if let sample {
                AiSampleDetail(view: view, sample: sample, grouping: $grouping, selection: $selection,
                               loadFailed: model.actionError != nil)
                    .id(sample.id)
            }
        }
    }

    private func sampleTable(_ list: [AiSample]) -> some View {
        Table(list, selection: Binding(get: { model.selectedSampleID },
                                       set: { if let id = $0 { model.select(sampleId: id) } })) {
            TableColumn("Date") { s in
                Text(Date(ms: s.startedMs).formatted(date: .abbreviated, time: .shortened))
            }
            TableColumn("Interface") { s in Text(s.interface) }
            TableColumn("State") { s in Text(AiUsageModel.stateLabel(s.state)) }
            TableColumn("Devices") { s in Text(s.totals.devices.formatted()).monospacedDigit() }
                .alignment(.trailing)
            TableColumn("Matched Connections") { s in
                Text(s.totals.connectionsMatched.formatted()).monospacedDigit()
            }
            .alignment(.trailing)
        }
        .onDeleteCommand { askDelete() }
    }

    private func askDelete() {
        guard let engagementID, let s = sample, !isRunning(s) else { return }
        deleting = Deletion(engagementID: engagementID, sampleID: s.id)
    }

    private func export(_ e: Engagement, sampleID: String, showDeviceNames: Bool) {
        fetchingReport = true
        Task {
            let result = await model.report(engagement: e.id, sampleId: sampleID, showDeviceNames: showDeviceNames)
            fetchingReport = false
            switch result {
            case .success(let html): sheet = .report(html: html, client: e.client)
            case .failure(let err): reportError = err.message
            }
        }
    }
}

/// Asked before the report is made. Names are off each time it opens.
private struct AiExportSheet: View {
    let onExport: (_ showDeviceNames: Bool) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var showDeviceNames = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Export AI Usage Report").font(.headline)
            Toggle("Show device names", isOn: $showDeviceNames)
            Text(showDeviceNames
                 ? "The report names each device, or gives its address. Names can identify people."
                 : "With names off, the report replaces devices with “Device N”.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Create Report") {
                    dismiss()
                    onExport(showDeviceNames)
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
    }
}

private enum AiGrouping: Hashable {
    case device, service
}

/// A line of either table.
private struct AiTableRow: Identifiable {
    let id: String
    let service: String
    var devices = 0
    let connections: UInt64
    let lookups: UInt64
    let bytesUp: UInt64
    let bytesDown: UInt64
    let approval: String

    /// A device table's row id is "device\nservice"; a service table's is the service.
    static func serviceID(of rowID: String) -> String {
        rowID.split(separator: "\n").last.map(String.init) ?? rowID
    }
}

/// The selected sample: its totals and notes, then its rows by device or by service.
private struct AiSampleDetail: View {
    let view: AiUsageView
    let sample: AiSample
    @Binding var grouping: AiGrouping
    @Binding var selection: String?
    let loadFailed: Bool
    /// Empty keeps the model's order: most uploaded first, not approved services first.
    @State private var sortOrder: [KeyPathComparator<AiTableRow>] = []

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                Picker("Group rows", selection: $grouping) {
                    Text("By device").tag(AiGrouping.device)
                    Text("By service").tag(AiGrouping.service)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                Text(totals).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                if sample.byAddressOnly {
                    Label("Devices are identified by address only on this sample.", systemImage: "info.circle")
                        .font(.callout)
                }
                if let notice = AiUsageModel.rowsNotice(sample) {
                    Label("Rows: \(notice). Device and service figures cover only the rows shown.",
                          systemImage: "info.circle")
                        .font(.callout)
                }
                if let notice = AiUsageModel.numbersNotice(sample), !sample.rows.isEmpty {
                    Label(notice, systemImage: "info.circle")
                        .font(.callout)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)

            if sample.rows.isEmpty {
                if sample.rowsTotal == 0 {
                    let empty = AiUsageModel.emptyText(sample)
                    ContentUnavailableView(empty.title, systemImage: "sparkles",
                                           description: Text(empty.description))
                } else if loadFailed {
                    ContentUnavailableView("Rows Not Loaded", systemImage: "exclamationmark.triangle")
                } else {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            } else if grouping == .device {
                deviceTable
            } else {
                serviceTable
            }
        }
    }

    private var totals: String {
        let t = sample.totals
        var parts = ["Devices: \(t.devices.formatted())",
                     "connections to public addresses on port 443: \(t.connectionsSeen.formatted())",
                     "matched: \(t.connectionsMatched.formatted())",
                     "dropped packets: \(t.captureDropped.formatted())"]
        if t.sharedAddress > 0 { parts.append("not counted (shared address): \(t.sharedAddress.formatted())") }
        if t.ipv6Unattributed > 0 { parts.append("IPv6 not attributed: \(t.ipv6Unattributed.formatted())") }
        if t.overLimit > 0 { parts.append("not counted (limit reached): \(t.overLimit.formatted())") }
        return parts.joined(separator: " · ")
    }

    private func serviceName(_ id: String) -> String {
        view.services.first { $0.id == id }?.name ?? id
    }

    private func title(_ g: AiDeviceGroup) -> String {
        "\(AiUsageModel.deviceTitle(g, in: sample)) — \(g.connections.formatted()) connections, \(AiUsageModel.bytes(g.bytesUp)) uploaded, \(AiUsageModel.bytes(g.bytesDown)) downloaded"
    }

    private func rows(_ g: AiDeviceGroup) -> [AiTableRow] {
        g.rows.map { r in
            AiTableRow(id: "\(r.device)\n\(r.serviceId)", service: serviceName(r.serviceId),
                       connections: r.connections, lookups: r.lookups, bytesUp: r.bytesUp,
                       bytesDown: r.bytesDown,
                       approval: AiUsageModel.approvalLabel(view.approved[r.serviceId]))
        }
        .sorted(using: sortOrder)
    }

    private var deviceTable: some View {
        Table(of: AiTableRow.self, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Service", value: \.service) { r in Text(r.service).lineLimit(1).help(r.service) }
                .width(min: 120, ideal: 180)
            TableColumn("Connections", value: \.connections) { r in number(r.connections.formatted()) }
                .alignment(.trailing)
            TableColumn("Lookups", value: \.lookups) { r in number(r.lookups.formatted()) }
                .alignment(.trailing)
            TableColumn("Uploaded", value: \.bytesUp) { r in number(AiUsageModel.bytes(r.bytesUp)) }
                .alignment(.trailing)
            TableColumn("Downloaded", value: \.bytesDown) { r in number(AiUsageModel.bytes(r.bytesDown)) }
                .alignment(.trailing)
            TableColumn("Approval", value: \.approval) { r in Text(r.approval) }
        } rows: {
            ForEach(AiUsageModel.byDevice(sample)) { group in
                Section(title(group)) {
                    ForEach(rows(group)) { TableRow($0) }
                }
            }
        }
    }

    private var serviceTable: some View {
        let rows = AiUsageModel.byService(sample, services: view.services, approved: view.approved).map { g in
            AiTableRow(id: g.serviceId, service: g.service?.name ?? g.serviceId, devices: g.devices,
                       connections: g.connections, lookups: g.lookups, bytesUp: g.bytesUp,
                       bytesDown: g.bytesDown, approval: AiUsageModel.approvalLabel(g.approval))
        }
        .sorted(using: sortOrder)
        return Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Service", value: \.service) { r in Text(r.service).lineLimit(1).help(r.service) }
                .width(min: 120, ideal: 180)
            TableColumn("Devices", value: \.devices) { r in number(r.devices.formatted()) }
                .alignment(.trailing)
            TableColumn("Connections", value: \.connections) { r in number(r.connections.formatted()) }
                .alignment(.trailing)
            TableColumn("Lookups", value: \.lookups) { r in number(r.lookups.formatted()) }
                .alignment(.trailing)
            TableColumn("Uploaded", value: \.bytesUp) { r in number(AiUsageModel.bytes(r.bytesUp)) }
                .alignment(.trailing)
            TableColumn("Downloaded", value: \.bytesDown) { r in number(AiUsageModel.bytes(r.bytesDown)) }
                .alignment(.trailing)
            TableColumn("Approval", value: \.approval) { r in Text(r.approval) }
        }
    }

    private func number(_ text: String) -> some View {
        Text(text).monospacedDigit()
    }
}

/// The selected service: who makes it, and the client's answer about it.
private struct AiServiceInspector: View {
    let view: AiUsageView?
    let sample: AiSample?
    let serviceID: String?
    @Environment(NetworkStore.self) private var store

    var body: some View {
        if let view, let serviceID {
            let service = view.services.first { $0.id == serviceID }
            Form {
                Section(service?.name ?? serviceID) {
                    if let service {
                        LabeledContent("Vendor", value: service.vendor)
                        LabeledContent("Kind", value: AiUsageModel.kindLabel(service.kind))
                    } else {
                        Text("This service is no longer in the list.").foregroundStyle(.secondary)
                    }
                    if let sample {
                        LabeledContent("Devices in this sample",
                                       value: Set(sample.rows.filter { $0.serviceId == serviceID }.map(\.device)).count.formatted())
                    }
                }
                Section {
                    Picker("Approval", selection: Binding<Bool?>(
                        get: { view.approved[serviceID] },
                        set: { store.aiUsage.setApproved(engagement: view.engagementId, serviceId: serviceID, approved: $0) })) {
                        ForEach([Bool?.some(true), .some(false), .none], id: \.self) { answer in
                            Text(AiUsageModel.approvalLabel(answer)).tag(answer)
                        }
                    }
                    .pickerStyle(.radioGroup)
                    .disabled(service == nil || store.aiUsage.isBusy)
                } footer: {
                    Text("The client’s answer. It applies to every sample of this engagement.")
                        .foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Service Selected", systemImage: "sparkles",
                                   description: Text("Choose a row to see the service and record the client’s approval."))
        }
    }
}
