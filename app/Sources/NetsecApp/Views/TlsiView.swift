import AppKit
import NetsecKit
import SwiftUI
import UniformTypeIdentifiers

private enum TlsiTab: String, CaseIterable, Identifiable {
    case setup, exchanges
    var id: Self { self }
    var title: String { self == .setup ? "Setup" : "Exchanges" }
}

/// TLS Inspection: set up the certificate, choose the apps to read, and look at their HTTPS exchanges.
struct TlsiView: View {
    @Environment(NetworkStore.self) private var store
    @SceneStorage("tlsi.tab") private var tab: TlsiTab = .setup
    @SceneStorage("tlsi.inspector") private var showInspector = true
    @State private var selection: UInt64?
    @State private var confirmRemove = false
    @State private var confirmClear = false
    @State private var checking = false

    private var model: TlsiModel { store.tlsi }

    var body: some View {
        content
            .navigationTitle("TLS Inspection")
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Picker("View", selection: $tab) {
                        ForEach(TlsiTab.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .disabled(model.supported != true)
                }
                if model.isActive {
                    ToolbarItem { InspectionBadge() }
                }
                if tab == .exchanges, model.supported == true {
                    ToolbarItemGroup {
                        Button { exportHAR() } label: { Label("Export HAR…", systemImage: "square.and.arrow.up") }
                            .help("Save the exchanges as a HAR file")
                            .disabled(model.exchanges.isEmpty)
                        Button { confirmClear = true } label: { Label("Clear", systemImage: "trash") }
                            .help("Delete the stored exchanges")
                            .disabled(model.exchanges.isEmpty)
                    }
                    ToolbarSpacer()
                    ToolbarItem {
                        Button { showInspector.toggle() } label: { Label("Details", systemImage: "sidebar.trailing") }
                            .help("Show or hide the exchange details")
                    }
                }
            }
            .alert("TLS Inspection", isPresented: Binding(get: { model.actionError != nil }, set: { if !$0 { model.clearErrors() } })) {
                Button("OK") {}
            } message: {
                Text(model.actionError ?? "")
            }
            .confirmationDialog("Remove the certificate?", isPresented: $confirmRemove, titleVisibility: .visible) {
                Button("Remove Certificate", role: .destructive) { model.removeCa() }
            } message: {
                Text(TlsiText.removeExplanation)
            }
            .confirmationDialog("Delete the stored exchanges?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Clear Exchanges", role: .destructive) { model.clearExchanges(); selection = nil }
            } message: {
                Text("They are only kept in memory. This can’t be undone.")
            }
            .task(id: store.client.state.isConnected) {
                guard store.client.state.isConnected, model.supported == true else { return }
                model.refresh()
                model.startWatching()
            }
            // Trust is the user's: check it when the page opens, when the certificate changes and when the app comes back.
            .task(id: model.caPem) { await recheckTrust() }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                Task { await recheckTrust() }
            }
    }

    @ViewBuilder private var content: some View {
        if model.supported == false {
            ContentUnavailableView("Needs a Newer Daemon", systemImage: "lock.shield",
                                   description: Text(TlsiText.unsupported))
        } else if !store.client.state.isConnected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("TLS inspection works once the netsecd daemon is running."))
        } else {
            switch tab {
            case .setup:
                TlsiSetup(checking: checking, recheck: { Task { await recheckTrust() } },
                          exportCert: exportCert, removeCert: { confirmRemove = true })
            case .exchanges:
                ExchangesTab(selection: $selection)
                    .task { await model.poll() }
                    .inspector(isPresented: $showInspector) {
                        Group {
                            if let ex = model.exchanges.first(where: { $0.id == selection }) {
                                ExchangeDetail(exchange: ex)
                            } else {
                                ContentUnavailableView("No Exchange Selected", systemImage: "arrow.left.arrow.right",
                                                       description: Text("Choose an exchange to see its headers and body."))
                            }
                        }
                        .inspectorColumnWidth(min: 300, ideal: 380, max: 620)
                    }
            }
        }
    }

    // MARK: Trust

    private func recheckTrust() async {
        guard model.status?.ca == .present else { model.trust = .unknown; return }
        guard let pem = model.caPem, let der = TlsiText.der(fromPEM: pem) else {
            model.trust = .unknown
            if model.status?.ca == .present, model.caPem == nil, model.supported == true { model.loadCa() }
            return
        }
        checking = true
        let state = await Task.detached { CaTrust.evaluate(certDER: der) }.value
        checking = false
        // The certificate may have been replaced while checking; then this result is stale.
        model.setTrust(state, forPem: pem)
    }

    // MARK: Files

    private func exportCert() {
        model.exportCa { result in
            switch result {
            case .failure(let e):
                model.reportError(e.message)
            case .success(let pem):
                let panel = NSSavePanel()
                panel.title = "Export Certificate"
                panel.message = "Open the saved file to add the certificate to Keychain Access."
                panel.nameFieldStringValue = TlsiText.defaultCaFilename
                panel.allowedContentTypes = [UTType(filenameExtension: "pem") ?? .data]
                panel.canCreateDirectories = true
                guard panel.runModal() == .OK, let url = panel.url else { return }
                do { try Data(pem.utf8).write(to: url, options: .atomic) }
                catch { model.reportError("Couldn’t save the certificate: \(error.localizedDescription)") }
            }
        }
    }

    private func exportHAR() {
        let panel = NSSavePanel()
        panel.title = "Export HAR"
        panel.message = TlsiText.harNote
        panel.nameFieldStringValue = "netsec-exchanges.har"
        panel.allowedContentTypes = [UTType(filenameExtension: "har") ?? .json]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        // Snapshot now; building and writing a large file stays off the main actor.
        let exchanges = model.exchanges
        let revealed = model.revealed
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev"
        Task {
            do {
                try await Task.detached {
                    try TlsiModel.harData(exchanges: exchanges, revealed: revealed, version: version)
                        .write(to: url, options: .atomic)
                }.value
            } catch {
                model.reportError("Couldn’t save the HAR file: \(error.localizedDescription)")
            }
        }
    }
}

/// "Inspection on": shown in the toolbar while the daemon is decrypting.
struct InspectionBadge: View {
    var body: some View {
        Label("Inspection on", systemImage: "lock.open.fill")
            .font(.callout)
            .foregroundStyle(.orange)
            .help("Netsec is reading the HTTPS traffic of the apps you chose")
    }
}

// MARK: Setup

private struct TlsiSetup: View {
    @Environment(NetworkStore.self) private var store
    let checking: Bool
    let recheck: () -> Void
    let exportCert: () -> Void
    let removeCert: () -> Void

    private var model: TlsiModel { store.tlsi }

    var body: some View {
        Form {
            statusSection
            certificateSection
            appsSection
            BypassSection()
            hostsSection
            errorsSection
        }
        .formStyle(.grouped)
    }

    // MARK: Status

    private var statusSection: some View {
        Section("Status") {
            if let s = model.status {
                LabeledContent("Inspection") {
                    if s.active {
                        Label("On", systemImage: "lock.open.fill").foregroundStyle(.orange)
                    } else {
                        Text("Off").foregroundStyle(.secondary)
                    }
                }
                if !s.active {
                    Text(TlsiText.inactive(s.inactiveReason)).foregroundStyle(.secondary)
                }
                LabeledContent("Read") { Text(s.counters.intercepted.formatted()).monospacedDigit() }
                    .help("Connections netsec decrypted")
                LabeledContent("Passed through") { Text(s.counters.tunneled.formatted()).monospacedDigit() }
                    .help("Connections relayed untouched")
                LabeledContent("Exchanges") { Text(s.counters.exchanges.formatted()).monospacedDigit() }
                if s.counters.droppedEvents > 0 {
                    LabeledContent("Dropped") { Text(s.counters.droppedEvents.formatted()).monospacedDigit() }
                        .help("Exchanges the daemon could not keep up with")
                }
            } else {
                Text("Waiting for the daemon…").foregroundStyle(.secondary)
            }
        }
    }

    // MARK: Certificate

    @ViewBuilder private var certificateSection: some View {
        Section("Certificate") {
            if model.status?.ca == .present {
                ValueRow("Name", TlsiText.caName)
                if let fp = model.status?.caFingerprint { ValueRow("Fingerprint", fp) }
                LabeledContent("This Mac") {
                    HStack(spacing: 8) {
                        TrustLabel(state: model.trust)
                        if checking { ProgressView().controlSize(.small) }
                    }
                }
                HStack {
                    Button("Export Certificate…", action: exportCert)
                    Button("Check Again", action: recheck)
                        .help("Check whether this Mac trusts the certificate now")
                    Spacer()
                    Button("Remove Certificate…", role: .destructive, action: removeCert)
                }
                if model.trust == .notTrusted, !(model.status?.apps ?? []).isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Selected apps can’t connect while the certificate isn’t trusted.",
                              systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Button("Stop Inspecting All") { model.setApps([]) }
                            .help("Remove every app from the list so they connect normally")
                    }
                }
                if model.trust != .trusted { TrustSteps() }
            } else {
                Text("Netsec needs its own certificate to read the HTTPS traffic of the apps you choose. The key stays in the daemon. Nothing is decrypted until you trust the certificate and choose an app.")
                    .foregroundStyle(.secondary)
                Button("Create Certificate") { model.createCa() }
            }
        }
    }

    // MARK: Apps

    private struct KnownApp: Identifiable {
        let key: String
        let name: String?
        var id: String { key }
    }

    private var knownApps: [KnownApp] {
        var list = store.apps.values.map { KnownApp(key: $0.key, name: $0.app.name) }
        let known = Set(list.map(\.key))
        list += (model.status?.apps ?? []).filter { !known.contains($0) }.map { KnownApp(key: $0, name: nil) }
        return list.sorted { ($0.name ?? $0.key).localizedStandardCompare($1.name ?? $1.key) == .orderedAscending }
    }

    private var appsSection: some View {
        let blocked = model.selectionBlockedReason
        return Section("Apps to Read") {
            if let blocked {
                Label(blocked, systemImage: "lock").foregroundStyle(.secondary)
            } else {
                Text("Only the apps you tick are decrypted. Everything else is passed through untouched.")
                    .foregroundStyle(.secondary)
            }
            ForEach(knownApps) { app in
                // A tick can always be removed; adding needs the trusted certificate.
                let on = model.status?.apps.contains(app.key) == true
                Toggle(isOn: Binding(get: { on }, set: { _ in model.toggleApp(app.key) })) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(app.name ?? app.key)
                        if app.name != nil { Text(app.key).font(.caption).foregroundStyle(.secondary) }
                    }
                }
                .disabled(blocked != nil && !on)
            }
            AddRow(prompt: "Add by identifier", help: "A bundle ID, signing ID or path, as shown under an app’s name",
                   disabled: blocked != nil) { model.addApp(identifier: $0) }
            if let e = model.appsError {
                Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.red)
            }
        }
        .disabled(model.status == nil)
    }

    // MARK: Hosts and errors

    @ViewBuilder private var hostsSection: some View {
        let pinned = model.status?.pinned ?? []
        let failed = model.status?.tlsFailed ?? []
        if !pinned.isEmpty || !failed.isEmpty {
            Section("Passed Through") {
                if !pinned.isEmpty {
                    Text("These hosts don’t accept netsec’s certificate (certificate pinning), so their traffic is relayed untouched.")
                        .font(.caption).foregroundStyle(.secondary)
                    ForEach(pinned, id: \.self) { HostLine(ref: $0) }
                }
                if !failed.isEmpty {
                    Text("These servers couldn’t be read through the proxy, so their traffic is relayed untouched.")
                        .font(.caption).foregroundStyle(.secondary)
                    ForEach(failed, id: \.self) { HostLine(ref: $0) }
                }
            }
        }
    }

    @ViewBuilder private var errorsSection: some View {
        let errors = model.status?.certErrors ?? []
        if !errors.isEmpty {
            Section("Server Certificate Errors") {
                Text("The server’s own certificate was not accepted, so the app’s connection was refused.")
                    .font(.caption).foregroundStyle(.secondary)
                ForEach(errors.sorted { $0.atMs > $1.atMs }, id: \.self) { e in
                    VStack(alignment: .leading, spacing: 1) {
                        Text(e.host)
                        Text("\(e.appKey) · \(e.reason) · \(Date(ms: e.atMs).formatted(date: .omitted, time: .standard))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

private struct HostLine: View {
    let ref: TlsiHostRef
    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(ref.host)
            Text(ref.appKey).font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct TrustLabel: View {
    let state: TrustState
    var body: some View {
        switch state {
        case .trusted:
            Label(TlsiText.trustLabel(state), systemImage: "checkmark.seal.fill").foregroundStyle(.green)
        case .notTrusted:
            Label(TlsiText.trustLabel(state), systemImage: "xmark.seal").foregroundStyle(.orange)
        case .unknown:
            Label(TlsiText.trustLabel(state), systemImage: "questionmark.circle").foregroundStyle(.secondary)
        }
    }
}

private struct TrustSteps: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("To trust the certificate").font(.subheadline.weight(.semibold))
            ForEach(Array(TlsiText.trustSteps.enumerated()), id: \.offset) { i, step in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("\(i + 1).").monospacedDigit().foregroundStyle(.secondary)
                    Text(step).fixedSize(horizontal: false, vertical: true)
                }
            }
            Text("Then choose Check Again.").foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }
}

/// A text field with an Add button.
private struct AddRow: View {
    let prompt: String
    var help: String = ""
    var disabled = false
    let add: (String) -> Void
    @State private var text = ""

    var body: some View {
        HStack {
            TextField(prompt, text: $text)
                .textFieldStyle(.roundedBorder)
                .help(help)
                .onSubmit(commit)
            Button("Add", action: commit)
                .disabled(text.trimmingCharacters(in: .whitespaces).isEmpty)
        }
        .disabled(disabled)
    }

    private func commit() {
        guard !text.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        add(text)
        text = ""
    }
}

private struct BypassSection: View {
    @Environment(NetworkStore.self) private var store
    private var model: TlsiModel { store.tlsi }

    var body: some View {
        Section("Never Decrypt") {
            Text("Hosts that are always passed through, for example a bank. Use a name like bank.example or a pattern like *.update.example.")
                .font(.caption).foregroundStyle(.secondary)
            ForEach(model.status?.bypass ?? [], id: \.self) { entry in
                HStack {
                    Text(entry).textSelection(.enabled)
                    Spacer()
                    Button { model.removeBypass(entry) } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless)
                        .help("Remove \(entry)")
                        .accessibilityLabel("Remove \(entry)")
                }
            }
            AddRow(prompt: "Host or *.suffix") { model.addBypass($0) }
            if let e = model.bypassError {
                Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.red)
            }
        }
        .disabled(model.status == nil)
    }
}

// MARK: Exchanges

private struct ExchangesTab: View {
    @Environment(NetworkStore.self) private var store
    @Binding var selection: UInt64?

    var body: some View {
        let rows = Array(store.tlsi.exchanges.reversed())
        Table(rows, selection: $selection) {
            TableColumn("Time") { e in
                Text(Date(ms: e.startedMs).formatted(date: .omitted, time: .standard)).monospacedDigit()
            }.width(min: 70, ideal: 80)
            TableColumn("App") { e in Text(e.appName).lineLimit(1) }.width(min: 70, ideal: 110)
            TableColumn("Method") { e in Text(e.method).font(.body.monospaced()) }.width(min: 50, ideal: 60)
            TableColumn("URL") { e in
                HStack(spacing: 0) {
                    Text(e.host).fontWeight(.medium)
                    Text(e.target).foregroundStyle(.secondary)
                }
                .lineLimit(1)
            }
            TableColumn("Status") { e in StatusText(exchange: e) }.width(min: 50, ideal: 60)
            TableColumn("Size") { e in Text(Fmt.bytes(e.respSize)).monospacedDigit() }.width(min: 60, ideal: 70)
        }
        .overlay {
            if rows.isEmpty {
                ContentUnavailableView("No Exchanges", systemImage: "arrow.left.arrow.right",
                                       description: Text(store.tlsi.isActive
                                                         ? "Requests of the chosen apps show up here."
                                                         : "Set up the certificate and choose an app first."))
            }
        }
    }
}

struct StatusText: View {
    let exchange: Exchange
    var body: some View {
        if let s = exchange.status {
            Text(String(s)).monospacedDigit().foregroundStyle(s >= 400 ? .red : .primary)
        } else {
            Text(exchange.state == .unparsed ? "Not HTTP" : "None").foregroundStyle(.secondary)
        }
    }
}

// MARK: Detail

/// Headers and body previews of one exchange. Hidden credential values are only fetched on a click.
struct ExchangeDetail: View {
    @Environment(NetworkStore.self) private var store
    let exchange: Exchange

    private var model: TlsiModel { store.tlsi }

    var body: some View {
        Form {
            Section("Exchange") {
                LabeledContent("App", value: exchange.appName)
                ValueRow("Request", "\(exchange.method) \(exchange.target)")
                ValueRow("Host", exchange.port == 443 ? exchange.host : "\(exchange.host):\(exchange.port)")
                LabeledContent("Status") { StatusText(exchange: exchange) }
                LabeledContent("Time") { Text(Date(ms: exchange.startedMs).formatted(date: .abbreviated, time: .standard)) }
                if let d = exchange.durationMs { LabeledContent("Duration", value: Fmt.duration(ms: Int64(d))) }
                if exchange.state != .complete {
                    Text(exchange.state == .partial
                         ? "The connection ended before this exchange finished."
                         : "These bytes were relayed, but netsec couldn’t read them as HTTP/1.1.")
                        .foregroundStyle(.secondary)
                }
            }
            headerSection("Request Headers", exchange.reqHeaders)
            bodySection("Request Body", exchange.reqPreview, size: exchange.reqSize)
            headerSection("Response Headers", exchange.respHeaders)
            bodySection("Response Body", exchange.respPreview, size: exchange.respSize)
            if let e = model.revealError {
                Section { Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
            }
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
    }

    @ViewBuilder private func headerSection(_ title: String, _ headers: [HttpHeader]) -> some View {
        if !headers.isEmpty {
            Section(title) {
                ForEach(headers.indices, id: \.self) { i in
                    HeaderRow(name: headers[i].name, display: model.display(headers, at: i, exchangeID: exchange.id)) {
                        model.reveal(exchangeID: exchange.id, name: headers[i].name)
                    }
                }
            }
        }
    }

    @ViewBuilder private func bodySection(_ title: String, _ p: BodyPreview, size: UInt64) -> some View {
        if p.kind != .none {
            Section(title) {
                if p.kind == .text, let text = p.text {
                    Text(text)
                        .font(.callout.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if p.truncated {
                        Text("Showing the first part only (up to 16 KiB).").font(.caption).foregroundStyle(.secondary)
                    }
                } else if let note = TlsiText.previewSummary(p, size: size) {
                    Text(note).foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct HeaderRow: View {
    let name: String
    let display: HeaderDisplay
    let reveal: () -> Void

    var body: some View {
        LabeledContent(name) {
            switch display {
            case .plain(let v), .revealed(let v):
                Text(v).font(.callout.monospaced()).multilineTextAlignment(.trailing)
            case .hidden:
                HStack(spacing: 8) {
                    Text("Hidden").foregroundStyle(.secondary)
                    Button("Reveal", action: reveal)
                        .buttonStyle(.borderless)
                        .help("Show this value here. It isn’t saved.")
                }
            }
        }
    }
}
