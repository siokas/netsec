import NetsecKit
import SwiftUI

/// A scan to start, once confirmed.
struct ScanPlan: Identifiable {
    let id = UUID()
    let network: ScanNetwork
    let target: String
    /// "quick" (top 100 ports) or "full" (all ports of one /32).
    let profile: String
}

/// A failed action, shown in an alert.
struct ActionError: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}

/// The Devices page (spec §7.8): network picker and scan in the toolbar,
/// device table, inspector for the selected device, progress at the bottom.
struct DevicesView: View {
    @Environment(NetworkStore.self) private var store
    @Environment(AppRouter.self) private var router
    @SceneStorage("devices.network") private var savedNetwork = ""
    @SceneStorage("devices.inspector") private var showInspector = true
    @AppStorage("scan.confirmed") private var confirmedRaw = ""
    @State private var selection: Set<String> = []
    @State private var sortOrder = DeviceSort.defaultOrder
    @State private var search = ""
    @State private var confirming: ScanPlan?
    @State private var showCustomRange = false
    @State private var planAfterSheet: ScanPlan?
    @State private var fullScanDevice: DeviceSummary?
    @State private var forgetting: DeviceSummary?
    @State private var failure: ActionError?
    @State private var renaming = false
    @State private var nameDraft = ""
    @FocusState private var nameFocused: Bool

    private var connected: Bool { store.client.state.isConnected }
    private var network: ScanNetwork? { NetworkChoice.resolve(saved: savedNetwork, in: store.networks) }
    private var availability: ScanAvailability { router.scanAvailability(store, network: network) }

    private var allRows: [DeviceSummary] {
        guard let n = network else { return [] }
        return store.devices[n.key] ?? []
    }

    private var rows: [DeviceSummary] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return allRows
            .filter { d in
                q.isEmpty || d.displayName.lowercased().contains(q) || d.ip.contains(q)
                    || d.mac.lowercased().contains(q) || (d.osGuess?.lowercased().contains(q) ?? false)
                    || d.openPorts.contains { String($0) == q }
            }
            .sorted(using: sortOrder)
    }

    private var selected: DeviceSummary? {
        guard selection.count == 1, let id = selection.first else { return nil }
        return allRows.first { $0.mac == id }
    }

    var body: some View {
        let rows = rows
        VStack(spacing: 0) {
            if let n = network {
                header(n)
                Divider()
            }
            table(rows)
                .overlay { if rows.isEmpty { emptyState } }
        }
        .safeAreaInset(edge: .bottom) {
            if store.activeScan != nil {
                ScanProgressBar { stop() }.padding(.bottom, 12)
            }
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Search devices")
        .navigationTitle("Devices")
        .navigationSubtitle(subtitle)
        .toolbar { toolbar }
        .inspector(isPresented: $showInspector) {
            inspector.inspectorColumnWidth(min: 280, ideal: 340, max: 480)
        }
        // Rows: on every network choice, on reconnect and after each scan of it.
        .task(id: LoadID(key: network?.key, remembered: network?.isRemembered ?? false,
                         scan: network?.lastScan?.scanId, connected: connected)) {
            guard connected, let n = network, n.isRemembered else { return }
            store.loadDevices(network: n.key)
        }
        .onChange(of: network?.key) { old, new in adopt(old: old, new: new) }
        .onChange(of: router.scanRequest) { takeScanRequest() }
        .onAppear { takeScanRequest() }
        .sheet(item: $confirming) { plan in
            ScanConfirm(target: plan.target) { dontAsk in
                if dontAsk { setConfirmed(plan.network.key) }
                start(plan)
            }
        }
        .sheet(isPresented: $showCustomRange, onDismiss: {
            if let plan = planAfterSheet {
                planAfterSheet = nil
                begin(plan)
            }
        }) {
            if let n = network {
                CustomRangeSheet(network: n) { cidr in
                    planAfterSheet = ScanPlan(network: n, target: cidr, profile: "quick")
                }
            }
        }
        .confirmationDialog(fullScanDevice.map { "Scan all ports of \($0.displayName)?" } ?? "",
                            isPresented: Binding(get: { fullScanDevice != nil }, set: { if !$0 { fullScanDevice = nil } }),
                            presenting: fullScanDevice) { d in
            Button("Full Port Scan") { fullScan(d) }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("This checks all 65,535 ports of this one device and takes a few minutes. You can stop it at any time.")
        }
        .confirmationDialog(forgetting.map { "Forget \($0.displayName)?" } ?? "",
                            isPresented: Binding(get: { forgetting != nil }, set: { if !$0 { forgetting = nil } }),
                            presenting: forgetting) { d in
            Button("Forget Device", role: .destructive) { forget(d) }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Its ports, risks and history on this network are removed, and this can’t be undone. If it is still on the network, it appears again at the next scan.")
        }
        .alert(failure?.title ?? "", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } }),
               presenting: failure) { _ in
            Button("OK") {}
        } message: { f in
            Text(f.message)
        }
    }

    // MARK: Parts

    private var subtitle: String {
        guard let n = network else { return "" }
        if !n.isRemembered { return "Not scanned yet" }
        let risks = n.openRisks == 0 ? "no open risks" : "\(n.openRisks) open \(n.openRisks == 1 ? "risk" : "risks")"
        return "\(n.devices) \(n.devices == 1 ? "device" : "devices"), \(risks)"
    }

    private func header(_ n: ScanNetwork) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: n.symbol).foregroundStyle(.secondary).accessibilityHidden(true)
            if renaming {
                TextField("Network name", text: $nameDraft)
                    .textFieldStyle(.plain)
                    .font(.headline)
                    .focused($nameFocused)
                    .onSubmit { commitRename(n) }
                    .onExitCommand { renaming = false }
                    .onChange(of: nameFocused) { _, focused in if !focused && renaming { commitRename(n) } }
                    .frame(maxWidth: 260)
            } else {
                Text(n.name)
                    .font(.headline)
                    .onTapGesture(count: 2) { beginRename(n) }
                    .help(n.isRemembered ? "Double-click to rename this network" : n.name)
            }
            Text("\(n.cidr) · \(n.iface)")
                .foregroundStyle(.secondary)
                .monospacedDigit()
            Spacer(minLength: 12)
            if !n.attached {
                Label("Not connected now", systemImage: "wifi.slash").foregroundStyle(.secondary)
            }
            if let s = n.lastScan {
                Text("Last scan \(Date(ms: s.finishedMs ?? s.startedMs), format: .relative(presentation: .named)) · \(ScanText.outcome(s))")
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .font(.callout)
        .padding(.horizontal, 20)
        .padding(.vertical, 10)
    }

    private func table(_ rows: [DeviceSummary]) -> some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("") { d in
                Image(systemName: d.online ? "circle.fill" : "circle")
                    .font(.caption2)
                    .foregroundStyle(d.online ? .green : .secondary)
                    .help(d.online ? "Answered in the last scan" : "Didn’t answer in the last scan")
                    .accessibilityLabel(d.online ? "Online" : "Not seen in the last scan")
            }
            .width(16)

            TableColumn("Name", value: \.displayName) { d in
                Text(d.displayName).lineLimit(1).help(d.displayName)
            }
            .width(min: 120, ideal: 180)

            TableColumn("IP Address", value: \.ipSortKey) { d in
                Text(d.ip).monospacedDigit()
            }
            .width(min: 90, ideal: 110)

            TableColumn("MAC Address", value: \.macLabel) { d in
                Text(d.macLabel)
                    .font(d.hardwareAddress == nil ? .body : .body.monospaced())
                    .foregroundStyle(d.hardwareAddress == nil ? .secondary : .primary)
            }
            .width(min: 90, ideal: 140)

            TableColumn("Open Ports", value: \.openPortCount) { d in
                if DeviceSort.answersAllPorts(d, detail: detailOf(d)?.answersAllPorts) {
                    AnswersAllPortsLabel()
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                } else {
                    Text(d.portsText).monospacedDigit().foregroundStyle(d.openPorts.isEmpty ? .secondary : .primary)
                        .lineLimit(1)
                        .help(d.openPorts.map(String.init).joined(separator: ", "))
                }
            }
            .width(min: 90, ideal: 140)

            TableColumn("OS Guess", value: \.osGuessText) { d in
                Text(d.osGuess ?? "—").foregroundStyle(.secondary).lineLimit(1).help(d.osGuess ?? "No guess")
            }
            .width(min: 70, ideal: 110)

            TableColumn("Risk", value: \.riskRank) { d in
                if let r = d.topRisk {
                    SeverityLabel(severity: r)
                } else {
                    Text("None found").foregroundStyle(.tertiary)
                }
            }
            .width(min: 90, ideal: 110)

            TableColumn("Last Seen", value: \.lastSeenMs) { d in
                Text(Date(ms: d.lastSeenMs), format: .relative(presentation: .named))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .width(min: 80, ideal: 100)
        }
        .contextMenu(forSelectionType: String.self) { ids in
            contextMenu(ids)
        } primaryAction: { _ in
            showInspector = true
        }
        .onDeleteCommand {
            if let d = selected { forgetting = d }
        }
    }

    @ViewBuilder private func contextMenu(_ ids: Set<String>) -> some View {
        let picked = allRows.filter { ids.contains($0.mac) }
        if picked.count == 1, let d = picked.first {
            if availability == .ready || availability == .running {
                Button("Full Port Scan…") { fullScanDevice = d }
                    .disabled(!availability.canScan)
                Divider()
            }
            Button("Copy IP Address") { copy(d.ip) }
            if let mac = d.hardwareAddress {
                Button("Copy MAC Address") { copy(mac) }
            }
            if let url = d.webURL {
                Button("Open in Browser") { NSWorkspace.shared.open(url) }
            }
            Divider()
            Button("Block Address…") {
                router.newRule(RuleSpec(name: "Block \(d.ip)", action: .block, match: RuleMatch(ip: d.ip)))
            }
            .disabled(!connected)
            Divider()
            Button("Forget Device…", role: .destructive) { forgetting = d }
                .disabled(!connected)
        } else if picked.count > 1 {
            Button("Copy IP Addresses") { copy(picked.map(\.ip).joined(separator: "\n")) }
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem {
            Menu {
                let attached = store.networks.filter(\.attached)
                let away = store.networks.filter { !$0.attached }
                Picker("Network", selection: Binding(get: { network?.key ?? "" }, set: { savedNetwork = $0 })) {
                    if !attached.isEmpty {
                        Section("Connected") {
                            ForEach(attached) { Text($0.menuTitle).tag($0.key) }
                        }
                    }
                    if !away.isEmpty {
                        Section("Not Connected Now") {
                            ForEach(away) { Text($0.menuTitle).tag($0.key) }
                        }
                    }
                }
                .pickerStyle(.inline)
                Divider()
                Button("Custom Range…") { showCustomRange = true }
                    .disabled(!availability.canScan)
                Button("Rename Network…") { if let n = network { beginRename(n) } }
                    .disabled(!(connected && network?.isRemembered == true))
            } label: {
                Label(network?.name ?? "Network", systemImage: network?.symbol ?? "network")
                    .labelStyle(.titleAndIcon)
            }
            .disabled(store.networks.isEmpty)
            .help("Choose the network to show and scan")
        }
        ToolbarItem {
            Button {
                scanNetwork()
            } label: {
                Label("Scan", systemImage: "dot.radiowaves.left.and.right")
            }
            .disabled(!availability.canScan)
            .help(availability.help)
        }
        ToolbarSpacer()
        ToolbarItem {
            Button {
                showInspector.toggle()
            } label: {
                Label("Details", systemImage: "sidebar.trailing")
            }
            .help("Show or hide device details")
        }
    }

    @ViewBuilder private var inspector: some View {
        if let d = selected, let n = network {
            let key = NetworkStore.detailKey(network: n.key, mac: d.mac)
            DeviceInspector(summary: d, detail: store.deviceDetail[key], error: store.deviceDetailError[key],
                            fullScan: availability,
                            onRetry: { store.loadDevice(network: n.key, mac: d.mac) },
                            onFullScan: { fullScanDevice = d })
                .task(id: DetailID(key: key, loaded: store.deviceDetail[key] != nil, connected: connected)) {
                    guard connected, store.deviceDetail[key] == nil, store.deviceDetailError[key] == nil else { return }
                    store.loadDevice(network: n.key, mac: d.mac)
                }
        } else {
            ContentUnavailableView(selection.count > 1 ? "\(selection.count) Devices Selected" : "No Device Selected",
                                   systemImage: "desktopcomputer")
        }
    }

    @ViewBuilder private var emptyState: some View {
        if !connected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("Devices appear once the netsecd daemon is running."))
        } else if let n = network, let e = store.devicesError[n.key] {
            ContentUnavailableView {
                Label("Couldn’t Load Devices", systemImage: "exclamationmark.triangle")
            } description: {
                Text(ScanText.error(e))
            } actions: {
                Button("Retry") { store.loadDevices(network: n.key) }
            }
        } else if !search.isEmpty && !allRows.isEmpty {
            ContentUnavailableView.search(text: search)
        } else if network == nil {
            ContentUnavailableView("No Network to Scan", systemImage: "network.slash",
                                   description: Text("Connect this Mac to a Wi-Fi or Ethernet network with a private address."))
        } else if let n = network, store.activeScan != nil, !n.isRemembered || store.devices[n.key] == nil {
            ContentUnavailableView("Scanning…", systemImage: "dot.radiowaves.left.and.right",
                                   description: Text("Devices appear here when the scan finishes."))
        } else if case .off(let why) = availability {
            ContentUnavailableView("Scanning Is Off", systemImage: "dot.radiowaves.left.and.right",
                                   description: Text("Scanning is off in \(why)."))
        } else if let n = network, !n.isRemembered {
            ContentUnavailableView {
                Label("Not Scanned Yet", systemImage: "desktopcomputer")
            } description: {
                Text("Find the devices on \(n.cidr) and the services they offer. The scan only looks: it doesn’t log in or change anything.")
            } actions: {
                Button("Scan Network") { scanNetwork() }
                    .disabled(!availability.canScan)
                    .help(availability.help)
            }
        } else if let n = network, store.devices[n.key] != nil {
            ContentUnavailableView("No Devices", systemImage: "desktopcomputer",
                                   description: Text(n.attached
                                       ? "The last scan found no devices on this network."
                                       : "No devices are remembered for this network."))
        }
    }

    // MARK: Actions

    private var confirmed: Set<String> { NetworkChoice.parseConfirmed(confirmedRaw) }

    private func setConfirmed(_ key: String) {
        var s = confirmed
        s.insert(key)
        confirmedRaw = NetworkChoice.joinConfirmed(s)
    }

    /// Keeps the saved choice and its confirmation when the network's key
    /// changes (it gains the gateway's address after the first scan).
    private func adopt(old: String?, new: String?) {
        selection = []
        renaming = false
        guard let new, new != savedNetwork else { return }
        let previous = savedNetwork
        if !previous.isEmpty, confirmed.contains(previous), !store.networks.contains(where: { $0.key == previous }) {
            var s = confirmed
            s.remove(previous)
            s.insert(new)
            confirmedRaw = NetworkChoice.joinConfirmed(s)
        }
        savedNetwork = new
    }

    private func takeScanRequest() {
        guard router.scanRequest != nil else { return }
        router.scanRequest = nil
        scanNetwork()
    }

    private func scanNetwork() {
        guard availability.canScan, let n = network else {
            if availability != .running {
                failure = ActionError(title: "Can’t Scan Now", message: availability.help)
            }
            return
        }
        begin(ScanPlan(network: n, target: n.cidr, profile: "quick"))
    }

    /// Asks first on a network's first scan, unless the person said not to.
    private func begin(_ plan: ScanPlan) {
        if confirmed.contains(plan.network.key) {
            start(plan)
        } else {
            confirming = plan
        }
    }

    private func fullScan(_ d: DeviceSummary) {
        guard let n = network else { return }
        start(ScanPlan(network: n, target: "\(d.ip)/32", profile: "full"))
    }

    private func start(_ plan: ScanPlan) {
        store.startScan(target: plan.target, interface: plan.network.iface, profile: plan.profile) { result in
            guard case .failure(let e) = result else { return }
            if e.code == .unavailable { router.scanRefused = "this daemon" }
            failure = ActionError(title: "Couldn’t Start the Scan", message: ScanText.error(e))
        }
    }

    private func stop() {
        store.cancelScan { result in
            if case .failure(let e) = result {
                failure = ActionError(title: "Couldn’t Stop the Scan", message: ScanText.error(e))
            }
        }
    }

    private func beginRename(_ n: ScanNetwork) {
        guard connected, n.isRemembered else { return }
        nameDraft = n.name
        renaming = true
        nameFocused = true
    }

    private func commitRename(_ n: ScanNetwork) {
        guard renaming else { return }
        renaming = false
        let name = nameDraft.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty, name != n.name else { return }
        store.rename(network: n.key, name: name) { result in
            if case .failure(let e) = result {
                failure = ActionError(title: "Couldn’t Rename the Network", message: ScanText.error(e))
            }
        }
    }

    private func forget(_ d: DeviceSummary) {
        guard let n = network else { return }
        selection.remove(d.mac)
        store.forget(network: n.key, mac: d.mac) { result in
            if case .failure(let e) = result {
                failure = ActionError(title: "Couldn’t Forget the Device", message: ScanText.error(e))
            }
        }
    }

    private func detailOf(_ d: DeviceSummary) -> DeviceDetail? {
        guard let n = network else { return nil }
        return store.deviceDetail[NetworkStore.detailKey(network: n.key, mac: d.mac)]
    }

    private func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
}

private struct LoadID: Equatable {
    var key: String?
    var remembered: Bool
    var scan: UInt64?
    var connected: Bool
}

private struct DetailID: Equatable {
    var key: String
    var loaded: Bool
    var connected: Bool
}

/// Progress of the running scan (control layer, so glass), with Stop.
struct ScanProgressBar: View {
    @Environment(NetworkStore.self) private var store
    let onStop: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            if let p = store.scanProgress, p.total > 0 {
                ProgressView(value: Double(min(p.done, p.total)), total: Double(p.total))
                    .frame(width: 120)
            } else {
                ProgressView().controlSize(.small)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text(store.scanProgress.map(ScanText.progress) ?? "Starting scan")
                    .fontWeight(.medium)
                    .monospacedDigit()
                Text(store.scanProgress.map(ScanText.found) ?? (store.activeScan?.target ?? ""))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
            Button("Stop", action: onStop)
                .help("Stop the scan (⌘.)")
        }
        .font(.callout)
        .padding(.leading, 16)
        .padding(.trailing, 8)
        .padding(.vertical, 8)
        .glassEffect(.regular, in: .capsule)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Scan progress")
    }
}
