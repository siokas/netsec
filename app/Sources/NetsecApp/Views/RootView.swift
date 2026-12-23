import NetsecKit
import SwiftUI

enum SidebarItem: String, Hashable, CaseIterable, Identifiable {
    case flows, apps, dns, devices, assess, nis2, aiUsage, alerts, intel, rules, tlsi, settings
    var id: Self { self }

    var title: String {
        switch self {
        case .flows: "Live Flows"
        case .apps: "Apps"
        case .dns: "DNS"
        case .devices: "Devices"
        case .assess: "Assessment"
        case .nis2: "NIS2"
        case .aiUsage: "AI Usage"
        case .alerts: "Alerts"
        case .intel: "Threat Intel"
        case .rules: "Rules"
        case .tlsi: "TLS Inspection"
        case .settings: "Settings"
        }
    }

    var symbol: String {
        switch self {
        case .flows: "arrow.left.arrow.right"
        case .apps: "square.grid.2x2"
        case .dns: "globe"
        case .devices: "desktopcomputer"
        case .assess: "checklist"
        case .nis2: "checkmark.seal"
        case .aiUsage: "sparkles"
        case .alerts: "exclamationmark.triangle"
        case .intel: "shield.lefthalf.filled"
        case .rules: "list.bullet.rectangle"
        case .tlsi: "lock.shield"
        case .settings: "gearshape"
        }
    }
}

struct RootView: View {
    @SceneStorage("sidebarSelection") private var selection: SidebarItem = .flows
    /// The Devices page's network, kept here so the Network menu knows it before the page opens.
    @SceneStorage("devices.network") private var devicesNetwork = ""
    @Environment(AppRouter.self) private var router
    @Environment(NetworkStore.self) private var store

    var body: some View {
        NavigationSplitView {
            SidebarView(selection: $selection)
                .navigationSplitViewColumnWidth(min: 180, ideal: 200)
        } detail: {
            switch selection {
            case .flows: LiveFlowsView()
            case .apps: AppsView()
            case .dns: DNSView()
            case .devices: DevicesView(savedNetwork: $devicesNetwork)
            case .assess: AssessView()
            case .nis2: Nis2View()
            case .aiUsage: AiUsagePage()
            case .alerts: AlertsView()
            case .intel: IntelView()
            case .rules: RulesView()
            case .tlsi: TlsiView()
            case .settings: SettingsView()
            }
        }
        .sheet(item: Bindable(router).draft) { draft in
            RuleEditor(spec: draft.spec)
        }
        // Network > Scan Network shows the Devices page, which runs the scan.
        .onChange(of: router.scanRequest) { _, request in
            if request != nil { selection = .devices }
        }
        // A host in the Apps inspector opens its flow in Live Flows.
        .onChange(of: router.focusFlow) { _, id in
            if id != nil { selection = .flows }
        }
        // A rule linked from the DNS page opens on the Rules page.
        .onChange(of: router.focusRule) { _, id in
            if id != nil { selection = .rules }
        }
        // A reconnected daemon may have scanning back on.
        .onChange(of: store.client.state.isConnected) { router.scanRefused = false }
        .onChange(of: devicesNetwork, initial: true) { _, key in router.devicesNetworkKey = key }
        .alert(router.failure?.title ?? "",
               isPresented: Binding(get: { router.failure != nil }, set: { if !$0 { router.failure = nil } }),
               presenting: router.failure) { _ in
            Button("OK") {}
        } message: { f in
            Text(f.message)
        }
    }
}

struct SidebarView: View {
    @Binding var selection: SidebarItem
    @Environment(NetworkStore.self) private var store

    var body: some View {
        List(selection: $selection) {
            Section("Monitor") {
                ForEach([SidebarItem.flows, .apps, .dns]) { item in
                    Label(item.title, systemImage: item.symbol).tag(item)
                }
            }
            Section("Protect") {
                Label(SidebarItem.devices.title, systemImage: SidebarItem.devices.symbol)
                    .tag(SidebarItem.devices)
                Label(SidebarItem.assess.title, systemImage: SidebarItem.assess.symbol)
                    .tag(SidebarItem.assess)
                if store.nis2.supported == true {
                    Label(SidebarItem.nis2.title, systemImage: SidebarItem.nis2.symbol)
                        .tag(SidebarItem.nis2)
                }
                if store.aiUsage.supported == true {
                    Label(SidebarItem.aiUsage.title, systemImage: SidebarItem.aiUsage.symbol)
                        .tag(SidebarItem.aiUsage)
                }
                Label(SidebarItem.alerts.title, systemImage: SidebarItem.alerts.symbol)
                    .badge(store.unacknowledgedCount)
                    .tag(SidebarItem.alerts)
                Label(SidebarItem.intel.title, systemImage: SidebarItem.intel.symbol)
                    .tag(SidebarItem.intel)
                Label(SidebarItem.rules.title, systemImage: SidebarItem.rules.symbol)
                    .tag(SidebarItem.rules)
                Label(SidebarItem.tlsi.title, systemImage: SidebarItem.tlsi.symbol)
                    .badge(store.tlsi.isActive ? Text("On") : nil)
                    .tag(SidebarItem.tlsi)
            }
            Section {
                Label(SidebarItem.settings.title, systemImage: SidebarItem.settings.symbol).tag(SidebarItem.settings)
            }
        }
        .safeAreaInset(edge: .bottom) {
            ConnectionBadge()
                .padding(12)
        }
    }
}

struct ComingSoonView: View {
    let title: String
    let symbol: String
    let phase: String
    let text: String

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: symbol)
        } description: {
            Text(text)
            Text("Coming in \(phase).").foregroundStyle(.tertiary)
        }
        .navigationTitle(title)
    }
}
