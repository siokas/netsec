import NetsecKit
import SwiftUI

enum SidebarItem: String, Hashable, CaseIterable, Identifiable {
    case flows, apps, dns, alerts, rules, settings
    var id: Self { self }

    var title: String {
        switch self {
        case .flows: "Live Flows"
        case .apps: "Apps"
        case .dns: "DNS"
        case .alerts: "Alerts"
        case .rules: "Rules"
        case .settings: "Settings"
        }
    }

    var symbol: String {
        switch self {
        case .flows: "arrow.left.arrow.right"
        case .apps: "square.grid.2x2"
        case .dns: "globe"
        case .alerts: "exclamationmark.triangle"
        case .rules: "list.bullet.rectangle"
        case .settings: "gearshape"
        }
    }
}

struct RootView: View {
    @SceneStorage("sidebarSelection") private var selection: SidebarItem = .flows
    @Environment(AppRouter.self) private var router

    var body: some View {
        NavigationSplitView {
            SidebarView(selection: $selection)
                .navigationSplitViewColumnWidth(min: 180, ideal: 200)
        } detail: {
            switch selection {
            case .flows: LiveFlowsView()
            case .apps: AppsView()
            case .dns: ComingSoonView(title: "DNS", symbol: "globe", phase: "Phase 3", text: "A log of every DNS query, with blocking, arrives with the local resolver.")
            case .alerts: AlertsView()
            case .rules: RulesView()
            case .settings: SettingsView()
            }
        }
        .sheet(item: Bindable(router).draft) { draft in
            RuleEditor(spec: draft.spec)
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
                Label(SidebarItem.alerts.title, systemImage: SidebarItem.alerts.symbol)
                    .badge(store.unacknowledgedCount)
                    .tag(SidebarItem.alerts)
                Label(SidebarItem.rules.title, systemImage: SidebarItem.rules.symbol)
                    .tag(SidebarItem.rules)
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
