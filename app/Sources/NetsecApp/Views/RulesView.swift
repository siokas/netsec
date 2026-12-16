import NetsecKit
import SwiftUI

struct RulesView: View {
    @Environment(NetworkStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.undoManager) private var undo
    @State private var selection: Set<UInt64> = []
    @State private var sortOrder = [KeyPathComparator(\Rule.name)]

    private var rules: [Rule] { store.rules.sorted(using: sortOrder) }

    var body: some View {
        Table(rules, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("On") { rule in
                Toggle("Enabled", isOn: Binding(
                    get: { rule.enabled },
                    set: { store.setEnabled(rule, $0) }
                ))
                .labelsHidden()
                .help(rule.enabled ? "Turn this rule off" : "Turn this rule on")
            }
            .width(36)

            TableColumn("Name", value: \.name) { rule in
                Text(rule.name).foregroundStyle(rule.enabled ? .primary : .secondary)
            }
            .width(min: 120, ideal: 180)

            TableColumn("Action") { rule in
                Label(rule.action == .block ? "Block" : "Alert",
                      systemImage: rule.action == .block ? "hand.raised" : "bell")
            }
            .width(min: 70, ideal: 80)

            TableColumn("Matches") { rule in
                Text(summary(rule.match)).foregroundStyle(.secondary).lineLimit(1)
                    .help(summary(rule.match))
            }
            .width(min: 160, ideal: 260)

            TableColumn("Hits", value: \.hits) { rule in
                Text("\(rule.hits)").monospacedDigit()
            }
            .width(min: 40, ideal: 50)
            .alignment(.trailing)

            TableColumn("Blocking", value: \.blocked) { rule in
                Text(rule.action == .block ? "\(rule.blocked)" : "—").monospacedDigit()
                    .help("Addresses this rule blocks right now")
            }
            .width(min: 60, ideal: 70)
            .alignment(.trailing)

            TableColumn("Last Hit") { rule in
                if let t = rule.lastHitMs {
                    Text(Date(ms: t), format: .relative(presentation: .named)).foregroundStyle(.secondary)
                } else {
                    Text("Never").foregroundStyle(.tertiary)
                }
            }
            .width(min: 80, ideal: 110)
        }
        .contextMenu(forSelectionType: UInt64.self) { ids in
            if ids.count == 1, let rule = rule(ids.first) {
                Button("Edit…") { router.edit(rule) }
                Button(rule.enabled ? "Turn Off" : "Turn On") { store.setEnabled(rule, !rule.enabled) }
                Button("Duplicate") {
                    var spec = rule.spec
                    spec.ruleId = nil
                    spec.name += " copy"
                    router.newRule(spec)
                }
                Divider()
            }
            if !ids.isEmpty {
                Button("Delete", role: .destructive) { delete(ids) }
            }
        } primaryAction: { ids in
            if ids.count == 1, let rule = rule(ids.first) { router.edit(rule) }
        }
        .onDeleteCommand { delete(selection) }
        // A rule chosen on the DNS page: select it if it still exists.
        .onChange(of: router.focusRule, initial: true) { _, id in
            guard let id else { return }
            if store.rules.contains(where: { $0.ruleId == id }) { selection = [id] }
            router.focusRule = nil
        }
        .overlay { if store.rules.isEmpty { emptyState } }
        .safeAreaInset(edge: .bottom) {
            if let e = store.enforcement {
                EnforcementBar(enforcement: e).padding(.bottom, 12)
            }
        }
        .navigationTitle("Rules")
        .navigationSubtitle("\(store.rules.filter(\.enabled).count) of \(store.rules.count) on")
        .toolbar {
            ToolbarItem {
                Button {
                    router.newRule()
                } label: {
                    Label("New Rule", systemImage: "plus")
                }
                .help("Create a rule (⌥⌘N)")
                .disabled(!store.client.state.isConnected)
            }
        }
    }

    @ViewBuilder private var emptyState: some View {
        if !store.client.state.isConnected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("Rules are stored by the netsecd daemon. Start it to see and edit them."))
        } else {
            ContentUnavailableView {
                Label("No Rules", systemImage: "list.bullet.rectangle")
            } description: {
                Text("Alert on or block domains, addresses, ports and apps. You can also start from a connection in Live Flows.")
            } actions: {
                Button("New Rule") { router.newRule() }
            }
        }
    }

    private func rule(_ id: UInt64?) -> Rule? {
        store.rules.first { $0.ruleId == id }
    }

    /// Deletes with Undo (Undo re-creates the rules with new ids).
    private func delete(_ ids: Set<UInt64>) {
        let gone = store.rules.filter { ids.contains($0.ruleId) }
        guard !gone.isEmpty else { return }
        for r in gone { store.delete(r) }
        selection.subtract(ids)
        undo?.registerUndo(withTarget: store) { store in
            for r in gone {
                var spec = r.spec
                spec.ruleId = nil
                store.save(spec) { _ in }
            }
        }
        undo?.setActionName(gone.count == 1 ? "Delete Rule" : "Delete Rules")
    }

    private func summary(_ m: RuleMatch) -> String {
        var parts: [String] = []
        if let a = m.app { parts.append("app \(a)") }
        if let h = m.host { parts.append(h) }
        if let ip = m.ip { parts.append(ip) }
        switch (m.proto, m.port) {
        case (let p?, let port?): parts.append("\(p.rawValue.uppercased()) \(port)")
        case (nil, let port?): parts.append("port \(port)")
        case (let p?, nil): parts.append(p.rawValue.uppercased())
        default: break
        }
        if let d = m.direction { parts.append(d == .inbound ? "incoming" : "outgoing") }
        if let j = m.ja4 { parts.append("JA4 \(j)") }
        return parts.joined(separator: " · ")
    }
}

/// Floating status of the enforcement backend (control layer, so glass).
struct EnforcementBar: View {
    let enforcement: Enforcement

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: enforcement.state.symbol).foregroundStyle(enforcement.state.tint)
            Text(enforcement.state.title).fontWeight(.medium)
            if enforcement.state == .active {
                Text("\(enforcement.blocked) \(enforcement.blocked == 1 ? "address" : "addresses") in pf")
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
            if let m = enforcement.message, !m.isEmpty {
                Text(m).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .font(.callout)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .glassEffect(.regular, in: .capsule)
        .help(help)
    }

    private var help: String {
        switch enforcement.state {
        case .disabled: "Block rules only raise alerts."
        case .idle: "pf is untouched until a block rule has something to block."
        case .active: "Block rules are loaded into the pf anchor com.apple/netsec."
        case .unavailable, .error: enforcement.message ?? "Blocking does not work right now."
        }
    }
}
