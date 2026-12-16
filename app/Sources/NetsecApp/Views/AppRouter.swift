import NetsecKit
import SwiftUI

/// A rule being created or edited in the rule sheet.
struct RuleDraft: Identifiable {
    let id = UUID()
    var spec: RuleSpec
}

/// App-wide UI actions that any page or menu command can trigger.
@MainActor
@Observable
final class AppRouter {
    /// Shows the rule sheet when set.
    var draft: RuleDraft?

    func newRule(_ spec: RuleSpec = RuleSpec(name: "", action: .block, match: RuleMatch())) {
        draft = RuleDraft(spec: spec)
    }

    func edit(_ rule: Rule) {
        draft = RuleDraft(spec: rule.spec)
    }

    /// Set by Network > Scan Network. The Devices page shows itself and runs
    /// the scan (with its confirmation), then clears it.
    var scanRequest: UUID?

    /// Why the daemon refuses scans, learned from a refused start
    /// (`unavailable`). Cleared on reconnect.
    var scanRefused: String?

    func requestScan() { scanRequest = UUID() }

    /// Why scanning is off, if it is: replay mode shows in the status, other
    /// reasons only once a start was refused.
    func scanningOff(_ store: NetworkStore) -> String? {
        store.status?.captureMode == .replay ? "replay mode" : scanRefused
    }

    func scanAvailability(_ store: NetworkStore, network: ScanNetwork?) -> ScanAvailability {
        ScanAvailability(connected: store.client.state.isConnected, scanningOff: scanningOff(store),
                         running: store.activeScan != nil, network: network)
    }
}
