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

    /// A flow to show in Live Flows. RootView switches to the page; the page
    /// selects the row (if the flow is still listed) and clears it.
    var focusFlow: FlowID?

    func showFlow(_ id: FlowID) { focusFlow = id }

    /// A rule to show on the Rules page. RootView switches to the page; the page
    /// selects the rule (if it still exists) and clears it.
    var focusRule: UInt64?

    func showRule(_ id: UInt64) { focusRule = id }

    /// Set by Network > Scan Network. The Devices page shows itself and runs
    /// the scan (with its confirmation), then clears it.
    var scanRequest: UUID?

    /// Set when the daemon refused a start with `unavailable`. Cleared on reconnect.
    var scanRefused = false

    /// The network chosen on the Devices page (its saved key). RootView keeps
    /// it in scene storage, so the menu acts on it even before the page opens.
    var devicesNetworkKey = ""

    /// A failed action, shown in an alert by RootView (page and menu alike).
    var failure: ActionError?

    func requestScan() { scanRequest = UUID() }

    /// The sentence saying scanning is off, if it is: replay mode shows in the
    /// status, other reasons only once a start was refused.
    func scanningOff(_ store: NetworkStore) -> String? {
        if store.status?.captureMode == .replay { return ScanText.offInReplay }
        return scanRefused ? ScanText.offOnDaemon : nil
    }

    /// The network the Devices page shows.
    func devicesNetwork(_ store: NetworkStore) -> ScanNetwork? {
        NetworkChoice.resolve(saved: devicesNetworkKey, in: store.networks)
    }

    func scanAvailability(_ store: NetworkStore, network: ScanNetwork?) -> ScanAvailability {
        ScanAvailability(connected: store.client.state.isConnected, scanningOff: scanningOff(store),
                         running: store.activeScan != nil, network: network)
    }

    /// Stops the running scan; a failure shows in the alert.
    func stopScan(_ store: NetworkStore) {
        store.cancelScan { [weak self] result in
            if case .failure(let e) = result {
                self?.failure = ActionError(title: "Couldn’t Stop the Scan", message: ScanText.requestError(e))
            }
        }
    }
}

/// A failed action, shown in an alert.
struct ActionError: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}
