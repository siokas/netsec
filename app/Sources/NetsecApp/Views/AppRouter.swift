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
}
