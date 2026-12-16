// Client-side state built from daemon snapshots and deltas.

import Foundation
import Observation

@MainActor
@Observable
public final class NetworkStore {
    public private(set) var flows: [FlowID: Flow] = [:]
    public private(set) var apps: [String: AppStats] = [:]
    public private(set) var status: Status?
    public private(set) var findings: [UInt64: Finding] = [:]
    public private(set) var rules: [Rule] = []
    public private(set) var enforcement: Enforcement?
    /// Bumped on every change so views can animate or throttle.
    public private(set) var revision: UInt64 = 0
    /// When paused, updates are buffered by the daemon-side snapshot instead.
    public var isPaused = false

    public let client: DaemonClient
    /// Replies awaited by id (rule edits).
    @ObservationIgnored private var pending: [UInt64: @MainActor (ServerMessage) -> Void] = [:]

    public var unacknowledgedCount: Int { findings.values.count { !$0.isAcknowledged } }

    public init(client: DaemonClient) {
        self.client = client
        client.onConnected = { [weak self] in self?.subscribe() }
        client.onMessage = { [weak self] msg in self?.apply(msg) }
    }

    public func start() { client.start() }

    private func subscribe() {
        flows = [:]
        apps = [:]
        findings = [:]
        failPending("The connection to the daemon was reset.")
        client.send(.subscribe(id: client.makeID(), topics: [.flows, .apps, .status, .findings, .rules]))
    }

    private func failPending(_ message: String) {
        let waiting = pending
        pending = [:]
        for (id, reply) in waiting {
            reply(.error(ErrorMsg(id: id, code: "internal", message: message)))
        }
    }

    private func request(_ make: (UInt64) -> ClientMessage, reply: (@MainActor (ServerMessage) -> Void)? = nil) {
        let id = client.makeID()
        if let reply { pending[id] = reply }
        client.send(make(id))
    }

    // MARK: Alerts

    public func acknowledge(_ ids: [UInt64]) {
        guard !ids.isEmpty else { return }
        request { .ackFindings(id: $0, ids: ids, all: false) }
    }

    public func acknowledgeAll() {
        request { .ackFindings(id: $0, ids: [], all: true) }
    }

    public func deleteFindings(_ ids: [UInt64]) {
        guard !ids.isEmpty else { return }
        request { .deleteFindings(id: $0, ids: ids, all: false) }
    }

    // MARK: Rules

    /// Creates or updates a rule. The reply is the saved rule or the daemon's error text.
    public func save(_ rule: RuleSpec, completion: @escaping @MainActor (Result<Rule, RuleError>) -> Void) {
        guard client.state.isConnected else {
            completion(.failure(RuleError(message: "Not connected to the daemon.")))
            return
        }
        request({ .saveRule(id: $0, rule: rule) }) { reply in
            switch reply {
            case .ruleSaved(let r): completion(.success(r.rule))
            case .error(let e): completion(.failure(RuleError(message: e.message)))
            default: completion(.failure(RuleError(message: "Unexpected reply from the daemon.")))
            }
        }
    }

    public func setEnabled(_ rule: Rule, _ enabled: Bool) {
        var spec = rule.spec
        spec.enabled = enabled
        save(spec) { _ in }
    }

    public func delete(_ rule: Rule) {
        request { .deleteRule(id: $0, ruleId: rule.ruleId) }
        rules.removeAll { $0.ruleId == rule.ruleId }
    }

    /// Re-requests full state (used when resuming from pause).
    public func resync() {
        let id = client.makeID()
        client.send(.unsubscribe(id: id, topics: [.flows, .apps]))
        client.send(.subscribe(id: client.makeID(), topics: [.flows, .apps]))
    }

    public func apply(_ msg: ServerMessage) {
        switch msg {
        case .flowsSnapshot(let s):
            guard !isPaused else { return }
            flows = Dictionary(s.flows.map { ($0.id, $0) }, uniquingKeysWith: { _, b in b })
        case .flowsDelta(let d):
            guard !isPaused else { return }
            for f in d.upserts { flows[f.id] = f }
            for id in d.closed { flows.removeValue(forKey: id) }
        case .appsSnapshot(let s):
            apps = Dictionary(s.apps.map { ($0.key, $0) }, uniquingKeysWith: { _, b in b })
        case .appsDelta(let d):
            for a in d.apps { apps[a.key] = a }
        case .status(let s):
            status = s
            if let e = s.enforcement { enforcement = e }
        case .finding(let f):
            findings[f.findingId] = f
        case .findingsSnapshot(let s):
            findings = Dictionary(s.findings.map { ($0.findingId, $0) }, uniquingKeysWith: { _, b in b })
        case .findingsChanged(let c):
            for id in c.acknowledged ?? [] { findings[id]?.acknowledged = true }
            for id in c.removed ?? [] { findings.removeValue(forKey: id) }
        case .rules(let r):
            rules = r.rules
            enforcement = r.enforcement
        case .ruleSaved(let r):
            if let i = rules.firstIndex(where: { $0.ruleId == r.rule.ruleId }) {
                rules[i] = r.rule
            } else {
                rules.append(r.rule)
            }
        default:
            break
        }
        if let id = msg.replyID, let reply = pending.removeValue(forKey: id) {
            reply(msg)
        }
        revision &+= 1
    }
}

public struct RuleError: Error, Sendable, Equatable {
    public var message: String
}
