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
    public private(set) var networks: [ScanNetwork] = []
    public private(set) var activeScan: ScanSummary?
    public private(set) var scanProgress: ScanProgress?
    /// The latest `scan_finished`, whichever network it reports (a scan that
    /// found a different network reports one that may not be listed).
    public private(set) var lastFinished: ScanFinished?
    /// Device summaries by network key.
    public private(set) var devices: [String: [DeviceSummary]] = [:]
    /// Device detail by `"\(networkKey)/\(mac)"`, loaded on demand.
    public private(set) var deviceDetail: [String: DeviceDetail] = [:]
    /// Why the last `loadDevices` for a network failed; cleared on a new request and on success.
    public private(set) var devicesError: [String: RequestError] = [:]
    /// Why the last `loadDevice` failed, by `detailKey`; cleared on a new request and on success.
    public private(set) var deviceDetailError: [String: RequestError] = [:]
    /// The DNS page's log and resolver status.
    public let dns = DnsModel()
    /// The Assessment page's engagements, CVE database, run and findings.
    public let assess = AssessModel()
    /// The TLS Inspection page's CA, apps, bypass list and exchanges.
    public let tlsi = TlsiModel()
    /// The Threat Intel page's lists and update.
    public let intel = IntelModel()
    /// The Assessment page's External posture card.
    public let external = ExternalModel()
    /// The NIS2 readiness page.
    public let nis2 = Nis2Model()
    /// The AI Usage page.
    public let aiUsage = AiUsageModel()
    public let imports = ImportModel()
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
        client.onDisconnected = { [weak self] in self?.imports.connectionLost() }
        dns.sender = { [weak self] on, done in self?.setResolver(on, completion: done) }
        tlsi.send = { [weak self] make, reply in
            guard let self else { return }
            guard self.client.state.isConnected else {
                reply(.error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "Not connected to the daemon.")))
                return
            }
            self.request(make, reply: reply)
        }
        assess.send = { [weak self] make, reply in
            guard let self else { return }
            guard self.client.state.isConnected else {
                reply(.error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "Not connected to the daemon.")))
                return
            }
            self.request(make, reply: reply)
        }
        intel.send = { [weak self] make, reply in
            guard let self else { return }
            guard self.client.state.isConnected else {
                reply(.error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "Not connected to the daemon.")))
                return
            }
            self.request(make, reply: reply)
        }
        external.send = { [weak self] make, reply in
            guard let self else { return }
            guard self.client.state.isConnected else {
                reply(.error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "Not connected to the daemon.")))
                return
            }
            self.request(make, reply: reply)
        }
        nis2.send = { [weak self] make, reply in
            guard let self else { return }
            guard self.client.state.isConnected else {
                reply(.error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "Not connected to the daemon.")))
                return
            }
            self.request(make, reply: reply)
        }
        aiUsage.send = { [weak self] make, reply in
            guard let self else { return }
            guard self.client.state.isConnected else {
                reply(.error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "Not connected to the daemon.")))
                return
            }
            self.request(make, reply: reply)
        }
        imports.send = { [weak self] make, reply in
            guard let self else { return }
            guard self.client.state.isConnected else {
                reply(.error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "Not connected to the daemon.")))
                return
            }
            self.request(make, reply: reply)
        }
        // The daemon's `assessment_status` push after a commit, Match Again or remove does not reload
        // the findings (only the end of a run does), so the import model asks once.
        imports.onFindingsChanged = { [weak self] id in
            guard let self, self.assess.selectedEngagementID == id else { return }
            self.assess.loadFindings(id)
        }
    }

    public func start() { client.start() }

    private func subscribe() {
        flows = [:]
        apps = [:]
        findings = [:]
        networks = []
        activeScan = nil
        scanProgress = nil
        devices = [:]
        deviceDetail = [:]
        devicesError = [:]
        deviceDetailError = [:]
        dns.reset()
        dns.supported = client.capabilities.contains("resolver")
        failPending("The connection to the daemon was reset.")
        assess.reset()
        assess.supported = client.capabilities.contains("assess")
        assess.pagedFindings = client.capabilities.contains("import")
        // An import in progress died with the connection (the daemon drops its session).
        imports.connectionLost()
        imports.supported = client.capabilities.contains("import")
        tlsi.reset()
        tlsi.supported = client.capabilities.contains("tlsi")
        intel.reset()
        intel.supported = client.capabilities.contains("intel")
        // The card keeps showing the same engagement across a reconnect.
        let externalEngagement = external.engagementID
        external.reset()
        external.supported = client.capabilities.contains("external")
        // The page keeps showing the same engagement across a reconnect.
        let nis2Engagement = nis2.engagementID
        nis2.reset()
        nis2.supported = client.capabilities.contains("nis2")
        // The page keeps showing the same engagement across a reconnect.
        let aiUsageEngagement = aiUsage.engagementID
        aiUsage.reset()
        aiUsage.supported = client.capabilities.contains("ai_usage")
        var topics: [Topic] = [.flows, .apps, .dns, .status, .findings, .rules, .devices]
        if assess.supported == true { topics.append(.assess) }
        if tlsi.supported == true { topics.append(.tlsi) }
        if intel.supported == true { topics.append(.intel) }
        if external.supported == true { topics.append(.external) }
        client.send(.subscribe(id: client.makeID(), topics: topics))
        if tlsi.supported == true { tlsi.refresh() }
        if assess.supported == true { assess.refresh() }
        if intel.supported == true { intel.refresh() }
        if external.supported == true, let id = externalEngagement { external.load(id) }
        if nis2.supported == true, let id = nis2Engagement { nis2.load(id) }
        if aiUsage.supported == true, let id = aiUsageEngagement { aiUsage.load(engagement: id) }
    }

    private func failPending(_ message: String) {
        let waiting = pending
        pending = [:]
        for (id, reply) in waiting {
            reply(.error(ErrorMsg(id: id, code: ErrorCode.internal.rawValue, message: message)))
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
    public func save(_ rule: RuleSpec, completion: @escaping @MainActor (Result<Rule, RequestError>) -> Void) {
        guard client.state.isConnected else {
            completion(.failure(RequestError(message: "Not connected to the daemon.")))
            return
        }
        request({ .saveRule(id: $0, rule: rule) }) { reply in
            switch reply {
            case .ruleSaved(let r): completion(.success(r.rule))
            case .error(let e): completion(.failure(RequestError(message: e.message)))
            default: completion(.failure(RequestError(message: "Unexpected reply from the daemon.")))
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

    // MARK: DNS

    /// Turns the resolver on or off. The reply is the new status, or the daemon's
    /// error (`unavailable` carries the reason in its message).
    public func setResolver(_ enabled: Bool,
                            completion: @escaping @MainActor (Result<ResolverStatus, RequestError>) -> Void) {
        guard dns.supported == true else {
            completion(.failure(RequestError(message: "This version of netsecd has no resolver.", code: .unavailable)))
            return
        }
        guard client.state.isConnected else {
            completion(.failure(RequestError(message: "Not connected to the daemon.")))
            return
        }
        request({ .setResolver(id: $0, enabled: enabled) }) { reply in
            switch reply {
            case .resolverStatus(let s): completion(.success(s))
            case .error(let e): completion(.failure(RequestError(message: e.message, code: e.errorCode)))
            default: completion(.failure(RequestError(message: "Unexpected reply from the daemon.")))
            }
        }
    }

    // MARK: Devices

    public static func detailKey(network: String, mac: String) -> String { "\(network)/\(mac)" }

    public func loadNetworks() {
        request { .getNetworks(id: $0) }
    }

    /// Asks for one network's device rows. The reply lands in `devices`; a failure in `devicesError`.
    public func loadDevices(network: String) {
        devicesError.removeValue(forKey: network)
        request({ .getDevices(id: $0, network: network) }) { [weak self] reply in
            guard let self else { return }
            switch reply {
            case .devicesSnapshot: self.devicesError.removeValue(forKey: network)
            case .error(let e): self.devicesError[network] = RequestError(message: e.message, code: e.errorCode)
            default: self.devicesError[network] = RequestError(message: "Unexpected reply from the daemon.")
            }
            self.revision &+= 1
        }
    }

    /// Asks for one device's detail. The reply lands in `deviceDetail`; a failure in `deviceDetailError`.
    public func loadDevice(network: String, mac: String) {
        let key = Self.detailKey(network: network, mac: mac)
        deviceDetailError.removeValue(forKey: key)
        request({ .getDevice(id: $0, network: network, mac: mac) }) { [weak self] reply in
            guard let self else { return }
            switch reply {
            case .device: self.deviceDetailError.removeValue(forKey: key)
            case .error(let e): self.deviceDetailError[key] = RequestError(message: e.message, code: e.errorCode)
            default: self.deviceDetailError[key] = RequestError(message: "Unexpected reply from the daemon.")
            }
            self.revision &+= 1
        }
    }

    /// Sends a request whose reply is a plain `ok`, and reports the outcome.
    private func requestOK(_ make: (UInt64) -> ClientMessage,
                           completion: @escaping @MainActor (Result<Void, RequestError>) -> Void) {
        guard client.state.isConnected else {
            completion(.failure(RequestError(message: "Not connected to the daemon.")))
            return
        }
        request(make) { reply in
            switch reply {
            case .ok: completion(.success(()))
            case .error(let e): completion(.failure(RequestError(message: e.message, code: e.errorCode)))
            default: completion(.failure(RequestError(message: "Unexpected reply from the daemon.")))
            }
        }
    }

    /// Starts a scan. The reply is the running scan or the daemon's error (for
    /// example `busy`, or `unavailable` when scanning is off).
    public func startScan(target: String, interface: String, profile: String, expectedNetwork: String? = nil,
                          completion: @escaping @MainActor (Result<ScanSummary, RequestError>) -> Void) {
        guard client.state.isConnected else {
            completion(.failure(RequestError(message: "Not connected to the daemon.")))
            return
        }
        request({ .startScan(id: $0, target: target, interface: interface, profile: profile,
                             expectedNetwork: expectedNetwork) }) { reply in
            switch reply {
            case .scanStarted(let s): completion(.success(s.scan))
            case .error(let e): completion(.failure(RequestError(message: e.message, code: e.errorCode)))
            default: completion(.failure(RequestError(message: "Unexpected reply from the daemon.")))
            }
        }
    }

    public func cancelScan(completion: @escaping @MainActor (Result<Void, RequestError>) -> Void = { _ in }) {
        guard let scan = activeScan else {
            completion(.failure(RequestError(message: "No scan is running.", code: .notFound)))
            return
        }
        requestOK({ .cancelScan(id: $0, scanId: scan.scanId) }, completion: completion)
    }

    /// Removes the row at once; if the daemon refuses, reports the error and reloads the network.
    public func forget(network: String, mac: String,
                       completion: @escaping @MainActor (Result<Void, RequestError>) -> Void = { _ in }) {
        guard client.state.isConnected else {
            completion(.failure(RequestError(message: "Not connected to the daemon.")))
            return
        }
        devices[network]?.removeAll { $0.mac == mac }
        deviceDetail.removeValue(forKey: Self.detailKey(network: network, mac: mac))
        requestOK({ .forgetDevice(id: $0, network: network, mac: mac) }) { [weak self] result in
            if case .failure = result { self?.loadDevices(network: network) }
            completion(result)
        }
    }

    public func rename(network: String, name: String,
                       completion: @escaping @MainActor (Result<Void, RequestError>) -> Void = { _ in }) {
        requestOK({ .renameNetwork(id: $0, network: network, name: name) }) { [weak self] result in
            if case .success = result, let self,
               let i = self.networks.firstIndex(where: { $0.key == network }) {
                self.networks[i].name = name
                self.revision &+= 1
            }
            completion(result)
        }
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
        case .dnsEvents(let d):
            // A snapshot or reply (with an id) is newest first; a live push (no id) is oldest first.
            if d.id != nil { dns.load(d.events) } else { dns.apply(d.events) }
        case .resolverStatus(let r):
            // Also the second reply to `get_status` (same id, no waiter left): just a status.
            dns.status = r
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
        case .networksSnapshot(let s):
            networks = s.networks
            activeScan = s.activeScan
            if scanProgress?.scanId != s.activeScan?.scanId { scanProgress = nil }
        case .scanStarted(let s):
            activeScan = s.scan
            scanProgress = nil
        case .scanProgress(let p):
            if p.scanId == activeScan?.scanId { scanProgress = p }
        case .scanFinished(let f):
            // A finish for a scan that is not the active one changes nothing.
            if let active = activeScan, active.scanId != f.scan.scanId { break }
            activeScan = nil
            scanProgress = nil
            lastFinished = f
            if let i = networks.firstIndex(where: { $0.key == f.network }) {
                networks[i].lastScan = f.scan
            }
            // Counts (devices, open risks) changed; ask for fresh ones.
            loadNetworks()
        case .devicesSnapshot(let s):
            devices[s.network] = s.devices
        case .device(let d):
            deviceDetail[Self.detailKey(network: d.network, mac: d.device.summary.mac)] = d.device
        case .deviceUpdated(let u):
            // Cached detail is older than this update.
            deviceDetail.removeValue(forKey: Self.detailKey(network: u.network, mac: u.device.mac))
            // Without a loaded list there is nothing to update; a partial list must not appear.
            guard var rows = devices[u.network] else { break }
            if let i = rows.firstIndex(where: { $0.mac == u.device.mac }) {
                rows[i] = u.device
            } else {
                rows.append(u.device)
            }
            devices[u.network] = rows
        case .engagements, .assessmentStatus, .assessFindings, .cveDbStatus, .report:
            assess.apply(msg)
        case .importSession, .importPreview, .importResult, .imports:
            imports.apply(msg)
        case .error(let e) where e.id == nil:
            // No id: the daemon could not say which request this answers (`rate_limited`, a frame
            // it could not read). An import waiting for a reply must not wait forever.
            imports.unmatchedError(e)
            nis2.unmatchedError(e)
            aiUsage.unmatchedError(e)
        case .tlsiStatus:
            tlsi.apply(msg)
        case .intelStatus:
            intel.apply(msg)
        case .externalPosture:
            external.apply(msg)
        case .nis2:
            nis2.apply(msg)
        default:
            break
        }
        if let id = msg.replyID, let reply = pending.removeValue(forKey: id) {
            reply(msg)
        }
        revision &+= 1
    }
}

/// A failed request, with the daemon's error code when it sent one.
public struct RequestError: Error, Sendable, Equatable {
    public var message: String
    public var code: ErrorCode?

    public init(message: String, code: ErrorCode? = nil) {
        self.message = message
        self.code = code
    }
}
