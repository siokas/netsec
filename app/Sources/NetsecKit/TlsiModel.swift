// State and pure logic of the TLS Inspection page: the CA and its trust state, the apps and
// bypass list, the stored exchanges (fetched incrementally) and revealed header values.
//
// Credential header values stay "<masked>" in `exchanges`. A real value is asked for with
// `reveal` (one header of one exchange), kept apart in `revealed`, and goes into a HAR
// export only if it was revealed in this session.

import Foundation
import Observation

/// Whether this Mac (the user) trusts the netsec inspection CA. Evaluated by the app, not the daemon.
public enum TrustState: Sendable, Hashable {
    case trusted, notTrusted, unknown
}

/// How the trust settings of one domain (user or admin) treat the CA for SSL.
public enum SslSetting: Sendable, Hashable { case none, trustRoot, deny }

/// One entry of a trust-settings list, reduced to what the decision needs.
public struct TrustSettingEntry: Sendable, Hashable {
    /// OID of the policy the entry is limited to; nil when it applies to every policy.
    public var policyOID: String?
    /// The entry is limited by an application, a policy string or a key usage: not full trust.
    public var constrained: Bool
    /// `SecTrustSettingsResult` raw value; nil means the default, trust as root.
    public var result: UInt32?
    public init(policyOID: String? = nil, constrained: Bool = false, result: UInt32? = nil) {
        self.policyOID = policyOID; self.constrained = constrained; self.result = result
    }
}

/// The pure part of the CA trust check, over inputs the app extracts from Security.framework.
public enum TrustDecision {
    public static let sslPolicyOID = "1.2.840.113635.100.1.3"

    /// SSL outcome of one domain's settings. An empty list means "always trust".
    /// Entries for other policies, and constrained entries, are ignored.
    public static func sslSetting(_ entries: [TrustSettingEntry]) -> SslSetting {
        if entries.isEmpty { return .trustRoot }
        var out = SslSetting.none
        for e in entries where !e.constrained && (e.policyOID == nil || e.policyOID == sslPolicyOID) {
            switch e.result ?? 1 {
            case 1, 2: if out != .deny { out = .trustRoot }
            case 3: out = .deny
            default: break
            }
        }
        return out
    }

    /// A deny for SSL always wins; an expired or not yet valid CA is never trusted; then the chain
    /// evaluation, then an explicit trust-root setting.
    public static func decide(now: Date, notBefore: Date, notAfter: Date,
                              user: SslSetting, admin: SslSetting, chainTrusted: Bool) -> TrustState {
        if now < notBefore || now > notAfter { return .notTrusted }
        if user == .deny || admin == .deny { return .notTrusted }
        if chainTrusted || user == .trustRoot || admin == .trustRoot { return .trusted }
        return .notTrusted
    }
}

/// Wording the page shows; pure, so it can be tested.
public enum TlsiText {
    public static let unsupported = "TLS inspection needs a newer daemon. Update netsecd to use it."
    public static let caName = "netsec local inspection CA"
    public static let defaultCaFilename = "netsec-inspection-ca.pem"
    public static let needsCa = "Create the certificate first."
    public static let needsTrust = "Trust the certificate first. netsec can only read an app’s HTTPS traffic once this Mac trusts it."

    /// The numbered steps for trusting the certificate in Keychain Access.
    public static let trustSteps = [
        "Open the exported file. Keychain Access adds the certificate to your login keychain.",
        "In Keychain Access, double-click “\(caName)”.",
        "Open Trust.",
        "Set “When using this certificate” to “Always Trust”.",
        "Close the window and enter your password when asked.",
    ]

    public static let removeExplanation = "This deletes the certificate and its key from the daemon and stops inspection. Then delete “\(caName)” from your keychain in Keychain Access too: netsec can’t do that for you."

    public static let harNote = "Bodies in the file are previews (up to 16 KiB). Credential headers stay “<masked>” unless you revealed them in this session."

    /// Why inspection is off, in plain words.
    public static func inactive(_ reason: String?) -> String {
        switch reason {
        case "disabled": "TLS inspection is switched off in the daemon’s configuration."
        case "no_ca": "There is no certificate yet."
        case "no_apps": "No app is selected."
        case "existing_proxy": "Another proxy is set on this Mac, so inspection stays off."
        case "listener_failed": "The local proxy could not start."
        case "proxy_setting_failed": "The proxy setting could not be applied on this Mac."
        default: "Inspection is off."
        }
    }

    /// The daemon's text, with a hint where the user can act. `inactiveReason`
    /// is the last status's: a daemon with inspection switched off in its
    /// configuration answers `unavailable` too, and that is not an old daemon.
    public static func requestError(_ e: RequestError, inactiveReason: String? = nil) -> String {
        switch e.code {
        case .caMissing: return "There is no certificate yet. Create it first."
        case .existingProxy: return "Another proxy is set on this Mac, so inspection stays off."
        case .unavailable: return inactiveReason == "disabled" ? inactive("disabled") : unsupported
        default: return e.message
        }
    }

    public static func trustLabel(_ t: TrustState) -> String {
        switch t {
        case .trusted: "Trusted by this Mac"
        case .notTrusted: "Not trusted yet"
        case .unknown: "Couldn’t check"
        }
    }

    /// Decodes the first certificate of a PEM text to DER; nil when it is not one.
    public static func der(fromPEM pem: String) -> Data? {
        let lines = pem.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let start = lines.firstIndex(of: "-----BEGIN CERTIFICATE-----"),
              let end = lines[start...].firstIndex(of: "-----END CERTIFICATE-----"), end > start + 1 else { return nil }
        return Data(base64Encoded: lines[(start + 1)..<end].joined())
    }

    /// The note under a body preview ("Binary, 12 bytes, image/png"), or nil when the text itself is shown.
    public static func previewSummary(_ p: BodyPreview, size: UInt64) -> String? {
        switch p.kind {
        case .none: return nil
        case .text: return p.truncated ? "Showing the first part only." : nil
        case .binary: return "Binary, \(size.formatted()) bytes" + (p.contentType.map { ", \($0)" } ?? "")
        case .compressed: return "Compressed (\(p.encoding ?? "unknown")), \(size.formatted()) bytes"
        case .unknown: return "This preview is from a newer daemon and can’t be shown."
        }
    }
}

/// A header value as shown: plain, hidden (masked, not revealed) or revealed this session.
public enum HeaderDisplay: Sendable, Hashable {
    case plain(String)
    case hidden
    case revealed(String)
}

@MainActor
@Observable
public final class TlsiModel {
    /// Whether the daemon has the `tlsi` capability; nil before the first handshake.
    public var supported: Bool?
    public private(set) var status: TlsiStatus?
    /// Set by the app after it evaluated the CA (see CaTrust). Not from the daemon.
    public var trust: TrustState = .unknown
    /// The CA certificate (public part) from `export_ca_cert`.
    public private(set) var caPem: String?
    public private(set) var exchanges: [Exchange] = []
    /// Revealed header values, by exchange and header name. Kept so a HAR export can include them.
    /// Memory only, never written back into `exchanges`; cleared on Clear, when an exchange is evicted,
    /// when inspection stops, when the CA goes away and on reconnect.
    public private(set) var revealed: [RevealKey: String] = [:]
    public private(set) var actionError: String?
    public private(set) var appsError: String?
    public private(set) var bypassError: String?
    public private(set) var revealError: String?

    public struct RevealKey: Hashable, Sendable {
        public var exchangeID: UInt64
        public var name: String
        public init(exchangeID: UInt64, name: String) { self.exchangeID = exchangeID; self.name = name.lowercased() }
    }

    /// The daemon keeps at most this many exchanges; so does the app.
    public static let keepLimit = 5000
    public static let fetchLimit: UInt32 = 1000

    @ObservationIgnored
    public var send: (@MainActor (_ make: (UInt64) -> ClientMessage,
                                  _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?

    @ObservationIgnored private var watching = false
    @ObservationIgnored private var fetching = false
    /// Bumped when the exchanges are cleared; a fetch from an older generation is dropped.
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var fetchAgain = false
    @ObservationIgnored private var lastCount: UInt64?
    @ObservationIgnored private var requestedReveals: Set<RevealKey> = []

    public init() {}

    public var isActive: Bool { status?.active == true }

    /// The greatest exchange id held; the next fetch asks for newer ones.
    public var lastExchangeID: UInt64? { exchanges.last?.id }

    /// Why apps can't be chosen yet, or nil when they can.
    public var selectionBlockedReason: String? {
        if supported == false { return TlsiText.unsupported }
        guard status?.ca == .present else { return TlsiText.needsCa }
        if trust != .trusted { return TlsiText.needsTrust }
        return nil
    }

    public func reset() {
        status = nil; trust = .unknown; caPem = nil; exchanges = []; revealed = [:]
        requestedReveals = []; actionError = nil; appsError = nil; bypassError = nil; revealError = nil
        fetching = false; fetchAgain = false; lastCount = nil
    }

    /// Records the result of a trust check made for `pem`; dropped if the certificate changed meanwhile.
    public func setTrust(_ state: TrustState, forPem pem: String) {
        guard caPem == pem else { return }
        trust = state
    }

    /// `TlsiText.requestError` with the current status's inactive reason.
    public func errorText(_ e: RequestError) -> String {
        TlsiText.requestError(e, inactiveReason: status?.inactiveReason)
    }

    public func clearErrors() { actionError = nil }
    /// A failure the page found itself (a file that couldn’t be saved).
    public func reportError(_ message: String) { actionError = message }
    public func clearAppsError() { appsError = nil }
    public func clearBypassError() { bypassError = nil }

    // MARK: Messages

    /// Applies a reply or a push. Idempotent.
    public func apply(_ msg: ServerMessage) {
        switch msg {
        case .tlsiStatus(let s):
            let hadCa = status?.ca == .present
            let wasActive = status?.active == true
            status = s
            if wasActive, !s.active { revealed = [:]; requestedReveals = [] }
            if s.ca != .present {
                caPem = nil; trust = .unknown
                if hadCa { exchanges = []; revealed = [:]; requestedReveals = [] }
            }
            if watching, lastCount != s.counters.exchanges {
                lastCount = s.counters.exchanges
                fetchExchanges()
            }
        case .caCert(let c):
            caPem = c.pem
        case .exchanges(let r):
            merge(r.items)
        case .headerValue(let v):
            let key = RevealKey(exchangeID: v.exchangeId, name: v.name)
            // Only a value that was asked for is kept.
            if requestedReveals.contains(key) { revealed[key] = v.value }
        default:
            break
        }
    }

    private func merge(_ items: [Exchange]) {
        guard !items.isEmpty else { return }
        var known = Set(exchanges.map(\.id))
        var added = false
        for e in items.sorted(by: { $0.id < $1.id }) where known.insert(e.id).inserted {
            exchanges.append(e); added = true
        }
        guard added else { return }
        if exchanges.last!.id < exchanges.dropLast().last?.id ?? 0 { exchanges.sort { $0.id < $1.id } }
        if exchanges.count > Self.keepLimit {
            let drop = Set(exchanges.prefix(exchanges.count - Self.keepLimit).map(\.id))
            exchanges.removeFirst(exchanges.count - Self.keepLimit)
            revealed = revealed.filter { !drop.contains($0.key.exchangeID) }
        }
    }

    // MARK: Requests

    private func perform(_ make: @escaping (UInt64) -> ClientMessage,
                         onError: @escaping @MainActor (RequestError) -> Void,
                         onReply: @escaping @MainActor (ServerMessage) -> Void = { _ in }) {
        guard let send else {
            onError(RequestError(message: "Not connected to the daemon."))
            return
        }
        send(make) { [weak self] reply in
            if case .error(let e) = reply {
                onError(RequestError(message: e.message, code: e.errorCode))
                return
            }
            self?.apply(reply)
            onReply(reply)
        }
    }

    /// Status (and the CA certificate when there is one); called after connecting and when the page opens.
    public func refresh() {
        perform({ .getTlsiStatus(id: $0) }, onError: { [weak self] in self?.actionError = self?.errorText($0) },
                onReply: { [weak self] _ in
                    if self?.status?.ca == .present, self?.caPem == nil { self?.loadCa() }
                })
    }

    /// Fetches the CA certificate so the app can check trust and export it.
    public func loadCa() {
        perform({ .exportCaCert(id: $0) }, onError: { [weak self] in self?.actionError = self?.errorText($0) })
    }

    public func createCa() {
        actionError = nil
        perform({ .createCa(id: $0) }, onError: { [weak self] in self?.actionError = self?.errorText($0) },
                onReply: { [weak self] _ in self?.loadCa() })
    }

    public func removeCa() {
        actionError = nil
        perform({ .removeCa(id: $0) }, onError: { [weak self] in self?.actionError = self?.errorText($0) })
    }

    /// Fetches the certificate PEM for the save panel.
    public func exportCa(completion: @escaping @MainActor (Result<String, RequestError>) -> Void) {
        if let caPem { completion(.success(caPem)); return }
        perform({ .exportCaCert(id: $0) },
                onError: { [weak self] e in
                    let text = self?.errorText(e) ?? TlsiText.requestError(e)
                    completion(.failure(RequestError(message: text, code: e.code)))
                },
                onReply: { reply in
                    if case .caCert(let c) = reply { completion(.success(c.pem)) }
                    else { completion(.failure(RequestError(message: "Unexpected reply from the daemon."))) }
                })
    }

    /// Replaces the inspected apps. Adding an app is refused until the CA is trusted; removing is always allowed.
    @discardableResult
    public func setApps(_ keys: [String]) -> Bool {
        appsError = nil
        let current = Set(status?.apps ?? [])
        if keys.contains(where: { !current.contains($0) }), let why = selectionBlockedReason {
            appsError = why
            return false
        }
        perform({ .setInspectedApps(id: $0, apps: keys) }, onError: { [weak self] in self?.appsError = self?.errorText($0) })
        return true
    }

    public func toggleApp(_ key: String) {
        var apps = status?.apps ?? []
        if let i = apps.firstIndex(of: key) { apps.remove(at: i) } else { apps.append(key) }
        setApps(apps)
    }

    /// Adds an app by identifier (bundle ID, signing ID or path); blank or repeated ones are ignored.
    public func addApp(identifier: String) {
        let id = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty, !(status?.apps ?? []).contains(id) else { return }
        setApps((status?.apps ?? []) + [id])
    }

    public func setBypass(_ domains: [String]) {
        bypassError = nil
        perform({ .setBypassDomains(id: $0, domains: domains) }, onError: { [weak self] in self?.bypassError = self?.errorText($0) })
    }

    public func addBypass(_ entry: String) {
        let e = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !e.isEmpty, !(status?.bypass ?? []).contains(e) else { return }
        setBypass((status?.bypass ?? []) + [e])
    }

    public func removeBypass(_ entry: String) {
        setBypass((status?.bypass ?? []).filter { $0 != entry })
    }

    // MARK: Exchanges

    /// Starts keeping the exchanges up to date (status pushes trigger the fetches).
    public func startWatching() {
        guard supported == true else { return }
        watching = true
        fetchExchanges()
    }

    /// Fetches the exchanges newer than the last one held, repeating while the daemon has more.
    public func fetchExchanges() {
        guard supported == true else { return }
        if fetching { fetchAgain = true; return }
        guard let send else { return }
        fetching = true
        let since = lastExchangeID
        let gen = generation
        send({ .getExchanges(id: $0, appKey: nil, host: nil, sinceId: since, limit: Self.fetchLimit) }) { [weak self] reply in
            guard let self else { return }
            // A Clear finished meanwhile: this reply holds exchanges that were deleted.
            guard gen == self.generation else { self.fetching = false; self.fetchAgain = false; return }
            self.fetching = false
            var more = self.fetchAgain
            self.fetchAgain = false
            if case .exchanges(let r) = reply {
                self.apply(reply)
                if r.items.count >= Int(Self.fetchLimit) { more = true }
            } else {
                more = false
            }
            if more { self.fetchExchanges() }
        }
    }

    /// Fetches new exchanges every 2 seconds until the task is cancelled (the view went away).
    public func poll() async {
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(2))
            if Task.isCancelled { break }
            fetchExchanges()
        }
    }

    public func clearExchanges() {
        actionError = nil
        generation += 1
        perform({ .clearExchanges(id: $0) }, onError: { [weak self] in self?.actionError = self?.errorText($0) },
                onReply: { [weak self] _ in
                    guard let self else { return }
                    self.generation += 1
                    self.exchanges = []; self.revealed = [:]; self.requestedReveals = []
                })
    }

    /// Exchanges of one app and host (the Flow inspector).
    public func exchanges(appKey: String, host: String) -> [Exchange] {
        exchanges.filter { $0.appKey == appKey && $0.host.caseInsensitiveCompare(host) == .orderedSame }
    }

    /// The app key and host a flow's exchanges are filed under: the flow's app
    /// (as the daemon groups it, `statsKey`) and its SNI, else its remote name.
    /// The daemon records exchanges under the selected app, which is the app
    /// the flow is shown under, not the helper process that opened the socket.
    public static func exchangeKey(for flow: Flow) -> (appKey: String, host: String)? {
        guard let key = flow.app?.statsKey, let host = flow.tls?.sni ?? flow.remoteName.name else { return nil }
        return (key, host)
    }

    /// Exchanges read for this flow's app and host.
    public func exchanges(for flow: Flow) -> [Exchange] {
        guard let k = Self.exchangeKey(for: flow) else { return [] }
        return exchanges(appKey: k.appKey, host: k.host)
    }

    // MARK: Credential headers

    /// Asks the daemon for one header's real value. Shown in the detail view; not stored in the list.
    public func reveal(exchangeID: UInt64, name: String) {
        revealError = nil
        let key = RevealKey(exchangeID: exchangeID, name: name)
        requestedReveals.insert(key)
        perform({ .revealHeader(id: $0, exchangeId: exchangeID, name: name) },
                onError: { [weak self] in
                    self?.requestedReveals.remove(key)
                    self?.revealError = $0.code == .notFound ? "That header is no longer stored." : self?.errorText($0)
                })
    }

    /// How header `index` of `headers` is shown. A revealed value belongs to the first masked header of that name.
    public func display(_ headers: [HttpHeader], at index: Int, exchangeID: UInt64) -> HeaderDisplay {
        Self.display(headers, at: index, exchangeID: exchangeID, revealed: revealed)
    }

    nonisolated static func display(_ headers: [HttpHeader], at index: Int, exchangeID: UInt64,
                                    revealed: [RevealKey: String]) -> HeaderDisplay {
        let h = headers[index]
        guard h.isMasked else { return .plain(h.value) }
        let firstMasked = headers.firstIndex { $0.isMasked && $0.name.caseInsensitiveCompare(h.name) == .orderedSame }
        if firstMasked == index, let v = revealed[RevealKey(exchangeID: exchangeID, name: h.name)] { return .revealed(v) }
        return .hidden
    }

    // MARK: HAR

    /// A HAR 1.2 file of the exchanges held. Masked headers stay "<masked>" unless revealed this session;
    /// bodies are the daemon's previews.
    public func harData(version: String = "dev") throws -> Data {
        try Self.harData(exchanges: exchanges, revealed: revealed, version: version)
    }

    /// The same from a snapshot, so the app can build it off the main actor.
    public nonisolated static func harData(exchanges: [Exchange], revealed: [RevealKey: String],
                                           version: String = "dev") throws -> Data {
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        func headers(_ list: [HttpHeader], _ ex: Exchange) -> [[String: String]] {
            list.indices.map { i in
                let v: String
                switch display(list, at: i, exchangeID: ex.id, revealed: revealed) {
                case .plain(let s), .revealed(let s): v = s
                case .hidden: v = HttpHeader.maskedValue
                }
                return ["name": list[i].name, "value": v]
            }
        }
        func contentType(_ list: [HttpHeader], _ p: BodyPreview) -> String {
            list.first { $0.name.caseInsensitiveCompare("content-type") == .orderedSame }?.value
                ?? p.contentType ?? ""
        }
        let entries: [[String: Any]] = exchanges.map { ex in
            let url = "https://\(ex.host)\(ex.port == 443 ? "" : ":\(ex.port)")\(ex.target)"
            var request: [String: Any] = [
                "method": ex.method, "url": url, "httpVersion": "HTTP/1.1",
                "headers": headers(ex.reqHeaders, ex), "queryString": [Any](), "cookies": [Any](),
                "headersSize": -1, "bodySize": ex.reqSize,
            ]
            if ex.reqPreview.kind == .text, let t = ex.reqPreview.text {
                request["postData"] = ["mimeType": contentType(ex.reqHeaders, ex.reqPreview), "text": t,
                                       "comment": ex.reqPreview.truncated ? "Preview only" : "Preview"]
            }
            var content: [String: Any] = ["size": ex.respSize, "mimeType": contentType(ex.respHeaders, ex.respPreview)]
            if ex.respPreview.kind == .text, let t = ex.respPreview.text {
                content["text"] = t
                content["comment"] = ex.respPreview.truncated ? "Preview only" : "Preview"
            }
            let response: [String: Any] = [
                "status": Int(ex.status ?? 0), "statusText": "", "httpVersion": "HTTP/1.1",
                "headers": headers(ex.respHeaders, ex), "cookies": [Any](), "content": content,
                "redirectURL": "", "headersSize": -1, "bodySize": ex.respSize,
            ]
            return [
                "startedDateTime": iso.string(from: Date(timeIntervalSince1970: Double(ex.startedMs) / 1000)),
                "time": Int(ex.durationMs ?? 0),
                "request": request, "response": response, "cache": [String: Any](),
                "timings": ["send": 0, "wait": Int(ex.durationMs ?? 0), "receive": 0],
                "comment": "\(ex.appName) (\(ex.appKey))",
            ]
        }
        let root: [String: Any] = ["log": [
            "version": "1.2", "creator": ["name": "BACKLOG netsec", "version": version],
            "comment": "Bodies are previews (up to 16 KiB). Credential headers are masked unless revealed.",
            "entries": entries,
        ]]
        return try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .prettyPrinted])
    }
}
