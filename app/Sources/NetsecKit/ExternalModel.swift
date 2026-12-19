// State and pure logic of the External posture card on the Assessment page: an
// engagement's domains and public addresses, checked through third-party lookups only
// (DNS, crt.sh and, when switched on in the daemon, Shodan InternetDB).

import Foundation
import Observation

/// One source of an external run, as the card and the report show it.
public struct SourceRow: Sendable, Hashable {
    public var name: String
    public var state: String
    public var detail: String?

    public init(name: String, state: String, detail: String? = nil) {
        self.name = name; self.state = state; self.detail = detail
    }
}

/// Wording the card shows; pure, so it can be tested.
public enum ExternalText {
    public static let unsupported = "This version of netsecd has no external checks."
    public static let sentLine = "A run sends DNS queries (TXT and MX) to this Mac's DNS resolvers, each domain name to crt.sh and, when switched on, each public address to Shodan InternetDB. No request goes to the client's web, mail or other hosts, with two caveats: when this Mac is on the client's network, its DNS resolver may be the client's own server, and DNS lookups are answered by the domain's own name servers, which the client may run."
    public static let internetdbOff = "Switched off in the daemon's config. Shodan InternetDB is free for non-commercial use; Shodan says that if you use the InternetDB API to make money you need an enterprise licence."
    public static let crtshOff = "Switched off in the daemon's config."

    /// The three sources in run order: the `email`, `ct` and `exposure` steps.
    public static func sourceRows(_ p: ExternalPosture?) -> [SourceRow] {
        func row(_ name: String, _ step: String) -> SourceRow {
            guard let s = p?.steps.first(where: { $0.step == step }) else {
                return SourceRow(name: name, state: "Not run yet")
            }
            let state = switch s.state {
            case .ok: "OK"
            case .failed: "Failed"
            case .skipped: "Not run"
            case .unknown: "Unknown"
            }
            return SourceRow(name: name, state: state, detail: s.message.flatMap { $0.isEmpty ? nil : $0 })
        }
        let email = row("Email records (DNS)", "email")
        var ct = row("Certificate transparency (crt.sh)", "ct")
        var exposure = row("Shodan InternetDB", "exposure")
        // Only a loaded posture says what the daemon's config switched off; before that the
        // rows read "Not run yet".
        if let p {
            if !p.crtsh { ct.state = "Switched off"; ct.detail = crtshOff }
            if !p.internetdb { exposure.state = "Switched off"; exposure.detail = internetdbOff }
        }
        return [email, ct, exposure]
    }

    /// The daemon's progress text ("starting", "email: example.com", "ct: …", "exposure: …") in words.
    public static func progress(_ p: String) -> String {
        if p == "starting" { return "Starting…" }
        func target(_ prefix: String) -> String? {
            p.hasPrefix(prefix) ? String(p.dropFirst(prefix.count)) : nil
        }
        if let t = target("email: ") { return "Checking the email records of \(t)…" }
        if let t = target("ct: ") { return "Looking up \(t) in certificate logs…" }
        if let t = target("exposure: ") { return "Looking up \(t) in Shodan InternetDB…" }
        return p
    }

    private static func split(_ text: String) -> [Substring] {
        text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace })
    }

    /// Splits the domains field (commas, semicolons, spaces or lines): lower-cased, one
    /// trailing dot dropped, without duplicates. The daemon checks each name again.
    public static func parseDomains(_ text: String) -> [String] {
        var seen = Set<String>()
        return split(text).map { part -> String in
            var d = part.lowercased()
            if d.hasSuffix(".") { d.removeLast() }
            return d
        }
        .filter { !$0.isEmpty && seen.insert($0).inserted }
    }

    /// Splits the public addresses field like the scope field, without duplicates.
    public static func parseAddresses(_ text: String) -> [String] {
        var seen = Set<String>()
        return split(text).map(String.init).filter { seen.insert($0).inserted }
    }
}

extension ExternalFinding {
    /// The remediation text as steps, one per non-empty line.
    public var remediationSteps: [String] {
        remediation.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}

@MainActor
@Observable
public final class ExternalModel {
    /// Whether the daemon has the `external` capability; nil before the first handshake.
    public var supported: Bool?
    /// The posture of `engagementID`: its last run and whether one runs now.
    public private(set) var posture: ExternalPosture?
    /// The engagement the card shows; pushes for other engagements are ignored.
    public private(set) var engagementID: String?
    /// Why the last run start failed (the daemon's text); cleared on the next try, and when a
    /// posture or another successful reply arrives.
    public private(set) var runError: String?
    /// Why the last load or cancel failed.
    public private(set) var actionError: String?
    public private(set) var isStarting = false

    /// Sends a request and delivers its reply (the store sets it; tests fake it).
    @ObservationIgnored
    public var send: (@MainActor (_ make: (UInt64) -> ClientMessage,
                                  _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?

    public init() {}

    public var isRunning: Bool { posture?.running == true }

    /// Open findings, highest severity first, then by target and title.
    public var openFindings: [ExternalFinding] {
        (posture?.findings ?? []).filter { $0.state != "resolved" }.sorted { a, b in
            if a.severity != b.severity { return a.severity > b.severity }
            if a.target != b.target { return a.target.localizedStandardCompare(b.target) == .orderedAscending }
            return a.title < b.title
        }
    }

    public func reset() {
        posture = nil; engagementID = nil; runError = nil; actionError = nil; isStarting = false
    }

    public func clearErrors() { runError = nil; actionError = nil }

    /// Why "Run" is off for `e`, or nil when it can run. Refusals only the daemon can
    /// decide (the window, `external.enabled`, replay, another job) come back as `runError`.
    public func runBlockedReason(_ e: Engagement?) -> String? {
        if supported == false { return ExternalText.unsupported }
        guard let e else { return "Choose an engagement." }
        if e.state == .closed { return "This engagement is closed." }
        if e.domains.isEmpty, e.publicAddresses.isEmpty { return "Add domains or public addresses to this engagement first." }
        if isRunning { return "An external run is already running." }
        return nil
    }

    /// Applies a reply or a push for the engagement shown; everything else is ignored.
    public func apply(_ msg: ServerMessage) {
        guard case .externalPosture(let p) = msg, p.engagementId == engagementID else { return }
        posture = p
        runError = nil
    }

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
            self?.runError = nil
            self?.apply(reply)
            onReply(reply)
        }
    }

    /// Shows `engagementID` and asks for its posture.
    public func load(_ engagementID: String) {
        if self.engagementID != engagementID {
            posture = nil
            runError = nil
            isStarting = false
        }
        self.engagementID = engagementID
        actionError = nil
        perform({ .getExternal(id: $0, engagementId: engagementID) },
                onError: { [weak self] in self?.actionError = $0.message })
    }

    /// Starts an external run of `e`. A refusal lands in `runError` with the daemon's text.
    public func start(_ e: Engagement) {
        runError = nil
        if let why = runBlockedReason(e) { runError = why; return }
        if engagementID != e.id { posture = nil }
        engagementID = e.id
        isStarting = true
        perform({ .startExternal(id: $0, engagementId: e.id) },
                onError: { [weak self] in self?.isStarting = false; self?.runError = $0.message },
                onReply: { [weak self] _ in self?.isStarting = false })
    }

    public func cancel() {
        actionError = nil
        perform({ .cancelExternal(id: $0) }, onError: { [weak self] in self?.actionError = $0.message })
    }

    /// Replaces the engagement's domains and public addresses (`update_engagement` with those
    /// two fields only). The daemon answers with the engagement list, which the store applies.
    public func updateScope(_ engagementID: String, domains: [String], publicAddresses: [String],
                            completion: @escaping @MainActor (Result<Void, RequestError>) -> Void) {
        perform({ .updateExternalScope(id: $0, engagementId: engagementID, domains: domains,
                                       publicAddresses: publicAddresses) },
                onError: { completion(.failure($0)) },
                onReply: { reply in
                    if case .engagements = reply { completion(.success(())) }
                    else { completion(.failure(RequestError(message: "Unexpected reply from the daemon."))) }
                })
    }
}
