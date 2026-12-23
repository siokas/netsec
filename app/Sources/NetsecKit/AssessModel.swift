// State and pure logic of the Assessment page: engagements, the CVE database, the
// running assessment, findings (grouped by confidence) and the report.
//
// The NVD API key is never stored here: it is a parameter of `updateCveDb` and goes
// out in that one request only.

import Foundation
import Observation

/// Wording the page shows; pure, so it can be tested.
public enum AssessText {
    public static let unsupported = "This version of netsecd has no vulnerability assessment."
    public static let emptyDb = "The CVE database is empty. Update it first: without it an assessment would look clean when it is not."
    public static let noInventory = "There is no device inventory yet. Scan the network on the Devices page first."
    public static let noRanges = "This engagement has no private ranges, so only its external checks can run."

    /// The daemon's own text, with a hint added for the cases the user can fix.
    public static func requestError(_ e: RequestError) -> String {
        switch e.code {
        case .noInventory: return e.message.isEmpty ? noInventory : "\(e.message) Scan the network on the Devices page first."
        case .needsUpdate: return "\(e.message) Update the CVE database first."
        default: return e.message
        }
    }

    /// Splits the scope field (commas, spaces or lines) into CIDRs, without duplicates.
    public static func parseScope(_ text: String) -> [String] {
        var seen = Set<String>()
        return text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace })
            .map(String.init).filter { seen.insert($0).inserted }
    }

    /// "BACKLOG-<kind>-<client>-<yyyy-MM-dd>.<ext>" (kind defaults to Assessment); the client name is reduced to safe characters.
    public static func reportFilename(client: String, date: Date, ext: String,
                                      kind: String = "Assessment") -> String {
        var slug = ""
        var lastDash = false
        for ch in client.unicodeScalars {
            if ch.properties.isAlphabetic || ("0"..."9").contains(ch) {
                slug.unicodeScalars.append(ch); lastDash = false
            } else if !lastDash, !slug.isEmpty {
                slug.append("-"); lastDash = true
            }
        }
        while slug.hasSuffix("-") { slug.removeLast() }
        if slug.isEmpty { slug = "report" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return "BACKLOG-\(kind)-\(slug.prefix(60))-\(f.string(from: date)).\(ext)"
    }

    /// Fraction of the NVD download done (0...1), when the daemon reported counts.
    public static func updateFraction(_ db: CveDbStatus) -> Double? {
        guard db.updating, let done = db.progressDone, let total = db.progressTotal, total > 0 else { return nil }
        return min(Double(done) / Double(total), 1)
    }

    /// One line under the progress bar, for example "2,000 of 9,000 vulnerabilities · about 3 min left".
    public static func updateDetail(_ db: CveDbStatus) -> String? {
        guard db.updating else { return nil }
        switch db.progress {
        case "KEV": return "Downloading the CISA KEV list…"
        case "finishing": return "Finishing…"
        default: break
        }
        guard let done = db.progressDone, let total = db.progressTotal else {
            return db.progress == "starting" ? "Contacting NVD…" : db.progress
        }
        let counts = "\(done.formatted()) of \(total.formatted()) vulnerabilities"
        guard let eta = db.etaSecs else { return "\(counts) · estimating time left…" }
        return "\(counts) · \(timeLeft(eta))"
    }

    /// "under a minute left", "about 12 min left", "about 1 h 5 min left".
    public static func timeLeft(_ secs: UInt64) -> String {
        if secs < 60 { return "under a minute left" }
        let mins = (secs + 59) / 60
        if mins < 60 { return "about \(mins) min left" }
        let (h, m) = (mins / 60, mins % 60)
        return m == 0 ? "about \(h) h left" : "about \(h) h \(m) min left"
    }
}

/// An intrusive check the user can opt in to for an engagement, with what it sends.
public struct IntrusiveCheck: Sendable, Hashable, Identifiable {
    public var id: String
    public var title: String
    public var sends: String
    /// Whether the check could lock an account out.
    public var lockoutRisk: Bool
    public var warning: String? { lockoutRisk ? "Can lock accounts out." : nil }

    /// The intrusive checks netsecd has today (crates/assess/src/checks).
    public static let known: [IntrusiveCheck] = [
        IntrusiveCheck(id: "verify.http.unauth", title: "Confirm unauthenticated web access",
                       sends: "One plain HTTP GET / (no body, no credentials).", lockoutRisk: false),
        IntrusiveCheck(id: "verify.banner", title: "Confirm service version from the banner",
                       sends: "Nothing after connecting; reads the server’s greeting banner.", lockoutRisk: false),
        IntrusiveCheck(id: "nuclei.http", title: "Check web interfaces with Nuclei templates",
                       sends: "Plain HTTP GET requests to fixed paths from the bundled Nuclei templates (no body, no credentials).",
                       lockoutRisk: false),
    ]

    /// The permission for an AI usage sample. It is listed with the intrusive checks but is
    /// not one: it sends nothing.
    public static let trafficSample = "traffic_sample"

    /// What an engagement's `intrusive` list is set to for the ticked `selected` ids. Sending
    /// only `known` would silently take the traffic sample permission away.
    public static func permissions(_ selected: Set<String>) -> [String] {
        (known.map(\.id) + [trafficSample]).filter(selected.contains)
    }
}

@MainActor
@Observable
public final class AssessModel {
    /// Whether the daemon has the `assess` capability; nil before the first handshake.
    public var supported: Bool?
    public private(set) var engagements: [Engagement] = []
    public var selectedEngagementID: String?
    public private(set) var cveDb: CveDbStatus?
    public private(set) var status: AssessmentStatus?
    /// Findings of `findingsEngagementID`.
    public private(set) var findings: [AssessFinding] = []
    public private(set) var findingsEngagementID: String?
    /// The latest report HTML from `fetchReport`.
    public private(set) var reportHTML: String?
    /// Why the last run start failed (the daemon's text); cleared on the next try.
    public private(set) var runError: String?
    /// Why the last other action (create, close, update, acknowledge...) failed.
    public private(set) var actionError: String?
    public private(set) var isStarting = false
    /// Whether the daemon pages `get_assess_findings` (it has the `import` capability); the store sets it.
    public var pagedFindings = false
    /// Findings per page request (the daemon's limit).
    static let pageSize: UInt32 = 200

    /// Identifies the latest findings load; replies of an older load are dropped.
    @ObservationIgnored private var loadToken = 0
    /// A paged load is collecting pages; the pages it gets are not applied one by one.
    @ObservationIgnored private var pagedLoadActive = false

    /// Sends a request and delivers its reply (the store sets it; tests fake it).
    @ObservationIgnored
    public var send: (@MainActor (_ make: (UInt64) -> ClientMessage,
                                  _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?

    public init() {}

    public var selectedEngagement: Engagement? { engagements.first { $0.id == selectedEngagementID } }
    public var isRunning: Bool { status?.isRunning == true }
    public var dbEmpty: Bool { (cveDb?.cves ?? 0) == 0 }

    /// Why "Run assessment" is off, or nil when it can run.
    public var runBlockedReason: String? {
        if supported == false { return AssessText.unsupported }
        guard let e = selectedEngagement else { return "Choose an engagement to assess." }
        if e.state == .closed { return "This engagement is closed." }
        if e.scope.isEmpty { return AssessText.noRanges }
        if isRunning { return "An assessment is already running." }
        if cveDb == nil { return "Waiting for the CVE database status." }
        if cveDb?.updating == true { return "The CVE database is updating." }
        if dbEmpty { return AssessText.emptyDb }
        return nil
    }

    public func reset() {
        engagements = []; cveDb = nil; status = nil; findings = []; findingsEngagementID = nil
        reportHTML = nil; runError = nil; actionError = nil; isStarting = false
        loadToken += 1; pagedLoadActive = false
    }

    /// The report could not be fetched (shown in the page's alert).
    public func reportFailed(_ message: String) { actionError = message }

    public func clearErrors() { runError = nil; actionError = nil }

    // MARK: Findings, grouped

    private var listed: [AssessFinding] { findings.filter { $0.state != "resolved" } }

    private static func order(_ a: AssessFinding, _ b: AssessFinding) -> Bool {
        if a.severity != b.severity { return a.severity > b.severity }
        if a.kev != b.kev { return a.kev }
        if (a.epss ?? 0) != (b.epss ?? 0) { return (a.epss ?? 0) > (b.epss ?? 0) }
        if a.deviceIp != b.deviceIp { return a.deviceIp.localizedStandardCompare(b.deviceIp) == .orderedAscending }
        return a.title < b.title
    }

    /// Confirmed and Likely, highest severity first, known-exploited first, then by EPSS, within a severity.
    public var confirmedAndLikely: [AssessFinding] {
        listed.filter { $0.confidence != .potential }.sorted(by: Self.order)
    }

    /// "Potential — needs confirmation".
    public var potential: [AssessFinding] {
        listed.filter { $0.confidence == .potential }.sorted(by: Self.order)
    }

    // MARK: Messages

    /// Applies a reply or a push. Idempotent: the store routes every message here, and a
    /// reply is applied again by the action that asked for it.
    public func apply(_ msg: ServerMessage) {
        switch msg {
        case .engagements(let r):
            engagements = r.items
            if let sel = selectedEngagementID, !r.items.contains(where: { $0.id == sel }) {
                selectedEngagementID = nil
            }
        case .assessmentStatus(let s):
            let wasRunning = status?.isRunning == true
            status = s
            // A finished run has new findings.
            if wasRunning, !s.isRunning, s.engagementId == selectedEngagementID { loadFindings(s.engagementId) }
        case .assessFindings(let f):
            // While pages are collected, a page is not the list: the load applies the whole list at its end.
            if pagedLoadActive { break }
            findings = f.items
            findingsEngagementID = f.engagementId
        case .cveDbStatus(let s):
            cveDb = s
        case .report(let r):
            reportHTML = r.html
        default:
            break
        }
    }

    /// Chooses an engagement and loads its findings.
    public func select(_ id: String?) {
        selectedEngagementID = id
        findings = []
        findingsEngagementID = nil
        reportHTML = nil
        if let id { loadFindings(id) }
    }

    // MARK: Requests

    /// Sends a request; `.error` replies go to `onError` (with the code), others are applied.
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

    /// Engagements and CVE-database status; called after connecting and when the page opens.
    public func refresh() {
        perform({ .listEngagements(id: $0) }, onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
        perform({ .getCveDbStatus(id: $0) }, onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
    }

    /// Loads the findings of an engagement. With `pagedFindings` the daemon is asked for pages of 200
    /// until `total` is reached and `findings` is replaced once, when the last page arrives; an older
    /// daemon answers with everything in one reply.
    public func loadFindings(_ engagementID: String) {
        loadToken += 1
        guard pagedFindings else {
            pagedLoadActive = false
            perform({ .getAssessFindings(id: $0, engagementId: engagementID) },
                    onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
            return
        }
        pagedLoadActive = true
        loadPage(engagementID, collected: [], token: loadToken)
    }

    private func loadPage(_ engagementID: String, collected: [AssessFinding], token: Int) {
        let offset = UInt32(clamping: collected.count)
        perform({ .getAssessFindings(id: $0, engagementId: engagementID, offset: offset, limit: Self.pageSize) },
                onError: { [weak self] e in
                    guard let self, token == self.loadToken else { return }
                    self.pagedLoadActive = false
                    self.actionError = AssessText.requestError(e)
                },
                onReply: { [weak self] reply in
                    guard let self, token == self.loadToken else { return }
                    guard case .assessFindings(let page) = reply, page.engagementId == engagementID else {
                        self.pagedLoadActive = false
                        return
                    }
                    let all = collected + page.items
                    // No total: an older daemon sent everything. An empty page ends the load too, so a
                    // total that changed between pages cannot make it loop.
                    if let total = page.total, all.count < total, !page.items.isEmpty {
                        self.loadPage(engagementID, collected: all, token: token)
                        return
                    }
                    self.pagedLoadActive = false
                    self.findings = all
                    self.findingsEngagementID = engagementID
                })
    }

    /// `completion` gets the new engagement's id on success (the daemon replies with the whole list).
    public func createEngagement(_ draft: EngagementDraft,
                                 completion: @escaping @MainActor (Result<Void, RequestError>) -> Void) {
        actionError = nil
        let before = Set(engagements.map(\.id))
        perform({ .createEngagement(id: $0, draft: draft) },
                onError: { completion(.failure($0)) },
                onReply: { [weak self] _ in
                    if let self, let new = self.engagements.first(where: { !before.contains($0.id) }) {
                        self.select(new.id)
                    }
                    completion(.success(()))
                })
    }

    public func closeEngagement(_ id: String) {
        actionError = nil
        perform({ .closeEngagement(id: $0, engagementId: id) },
                onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
    }

    public func setIntrusive(_ id: String, checks: [String]) {
        actionError = nil
        perform({ .setIntrusive(id: $0, engagementId: id, checks: checks) },
                onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
    }

    /// Starts the CVE-database update. `nvdApiKey` is optional (NVD works without one, slower)
    /// and is sent in this request only; it is not kept.
    public func updateCveDb(nvdApiKey: String?) {
        actionError = nil
        let key = nvdApiKey.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        perform({ .updateCveDb(id: $0, nvdApiKey: key) },
                onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
    }

    public func cancelCveUpdate() {
        perform({ .cancelCveUpdate(id: $0) }, onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
    }

    /// Runs the selected engagement against all devices. A refusal (`unavailable`, `no_inventory`,
    /// `not_authorised`...) lands in `runError` with the daemon's text.
    public func startAssessment() {
        runError = nil
        if let why = runBlockedReason { runError = why; return }
        guard let id = selectedEngagementID else { return }
        isStarting = true
        perform({ .startAssessment(id: $0, engagementId: id, devices: []) },
                onError: { [weak self] in self?.isStarting = false; self?.runError = AssessText.requestError($0) },
                onReply: { [weak self] _ in self?.isStarting = false })
    }

    public func cancelAssessment() {
        perform({ .cancelAssessment(id: $0) }, onError: { [weak self] in self?.actionError = AssessText.requestError($0) })
    }

    public func acknowledge(_ f: AssessFinding) {
        guard let eid = selectedEngagementID else { return }
        actionError = nil
        // Mark locally at once; the daemon's findings list replaces it on the reload.
        if let i = findings.firstIndex(where: { $0.key == f.key }) { findings[i].state = "acknowledged" }
        perform({ .acknowledgeFinding(id: $0, engagementId: eid, key: f.key) },
                onError: { [weak self] in
                    self?.actionError = AssessText.requestError($0)
                    self?.loadFindings(eid)
                },
                onReply: { [weak self] _ in self?.loadFindings(eid) })
    }

    /// Fetches the report HTML. The app saves it; the daemon writes no file.
    public func fetchReport(_ engagementID: String,
                            completion: @escaping @MainActor (Result<String, RequestError>) -> Void) {
        perform({ .getReport(id: $0, engagementId: engagementID) },
                onError: { completion(.failure(RequestError(message: AssessText.requestError($0), code: $0.code))) },
                onReply: { reply in
                    if case .report(let r) = reply { completion(.success(r.html)) }
                    else { completion(.failure(RequestError(message: "Unexpected reply from the daemon."))) }
                })
    }
}
