// View-model logic of the Assessment page: grouping, run gating, error surfacing,
// report handling and the NVD key. No daemon: replies are faked.

import Foundation
import Testing
@testable import NetsecKit

private func finding(_ ip: String, _ title: String, _ sev: Severity, _ conf: AssessConfidence,
                     kev: Bool = false, cve: String? = nil, state: String = "open",
                     epss: Float? = nil) -> AssessFinding {
    AssessFinding(checkId: "cve.match", port: 80, severity: sev, title: title, deviceIp: ip, cveId: cve,
                  kev: kev, epss: epss, confidence: conf, state: state)
}

private func engagement(_ id: String = "e1", state: EngagementState = .active) -> Engagement {
    Engagement(id: id, client: "Acme Ltd", scope: ["192.168.1.0/24"], authorisedBy: "J. P.",
               startsMs: 0, endsMs: 10, state: state)
}

private func err(_ code: ErrorCode, _ message: String) -> ServerMessage {
    .error(ErrorMsg(id: nil, code: code.rawValue, message: message))
}

/// A model whose requests are recorded and answered by `answer`.
@MainActor
private final class Harness {
    let model = AssessModel()
    var sent: [ClientMessage] = []
    var answer: (ClientMessage) -> ServerMessage? = { _ in nil }

    init() {
        model.supported = true
        model.send = { [unowned self] make, reply in
            let msg = make(1)
            self.sent.append(msg)
            if let r = self.answer(msg) { reply(r) }
        }
    }
}

@MainActor
@Suite("Assess model")
struct AssessModelTests {
    @Test func cveUpdateProgressAndTimeLeft() {
        let idle = CveDbStatus(cves: 1, kev: 0)
        #expect(AssessText.updateFraction(idle) == nil && AssessText.updateDetail(idle) == nil)
        let starting = CveDbStatus(cves: 0, kev: 0, updating: true, progress: "starting")
        #expect(AssessText.updateFraction(starting) == nil)
        #expect(AssessText.updateDetail(starting) == "Contacting NVD…")
        let first = CveDbStatus(cves: 0, kev: 0, updating: true, progress: "NVD 200/800",
                                progressDone: 200, progressTotal: 800)
        #expect(AssessText.updateFraction(first) == 0.25)
        #expect(AssessText.updateDetail(first) == "200 of 800 vulnerabilities · estimating time left…")
        var later = first
        later.progressDone = 400; later.etaSecs = 125
        #expect(AssessText.updateDetail(later) == "400 of 800 vulnerabilities · about 3 min left")
        later.progress = "KEV"
        #expect(AssessText.updateDetail(later) == "Downloading the CISA KEV list…")
        #expect(AssessText.timeLeft(30) == "under a minute left")
        #expect(AssessText.timeLeft(60) == "about 1 min left")
        #expect(AssessText.timeLeft(3600) == "about 1 h left")
        #expect(AssessText.timeLeft(3900) == "about 1 h 5 min left")
    }

    @Test func groupsConfirmedAndLikelyApartFromPotential() {
        let h = Harness()
        h.model.apply(.assessFindings(AssessFindings(id: nil, engagementId: "e1", items: [
            finding("10.0.0.2", "A", .medium, .potential),
            finding("10.0.0.3", "B", .high, .likely),
            finding("10.0.0.4", "C", .critical, .confirmed, kev: true, cve: "CVE-1"),
            finding("10.0.0.5", "D", .high, .confirmed, kev: true),
            finding("10.0.0.6", "gone", .high, .confirmed, state: "resolved"),
        ])))
        #expect(h.model.confirmedAndLikely.map(\.title) == ["C", "D", "B"])
        #expect(h.model.potential.map(\.title) == ["A"])
    }

    @Test func remediationSplitsIntoSteps() {
        var f = finding("10.0.0.2", "A", .low, .likely)
        f.remediation = "Check it.\n\n  Upgrade X to 1.2 or later.\n"
        #expect(f.remediationSteps == ["Check it.", "Upgrade X to 1.2 or later."])
        f.remediation = "Upgrade."
        #expect(f.remediationSteps == ["Upgrade."])
        f.remediation = ""
        #expect(f.remediationSteps.isEmpty)
    }

    @Test func fixFirstFollowsKevAndEpss() {
        #expect(finding("10.0.0.2", "A", .low, .likely, kev: true).fixFirst)
        #expect(finding("10.0.0.2", "A", .low, .likely, epss: 0.10).fixFirst)
        #expect(!finding("10.0.0.2", "A", .low, .likely, epss: 0.09).fixFirst)
        #expect(!finding("10.0.0.2", "A", .low, .likely).fixFirst)
    }

    @Test func epssLabelUsesOneDecimal() {
        #expect(finding("10.0.0.2", "A", .low, .likely, epss: 0.94358).epssLabel == "EPSS 94.4%")
        #expect(finding("10.0.0.2", "A", .low, .likely).epssLabel == nil)
    }

    @Test func epssDetailUsesFixedFormat() {
        var f = finding("10.0.0.2", "A", .low, .likely, epss: 0.94358)
        #expect(f.epssDetail == "94.4%")
        f.epssPercentile = 0.99957
        #expect(f.epssDetail == "94.4% (99.9th percentile)")
        #expect(finding("10.0.0.2", "A", .low, .likely).epssDetail == nil)
    }

    @Test func epssOrdersWithinSeverityAndKev() {
        let h = Harness()
        h.model.apply(.assessFindings(AssessFindings(id: nil, engagementId: "e1", items: [
            finding("10.0.0.9", "none", .high, .likely),
            finding("10.0.0.8", "low", .high, .likely, epss: 0.1),
            finding("10.0.0.7", "high", .high, .likely, epss: 0.8),
            finding("10.0.0.3", "tie-b", .high, .likely, epss: 0.5),
            finding("10.0.0.2", "tie-a", .high, .likely, epss: 0.5),
            finding("10.0.0.1", "kev", .high, .likely, kev: true),
        ])))
        #expect(h.model.confirmedAndLikely.map(\.title) == ["kev", "high", "tie-a", "tie-b", "low", "none"])
    }

    @Test func engagementsReplyReplacesAndDropsStaleSelection() {
        let h = Harness()
        h.model.apply(.engagements(EngagementsReply(id: nil, items: [engagement("e1"), engagement("e2")])))
        h.model.selectedEngagementID = "e2"
        h.model.apply(.engagements(EngagementsReply(id: nil, items: [engagement("e1")])))
        #expect(h.model.selectedEngagementID == nil)
        #expect(h.model.engagements.count == 1)
    }

    @Test func assessmentStatusProgressAndFindingsReloadOnDone() {
        let h = Harness()
        h.model.apply(.engagements(EngagementsReply(id: nil, items: [engagement()])))
        h.model.select("e1")
        h.sent = []
        h.model.apply(.assessmentStatus(AssessmentStatus(engagementId: "e1", state: "running", deviceDone: 3, deviceTotal: 12, findingCount: 5)))
        #expect(h.model.isRunning && h.model.status?.deviceDone == 3)
        #expect(h.sent.isEmpty)
        h.model.apply(.assessmentStatus(AssessmentStatus(engagementId: "e1", state: "done", deviceDone: 12, deviceTotal: 12, findingCount: 7)))
        #expect(!h.model.isRunning)
        #expect(h.sent.count == 1)
        if case .getAssessFindings(_, let id, _, _) = h.sent[0] { #expect(id == "e1") } else { Issue.record("expected get_assess_findings") }
    }

    @Test func runIsBlockedWithAClearReason() {
        let h = Harness()
        let m = h.model
        #expect(m.runBlockedReason == "Choose an engagement to assess.")
        m.apply(.engagements(EngagementsReply(id: nil, items: [engagement(), engagement("e2", state: .closed)])))
        m.selectedEngagementID = "e1"
        #expect(m.runBlockedReason == "Waiting for the CVE database status.")
        m.apply(.cveDbStatus(CveDbStatus(cves: 0, kev: 0)))
        #expect(m.runBlockedReason == AssessText.emptyDb)
        m.startAssessment()
        #expect(m.runError == AssessText.emptyDb)
        #expect(h.sent.isEmpty)
        m.apply(.cveDbStatus(CveDbStatus(cves: 100, kev: 5, updating: true, progress: "NVD 1/2")))
        #expect(m.runBlockedReason == "The CVE database is updating.")
        m.apply(.cveDbStatus(CveDbStatus(cves: 100, kev: 5)))
        #expect(m.runBlockedReason == nil)
        m.selectedEngagementID = "e2"
        #expect(m.runBlockedReason == "This engagement is closed.")
        // External-only: no private ranges, so the device run is off with a reason.
        var ext = engagement("e3")
        ext.scope = []
        ext.domains = ["example.com"]
        m.apply(.engagements(EngagementsReply(id: nil, items: [engagement(), ext])))
        m.selectedEngagementID = "e3"
        #expect(m.runBlockedReason == AssessText.noRanges)
        let before = h.sent.count
        m.startAssessment()
        #expect(m.runError == AssessText.noRanges && h.sent.count == before)
        m.selectedEngagementID = "e2"
        m.supported = false
        #expect(m.runBlockedReason == AssessText.unsupported)
    }

    @Test func daemonRefusalsAreSurfaced() {
        let h = Harness()
        let m = h.model
        m.apply(.engagements(EngagementsReply(id: nil, items: [engagement()])))
        m.apply(.cveDbStatus(CveDbStatus(cves: 100, kev: 5)))
        m.selectedEngagementID = "e1"

        h.answer = { _ in err(.noInventory, "no device inventory for this network") }
        m.startAssessment()
        #expect(m.runError?.contains("no device inventory for this network") == true)
        #expect(m.runError?.contains("Devices page") == true)
        #expect(!m.isStarting)

        h.answer = { _ in err(.unavailable, "assessment is off: running in replay mode") }
        m.startAssessment()
        #expect(m.runError == "assessment is off: running in replay mode")

        h.answer = { _ in err(.notAuthorised, "the engagement window has ended") }
        m.startAssessment()
        #expect(m.runError == "the engagement window has ended")
        #expect(m.status == nil)
    }

    @Test func startSendsAllDevicesAndAppliesStatus() {
        let h = Harness()
        let m = h.model
        m.apply(.engagements(EngagementsReply(id: nil, items: [engagement()])))
        m.apply(.cveDbStatus(CveDbStatus(cves: 100, kev: 5)))
        m.selectedEngagementID = "e1"
        h.answer = { _ in .assessmentStatus(AssessmentStatus(engagementId: "e1", state: "running", deviceDone: 0, deviceTotal: 4, findingCount: 0)) }
        m.startAssessment()
        guard case .startAssessment(_, let id, let devices) = h.sent[0] else { Issue.record("not start"); return }
        #expect(id == "e1" && devices.isEmpty)
        #expect(m.isRunning && m.runError == nil)
        #expect(m.runBlockedReason == "An assessment is already running.")
    }

    @Test func acknowledgeSendsTheKeyAndMarksLocally() {
        let h = Harness()
        let m = h.model
        m.apply(.engagements(EngagementsReply(id: nil, items: [engagement()])))
        m.selectedEngagementID = "e1"
        let f = finding("10.0.0.3", "B", .high, .likely, cve: "CVE-2021-1")
        m.apply(.assessFindings(AssessFindings(id: nil, engagementId: "e1", items: [f])))
        h.answer = { msg in
            if case .acknowledgeFinding = msg { return .ok(Pong(id: nil)) }
            return nil
        }
        m.acknowledge(f)
        guard case .acknowledgeFinding(_, let eid, let key) = h.sent[0] else { Issue.record("not ack"); return }
        #expect(eid == "e1" && key == "10.0.0.3|80|cve|CVE-2021-1")
        #expect(m.findings[0].isAcknowledged)
    }

    @Test func reportReplyIsStoredNotAnError() {
        let h = Harness()
        h.answer = { _ in .report(ReportReply(id: nil, html: "<html>ok</html>")) }
        var got: Result<String, RequestError>?
        h.model.fetchReport("e1") { got = $0 }
        #expect(try! got?.get() == "<html>ok</html>")
        #expect(h.model.reportHTML == "<html>ok</html>")
        #expect(h.model.actionError == nil)

        h.answer = { _ in err(.notFound, "nothing to report yet") }
        h.model.fetchReport("e1") { got = $0 }
        if case .failure(let e) = got { #expect(e.message == "nothing to report yet") } else { Issue.record("expected failure") }
    }

    @Test func nvdKeyIsSentOnceAndNeverKept() throws {
        let h = Harness()
        h.model.updateCveDb(nvdApiKey: "  KEY-ABC  ")
        h.model.updateCveDb(nvdApiKey: "   ")
        h.model.updateCveDb(nvdApiKey: nil)
        func key(_ m: ClientMessage) throws -> String? {
            let o = try #require(JSONSerialization.jsonObject(with: m.encoded()) as? [String: Any])
            return o["nvd_api_key"] as? String
        }
        #expect(try key(h.sent[0]) == "KEY-ABC")
        #expect(try key(h.sent[1]) == nil)
        #expect(try key(h.sent[2]) == nil)
        // Nothing in the model's state holds it.
        #expect(!String(reflecting: h.model.cveDb as Any).contains("KEY-ABC"))
        #expect(h.model.actionError == nil)
    }

    @Test func notConnectedIsAnError() {
        let m = AssessModel()
        m.supported = true
        m.closeEngagement("x")
        #expect(m.actionError == "Not connected to the daemon.")
    }

    @Test func createSelectsTheNewEngagement() {
        let h = Harness()
        h.model.apply(.engagements(EngagementsReply(id: nil, items: [engagement("old")])))
        h.answer = { msg in
            if case .createEngagement = msg {
                return .engagements(EngagementsReply(id: nil, items: [engagement("old"), engagement("new")]))
            }
            return nil
        }
        var ok = false
        h.model.createEngagement(EngagementDraft(client: "Acme", scope: ["10.0.0.0/24"], authorisedBy: "x",
                                                 startsMs: 0, endsMs: 1)) { if case .success = $0 { ok = true } }
        #expect(ok)
        #expect(h.model.selectedEngagementID == "new")
    }

    @Test func intrusiveChecksMatchTheDaemon() {
        #expect(IntrusiveCheck.known.map(\.id) == ["verify.http.unauth", "verify.banner", "nuclei.http"])
        #expect(IntrusiveCheck.known.allSatisfy { !$0.sends.isEmpty && $0.warning == nil })
    }

    @Test func reportFilenameFromClientAndDate() {
        let d = Date(timeIntervalSince1970: 1_765_900_000)
        let name = AssessText.reportFilename(client: "Acme Ltd / Athens", date: d, ext: "pdf")
        #expect(name.hasPrefix("BACKLOG-Assessment-Acme-Ltd-Athens-2025-12-"))
        #expect(name.hasSuffix(".pdf"))
        #expect(AssessText.reportFilename(client: "../../etc", date: d, ext: "html").contains("/") == false)
        #expect(AssessText.reportFilename(client: "  ", date: d, ext: "pdf").contains("-report-"))
    }

    @Test func nis2ReportFilenameUsesItsKind() {
        let d = Date(timeIntervalSince1970: 1_765_900_000)
        let name = AssessText.reportFilename(client: "Acme Ltd", date: d, ext: "pdf", kind: "NIS2-Readiness")
        #expect(name.hasPrefix("BACKLOG-NIS2-Readiness-Acme-Ltd-2025-12-"))
        #expect(!name.contains("Assessment"))
    }

    @Test func parsesScopeFromFreeText() {
        #expect(AssessText.parseScope("192.168.1.0/24, 10.0.0.0/8\n192.168.1.0/24  172.16.0.0/12;") ==
                ["192.168.1.0/24", "10.0.0.0/8", "172.16.0.0/12"])
        #expect(AssessText.parseScope("  \n").isEmpty)
    }

    // MARK: Paged findings

    private func page(_ n: Int, from: Int, total: UInt32?, eid: String = "e1") -> ServerMessage {
        .assessFindings(AssessFindings(id: nil, engagementId: eid,
                                       items: (from..<(from + n)).map { finding("10.0.\($0 / 250).\($0 % 250)", "f\($0)", .low, .likely) },
                                       total: total))
    }

    @Test func findingsArePagedWhenSupported() {
        let h = Harness()
        h.model.pagedFindings = true
        h.model.apply(page(1, from: 900, total: nil))
        #expect(h.model.findings.count == 1)
        var seen: [Int] = []
        h.answer = { m in
            guard case .getAssessFindings(_, _, let offset, let limit) = m else { return nil }
            #expect(limit == 200)
            seen.append(Int(offset ?? 999))
            // The earlier list stays until the last page; the store also routes each reply to `apply`.
            let reply: ServerMessage = switch offset {
            case 0: self.page(200, from: 0, total: 450)
            case 200: self.page(200, from: 200, total: 450)
            default: self.page(50, from: 400, total: 450)
            }
            h.model.apply(reply)
            if offset == 0 || offset == 200 { #expect(h.model.findings.count == 1) }
            return reply
        }
        h.model.loadFindings("e1")
        #expect(seen == [0, 200, 400])
        #expect(h.model.findings.count == 450)
        #expect(h.model.findingsEngagementID == "e1")
    }

    @Test func pagingStopsOnAnEmptyPageOrNoTotal() {
        let h = Harness()
        h.model.pagedFindings = true
        var calls = 0
        h.answer = { _ in
            calls += 1
            return calls == 1 ? self.page(3, from: 0, total: 10) : self.page(0, from: 3, total: 10)
        }
        h.model.loadFindings("e1")
        #expect(calls == 2 && h.model.findings.count == 3)
        // An old daemon sends everything and no total.
        h.answer = { _ in self.page(5, from: 0, total: nil) }
        h.model.loadFindings("e1")
        #expect(h.model.findings.count == 5)
    }

    @Test func findingsUnpagedForOldDaemon() {
        let h = Harness()
        h.answer = { _ in self.page(3, from: 0, total: nil) }
        h.model.loadFindings("e1")
        #expect(h.sent.count == 1)
        guard case .getAssessFindings(_, _, let offset, let limit) = h.sent[0] else { Issue.record("expected request"); return }
        #expect(offset == nil && limit == nil)
        #expect(h.model.findings.count == 3)
    }
}
