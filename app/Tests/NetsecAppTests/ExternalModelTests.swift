// View-model logic of the External posture card: run gating, replies and pushes,
// source rows, finding order, the scope fields. No daemon: replies are faked.

import Foundation
import Testing
@testable import NetsecKit

private func err(_ code: ErrorCode, _ message: String) -> ServerMessage {
    .error(ErrorMsg(id: nil, code: code.rawValue, message: message))
}

private func engagement(_ id: String = "e1", state: EngagementState = .active,
                        domains: [String] = ["example.com"], addresses: [String] = []) -> Engagement {
    Engagement(id: id, client: "Acme Ltd", scope: [], authorisedBy: "J. P.", startsMs: 0, endsMs: 10,
               state: state, domains: domains, publicAddresses: addresses)
}

private func posture(_ eid: String = "e1", running: Bool, steps: [ExternalStep] = [],
                     findings: [ExternalFinding] = [], internetdb: Bool = false) -> ExternalPosture {
    ExternalPosture(engagementId: eid, running: running, progress: running ? "starting" : nil,
                    steps: steps, findings: findings, internetdb: internetdb)
}

private func finding(_ target: String, _ sev: Severity, state: String = "open") -> ExternalFinding {
    ExternalFinding(key: "\(target)|ext.spf|x", checkId: "ext.spf", target: target, severity: sev,
                    title: "t \(target)", state: state)
}

/// A model whose requests are recorded and answered by `answer`.
@MainActor
private final class Harness {
    let model = ExternalModel()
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
@Suite("External model")
struct ExternalModelTests {
    @Test func draftOmitsEmptyExternalLists() throws {
        let draft = EngagementDraft(client: "Acme Ltd", scope: ["192.168.1.0/24"],
                                    authorisedBy: "J. Papadopoulos, IT Manager", note: "SOW-2026-014",
                                    startsMs: 1765800000000, endsMs: 1766400000000, intrusive: ["verify.http.unauth"])
        let o = try #require(JSONSerialization.jsonObject(with: ClientMessage.createEngagement(id: 40, draft: draft).encoded())
            as? [String: Any])
        #expect(o["domains"] == nil && o["public_addresses"] == nil)
        let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("schema/fixtures/client_create_engagement.json")
        let want = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: fixture)) as? NSDictionary)
        #expect(NSDictionary(dictionary: o) == want)
    }

    @Test func runIsBlockedWithAClearReason() {
        let m = ExternalModel()
        m.supported = false
        #expect(m.runBlockedReason(engagement()) == ExternalText.unsupported)
        m.supported = true
        #expect(m.runBlockedReason(nil) == "Choose an engagement.")
        #expect(m.runBlockedReason(engagement(state: .closed)) == "This engagement is closed.")
        #expect(m.runBlockedReason(engagement(domains: [])) == "Add domains or public addresses to this engagement first.")
        #expect(m.runBlockedReason(engagement(domains: [], addresses: ["1.1.1.1"])) == nil)
        m.load("e1")
        m.apply(.externalPosture(posture(running: true)))
        #expect(m.runBlockedReason(engagement()) == "An external run is already running.")
        #expect(m.runBlockedReason(nil) == "Choose an engagement.")
    }

    @Test func startSendsTheEngagementAndAppliesThePosture() {
        let h = Harness()
        h.answer = { msg in
            if case .startExternal(_, let eid) = msg { return .externalPosture(posture(eid, running: true)) }
            return nil
        }
        h.model.start(engagement())
        guard case .startExternal(_, let eid) = h.sent.last else { Issue.record("not start_external"); return }
        #expect(eid == "e1")
        #expect(h.model.isRunning && !h.model.isStarting && h.model.runError == nil)
        #expect(h.model.engagementID == "e1")
        // A push for another engagement is ignored.
        h.model.apply(.externalPosture(posture("e2", running: false)))
        #expect(h.model.isRunning)
        h.model.apply(.externalPosture(posture(running: false, steps: [ExternalStep(step: "email", state: .ok)])))
        #expect(!h.model.isRunning && h.model.posture?.steps.count == 1)
        h.answer = { _ in .ok(Pong(id: nil)) }
        h.model.cancel()
        guard case .cancelExternal = h.sent.last else { Issue.record("not cancel_external"); return }
    }

    @Test func loadAsksForThePostureAndDropsAnotherEngagements() {
        let h = Harness()
        h.answer = { msg in
            if case .getExternal(_, let eid) = msg { return .externalPosture(posture(eid, running: false)) }
            return nil
        }
        h.model.load("e1")
        #expect(h.model.posture?.engagementId == "e1")
        h.answer = { _ in nil }
        h.model.load("e2")
        guard case .getExternal(_, let eid) = h.sent.last else { Issue.record("not get_external"); return }
        #expect(eid == "e2" && h.model.posture == nil)
        h.answer = { _ in err(.unavailable, "external.json is damaged (x); external runs are off until it is moved aside") }
        h.model.load("e2")
        #expect(h.model.actionError?.contains("damaged") == true)
    }

    @Test func refusalsAreSurfaced() {
        let h = Harness()
        h.answer = { _ in err(.busy, "an assessment, an external run or a CVE update is already running") }
        h.model.start(engagement())
        #expect(h.model.runError == "an assessment, an external run or a CVE update is already running")
        #expect(!h.model.isStarting && !h.model.isRunning)
        // A run the app already knows is blocked does not reach the daemon.
        let count = h.sent.count
        h.model.start(engagement(state: .closed))
        #expect(h.sent.count == count && h.model.runError == "This engagement is closed.")
        let m = ExternalModel()
        m.supported = true
        m.start(engagement())
        #expect(m.runError == "Not connected to the daemon.")
    }

    @Test func sourceRowsExplainInternetdbOff() {
        let none = ExternalText.sourceRows(nil)
        #expect(none.map(\.name) == ["Email records (DNS)", "Certificate transparency (crt.sh)", "Shodan InternetDB"])
        // Before a posture has loaded nothing is claimed switched off.
        #expect(none.allSatisfy { $0.state == "Not run yet" && $0.detail == nil })
        #expect(ExternalText.internetdbOff.contains("free for non-commercial use;"))
        #expect(ExternalText.internetdbOff.contains(
            "Shodan says that if you use the InternetDB API to make money you need an enterprise licence"))
        #expect(!ExternalText.internetdbOff.contains("only") && !ExternalText.internetdbOff.contains("client work"))
        // A loaded posture with InternetDB off says so.
        let loaded = ExternalText.sourceRows(posture(running: false))
        #expect(loaded[2].state == "Switched off" && loaded[2].detail == ExternalText.internetdbOff)
        #expect(loaded[1].state == "Not run yet")
        let p = posture(running: false, steps: [
            ExternalStep(step: "email", state: .ok),
            ExternalStep(step: "ct", state: .failed, message: "1 of 1 lookups failed; example.com: the request timed out"),
            ExternalStep(step: "exposure", state: .skipped, message: "this engagement lists no public addresses"),
        ], internetdb: true)
        let rows = ExternalText.sourceRows(p)
        #expect(rows[0].state == "OK" && rows[0].detail == nil)
        #expect(rows[1].state == "Failed" && rows[1].detail == "1 of 1 lookups failed; example.com: the request timed out")
        #expect(rows[2].state == "Not run" && rows[2].detail == "this engagement lists no public addresses")
        var off = p
        off.crtsh = false
        off.internetdb = false
        let offRows = ExternalText.sourceRows(off)
        #expect(offRows[1].state == "Switched off" && offRows[1].detail == "Switched off in the daemon's config.")
        #expect(offRows[2].state == "Switched off" && offRows[2].detail == ExternalText.internetdbOff)
        #expect(ExternalText.sentLine.contains("client's own server"))
        #expect(ExternalText.sentLine.contains("answered by the domain's own name servers, which the client may run"))
        #expect(ExternalText.sentLine.contains("No request goes to the client's web, mail or other hosts"))
    }

    @Test func unknownStepStateDecodesAndReadsUnknown() throws {
        let json = #"{"type":"external_posture","engagement_id":"e1","steps":[{"step":"email","state":"paused","at_ms":1}]}"#
        guard case .externalPosture(let p) = try ServerMessage.decode(Data(json.utf8)) else {
            Issue.record("not external_posture"); return
        }
        #expect(p.steps[0].state == .unknown)
        #expect(ExternalText.sourceRows(p)[0].state == "Unknown")
        // Missing switches decode as the daemon's defaults: crt.sh on, InternetDB off.
        #expect(p.crtsh && !p.internetdb)
        #expect(!p.running && p.findings.isEmpty && p.hostnames.isEmpty)
    }

    @Test func runErrorClearsOnAPostureOrASuccessfulReply() {
        let h = Harness()
        h.answer = { _ in err(.busy, "an assessment, an external run or a CVE update is already running") }
        h.model.start(engagement())
        #expect(h.model.runError != nil)
        // A posture push for the engagement shown clears it.
        h.model.apply(.externalPosture(posture(running: true)))
        #expect(h.model.runError == nil)
        h.model.start(engagement())
        #expect(h.model.runError == "An external run is already running.")
        // A successful action clears it too.
        h.answer = { _ in .ok(Pong(id: nil)) }
        h.model.cancel()
        #expect(h.model.runError == nil)
        // A push for another engagement does not.
        h.answer = { _ in err(.busy, "busy") }
        h.model.apply(.externalPosture(posture(running: false)))
        h.model.start(engagement())
        #expect(h.model.runError == "busy")
        h.model.apply(.externalPosture(posture("e2", running: false)))
        #expect(h.model.runError == "busy")
    }

    @Test func progressReadsPlainly() {
        #expect(ExternalText.progress("starting") == "Starting…")
        #expect(ExternalText.progress("email: example.com") == "Checking the email records of example.com…")
        #expect(ExternalText.progress("ct: example.com") == "Looking up example.com in certificate logs…")
        #expect(ExternalText.progress("exposure: 1.1.1.1") == "Looking up 1.1.1.1 in Shodan InternetDB…")
        #expect(ExternalText.progress("something new") == "something new")
    }

    @Test func openFindingsSortAndHideResolved() {
        let m = ExternalModel()
        m.supported = true
        m.load("e1")
        m.apply(.externalPosture(posture(running: false, findings: [
            finding("b.example.com", .low),
            finding("a.example.com", .low),
            finding("gone.example.com", .high, state: "resolved"),
            finding("z.example.com", .high),
            finding("x.example.com", .info),
        ])))
        #expect(m.openFindings.map(\.target) == ["z.example.com", "a.example.com", "b.example.com", "x.example.com"])
        let f = ExternalFinding(key: "k", checkId: "ext.dmarc", target: "example.com", severity: .medium, title: "t",
                                remediation: "One.\n\n  Two.  \n")
        #expect(f.remediationSteps == ["One.", "Two."])
    }

    @Test func parsesDomainsAndAddresses() {
        #expect(ExternalText.parseDomains("Example.COM., mail.example.com\nexample.com") == ["example.com", "mail.example.com"])
        #expect(ExternalText.parseDomains(" ; . ,") == [])
        #expect(ExternalText.parseAddresses("1.1.1.1, 8.8.8.8 1.1.1.1") == ["1.1.1.1", "8.8.8.8"])
    }

    @Test func updateScopeSendsOnlyTheTwoLists() throws {
        let h = Harness()
        var result: Result<Void, RequestError>?
        h.answer = { _ in .engagements(EngagementsReply(id: 1, items: [])) }
        h.model.updateScope("e1", domains: ["example.com"], publicAddresses: []) { result = $0 }
        let msg = try #require(h.sent.last)
        let o = try #require(JSONSerialization.jsonObject(with: msg.encoded()) as? [String: Any])
        #expect(o.keys.sorted() == ["domains", "engagement_id", "id", "public_addresses", "type"])
        #expect(o["type"] as? String == "update_engagement")
        guard case .success = result else { Issue.record("not success"); return }
        h.answer = { _ in err(.busy, "cancel the running external run first") }
        h.model.updateScope("e1", domains: [], publicAddresses: ["1.1.1.1"]) { result = $0 }
        guard case .failure(let e) = result else { Issue.record("not failure"); return }
        #expect(e.message == "cancel the running external run first" && e.code == .busy)
    }

    @Test func resetForgetsTheRun() {
        let h = Harness()
        h.model.load("e1")
        h.model.apply(.externalPosture(posture(running: true)))
        h.model.reset()
        #expect(h.model.posture == nil && h.model.engagementID == nil && !h.model.isRunning)
    }
}
