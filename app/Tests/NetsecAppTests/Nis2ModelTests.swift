// NIS2 model: wire format against the golden fixtures, replies for the engagement
// shown, gap order, status labels. No daemon: replies are faked.

import Foundation
import Testing
@testable import NetsecKit

private func fixtureData(_ name: String) throws -> Data {
    let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("schema/fixtures/\(name).json")
    return try Data(contentsOf: url)
}

private func encodedObject(_ m: ClientMessage) throws -> NSDictionary {
    NSDictionary(dictionary: try #require(JSONSerialization.jsonObject(with: m.encoded()) as? [String: Any]))
}

private func fixtureObject(_ name: String) throws -> NSDictionary {
    try #require(JSONSerialization.jsonObject(with: fixtureData(name)) as? NSDictionary)
}

private func answer(_ status: String = "not_met", priority: String = "medium", target: String? = nil) -> Nis2Answer {
    Nis2Answer(status: status, note: "", owner: "", priority: priority, targetDate: target, updatedMs: 0)
}

private func control(_ id: String, effective: String, answer: Nis2Answer? = nil, measure: String = "a") -> Nis2Control {
    Nis2Control(id: id, measure: measure, kind: "manual", title: id, question: "q", effective: effective, answer: answer)
}

private func snapshot(_ eid: String = "e1", controls: [Nis2Control]) -> Nis2Snapshot {
    Nis2Snapshot(engagementId: eid, catalogueVersion: "2026.1-draft", draft: true,
                 measures: [Nis2Measure(id: "a", article: "21(2)(a)", title: "A"),
                            Nis2Measure(id: "c", article: "21(2)(c)", title: "C")],
                 controls: controls)
}

@MainActor
private final class Harness {
    let model = Nis2Model()
    var sent: [ClientMessage] = []
    var answerWith: (ClientMessage) -> ServerMessage? = { _ in nil }

    init() {
        model.supported = true
        model.send = { [unowned self] make, reply in
            let msg = make(1)
            self.sent.append(msg)
            if let r = self.answerWith(msg) { reply(r) }
        }
    }
}

@MainActor
@Suite("NIS2 model")
struct Nis2ModelTests {
    @Test func decodesTheServerFixture() throws {
        let msg = try ServerMessage.decode(fixtureData("server_nis2"))
        guard case .nis2(let s) = msg else { Issue.record("not nis2"); return }
        #expect(msg.replyID == 90)
        #expect(s.engagementId == "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11")
        #expect(s.draft && s.catalogueVersion == "2026.1-draft")
        #expect(s.measures.map(\.id) == ["a", "c"])
        #expect(s.controls.count == 2)
        let c = s.controls[0]
        #expect(c.kind == "auto" && c.effective == "partly_met")
        #expect(c.auto?.status == "not_met" && c.auto?.evidence.count == 1 && c.auto?.asOfMs == 1765900000000)
        #expect(c.answer?.overrideReason == "Findings are on a lab host.")
        #expect(c.answer?.targetDate == nil)
        #expect(s.controls[1].guidance == "Ask for the date and result of the last test.")
        #expect(s.controls[1].auto == nil && s.controls[1].answer == nil)
    }

    @Test func decodesTheReportFixture() throws {
        let msg = try ServerMessage.decode(fixtureData("server_nis2_report"))
        guard case .nis2Report(let r) = msg else { Issue.record("not nis2_report"); return }
        #expect(msg.replyID == 93 && r.html.contains("NIS2 readiness"))
    }

    @Test func requestsMatchTheFixtures() throws {
        let eid = "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11"
        #expect(try encodedObject(.getNis2(id: 90, engagementID: eid)) == fixtureObject("client_get_nis2"))
        #expect(try encodedObject(.getNis2Report(id: 93, engagementID: eid)) == fixtureObject("client_get_nis2_report"))
        let a = Nis2Answer(status: "partly_met", note: "Backups run nightly; restores are tested once a year.",
                           owner: "IT manager", priority: "high", targetDate: "2027-03-31", updatedMs: 1765900000000)
        #expect(try encodedObject(.setNis2Answer(id: 91, engagementID: eid, controlID: "backup.tested_restore", answer: a))
                == fixtureObject("client_set_nis2_answer"))
    }

    @Test func clearEncodesANullAnswer() throws {
        let m = ClientMessage.setNis2Answer(id: 92, engagementID: "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11",
                                            controlID: "backup.tested_restore", answer: nil)
        let o = try #require(JSONSerialization.jsonObject(with: m.encoded()) as? [String: Any])
        #expect(o["answer"] is NSNull)
        #expect(try encodedObject(m) == fixtureObject("client_set_nis2_answer_clear"))
    }

    @Test func overrideReasonIsEncodedWhenSet() throws {
        var a = answer("met"); a.overrideReason = "Lab host."
        let o = try #require(JSONSerialization.jsonObject(
            with: ClientMessage.setNis2Answer(id: 1, engagementID: "e", controlID: "c", answer: a).encoded()) as? [String: Any])
        let inner = try #require(o["answer"] as? [String: Any])
        #expect(inner["override_reason"] as? String == "Lab host.")
        #expect(inner["target_date"] == nil)
    }

    @Test func applyOnlyTakesTheEngagementShown() {
        let m = Nis2Model()
        m.apply(.nis2(snapshot("e1", controls: [])))
        #expect(m.snapshot == nil)
        m.load("e1")
        m.apply(.nis2(snapshot("e2", controls: [])))
        #expect(m.snapshot == nil)
        m.apply(.nis2(snapshot("e1", controls: [control("x", effective: "met")])))
        #expect(m.snapshot?.controls.count == 1)
    }

    @Test func loadSendsAndAppliesAndErrorsLandInActionError() {
        let h = Harness()
        h.answerWith = { msg in
            if case .getNis2 = msg { return .nis2(snapshot("e1", controls: [control("x", effective: "met")])) }
            return nil
        }
        h.model.load("e1")
        #expect(h.model.snapshot?.controls.count == 1 && h.model.actionError == nil)
        h.answerWith = { _ in .error(ErrorMsg(id: nil, code: ErrorCode.unavailable.rawValue, message: "NIS2 store is damaged.")) }
        h.model.load("e1")
        #expect(h.model.actionError == "NIS2 store is damaged.")
        h.model.save(controlID: "x", answer: answer())
        #expect(h.model.actionError == "NIS2 store is damaged.")
    }

    @Test func switchingEngagementDropsTheOldSnapshot() {
        let h = Harness()
        h.model.load("e1")
        h.model.apply(.nis2(snapshot("e1", controls: [control("x", effective: "met")])))
        h.model.load("e2")
        #expect(h.model.snapshot == nil && h.model.engagementID == "e2")
    }

    @Test func saveAndClearSendTheRightRequests() throws {
        let h = Harness()
        h.model.load("e1")
        h.model.save(controlID: "x", answer: answer("met"))
        h.model.clear(controlID: "x")
        guard case .setNis2Answer(_, let e1, let c1, let a1) = h.sent[1],
              case .setNis2Answer(_, _, let c2, let a2) = h.sent[2] else { Issue.record("wrong messages"); return }
        #expect(e1 == "e1" && c1 == "x" && a1?.status == "met")
        #expect(c2 == "x" && a2 == nil)
    }

    @Test func saveWithoutAnEngagementSetsAnError() {
        let h = Harness()
        h.model.save(controlID: "x", answer: answer())
        #expect(h.sent.isEmpty && h.model.actionError != nil)
    }

    @Test func resetClearsEverything() {
        let h = Harness()
        h.model.load("e1")
        h.model.apply(.nis2(snapshot("e1", controls: [control("x", effective: "met")])))
        h.model.reset()
        #expect(h.model.snapshot == nil && h.model.engagementID == nil && h.model.actionError == nil)
    }

    @Test func controlsInMeasureAndCounts() {
        let m = Nis2Model()
        m.load("e1")
        m.apply(.nis2(snapshot(controls: [
            control("a1", effective: "met"), control("c1", effective: "met", measure: "c"),
            control("a2", effective: "not_met"), control("a3", effective: "not_answered"),
        ])))
        #expect(m.controls(in: "a").map(\.id) == ["a1", "a2", "a3"])
        #expect(m.controls(in: "zz").isEmpty)
        #expect(m.counts == ["met": 2, "not_met": 1, "not_answered": 1])
    }

    @Test func gapsFollowTheOrderRule() {
        let m = Nis2Model()
        m.load("e1")
        m.apply(.nis2(snapshot(controls: [
            control("done", effective: "met"),
            control("na", effective: "not_applicable"),
            control("unans1", effective: "not_answered"),
            control("low", effective: "not_met", answer: answer(priority: "low", target: "2027-01-01")),
            control("med-late", effective: "partly_met", answer: answer(priority: "medium", target: "2027-06-01")),
            control("med-none", effective: "not_met", answer: answer(priority: "medium")),
            control("high-none", effective: "not_met", answer: answer(priority: "high")),
            control("med-early", effective: "not_met", answer: answer(priority: "medium", target: "2027-02-01")),
            control("unans2", effective: "not_assessed"),
            control("high-dated", effective: "not_met", answer: answer(priority: "high", target: "2027-09-01")),
            control("med-early-2", effective: "not_met", answer: answer(priority: "medium", target: "2027-02-01")),
        ])))
        #expect(m.gaps.map(\.id) == ["high-dated", "high-none", "med-early", "med-early-2", "med-late", "med-none",
                                      "low", "unans1", "unans2"])
    }

    @Test func unansweredAutoGapsRankByComputedStatus() {
        // R-I5: an unanswered automatic control ranks by its computed status, ahead of Low.
        func auto(_ id: String, _ status: String, answer: Nis2Answer? = nil) -> Nis2Control {
            Nis2Control(id: id, measure: "a", kind: "auto", title: id, question: "q",
                        effective: answer?.status ?? status, auto: Nis2Auto(status: status), answer: answer)
        }
        let m = Nis2Model()
        m.load("e1")
        m.apply(.nis2(snapshot(controls: [
            control("manual-low", effective: "not_met", answer: answer(priority: "low")),
            control("manual-unanswered", effective: "not_answered"),
            auto("auto-na", "not_assessed"),
            auto("auto-partly", "partly_met"),
            auto("auto-notmet", "not_met"),
            auto("auto-override-low", "not_met", answer: answer("partly_met", priority: "low")),
            control("manual-high", effective: "not_met", answer: answer(priority: "high")),
        ])))
        #expect(m.gaps.map(\.id) == ["auto-notmet", "manual-high", "auto-partly", "manual-low", "auto-na",
                                      "auto-override-low", "manual-unanswered"])
        let byID = Dictionary(uniqueKeysWithValues: m.gaps.map { ($0.id, $0) })
        #expect(Nis2Model.effectivePriority(byID["auto-notmet"]!) == .init(priority: "high", defaulted: true))
        #expect(Nis2Model.effectivePriority(byID["manual-low"]!) == .init(priority: "low", defaulted: false))
        #expect(Nis2Model.effectivePriority(byID["manual-unanswered"]!) == nil)
        #expect(Nis2Text.priorityLabel(byID["auto-na"]!) == "Low (default)")
        #expect(Nis2Text.priorityLabel(byID["manual-high"]!) == "High")
        #expect(Nis2Text.priorityLabel(byID["manual-unanswered"]!) == "-")
    }

    @Test func unmatchedErrorEndsAPendingSaveWithAMessage() {
        // R-I4: the daemon refuses a frame it cannot validate with no id: the save must not vanish.
        let h = Harness()
        h.model.load("e1")
        #expect(h.model.isBusy)
        h.model.unmatchedError(ErrorMsg(id: nil, code: ErrorCode.invalidRequest.rawValue,
                                        message: "note: too long or not printable"))
        #expect(!h.model.isBusy)
        #expect(h.model.actionError == "The daemon refused the request: note: too long or not printable")
        // Nothing pending: an unmatched error is not ours.
        h.model.clearError()
        h.model.unmatchedError(ErrorMsg(id: nil, code: ErrorCode.rateLimited.rawValue, message: "slow down"))
        #expect(h.model.actionError == nil)
    }

    @Test func unmatchedErrorFailsAPendingReport() {
        let h = Harness()
        h.answerWith = { msg in
            if case .getNis2 = msg { return .nis2(snapshot("e1", controls: [])) }
            return nil
        }
        h.model.load("e1")
        #expect(!h.model.isBusy)
        var failure: String?
        h.model.report { if case .failure(let e) = $0 { failure = e.message } }
        #expect(h.model.isBusy)
        h.model.unmatchedError(ErrorMsg(id: nil, code: ErrorCode.rateLimited.rawValue, message: "slow down"))
        #expect(failure == "The daemon refused the request: slow down")
        #expect(!h.model.isBusy)
    }

    @Test func formTextIsNormalisedAndCounted() {
        #expect(Nis2Text.normalise("a\r\nb\rc\nd") == "a\nb\nc\nd")
        #expect(Nis2Text.normalise("tab\tok\u{7}bell") == "tab\tokbell")
        #expect(Nis2Limits.note == 2000 && Nis2Limits.owner == 120 && Nis2Limits.reason == 500)
        #expect(Nis2Text.remaining("abc", limit: 5) == 2)
        #expect(Nis2Text.remaining(String(repeating: "x", count: 121), limit: Nis2Limits.owner) == -1)
        // Counted as the daemon counts: Unicode scalars, not grapheme clusters.
        #expect(Nis2Text.remaining("e\u{301}", limit: 2) == 0)
    }

    @Test func reportReturnsTheHTML() {
        let h = Harness()
        h.answerWith = { _ in .nis2Report(ReportReply(id: 1, html: "<html>NIS2</html>")) }
        var got: String?
        h.model.load("e1")
        h.model.report { got = try? $0.get() }
        #expect(got == "<html>NIS2</html>")
        guard case .getNis2Report(_, let eid) = h.sent.last else { Issue.record("not a report request"); return }
        #expect(eid == "e1")
    }

    @Test func reportErrorIsShownAndReturned() {
        let h = Harness()
        h.answerWith = { _ in .error(ErrorMsg(id: 1, code: "unavailable", message: "NIS2 is off.")) }
        var failure: String?
        h.model.load("e1")
        h.model.clearError()
        h.model.report { if case .failure(let e) = $0 { failure = e.message } }
        #expect(failure == "NIS2 is off.")
        #expect(h.model.actionError == nil)
    }

    @Test func reportNeedsAnEngagement() {
        let h = Harness()
        var failure: String?
        h.model.report { if case .failure(let e) = $0 { failure = e.message } }
        #expect(failure == "Choose an engagement.")
        #expect(h.sent.isEmpty)
    }

    @Test func clearErrorForgetsTheError() {
        let h = Harness()
        h.answerWith = { _ in .error(ErrorMsg(id: 1, code: "invalid_request", message: "bad")) }
        h.model.load("e1")
        #expect(h.model.actionError == "bad")
        h.model.clearError()
        #expect(h.model.actionError == nil)
    }

    @Test func errorForAnEngagementNoLongerShownIsDropped() {
        let h = Harness()
        var late: (@MainActor (ServerMessage) -> Void)?
        h.model.send = { make, reply in _ = make(1); if late == nil { late = reply } }
        h.model.load("e1")
        h.model.load("e2")
        late?(.error(ErrorMsg(id: 1, code: "invalid_request", message: "old")))
        #expect(h.model.actionError == nil)
    }

    @Test func statusLabels() {
        #expect(Nis2Text.statusLabel("met") == "Met")
        #expect(Nis2Text.statusLabel("partly_met") == "Partly met")
        #expect(Nis2Text.statusLabel("not_met") == "Not met")
        #expect(Nis2Text.statusLabel("not_applicable") == "Not applicable")
        #expect(Nis2Text.statusLabel("not_assessed") == "Not assessed")
        #expect(Nis2Text.statusLabel("not_answered") == "Not answered")
        #expect(Nis2Text.statusLabel("weird") == "weird")
    }
}
