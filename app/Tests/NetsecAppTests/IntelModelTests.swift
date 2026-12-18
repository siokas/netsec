// View-model logic of the Threat Intel page: status, update gating, refusals and the
// abuse.ch key. No daemon: replies are faked.

import Foundation
import Testing
@testable import NetsecKit

private func err(_ code: ErrorCode, _ message: String) -> ServerMessage {
    .error(ErrorMsg(id: nil, code: code.rawValue, message: message))
}

private func feed(_ id: String, _ name: String, _ entries: UInt64, _ state: IntelFeedState,
                  updated: Int64? = nil, error: String? = nil) -> IntelFeedStatus {
    IntelFeedStatus(id: id, name: name, entries: entries, updatedMs: updated, state: state, error: error)
}

private func status(updating: Bool = false, progress: String? = nil) -> IntelStatus {
    IntelStatus(feeds: [feed("feodo", "Feodo Tracker", 5, .ok, updated: 1),
                        feed("threatfox", "ThreatFox", 0, .needsKey),
                        feed("urlhaus", "URLhaus", 0, .never)],
                updating: updating, total: 5, progress: progress)
}

/// A model whose requests are recorded and answered by `answer`.
@MainActor
private final class Harness {
    let model = IntelModel()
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
@Suite("Intel model")
struct IntelModelTests {
    @Test func statusIsAppliedFromPushesAndReplies() {
        let h = Harness()
        h.answer = { _ in .intelStatus(status()) }
        h.model.refresh()
        guard case .getIntelStatus = h.sent[0] else { Issue.record("not get_intel_status"); return }
        #expect(h.model.status?.total == 5)
        #expect(h.model.updateBlockedReason == nil)
        h.model.apply(.intelStatus(status(updating: true, progress: "URLhaus")))
        #expect(h.model.isUpdating)
        #expect(h.model.updateBlockedReason == "The lists are updating.")
        #expect(IntelText.progress(h.model.status!) == "Downloading URLhaus…")
        // Messages for other pages are ignored.
        h.model.apply(.cveDbStatus(CveDbStatus(cves: 1, kev: 0)))
        #expect(h.model.status?.progress == "URLhaus")
    }

    @Test func feedTextsSayWhatToDo() {
        #expect(IntelText.state(feed("urlhaus", "URLhaus", 0, .needsKey)) == "Needs an abuse.ch Auth-Key")
        #expect(IntelText.state(feed("feodo", "Feodo Tracker", 0, .never)) == "Not downloaded yet")
        #expect(IntelText.state(feed("feodo", "Feodo Tracker", 5, .ok)) == "5 entries")
        #expect(IntelText.state(feed("feodo", "Feodo Tracker", 1, .ok)) == "1 entry")
        let failed = feed("urlhaus", "URLhaus", 1200, .failed, error: "URLhaus: the server refused the download (HTTP 403)")
        #expect(IntelText.state(failed) == "Update failed · \(UInt64(1200).formatted()) entries kept")
        #expect(IntelText.state(feed("x", "X", 0, .failed)) == "Update failed")
        #expect(IntelText.progress(status(updating: true, progress: "starting")) == "Starting…")
        #expect(IntelText.progress(status()) == nil)
        #expect(IntelText.progress(status(progress: "update cancelled")) == "Update cancelled")
    }

    @Test func daemonRefusalsAreSurfaced() {
        let h = Harness()
        h.answer = { _ in err(.rateLimited, "abuse.ch asks for at most one download every 5 minutes; the lists can be updated again in 3 min 20 s") }
        h.model.update(key: nil)
        #expect(h.model.actionError?.hasSuffix("again in 3 min 20 s") == true)
        h.answer = { _ in err(.unavailable, "threat-intel updates are off: replay mode") }
        h.model.update(key: nil)
        #expect(h.model.actionError == "threat-intel updates are off: replay mode")
        h.answer = { _ in .intelStatus(status(updating: true)) }
        h.model.update(key: nil)
        #expect(h.model.actionError == nil && h.model.isUpdating)
        h.answer = { _ in .ok(Pong(id: nil)) }
        h.model.cancel()
        guard case .cancelIntelUpdate = h.sent.last else { Issue.record("not cancel"); return }
    }

    @Test func keyIsSentOnceAndNeverKept() throws {
        let h = Harness()
        h.model.update(key: "  KEY-abc.1  ")
        h.model.update(key: "   ")
        h.model.update(key: nil)
        func key(_ m: ClientMessage) throws -> String? {
            let o = try #require(JSONSerialization.jsonObject(with: m.encoded()) as? [String: Any])
            #expect(o["type"] as? String == "update_intel")
            return o["abuse_ch_key"] as? String
        }
        #expect(try key(h.sent[0]) == "KEY-abc.1")
        #expect(try key(h.sent[1]) == nil)
        #expect(try key(h.sent[2]) == nil)
        #expect(!String(reflecting: h.model.status as Any).contains("KEY-abc"))
        #expect(!"\(h.sent[0])".contains("KEY-abc"))
    }

    @Test func unsupportedAndDisconnected() {
        let m = IntelModel()
        m.supported = false
        #expect(m.updateBlockedReason == IntelText.unsupported)
        m.supported = true
        m.update(key: nil)
        #expect(m.actionError == "Not connected to the daemon.")
        m.reset()
        #expect(m.actionError == nil && m.status == nil)
    }
}
