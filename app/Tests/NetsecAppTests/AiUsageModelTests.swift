// AI usage model: wire format against the golden fixtures, the selected sample's rows,
// replies for the engagement shown, grouping and byte counts. No daemon: replies are faked.

import Foundation
import Testing
@testable import NetsecKit

private let eid = "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11"

private func fixtureData(_ name: String) throws -> Data {
    let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("schema/fixtures/\(name).json")
    return try Data(contentsOf: url)
}

private func object(_ m: ClientMessage) throws -> NSDictionary {
    NSDictionary(dictionary: try #require(JSONSerialization.jsonObject(with: m.encoded()) as? [String: Any]))
}

private func fixtureObject(_ name: String) throws -> NSDictionary {
    try #require(JSONSerialization.jsonObject(with: fixtureData(name)) as? NSDictionary)
}

private func row(_ device: String, _ service: String, up: UInt64, down: UInt64 = 0, last: Int64 = 0,
                 ip: String = "10.0.0.2", name: String? = nil) -> AiRow {
    AiRow(device: device, name: name, ip: ip, serviceId: service, connections: 1, lookups: 2,
          bytesUp: up, bytesDown: down, firstMs: 0, lastMs: last)
}

private func sample(_ id: String, rows: [AiRow] = [], total: UInt64? = nil, state: String = "done") -> AiSample {
    AiSample(id: id, interface: "en7", startedMs: 0, plannedEndMs: 1, state: state, byAddressOnly: false,
             totals: AiTotals(), rows: rows, rowsTotal: total ?? UInt64(rows.count))
}

private func view(_ engagement: String = "e1", samples: [AiSample] = [], running: String? = nil,
                  unavailable: String? = nil) -> ServerMessage {
    .aiUsage(AiUsageView(
        engagementId: engagement, catalogueVersion: "2026.1", catalogueStatus: "draft", services: [],
        approved: [:], samples: samples,
        running: running.map {
            AiRunning(sampleId: $0, engagementId: engagement, interface: "en7", startedMs: 0,
                      plannedEndMs: 1, totals: AiTotals())
        },
        unavailable: unavailable))
}

private func failure(_ message: String, code: String = "busy") -> ServerMessage {
    .error(ErrorMsg(id: 1, code: code, message: message))
}

/// Keeps every request with its reply closure, so a test answers when it wants to.
@MainActor
private final class Harness {
    let model = AiUsageModel()
    var sent: [ClientMessage] = []
    private var replies: [@MainActor (ServerMessage) -> Void] = []

    init() {
        model.supported = true
        model.send = { [unowned self] make, reply in
            self.sent.append(make(UInt64(self.sent.count + 1)))
            self.replies.append(reply)
        }
    }

    func reply(_ index: Int, _ message: ServerMessage) { replies[index](message) }
    func replyLast(_ message: ServerMessage) { reply(replies.count - 1, message) }

    func types() throws -> [String] { try sent.map { try object($0)["type"] as? String ?? "?" } }
    func askedSample(_ index: Int) throws -> String? { try object(sent[index])["sample_id"] as? String }

    /// Loads `e1` and answers both requests: the list, then the newest sample's rows.
    func loaded(_ samples: [AiSample], running: String? = nil) {
        model.load(engagement: "e1")
        replyLast(view(samples: samples.map { var s = $0; s.rows = []; return s }, running: running))
        if samples.first?.rowsTotal ?? 0 > 0 { replyLast(view(samples: samples, running: running)) }
    }
}

@MainActor
@Suite("AI usage model")
struct AiUsageModelTests {
    // MARK: Wire format

    @Test func decodesTheViewFixture() throws {
        let msg = try ServerMessage.decode(fixtureData("server_ai_usage"))
        guard case .aiUsage(let v) = msg else { Issue.record("not ai_usage"); return }
        #expect(msg.replyID == 100)
        #expect(v.engagementId == eid && v.catalogueVersion == "2026.1" && v.catalogueStatus == "draft")
        #expect(v.services.map(\.id) == ["openai.api", "openai.chat"])
        #expect(v.approved == ["openai.chat": true])
        #expect(v.samples.map(\.state) == ["running", "done", "stopped"])
        #expect(v.samples.map(\.rowsTotal) == [3, 2, 11])
        #expect(v.samples[0].endedMs == nil && v.samples[2].byAddressOnly)
        #expect(v.samples[1].totals.ipv6Unattributed == 2 && v.samples[1].totals.sharedAddress == 1)
        let r = v.samples[1].rows[0]
        #expect(r.name == "reception-pc" && r.serviceId == "openai.chat" && r.bytesUp == 184_320)
        #expect(v.samples[1].rows[1].name == nil)
        #expect(v.running?.sampleId == v.samples[0].id && v.running?.totals.connectionsMatched == 4)
        #expect(v.unavailable == nil)
    }

    @Test func approvalKeysKeepTheirUnderscores() throws {
        let data = Data(#"{"type":"ai_usage","engagement_id":"e","catalogue_version":"1","catalogue_status":"draft","services":[],"approved":{"a.b_c":false},"samples":[],"unavailable":"damaged"}"#.utf8)
        guard case .aiUsage(let v) = try ServerMessage.decode(data) else { Issue.record("not ai_usage"); return }
        #expect(v.approved == ["a.b_c": false])
        #expect(v.unavailable == "damaged")
    }

    @Test func decodesTheInterfacesAndReportFixtures() throws {
        let list = try ServerMessage.decode(fixtureData("server_capture_interfaces"))
        guard case .captureInterfaces(let c) = list else { Issue.record("not capture_interfaces"); return }
        #expect(list.replyID == 101)
        #expect(c.interfaces.map(\.name) == ["en7", "en0"])
        #expect(c.interfaces[0].wired && !c.interfaces[0].hasAddress)
        #expect(c.interfaces[1].description == nil)
        let report = try ServerMessage.decode(fixtureData("server_ai_usage_report"))
        guard case .aiUsageReport(let r) = report else { Issue.record("not ai_usage_report"); return }
        #expect(report.replyID == 106 && r.html.contains("AI usage sample"))
    }

    @Test func requestsMatchTheFixtures() throws {
        let sid = "7d1e2c90-4a5b-4c3d-8e2f-1a6b9c0d4e55"
        let pairs: [(ClientMessage, String)] = [
            (.getAiUsage(id: 100, engagementId: eid, sampleId: sid), "client_get_ai_usage"),
            (.listCaptureInterfaces(id: 101), "client_list_capture_interfaces"),
            (.startAiSample(id: 102, engagementId: eid, interface: "en7", durationS: 14400), "client_start_ai_sample"),
            (.stopAiSample(id: 103), "client_stop_ai_sample"),
            (.deleteAiSample(id: 104, engagementId: eid, sampleId: sid), "client_delete_ai_sample"),
            (.setAiApproved(id: 105, engagementId: eid, serviceId: "openai.api", approved: false),
             "client_set_ai_approved"),
            (.getAiUsageReport(id: 106, engagementId: eid, sampleId: sid, showDeviceNames: false),
             "client_get_ai_usage_report"),
        ]
        for (msg, file) in pairs {
            #expect(try object(msg) == fixtureObject(file), "\(file)")
        }
    }

    @Test func optionalRequestFields() throws {
        #expect(try object(.getAiUsage(id: 1, engagementId: "e", sampleId: nil))["sample_id"] == nil)
        let unset = try object(.setAiApproved(id: 1, engagementId: "e", serviceId: "s", approved: nil))
        #expect(unset["approved"] is NSNull)
    }

    // MARK: Helpers

    @Test func bytesFormatting() {
        #expect(AiUsageModel.bytes(0) == "0 B")
        #expect(AiUsageModel.bytes(512) == "512 B")
        #expect(AiUsageModel.bytes(1_536) == "1.5 KB")
        #expect(AiUsageModel.bytes(1_048_575) == "1.0 MB")
        #expect(AiUsageModel.bytes(5 * 1024 * 1024 * 1024 * 1024) == "5120.0 GB")
    }

    @Test func byDeviceOrdersByUploadedBytes() {
        let s = sample("s", rows: [
            row("aa", "x", up: 10, down: 1, last: 1, ip: "10.0.0.1"),
            row("bb", "x", up: 30),
            row("aa", "y", up: 25, down: 2, last: 9, ip: "10.0.0.9", name: "pc"),
        ])
        let g = AiUsageModel.byDevice(s)
        #expect(g.map(\.device) == ["aa", "bb"])
        #expect(g[0].name == "pc" && g[0].ip == "10.0.0.9")
        #expect(g[0].rows.map(\.serviceId) == ["y", "x"])
        #expect(g[0].bytesUp == 35 && g[0].bytesDown == 3 && g[0].connections == 2 && g[0].lookups == 4)
    }

    @Test func byServiceOrdersByApprovalThenUpload() {
        let s = sample("s", rows: [
            row("aa", "ok", up: 900),
            row("aa", "unset.small", up: 1),
            row("aa", "unset.big", up: 500),
            row("aa", "banned", up: 2),
            row("bb", "banned", up: 3),
        ])
        let services = [AiService(id: "banned", name: "Banned", vendor: "V", kind: "chat")]
        let g = AiUsageModel.byService(s, services: services, approved: ["ok": true, "banned": false])
        #expect(g.map(\.serviceId) == ["banned", "unset.big", "unset.small", "ok"])
        #expect(g.map(\.approval) == [false, nil, nil, true])
        #expect(g[0].service?.name == "Banned" && g[0].devices == 2 && g[0].bytesUp == 5)
        #expect(g[0].rows.map(\.device) == ["bb", "aa"])
        #expect(g[1].service == nil)
    }

    @Test func rowsNoticeOnlyWhenSomeRowsAreLeftOut() {
        #expect(AiUsageModel.rowsNotice(sample("s", rows: [row("a", "x", up: 1)], total: 3)) == "showing 1 of 3")
        #expect(AiUsageModel.rowsNotice(sample("s", rows: [row("a", "x", up: 1)])) == nil)
        // Rows not fetched yet: nothing is shown, so there is nothing to count.
        #expect(AiUsageModel.rowsNotice(sample("s", total: 3)) == nil)
    }

    @Test func deviceNumbersFollowTheReport() {
        // The report numbers by uploaded bytes, then by device key.
        let rows = [row("bb", "x", up: 5), row("aa", "x", up: 5), row("cc", "x", up: 9, ip: "10.0.0.9", name: "pc")]
        let all = sample("s", rows: rows)
        let groups = AiUsageModel.byDevice(all)
        #expect(groups.map(\.device) == ["cc", "aa", "bb"] && groups.map(\.number) == [1, 2, 3])
        #expect(AiUsageModel.deviceTitle(groups[0], in: all) == "Device 1: pc (10.0.0.9)")
        #expect(AiUsageModel.deviceTitle(groups[1], in: all) == "Device 2: 10.0.0.2")
        // Rows left out could change the order.
        let some = sample("s", rows: rows, total: 4)
        #expect(AiUsageModel.deviceTitle(groups[0], in: some) == "pc (10.0.0.9)")
        // While a sample runs the order can change at every reload.
        let running = sample("s", rows: rows, state: "running")
        #expect(AiUsageModel.deviceTitle(groups[0], in: running) == "pc (10.0.0.9)")
        #expect(AiUsageModel.numbersNotice(running) == "Device numbers are shown when the sample has ended.")
        #expect(AiUsageModel.numbersNotice(some) == "Device numbers are shown only when all rows are loaded.")
        #expect(AiUsageModel.numbersNotice(all) == nil)
    }

    @Test func anEmptySampleIsNotACleanResult() {
        var s = sample("s")
        #expect(AiUsageModel.emptyText(s).description == "No traffic from devices in scope was captured, so this sample says nothing about AI use. Check the mirror port.")
        s.state = "running"
        #expect(AiUsageModel.emptyText(s).title == "No Traffic Captured")
        // Devices were seen, for example through DNS, but no connection on port 443.
        s.totals.devices = 2
        #expect(AiUsageModel.emptyText(s).title == "No Connections Captured")
        #expect(AiUsageModel.emptyText(s).description == "No connections from devices in scope to public addresses on port 443 were captured, so this sample says nothing about AI use.")
        s.totals.connectionsSeen = 1
        #expect(AiUsageModel.emptyText(s).title == "No AI Service Use So Far")
        #expect(AiUsageModel.emptyText(s).description == "No device used a known AI service so far.")
        s.state = "done"
        #expect(AiUsageModel.emptyText(s).title == "No AI Service Use")
        #expect(AiUsageModel.emptyText(s).description == "No device used a known AI service.")
    }

    /// The report includes this file; the page has its own copy of the text.
    @Test func limitsAreTheReportsLimits() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("crates/aiusage/src/limits.txt")
        let lines = try String(contentsOf: file, encoding: .utf8).split(separator: "\n").map(String.init)
        #expect(!lines.isEmpty && AiUsageModel.limits == lines)
    }

    // MARK: Selection and rows

    @Test func loadSelectsTheNewestSampleAndAsksForItsRows() throws {
        let h = Harness()
        h.loaded([sample("new", rows: [row("a", "x", up: 1)]), sample("old", total: 4)])
        #expect(try h.types() == ["get_ai_usage", "get_ai_usage"])
        #expect(try h.askedSample(0) == nil)
        #expect(try h.askedSample(1) == "new")
        #expect(h.model.selectedSampleID == "new")
        #expect(h.model.selectedSample?.rows.count == 1)
        #expect(!h.model.isBusy)
    }

    @Test func selectingAnotherSampleAsksForItsRows() throws {
        let h = Harness()
        h.loaded([sample("new"), sample("old", total: 4)])
        h.model.select(sampleId: "old")
        #expect(try h.askedSample(h.sent.count - 1) == "old")
        h.replyLast(view(samples: [sample("new"), sample("old", rows: [row("a", "x", up: 1)], total: 4)]))
        #expect(h.model.selectedSampleID == "old")
        #expect(h.model.selectedSample.flatMap(AiUsageModel.rowsNotice) == "showing 1 of 4")
    }

    @Test func runningCountsMayGoDown() {
        let h = Harness()
        h.loaded([sample("s", rows: [row("a", "x", up: 9), row("b", "x", up: 1)], state: "running")], running: "s")
        h.model.load(engagement: "e1")
        h.replyLast(view(samples: [sample("s", rows: [row("a", "x", up: 9)], state: "running")], running: "s"))
        #expect(h.model.selectedSample?.rows.count == 1 && h.model.selectedSample?.rowsTotal == 1)
    }

    @Test(arguments: ["delete", "approve", "stop"])
    func rowlessRepliesKeepTheRowsAndRefreshThem(_ change: String) throws {
        let h = Harness()
        let rows = [row("a", "x", up: 1)]
        h.loaded([sample("s", rows: rows), sample("old")])
        switch change {
        case "delete": h.model.delete(engagement: "e1", sampleId: "old")
        case "approve": h.model.setApproved(engagement: "e1", serviceId: "x", approved: true)
        default: h.model.stop()
        }
        #expect(h.model.isBusy)
        h.replyLast(view(samples: [sample("s", total: 1)]))
        #expect(!h.model.isBusy)
        #expect(h.model.selectedSample?.rows == rows)
        #expect(try h.askedSample(h.sent.count - 1) == "s")
        #expect(try h.types().last == "get_ai_usage")
    }

    @Test func deletingTheSelectedSampleSelectsTheNext() throws {
        let h = Harness()
        h.loaded([sample("s"), sample("old", total: 2)])
        h.model.delete(engagement: "e1", sampleId: "s")
        h.replyLast(view(samples: [sample("old", total: 2)]))
        #expect(h.model.selectedSampleID == "old")
        #expect(try h.askedSample(h.sent.count - 1) == "old")
    }

    @Test func startSelectsTheNewSample() {
        let h = Harness()
        h.loaded([sample("old")])
        h.model.start(engagement: "e1", interface: "en7", durationS: 900)
        h.replyLast(view(samples: [sample("new", state: "running"), sample("old")], running: "new"))
        #expect(h.model.selectedSampleID == "new")
    }

    @Test(arguments: [true, false])
    func stopOfAnotherEngagementsSampleReloads(_ nothingRunning: Bool) throws {
        let h = Harness()
        h.loaded([])
        h.model.stop()
        h.replyLast(nothingRunning ? .ok(Pong(id: 1)) : view("other"))
        #expect(h.model.view?.engagementId == "e1")
        #expect(try h.types() == ["get_ai_usage", "stop_ai_sample", "get_ai_usage"])
    }

    // MARK: Errors, stale replies, reconnect

    @Test func aStaleReplyForAnotherEngagementIsDropped() {
        let h = Harness()
        h.model.load(engagement: "e1")
        h.model.load(engagement: "e2")
        h.reply(0, view("e1", samples: [sample("s")]))
        #expect(h.model.view == nil && h.model.selectedSampleID == nil)
        h.reply(1, view("e2"))
        #expect(h.model.view?.engagementId == "e2")
    }

    @Test func theDaemonsMessageIsShownAsItIs() {
        let h = Harness()
        h.loaded([])
        h.model.start(engagement: "e1", interface: "en7", durationS: 900)
        h.replyLast(failure("cannot read the MAC address of en7", code: "unavailable"))
        #expect(h.model.actionError == "cannot read the MAC address of en7")
        #expect(!h.model.isBusy)
        h.model.clearError()
        #expect(h.model.actionError == nil)
    }

    @Test func anUnavailableStoreIsKeptForThePage() {
        let h = Harness()
        h.model.load(engagement: "e1")
        h.replyLast(view(unavailable: "ai-usage.json is damaged"))
        #expect(h.model.view?.unavailable == "ai-usage.json is damaged")
        #expect(h.model.selectedSampleID == nil && h.sent.count == 1)
    }

    @Test func anUnmatchedErrorEndsAPendingStart() {
        let h = Harness()
        h.loaded([])
        h.model.start(engagement: "e1", interface: "en7", durationS: 900)
        h.model.unmatchedError(ErrorMsg(id: nil, code: "rate_limited", message: "slow down"))
        #expect(!h.model.isBusy)
        #expect(h.model.actionError == "The daemon refused the request: slow down")
    }

    @Test func interfacesLoad() throws {
        let h = Harness()
        h.model.loadInterfaces()
        h.replyLast(try ServerMessage.decode(fixtureData("server_capture_interfaces")))
        #expect(h.model.interfaces.map(\.name) == ["en7", "en0"])
    }

    @Test func reconnectClearsIsBusyAndDropsOldReplies() {
        let h = Harness()
        h.model.load(engagement: "e1")
        #expect(h.model.isBusy)
        h.model.reset()
        #expect(!h.model.isBusy && h.model.engagementID == nil)
        h.model.load(engagement: "e1")
        h.reply(0, failure("The connection to the daemon was reset."))
        #expect(h.model.actionError == nil && h.model.isBusy)
    }

    @Test func notConnected() {
        let m = AiUsageModel()
        m.load(engagement: "e1")
        #expect(m.actionError == "Not connected to the daemon." && !m.isBusy)
    }

    // MARK: Report

    @Test func reportReturnsTheHtmlOrTheMessage() async throws {
        let m = AiUsageModel()
        m.send = { make, reply in
            let msg = make(1)
            let names = (try? object(msg))?["show_device_names"] as? Bool
            reply(names == true ? .aiUsageReport(ReportReply(id: 1, html: "<p>")) : failure("too large", code: "unavailable"))
        }
        let ok = await m.report(engagement: "e1", sampleId: "s", showDeviceNames: true)
        #expect(ok == .success("<p>"))
        let bad = await m.report(engagement: "e1", sampleId: "s", showDeviceNames: false)
        #expect(bad == .failure(RequestError(message: "too large", code: .unavailable)))
        #expect(m.actionError == nil && !m.isBusy)
    }

    @Test(arguments: [true, false])
    func aWaitingReportEndsOnResetOrUnmatchedError(_ reset: Bool) async {
        let h = Harness()
        let task = Task { await h.model.report(engagement: "e1", sampleId: "s", showDeviceNames: false) }
        while h.sent.isEmpty { await Task.yield() }
        #expect(h.model.isBusy)
        if reset { h.model.reset() } else {
            h.model.unmatchedError(ErrorMsg(id: nil, code: "rate_limited", message: "slow down"))
        }
        let result = await task.value
        guard case .failure = result else { Issue.record("expected a failure"); return }
        #expect(!h.model.isBusy)
    }

    @Test func aLateReportReplyDoesNotFillANewerRequest() async throws {
        let h = Harness()
        let named = Task { await h.model.report(engagement: "e1", sampleId: "s", showDeviceNames: true) }
        while h.sent.isEmpty { await Task.yield() }
        h.model.unmatchedError(ErrorMsg(id: nil, code: "rate_limited", message: "slow down"))
        guard case .failure = await named.value else { Issue.record("expected a failure"); return }

        let numbered = Task { await h.model.report(engagement: "e1", sampleId: "s", showDeviceNames: false) }
        while h.sent.count < 2 { await Task.yield() }
        h.reply(0, .aiUsageReport(ReportReply(id: 1, html: "names")))
        #expect(h.model.isBusy)
        h.reply(1, .aiUsageReport(ReportReply(id: 2, html: "numbers")))
        #expect(await numbered.value == .success("numbers"))
        #expect(!h.model.isBusy)
    }

    @Test func anUnmatchedErrorEndsAReportAndAPendingStart() async {
        let h = Harness()
        h.loaded([])
        let before = h.sent.count
        let task = Task { await h.model.report(engagement: "e1", sampleId: "s", showDeviceNames: false) }
        while h.sent.count == before { await Task.yield() }
        h.model.start(engagement: "e1", interface: "en7", durationS: 900)
        h.model.unmatchedError(ErrorMsg(id: nil, code: "rate_limited", message: "slow down"))
        guard case .failure = await task.value else { Issue.record("expected a failure"); return }
        #expect(h.model.actionError == "The daemon refused the request: slow down")
        #expect(!h.model.isBusy)
    }

    // MARK: Polling

    /// Runs `poll` for `ticks` waits, answering nothing.
    private func poll(_ h: Harness, ticks: Int) async {
        var waits: [Duration] = []
        var task: Task<Void, Never>?
        h.model.sleep = { d in
            waits.append(d)
            if waits.count > ticks { task?.cancel() }
        }
        task = Task { await h.model.poll() }
        await task?.value
        #expect(waits.allSatisfy { $0 == .seconds(5) })
    }

    @Test func pollReloadsOnlyWhileASampleRuns() async throws {
        let h = Harness()
        h.loaded([sample("s", state: "running")], running: "s")
        let before = h.sent.count
        await poll(h, ticks: 3)
        // One request: the next waits for its reply. It is not the page's own request.
        #expect(h.sent.count == before + 1 && !h.model.isBusy)
        #expect(try h.askedSample(before) == "s")
        h.replyLast(view(samples: [sample("s")]))
        let after = h.sent.count
        await poll(h, ticks: 3)
        #expect(h.sent.count == after)
    }

    @Test func aFailedPollIsSilentAndRetried() async {
        let h = Harness()
        h.loaded([sample("s", state: "running")], running: "s")
        await poll(h, ticks: 1)
        h.replyLast(failure("engagements could not be read", code: "unavailable"))
        #expect(h.model.actionError == nil)
        let before = h.sent.count
        await poll(h, ticks: 1)
        // An unmatched error frees the next poll too.
        h.model.unmatchedError(ErrorMsg(id: nil, code: "rate_limited", message: "slow down"))
        await poll(h, ticks: 1)
        #expect(h.sent.count == before + 2 && h.model.actionError == nil)
    }
}

@Suite struct AiUsagePageTextTests {
    @Test func durationsAreTheOfferedOnes() {
        #expect(AiUsageModel.durations.map(AiUsageModel.durationLabel) == ["15 min", "1 h", "4 h", "8 h", "24 h"])
    }

    @Test func timeTextNeverGoesBelowZero() {
        #expect(AiUsageModel.timeText(ms: -5_000) == "0 s")
        #expect(AiUsageModel.timeText(ms: 59_999) == "59 s")
        #expect(AiUsageModel.timeText(ms: 247_000) == "4 min 7 s")
        #expect(AiUsageModel.timeText(ms: 3_900_000) == "1 h 5 min")
    }

    @Test func labels() {
        #expect([true, false, nil].map(AiUsageModel.approvalLabel) == ["Approved", "Not approved", "Not set"])
        #expect(["running", "done", "stopped", "interrupted", "new"].map(AiUsageModel.stateLabel)
                == ["Running", "Completed", "Stopped", "Interrupted", "new"])
        #expect(["chat", "api", "coding", "other"].map(AiUsageModel.kindLabel) == ["Chat", "API", "Coding", "Other"])
    }

    @Test func permissionsKeepTheTrafficSample() {
        #expect(IntrusiveCheck.permissions(["traffic_sample", "verify.banner"]) == ["verify.banner", "traffic_sample"])
        #expect(IntrusiveCheck.permissions([]) == [])
    }

    @Test func reportFileName() {
        let name = AssessText.reportFilename(client: "Acme A.E.", date: Date(timeIntervalSince1970: 1_800_000_000),
                                             ext: "html", kind: "AI-Usage")
        #expect(name.hasPrefix("BACKLOG-AI-Usage-Acme-A-E-"))
        #expect(name.hasSuffix(".html"))
    }
}
