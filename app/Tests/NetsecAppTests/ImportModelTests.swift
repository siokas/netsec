// The import session model: order of the messages, pacing, errors, cancel, splitting, commit.
// No daemon: replies are faked, and files are written to a temporary directory.

import Foundation
import Testing
@testable import NetsecKit

private func tempFile(_ text: String, ext: String = "xml") throws -> URL {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("netsec-import-model-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let url = dir.appendingPathComponent("scan.\(ext)")
    try text.write(to: url, atomically: true, encoding: .utf8)
    return url
}

/// An Nmap file with `n` hosts, 10.0.x.y.
private func nmapFile(hosts n: Int) throws -> URL {
    var xml = "<?xml version=\"1.0\"?><nmaprun scanner=\"nmap\" version=\"7.95\" start=\"1700000000\">"
    for i in 0..<n {
        xml += "<host><status state=\"up\"/><address addr=\"10.0.\(i / 250).\(i % 250 + 1)\" addrtype=\"ipv4\"/>"
        xml += "<ports><port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\"/></port></ports></host>"
    }
    xml += "<runstats><finished time=\"1700000100\"/></runstats></nmaprun>"
    return try tempFile(xml)
}

private let counts = ImportCounts(hostsKept: 1, hostsOutOfScope: 0, hostsIpv6: 0, ports: 1, findingsKept: 0, findingsBelowMin: 0)

private func preview() -> ServerMessage {
    .importPreview(ImportPreview(id: nil, importId: 5, counts: counts, bySeverity: [0, 0, 0, 0, 0],
                                 droppedSample: [], warnings: []))
}

private func result(warnings: [String]? = nil) -> ServerMessage {
    .importResult(ImportResult(id: nil, engagementId: "e1", counts: counts, added: 1, updated: 0, resolved: 0,
                               removed: 0, warnings: warnings))
}

private func err(_ code: ErrorCode, _ message: String) -> ServerMessage {
    .error(ErrorMsg(id: nil, code: code.rawValue, message: message))
}

private func kind(_ m: ClientMessage) -> String {
    switch m {
    case .importBegin: "begin"
    case .importBatch: "batch"
    case .importFinish: "finish"
    case .importCommit: "commit"
    case .importCancel: "cancel"
    case .getImports: "get_imports"
    case .rematchImports: "rematch"
    case .removeImport: "remove"
    default: "other"
    }
}

/// A model whose requests are recorded and answered by `answer`; a reply can be held back.
@MainActor
private final class Harness {
    let model = ImportModel()
    var sent: [ClientMessage] = []
    var answer: (ClientMessage) -> ServerMessage? = { m in
        switch m {
        case .importBegin: .importSession(ImportSession(id: nil, importId: 5))
        case .importBatch, .importCancel: .ok(Pong(id: nil))
        case .importFinish: preview()
        case .importCommit: result()
        default: nil
        }
    }
    /// Replies held by `hold`, in order.
    var held: [@MainActor (ServerMessage) -> Void] = []
    var hold: (ClientMessage) -> Bool = { _ in false }
    var changed: [String] = []
    /// Virtual time for the pacing: advanced only by the model's waits.
    var clock: Duration = .zero
    var waits: [Duration] = []
    /// The virtual time at which each request was sent.
    var sentAt: [Duration] = []

    init() {
        model.supported = true
        model.batchHosts = 64
        let base = ContinuousClock.now
        model.now = { [unowned self] in base + self.clock }
        model.sleep = { [unowned self] d in self.waits.append(d); self.clock += d }
        model.onFindingsChanged = { [unowned self] in self.changed.append($0) }
        model.send = { [unowned self] make, reply in
            let msg = make(1)
            self.sent.append(msg)
            self.sentAt.append(self.clock)
            if self.hold(msg) { self.held.append(reply); return }
            if let r = self.answer(msg) { reply(r) }
        }
    }

    var kinds: [String] { sent.map(kind) }

    func releaseNext() {
        guard !held.isEmpty else { return }
        held.removeFirst()(.ok(Pong(id: nil)))
    }
}

/// Waits (letting the main actor run) until `cond` holds; fails after ~5 s.
@MainActor
private func until(_ what: String, _ cond: @MainActor () -> Bool) async {
    for _ in 0..<500 {
        if cond() { return }
        try? await Task.sleep(for: .milliseconds(10))
    }
    Issue.record("timed out waiting for: \(what)")
}

private func isPreview(_ p: ImportModel.Phase) -> Bool { if case .preview = p { true } else { false } }
private func isFailed(_ p: ImportModel.Phase) -> Bool { if case .failed = p { true } else { false } }

@MainActor
@Suite("Import model")
struct ImportModelTests {
    @Test func startSendsBeginBatchesFinishInOrder() async throws {
        let h = Harness()
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        #expect(h.kinds == ["begin", "batch", "batch", "batch", "finish"])
        guard case .importBegin(_, let eid, let tool, let name, let sha, _, let scanner, let started, _) = h.sent[0] else {
            Issue.record("expected import_begin"); return
        }
        #expect(eid == "e1" && tool == .nmap && name == "scan.xml" && sha.count == 64)
        #expect(scanner == "Nmap 7.95" && started == 1_700_000_000_000)
        var sizes: [Int] = []
        for m in h.sent { if case .importBatch(_, let id, let hosts) = m { #expect(id == 5); sizes.append(hosts.count) } }
        #expect(sizes == [64, 64, 2])
        if case .importFinish(_, let id, let v6, _, _, _) = h.sent[4] { #expect(id == 5 && v6 == 0) } else { Issue.record("expected finish") }
        #expect(h.model.info?.tool == .nmap)
        #expect(h.model.fileName == "scan.xml" && h.model.fileSha256?.count == 64)
    }

    @Test func nextBatchWaitsForOk() async throws {
        let h = Harness()
        h.hold = { if case .importBatch = $0 { true } else { false } }
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("first batch") { h.held.count == 1 }
        try await Task.sleep(for: .milliseconds(200))
        #expect(h.kinds == ["begin", "batch"])
        #expect(h.model.phase == .reading(sent: 0))
        h.releaseNext()
        await until("second batch") { h.held.count == 1 && h.kinds.count == 3 }
        try await Task.sleep(for: .milliseconds(100))
        #expect(h.kinds == ["begin", "batch", "batch"])
        #expect(h.model.phase == .reading(sent: 64))
        h.releaseNext()
        await until("third batch") { h.held.count == 1 && h.kinds.count == 4 }
        h.releaseNext()
        await until("preview") { isPreview(h.model.phase) }
        #expect(h.kinds == ["begin", "batch", "batch", "batch", "finish"])
    }

    @Test func errorReplyStopsReadingAndFails() async throws {
        let h = Harness()
        let normal = h.answer
        h.answer = { m in
            if case .importBatch = m { return err(.notFound, "no import session with that id") }
            return normal(m)
        }
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("failure") { isFailed(h.model.phase) }
        try await Task.sleep(for: .milliseconds(100))
        #expect(h.model.phase == .failed("no import session with that id"))
        // The session is gone: no more batches, no finish, no cancel.
        #expect(h.kinds == ["begin", "batch"])
    }

    @Test func beginRefusedFails() async throws {
        let h = Harness()
        h.answer = { _ in err(.busy, "another import is open") }
        h.model.start(url: try nmapFile(hosts: 3), engagementID: "e1", minSeverity: .low)
        await until("failure") { isFailed(h.model.phase) }
        #expect(h.model.phase == .failed("another import is open"))
        #expect(h.kinds == ["begin"])
    }

    @Test func cancelSendsImportCancel() async throws {
        let h = Harness()
        h.hold = { if case .importBatch = $0 { true } else { false } }
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("first batch") { h.held.count == 1 }
        h.model.cancel()
        #expect(h.model.phase == .idle)
        guard case .importCancel(_, let id) = h.sent.last else { Issue.record("expected import_cancel"); return }
        #expect(id == 5)
        h.releaseNext()
        try await Task.sleep(for: .milliseconds(200))
        // The parser stopped: nothing after the cancel.
        #expect(h.kinds == ["begin", "batch", "cancel"])
        #expect(h.model.phase == .idle)
    }

    @Test func cancelFromPreviewDropsTheSession() async throws {
        let h = Harness()
        h.model.start(url: try nmapFile(hosts: 2), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        h.model.cancel()
        #expect(h.kinds.last == "cancel" && h.model.phase == .idle)
    }

    @Test func oversizedBatchIsSplit() async throws {
        let h = Harness()
        let one = try ClientMessage.importBatch(id: 1, importId: 5, hosts: [ImportHost(ip: "10.0.0.1", ports: [
            ImportPort(port: 80, proto: .tcp, service: "http")])]).encoded().count
        // Room for one host but not two.
        h.model.batchByteLimit = one + 20
        h.model.start(url: try nmapFile(hosts: 3), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        #expect(h.kinds == ["begin", "batch", "batch", "batch", "finish"])
        var ips: [String] = []
        for m in h.sent {
            if case .importBatch(_, _, let hosts) = m {
                #expect(hosts.count == 1)
                #expect(try m.encoded().count <= h.model.batchByteLimit)
                ips += hosts.map(\.ip)
            }
        }
        #expect(ips == ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        #expect(h.model.phase != .reading(sent: 0))
    }

    @Test func splitHalvesAndNamesAHostThatAloneIsTooBig() throws {
        let hosts = (1...4).map { ImportHost(ip: "10.0.0.\($0)", names: [String(repeating: "a", count: 100)]) }
        let whole = try ClientMessage.importBatch(id: 0, importId: 5, hosts: hosts).encoded().count
        let pieces = try ImportModel.split(hosts, importId: 5, batchLimit: whole - 10, hostLimit: whole)
        #expect(pieces.count == 2 && pieces.flatMap { $0 } == hosts)
        #expect(throws: ImportModel.OversizedHost.self) {
            try ImportModel.split(hosts, importId: 5, batchLimit: 100, hostLimit: 150)
        }
    }

    @Test func hostThatAloneIsTooBigFailsNamingTheAddress() async throws {
        let h = Harness()
        h.model.batchByteLimit = 10
        h.model.hostByteLimit = 10
        h.model.start(url: try nmapFile(hosts: 2), engagementID: "e1", minSeverity: .low)
        await until("failure") { isFailed(h.model.phase) }
        guard case .failed(let text) = h.model.phase else { return }
        #expect(text.contains("10.0.0.1"))
        #expect(!h.kinds.contains("batch") && !h.kinds.contains("finish"))
        #expect(h.kinds.last == "cancel")
    }

    @Test func commitMovesToDone() async throws {
        let h = Harness()
        h.answer = { m in
            if case .getImports = m { return .imports(Imports(id: nil, engagementId: "e1", records: [], nmapHosts: 1, nessusHosts: 0)) }
            if case .importCommit = m { return result(warnings: ["Use Match Again later."]) }
            if case .importBatch = m { return .ok(Pong(id: nil)) }
            if case .importBegin = m { return .importSession(ImportSession(id: nil, importId: 5)) }
            return preview()
        }
        h.model.start(url: try nmapFile(hosts: 2), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        h.model.commit()
        guard case .done(let r) = h.model.phase else { Issue.record("expected done, got \(h.model.phase)"); return }
        #expect(r.added == 1 && r.warnings == ["Use Match Again later."])
        if case .importCommit(_, let id) = h.sent.first(where: { kind($0) == "commit" })! { #expect(id == 5) }
        // The findings are reloaded once, by this model; the list is asked for.
        #expect(h.changed == ["e1"])
        #expect(h.kinds.last == "get_imports")
        #expect(h.model.imports?.nmapHosts == 1)
    }

    @Test func storedHostCapRefusalKeepsThePreview() async throws {
        let h = Harness()
        let normal = h.answer
        var refuse = true
        h.answer = { m in
            if case .importCommit = m, refuse {
                return err(.invalidRequest, "this would store more than 4,096 hosts for this tool; remove the earlier import first")
            }
            return normal(m)
        }
        h.model.start(url: try nmapFile(hosts: 2), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        h.model.commit()
        #expect(isPreview(h.model.phase))
        #expect(h.model.commitError?.contains("remove the earlier import first") == true)
        refuse = false
        h.model.commit()
        guard case .done = h.model.phase else { Issue.record("expected done"); return }
        #expect(h.model.commitError == nil)
    }

    @Test func otherCommitErrorsFail() async throws {
        let h = Harness()
        let normal = h.answer
        h.answer = { m in
            if case .importCommit = m { return err(.notAuthorised, "the engagement is closed") }
            return normal(m)
        }
        h.model.start(url: try nmapFile(hosts: 2), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        h.model.commit()
        #expect(h.model.phase == .failed("the engagement is closed"))
    }

    @Test func lostConnectionEndsInFailed() async throws {
        let h = Harness()
        h.hold = { if case .importBatch = $0 { true } else { false } }
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("first batch") { h.held.count == 1 }
        h.model.connectionLost()
        #expect(isFailed(h.model.phase))
        h.releaseNext()
        try await Task.sleep(for: .milliseconds(100))
        #expect(isFailed(h.model.phase))
        #expect(h.kinds == ["begin", "batch"])
    }

    @Test func unknownFormatFailsWithText() async throws {
        let h = Harness()
        h.model.start(url: try tempFile("<html><body/></html>"), engagementID: "e1", minSeverity: .low)
        await until("failure") { isFailed(h.model.phase) }
        #expect(h.model.phase == .failed("This is not an Nmap XML or a .nessus file."))
        #expect(h.sent.isEmpty)
    }

    @Test func notXMLFailsWithLine() async throws {
        let h = Harness()
        h.model.start(url: try tempFile("<nmaprun>\n<host>\n</nmaprun>"), engagementID: "e1", minSeverity: .low)
        await until("failure") { isFailed(h.model.phase) }
        guard case .failed(let text) = h.model.phase else { return }
        #expect(text.hasPrefix("The file is not valid XML (line "))
        // The session was opened (the header was fine): it is dropped again.
        #expect(h.kinds == ["begin", "cancel"])
    }

    @Test func errorTexts() {
        #expect(ImportModel.errorText(.unreadable) == "The file could not be read.")
        #expect(ImportModel.errorText(.tooLarge) == "The file is larger than 512 MB.")
        #expect(ImportModel.errorText(.notXML(line: 7)) == "The file is not valid XML (line 7).")
        #expect(ImportModel.errorText(.unknownFormat(root: "x")) == "This is not an Nmap XML or a .nessus file.")
        #expect(ImportModel.errorText(.cancelled) == "")
    }

    @Test func rematchAndRemoveReloadTheFindingsOnce() async {
        let h = Harness()
        h.answer = { m in
            if case .getImports = m { return .imports(Imports(id: nil, engagementId: "e1", records: [], nmapHosts: 0, nessusHosts: 0)) }
            return result(warnings: ["The vulnerability database could not be read."])
        }
        h.model.rematch("e1")
        #expect(h.changed == ["e1"])
        #expect(h.model.actionResult?.warnings?.count == 1)
        h.model.remove("e1", tool: .nessus)
        #expect(h.changed == ["e1", "e1"])
        #expect(h.kinds == ["rematch", "get_imports", "remove", "get_imports"])
    }

    @Test func loadAppliesOnlyTheEngagementShown() {
        let h = Harness()
        h.answer = { _ in .imports(Imports(id: nil, engagementId: "e1", records: [], nmapHosts: 2, nessusHosts: 0)) }
        h.model.load("e1")
        #expect(h.model.imports?.nmapHosts == 2)
        h.model.apply(.imports(Imports(id: nil, engagementId: "e2", records: [], nmapHosts: 9, nessusHosts: 0)))
        #expect(h.model.imports?.nmapHosts == 2)
    }
}

@MainActor
@Suite("Import model, round 1")
struct ImportModelFixTests {
    @Test func finishCarriesTheFullPassTimes() async throws {
        let h = Harness()
        let url = Bundle.module.url(forResource: "nessus_small", withExtension: "nessus", subdirectory: "Fixtures")
            ?? URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/nessus_small.nessus")
        h.model.start(url: url, engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        guard case .importBegin(_, _, _, _, _, _, _, let bs, let be) = h.sent[0],
              case .importFinish(_, _, _, let scanner, let started, let ended) = h.sent.last! else {
            Issue.record("expected begin and finish"); return
        }
        #expect(bs == nil && be == nil)
        #expect(started != nil && ended != nil)
        #expect(started == h.model.info?.scanStartedMs && ended == h.model.info?.scanEndedMs)
        #expect(scanner == h.model.info?.scanner)
    }

    @Test func cancelDuringBeginClosesTheSession() async throws {
        let h = Harness()
        h.hold = { if case .importBegin = $0 { true } else { false } }
        h.model.start(url: try nmapFile(hosts: 3), engagementID: "e1", minSeverity: .low)
        await until("begin sent") { h.held.count == 1 }
        h.model.cancel()
        h.held.removeFirst()(.importSession(ImportSession(id: nil, importId: 9)))
        await until("cancel sent") { h.kinds.last == "cancel" }
        #expect(h.kinds == ["begin", "cancel"])
        if case .importCancel(_, let id) = h.sent.last! { #expect(id == 9) }
        #expect(h.model.phase == .idle)
    }

    @Test func lostConnectionEndsTheParserEvenWithoutAReply() async throws {
        let h = Harness()
        h.hold = { if case .importBatch = $0 { true } else { false } }
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("first batch") { h.held.count == 1 }
        h.model.connectionLost()
        try await Task.sleep(for: .milliseconds(200))
        // The reply never comes; no further message was attempted and the state is failed.
        #expect(h.kinds == ["begin", "batch"])
        #expect(isFailed(h.model.phase))
    }

    @Test func encodingFailureIsNotAnOversizedHost() {
        let bad = ImportPort(port: 1, proto: .tcp, service: "x", banner: nil)
        var host = ImportHost(ip: "10.0.0.1", ports: [bad])
        host.findings = [ImportFinding(ref: "r", title: "t", severity: .low, confidence: .likely, cvss: .nan)]
        do {
            _ = try ImportModel.split([host], importId: 1, batchLimit: 10, hostLimit: 10)
            Issue.record("expected an error")
        } catch {
            #expect(!(error is ImportModel.OversizedHost))
        }
    }
}

@MainActor
@Suite("Import texts")
struct ImportTextTests {
    @Test func sourceLabelForNessus() {
        #expect(ImportModel.sourceLabel(["import.nessus"]) == "Nessus")
        #expect(ImportModel.sourceLabel(["import.nmap"]) == "Nmap")
    }

    @Test func sourceLabelForBoth() {
        #expect(ImportModel.sourceLabel(["import.nessus", "recog", "import.nmap"]) == "Nmap, Nessus")
    }

    @Test func sourceLabelNilForNetsecOnly() {
        #expect(ImportModel.sourceLabel(["tcp.banner", "recog"]) == nil)
        #expect(ImportModel.sourceLabel([]) == nil)
    }

    private func record(_ tool: ImportTool, _ name: String, at ms: Int64, kept: UInt32 = 1) -> ImportRecordInfo {
        let c = ImportCounts(hostsKept: kept, hostsOutOfScope: 0, hostsIpv6: 0, ports: 0, findingsKept: 0, findingsBelowMin: 0)
        return ImportRecordInfo(tool: tool, scanner: nil, fileName: name, fileSha256: "",
                                scanStartedMs: nil, importedMs: ms, minSeverity: .low, counts: c)
    }

    private func date(_ ms: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(ms) / 1000).formatted(date: .abbreviated, time: .shortened)
    }

    @Test func rowTextNamesFileAndDate() {
        let r = record(.nessus, "client.nessus", at: 1_700_000_000_000)
        #expect(ImportModel.rowText(tool: .nessus, hosts: 12, newest: r)
                == "Nessus — 12 hosts — client.nessus, imported \(date(1_700_000_000_000))")
        #expect(ImportModel.rowText(tool: .nmap, hosts: 1, newest: r).hasPrefix("Nmap — 1 host — "))
        #expect(ImportModel.rowText(tool: .nmap, hosts: 3, newest: nil) == "Nmap — 3 hosts")
    }

    @Test func rowsShowTheNewestRecordAndTheStoredTotal() {
        let i = Imports(id: nil, engagementId: "e1", records: [
            record(.nmap, "first.xml", at: 1_000, kept: 5),
            record(.nessus, "a.nessus", at: 2_000, kept: 2),
            record(.nmap, "second.xml", at: 3_000, kept: 1),
        ], nmapHosts: 6, nessusHosts: 2)
        let rows = ImportModel.rows(i)
        #expect(rows.map(\.tool) == [.nmap, .nessus])
        #expect(rows[0].text == "Nmap — 6 hosts — second.xml, imported \(date(3_000))")
        #expect(rows[1].text == "Nessus — 2 hosts — a.nessus, imported \(date(2_000))")
    }

    @Test func toolWithHostsButNoRecordStillHasARow() {
        let i = Imports(id: nil, engagementId: "e1", records: [record(.nessus, "a.nessus", at: 2_000)],
                        nmapHosts: 4, nessusHosts: 1)
        let rows = ImportModel.rows(i)
        #expect(rows.map(\.tool) == [.nmap, .nessus])
        #expect(rows[0].text == "Nmap — 4 hosts")
        #expect(ImportModel.rows(Imports(id: nil, engagementId: "e1", records: [], nmapHosts: 0, nessusHosts: 0)).isEmpty)
        #expect(ImportModel.rows(nil).isEmpty)
    }

    @Test func labelNameFitsTheProtocolLimit() {
        #expect(ImportModel.labelName("scan.xml") == "scan.xml")
        let greek = String(repeating: "σάρωση-", count: 12) + "πελάτη.xml"
        #expect(greek.utf8.count > 128)
        let cut = ImportModel.labelName(greek)
        #expect(cut.utf8.count <= 128)
        #expect(cut.hasSuffix(".xml"))
        #expect(greek.hasPrefix(String(cut.dropLast(4))))
        #expect(ImportModel.labelName("a\u{202E}b\u{7}c.nessus") == "abc.nessus")
        let noExt = String(repeating: "é", count: 100)
        #expect(ImportModel.labelName(noExt) == String(repeating: "é", count: 64))
        #expect(ImportModel.labelName("\u{200B}") == "imported file")
    }

    @Test func resultTextCountsAll() {
        let c = ImportCounts(hostsKept: 1, hostsOutOfScope: 0, hostsIpv6: 0, ports: 0, findingsKept: 0, findingsBelowMin: 0)
        let r = ImportResult(id: nil, engagementId: "e", counts: c, added: 3, updated: 2, resolved: 1, removed: 0, warnings: nil)
        #expect(ImportModel.resultText(r) == "3 added, 2 updated, 1 resolved, 0 removed")
    }

    @Test func sourceTooltipIsNeutral() {
        #expect(ImportModel.sourceTooltip("Nmap, Nessus") == "Reported by Nmap, Nessus in an imported file.")
    }

    @Test func emptyFailureGetsAText() {
        #expect(ImportModel.failureText("") == "The import was stopped.")
        #expect(ImportModel.failureText("Boom") == "Boom")
    }
}

@MainActor
@Suite("Import model, final review")
struct ImportModelFinalTests {
    @Test func requestsArePaced() async throws {
        let h = Harness()
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        #expect(h.kinds == ["begin", "batch", "batch", "batch", "finish"])
        for (a, b) in zip(h.sentAt, h.sentAt.dropFirst()) { #expect(b - a >= .milliseconds(100)) }
        #expect(h.waits == Array(repeating: .milliseconds(100), count: 4))
    }

    @Test func splitPiecesArePacedToo() async throws {
        let h = Harness()
        let one = try ClientMessage.importBatch(id: 1, importId: 5, hosts: [ImportHost(ip: "10.0.0.1", ports: [
            ImportPort(port: 80, proto: .tcp, service: "http")])]).encoded().count
        h.model.batchByteLimit = one + 20
        h.model.start(url: try nmapFile(hosts: 3), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        #expect(h.kinds == ["begin", "batch", "batch", "batch", "finish"])
        for (a, b) in zip(h.sentAt, h.sentAt.dropFirst()) { #expect(b - a >= .milliseconds(100)) }
    }

    @Test func errorWithoutIdEndsTheImport() async throws {
        let h = Harness()
        h.hold = { if case .importBatch = $0 { true } else { false } }
        h.model.start(url: try nmapFile(hosts: 130), engagementID: "e1", minSeverity: .low)
        await until("first batch") { h.held.count == 1 }
        h.model.unmatchedError(ErrorMsg(id: nil, code: ErrorCode.rateLimited.rawValue, message: "too many requests"))
        #expect(h.model.phase == .failed("too many requests"))
        #expect(h.kinds.last == "cancel")
        try await Task.sleep(for: .milliseconds(100))
        // The parser stopped: nothing after the cancel.
        #expect(h.kinds == ["begin", "batch", "cancel"])
        #expect(h.model.phase == .failed("too many requests"))
    }

    @Test func errorWithoutIdIsIgnoredWhenNothingWaits() async throws {
        let h = Harness()
        h.model.unmatchedError(ErrorMsg(id: nil, code: ErrorCode.invalidRequest.rawValue, message: "bad"))
        #expect(h.model.phase == .idle)
        h.model.start(url: try nmapFile(hosts: 2), engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        h.model.unmatchedError(ErrorMsg(id: nil, code: ErrorCode.invalidRequest.rawValue, message: "bad"))
        #expect(isPreview(h.model.phase))
    }

    @Test func errorWithoutIdDuringBeginFails() async throws {
        let h = Harness()
        h.hold = { if case .importBegin = $0 { true } else { false } }
        h.model.start(url: try nmapFile(hosts: 3), engagementID: "e1", minSeverity: .low)
        await until("begin sent") { h.held.count == 1 }
        h.model.unmatchedError(ErrorMsg(id: nil, code: ErrorCode.invalidRequest.rawValue, message: "file_name: must be 1..=128 bytes of printable text"))
        #expect(isFailed(h.model.phase))
        #expect(h.kinds == ["begin"])
    }

    @Test func longFileNameIsCutBeforeBegin() async throws {
        let h = Harness()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("netsec-import-name-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let long = String(repeating: "σάρωση-πελάτη-", count: 6) + ".xml"
        let url = dir.appendingPathComponent(long)
        try FileManager.default.copyItem(at: try nmapFile(hosts: 1), to: url)
        h.model.start(url: url, engagementID: "e1", minSeverity: .low)
        await until("preview") { isPreview(h.model.phase) }
        guard case .importBegin(_, _, _, let name, _, _, _, _, _) = h.sent[0] else { Issue.record("expected begin"); return }
        #expect(name.utf8.count <= 128 && name.hasSuffix(".xml"))
        #expect(h.model.fileName == name)
    }
}

