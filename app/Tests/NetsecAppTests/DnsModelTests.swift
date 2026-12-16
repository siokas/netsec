// View-model logic of the DNS page: the capped log, replace-by-seq, filters, top domains and page state.

import Foundation
import Testing
@testable import NetsecKit

private func ev(_ name: String, ts: Int64 = 0, seq: UInt64? = nil, rcode: String = "NoError",
                blockedBy: UInt64? = nil, enforced: Bool? = nil, source: DnsSource? = .resolver,
                app: String? = nil) -> DnsEvent {
    DnsEvent(tsMs: ts, query: name, qtype: "A", rcode: rcode, answers: [],
             server: Endpoint(ip: "127.0.0.1", port: 53), app: nil,
             source: source, seq: seq, upstream: nil, blockedBy: blockedBy, enforced: enforced, durationMs: nil)
}

private func status(allowed: Bool = true, enabled: Bool = true, active: Bool = true,
                    message: String? = nil) -> ResolverStatus {
    ResolverStatus(id: nil, allowed: allowed, enabled: enabled, active: active,
                   upstream: [Endpoint(ip: "192.168.1.1", port: 53)], message: message, sinceMs: nil)
}

@MainActor
@Suite("DNS model")
struct DnsModelTests {
    @Test func replacesBySeq() {
        let m = DnsModel()
        m.apply([ev("a.example", ts: 1, seq: 7), ev("b.example", ts: 2, seq: 8)])
        #expect(m.events.map(\.query) == ["b.example", "a.example"])
        var later = ev("a.example", ts: 1, seq: 7)
        later.app = AppRef(pid: 1, name: "Safari", exePath: nil, bundlePath: nil,
                           signing: Signing(status: .unknown, teamId: nil, signingId: nil, platformBinary: false), details: nil)
        m.apply([later])
        #expect(m.events.count == 2)
        // Replaced in place, not moved to the top.
        #expect(m.events.map(\.query) == ["b.example", "a.example"])
        #expect(m.events[1].app?.name == "Safari")
        // Events without a seq never replace each other.
        m.apply([ev("c.example", source: .capture), ev("c.example", source: .capture)])
        #expect(m.events.count == 4)
        // Same seq twice in one batch: the later one wins.
        m.apply([ev("d.example", seq: 9), ev("d2.example", seq: 9)])
        #expect(m.events.count == 5)
        #expect(m.events.first?.query == "d2.example")
    }

    @Test func capsAt10000() {
        let m = DnsModel()
        m.apply((0..<10_050).map { ev("h\($0).example", ts: Int64($0), seq: UInt64($0)) })
        #expect(m.events.count == 10_000)
        #expect(m.events.first?.query == "h10049.example")
        #expect(m.events.last?.query == "h50.example")
        m.apply([ev("new.example", seq: 99_999)])
        #expect(m.events.count == 10_000)
        #expect(m.events.first?.query == "new.example")
    }

    @Test func filtersBlockedOnly() {
        let m = DnsModel()
        m.apply([ev("ok.example"), ev("ads.example", rcode: "NXDomain", blockedBy: 3, enforced: true),
                 ev("would.example", blockedBy: 3, enforced: false)])
        #expect(m.filtered(text: "", blockedOnly: false).count == 3)
        #expect(Set(m.filtered(text: "", blockedOnly: true).map(\.query)) == ["ads.example", "would.example"])
        #expect(m.filtered(text: "ADS", blockedOnly: false).map(\.query) == ["ads.example"])
        #expect(m.filtered(text: "ads", blockedOnly: true).count == 1)
        #expect(m.filtered(text: "nothing", blockedOnly: false).isEmpty)
    }

    @Test func topDomainsCountsBlocked() {
        let m = DnsModel()
        m.apply([ev("a.example"), ev("A.example", blockedBy: 1, enforced: true), ev("a.example"),
                 ev("b.example"), ev("b.example"), ev("c.example")])
        let top = m.topDomains(limit: 2)
        #expect(top.count == 2)
        #expect(top[0].name == "a.example" && top[0].count == 3 && top[0].blocked == 1)
        #expect(top[1].name == "b.example" && top[1].count == 2 && top[1].blocked == 0)
    }

    @Test func rowStatusNamesIconAndWord() {
        #expect(DnsEventStatus(ev("a")) == .allowed)
        #expect(DnsEventStatus(ev("a", blockedBy: 1, enforced: true)) == .blocked)
        #expect(DnsEventStatus(ev("a", blockedBy: 1, enforced: false)) == .wouldBlock)
        #expect(DnsEventStatus(ev("a", source: .capture)) == .seenOnNetwork)
        #expect(Set([DnsEventStatus.allowed, .blocked, .wouldBlock, .seenOnNetwork].map(\.title)).count == 4)
    }

    @Test func pageState() {
        let m = DnsModel()
        #expect(m.pageState == .loading)
        m.supported = false
        #expect(m.pageState == .unsupported)
        m.supported = true
        m.status = status(enabled: false, active: false)
        #expect(m.pageState == .off)
        m.status = status(allowed: false, enabled: false, active: false, message: "disabled by --no-dns")
        #expect(m.pageState == .notAllowed("disabled by --no-dns"))
        m.status = status()
        #expect(m.pageState == .on)
    }

    @Test func setEnabledSendsAndReportsError() {
        let m = DnsModel()
        var sent: [Bool] = []
        var finish: (@MainActor (Result<ResolverStatus, RequestError>) -> Void)?
        m.sender = { on, done in sent.append(on); finish = done }
        m.status = status(enabled: false, active: false)
        m.setEnabled(true)
        #expect(sent == [true])
        #expect(m.isChanging)
        finish?(.failure(RequestError(message: "port 53 is in use", code: .unavailable)))
        #expect(!m.isChanging)
        #expect(m.changeError == "port 53 is in use")
        m.setEnabled(true)
        #expect(m.changeError == nil)
        finish?(.success(status()))
        #expect(m.status?.enabled == true)
        #expect(m.changeError == nil)
    }

    @Test func summaryCounts() {
        let m = DnsModel()
        m.apply([ev("a"), ev("b", blockedBy: 1, enforced: true), ev("c", blockedBy: 1, enforced: false)])
        #expect(m.queryCount == 3)
        #expect(m.blockedCount == 2)
    }
}
