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

    @Test func notRunningText() {
        let m = DnsModel()
        #expect(m.notRunningText == nil)
        m.status = status()
        #expect(m.notRunningText == nil)
        m.status = status(active: false, message: "no DNS servers found; DNS goes straight to the network")
        #expect(m.notRunningText == "no DNS servers found; DNS goes straight to the network")
        m.status = status(active: false)
        #expect(m.notRunningText == "Resolver not running")
        m.status = status(enabled: false, active: false)
        #expect(m.notRunningText == nil)
    }

    @Test func dropsResendOlderThanList() {
        let m = DnsModel()
        m.load([ev("c", ts: 3, seq: 30), ev("b", ts: 2, seq: 20)])
        // An attribution re-send of an event older than the snapshot: dropped.
        m.apply([ev("old", ts: 1, seq: 10), ev("edge", ts: 1, seq: 20)])
        #expect(m.events.map(\.query) == ["c", "edge"])
        m.apply([ev("old", ts: 1, seq: 5)])
        #expect(m.events.map(\.query) == ["c", "edge"])
        // Newer unknown seqs and events without seq are added.
        m.apply([ev("d", ts: 4, seq: 40), ev("cap", source: .capture)])
        #expect(m.events.map(\.query) == ["cap", "d", "c", "edge"])
        // An empty list drops nothing.
        m.reset()
        m.apply([ev("x", seq: 1)])
        #expect(m.events.map(\.query) == ["x"])
    }

    @Test func summaryCounts() {
        let m = DnsModel()
        m.apply([ev("a"), ev("b", blockedBy: 1, enforced: true), ev("c", blockedBy: 1, enforced: false)])
        #expect(m.queryCount == 3)
        #expect(m.blockedCount == 2)
    }
}

@MainActor
@Suite("DNS store routing")
struct DnsStoreTests {
    private func store(connected: Bool = true, resolver: Bool = true) -> NetworkStore {
        let client = DaemonClient(socketPath: "/nonexistent")
        if connected { client.state = .connected(daemonVersion: "test") }
        let s = NetworkStore(client: client)
        s.dns.supported = resolver
        return s
    }

    @Test func snapshotThenLiveStaysNewestFirst() {
        let m = DnsModel()
        m.load([ev("c", ts: 3), ev("b", ts: 2), ev("a", ts: 1)])
        m.apply([ev("d", ts: 4), ev("e", ts: 5)])
        #expect(m.events.map(\.query) == ["e", "d", "c", "b", "a"])
    }

    @Test func storeLoadsSnapshotsAndAppliesPushes() {
        let s = store()
        s.apply(.dnsEvents(DnsEvents(id: 5, events: [ev("b", ts: 2), ev("a", ts: 1)])))
        s.apply(.dnsEvents(DnsEvents(id: nil, events: [ev("c", ts: 3)])))
        #expect(s.dns.events.map(\.query) == ["c", "b", "a"])
    }

    @Test func resolverStatusPushUpdatesModel() {
        let s = store()
        s.apply(.resolverStatus(status(enabled: true, active: true)))
        #expect(s.dns.status?.active == true)
        s.apply(.resolverStatus(status(enabled: false, active: false)))
        #expect(s.dns.status?.enabled == false)
    }

    @Test func unavailableErrorReachesModel() {
        let s = store()
        s.dns.status = status(enabled: false, active: false)
        s.dns.setEnabled(true)
        #expect(s.dns.isChanging)
        // First request of a fresh client has id 1.
        s.apply(.error(ErrorMsg(id: 1, code: "unavailable", message: "resolver disabled by --no-dns")))
        #expect(!s.dns.isChanging)
        #expect(s.dns.changeError == "resolver disabled by --no-dns")
    }

    @Test func replyStatusCompletesSetResolver() {
        let s = store()
        s.dns.status = status(enabled: false, active: false)
        s.dns.setEnabled(true)
        s.apply(.resolverStatus(ResolverStatus(id: 1, allowed: true, enabled: true, active: true,
                                               upstream: [], message: nil, sinceMs: nil)))
        #expect(!s.dns.isChanging)
        #expect(s.dns.status?.enabled == true)
        // A second reply with the same id (after get_status) is just a status.
        s.apply(.resolverStatus(ResolverStatus(id: 1, allowed: true, enabled: true, active: false,
                                               upstream: [], message: nil, sinceMs: nil)))
        #expect(s.dns.status?.active == false)
        #expect(s.dns.changeError == nil)
    }

    @Test func withoutCapabilityNothingIsSent() {
        let s = store(resolver: false)
        s.dns.setEnabled(true)
        #expect(s.dns.changeError == "This version of netsecd has no resolver.")
        #expect(!s.dns.isChanging)
        // No request id was used.
        #expect(s.client.makeID() == 1)
        #expect(s.dns.pageState == .unsupported)
    }
}
