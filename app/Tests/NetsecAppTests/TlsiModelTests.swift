// TLS inspection: wire fixtures, trust gating, credential headers, HAR export and incremental exchanges.
// No daemon: replies are faked.

import Foundation
import Testing
@testable import NetsecKit

private let fixturesDir = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .appendingPathComponent("schema/fixtures")

private func fixture(_ name: String) throws -> Data { try Data(contentsOf: fixturesDir.appendingPathComponent(name)) }
private func decode(_ name: String) throws -> ServerMessage { try ServerMessage.decode(fixture(name)) }

private func object(_ data: Data) throws -> NSDictionary {
    try JSONSerialization.jsonObject(with: data) as! NSDictionary
}

private func exchange(_ id: UInt64, key: String = "com.apple.Safari", host: String = "api.example.com",
                      req: [HttpHeader] = [], resp: [HttpHeader] = []) -> Exchange {
    Exchange(id: id, appKey: key, appName: "Safari", host: host, method: "GET", target: "/x",
             status: 200, reqHeaders: req, respHeaders: resp, startedMs: 1_765_823_400_000)
}

@MainActor
private final class Harness {
    let model = TlsiModel()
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

    func status(ca: TlsiCaState = .present, apps: [String] = []) {
        model.apply(.tlsiStatus(TlsiStatus(ca: ca, active: false, apps: apps)))
    }
}

@MainActor
@Suite("TLS inspection")
struct TlsiModelTests {
    @Test func serverFixturesDecode() throws {
        guard case .tlsiStatus(let s) = try decode("server_tlsi_status.json") else { Issue.record("status"); return }
        #expect(s.ca == .present && s.active && s.port == 49152)
        #expect(s.apps == ["com.apple.Safari"] && s.bypass == ["bank.example"])
        #expect(s.pinned == [TlsiHostRef(appKey: "com.apple.Safari", host: "pinned.example")])
        #expect(s.tlsFailed.first?.host == "legacy.example")
        #expect(s.certErrors.first?.reason == "certificate expired" && s.certErrors.first?.atMs == 1_765_823_500_000)
        #expect(s.counters.intercepted == 12 && s.counters.exchanges == 87)

        guard case .tlsiStatus(let i) = try decode("server_tlsi_status_inactive.json") else { Issue.record("inactive"); return }
        #expect(i.ca == .missing && !i.active && i.inactiveReason == "no_ca" && i.port == nil)

        guard case .caCert(let c) = try decode("server_ca_cert.json") else { Issue.record("ca"); return }
        #expect(c.pem.hasPrefix("-----BEGIN CERTIFICATE-----") && c.id == 53)

        guard case .exchanges(let e) = try decode("server_exchanges.json") else { Issue.record("exchanges"); return }
        #expect(e.items.map(\.id) == [101, 102, 103])
        #expect(e.items[0].reqHeaders[1] == HttpHeader("Authorization", "<masked>") && e.items[0].reqHeaders[1].isMasked)
        #expect(e.items[0].respPreview.truncated && e.items[0].reqPreview.text == "{\"name\":\"widget\"}")
        #expect(e.items[1].status == nil && e.items[1].state == .partial && e.items[1].respPreview.kind == .binary)
        #expect(e.items[2].respPreview.encoding == "zstd" && e.items[2].state == .unparsed)

        guard case .headerValue(let h) = try decode("server_header_value.json") else { Issue.record("header"); return }
        #expect(h.exchangeId == 101 && h.name == "Authorization" && h.value == "Bearer example-test-token")
    }

    @Test func clientMessagesMatchFixtures() throws {
        let cases: [(ClientMessage, String)] = [
            (.getTlsiStatus(id: 0), "client_get_tlsi_status.json"),
            (.createCa(id: 0), "client_create_ca.json"),
            (.removeCa(id: 0), "client_remove_ca.json"),
            (.exportCaCert(id: 53), "client_export_ca_cert.json"),
            (.setInspectedApps(id: 54, apps: ["com.apple.Safari"]), "client_set_inspected_apps.json"),
            (.setBypassDomains(id: 55, domains: ["bank.example", "*.update.example"]), "client_set_bypass_domains.json"),
            (.getExchanges(id: 56, appKey: "com.apple.Safari", host: "api.example.com", sinceId: 100, limit: 200),
             "client_get_exchanges.json"),
            (.revealHeader(id: 57, exchangeId: 101, name: "Authorization"), "client_reveal_header.json"),
            (.clearExchanges(id: 58), "client_clear_exchanges.json"),
        ]
        for (msg, name) in cases {
            let want = try object(fixture(name))
            var got = try object(msg.encoded()) as! [String: Any]
            if name == "client_get_tlsi_status.json" || name == "client_create_ca.json" || name == "client_remove_ca.json" {
                got["id"] = want["id"]
            }
            #expect(NSDictionary(dictionary: got) == want, "\(name)")
        }
    }

    @Test func selectionBlockedUntilTrusted() {
        let h = Harness()
        h.status(ca: .present)
        // Not checked or not trusted: nothing is sent and the reason says why.
        for t in [TrustState.unknown, .notTrusted] {
            h.model.trust = t
            #expect(h.model.selectionBlockedReason != nil)
            #expect(h.model.setApps(["com.apple.Safari"]) == false)
            #expect(h.model.appsError == TlsiText.needsTrust)
        }
        #expect(h.sent.isEmpty)
        // No CA: also blocked.
        h.status(ca: .missing)
        h.model.trust = .trusted
        #expect(h.model.selectionBlockedReason == TlsiText.needsCa)
        // Trusted: the full list goes out.
        h.status(ca: .present)
        #expect(h.model.selectionBlockedReason == nil)
        #expect(h.model.setApps(["a", "b"]))
        guard case .setInspectedApps(_, let apps)? = h.sent.last else { Issue.record("not sent"); return }
        #expect(apps == ["a", "b"])
        // Trust lost later: removing an app is still allowed, adding is not.
        h.status(ca: .present, apps: ["a", "b"])
        h.model.trust = .notTrusted
        #expect(h.model.setApps(["a"]))
        #expect(!h.model.setApps(["a", "c"]))
    }

    @Test func revealOnlyOnRequest() throws {
        let h = Harness()
        h.status()
        let ex = exchange(101, req: [HttpHeader("Host", "api.example.com"), HttpHeader("Authorization", "<masked>")])
        h.model.apply(.exchanges(ExchangesReply(id: 1, items: [ex])))
        // Loading never asks for a value; the header shows as hidden.
        #expect(h.sent.isEmpty)
        #expect(h.model.display(ex.reqHeaders, at: 1, exchangeID: 101) == .hidden)
        #expect(h.model.display(ex.reqHeaders, at: 0, exchangeID: 101) == .plain("api.example.com"))
        // A value nobody asked for is dropped.
        let value = HeaderValue(id: 1, exchangeId: 101, name: "Authorization", value: "Bearer secret")
        h.model.apply(.headerValue(value))
        #expect(h.model.display(ex.reqHeaders, at: 1, exchangeID: 101) == .hidden)
        // Asked for: shown in the view, the stored exchange stays masked.
        h.answer = { _ in .headerValue(value) }
        h.model.reveal(exchangeID: 101, name: "Authorization")
        guard case .revealHeader(_, let eid, let name)? = h.sent.last else { Issue.record("not sent"); return }
        #expect(eid == 101 && name == "Authorization")
        #expect(h.model.display(ex.reqHeaders, at: 1, exchangeID: 101) == .revealed("Bearer secret"))
        #expect(h.model.exchanges[0].reqHeaders[1].value == "<masked>")
        #expect(h.sent.count == 1)
    }

    @Test func harExportHasNoMaskedValues() throws {
        let h = Harness()
        h.status()
        let ex = exchange(101,
                          req: [HttpHeader("Authorization", "<masked>"), HttpHeader("Cookie", "<masked>")],
                          resp: [HttpHeader("Content-Type", "application/json"), HttpHeader("Set-Cookie", "<masked>")])
        h.model.apply(.exchanges(ExchangesReply(id: 1, items: [ex])))
        func headers(_ data: Data, _ side: String) throws -> [String: String] {
            let root = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            let entry = ((root["log"] as! [String: Any])["entries"] as! [[String: Any]])[0]
            let list = (entry[side] as! [String: Any])["headers"] as! [[String: String]]
            return Dictionary(uniqueKeysWithValues: list.map { ($0["name"]!, $0["value"]!) })
        }
        // Nothing revealed: every credential header stays "<masked>" and no secret is in the file.
        var data = try h.model.harData()
        #expect(try headers(data, "request") == ["Authorization": "<masked>", "Cookie": "<masked>"])
        #expect(try headers(data, "response")["Set-Cookie"] == "<masked>")
        // One revealed this session: only that one carries a value.
        let secret = "Bearer secret-token"
        h.answer = { _ in .headerValue(HeaderValue(id: 1, exchangeId: 101, name: "Authorization", value: secret)) }
        h.model.reveal(exchangeID: 101, name: "Authorization")
        data = try h.model.harData()
        let req = try headers(data, "request")
        #expect(req["Authorization"] == secret && req["Cookie"] == "<masked>")
        #expect(try headers(data, "response")["Set-Cookie"] == "<masked>")
        // Clearing drops what was revealed.
        h.model.clearExchanges()
        #expect(h.model.revealed.isEmpty && h.model.exchanges.isEmpty)
    }

    @Test func incrementalExchanges() {
        let h = Harness()
        h.status()
        h.answer = { msg in
            guard case .getExchanges(_, _, _, let since, _) = msg else { return nil }
            let all: [UInt64] = [101, 102, 103]
            return .exchanges(ExchangesReply(id: 1, items: all.filter { $0 > (since ?? 0) }.map { exchange($0) }))
        }
        h.model.fetchExchanges()
        #expect(h.model.exchanges.map(\.id) == [101, 102, 103])
        h.model.fetchExchanges()
        guard case .getExchanges(_, nil, nil, let since, let limit)? = h.sent.last else { Issue.record("not sent"); return }
        #expect(since == 103 && limit == 1000)
        // Replies repeated or overlapping change nothing.
        h.model.apply(.exchanges(ExchangesReply(id: 1, items: [exchange(102), exchange(104)])))
        #expect(h.model.exchanges.map(\.id) == [101, 102, 103, 104])
        // A status push with a new counter triggers one more incremental fetch.
        h.model.startWatching()
        let before = h.sent.count
        var s = TlsiStatus(ca: .present, active: true)
        s.counters.exchanges = 5
        h.model.apply(.tlsiStatus(s))
        #expect(h.sent.count == before + 1)
        h.model.apply(.tlsiStatus(s))
        #expect(h.sent.count == before + 1)
        // Per flow: app and host.
        h.model.apply(.exchanges(ExchangesReply(id: 1, items: [exchange(200, key: "other", host: "API.example.com")])))
        #expect(h.model.exchanges(appKey: "other", host: "api.example.com").map(\.id) == [200])
        #expect(h.model.exchanges(appKey: "com.apple.Safari", host: "nowhere.example").isEmpty)
    }

    @Test func removeAndErrors() {
        let h = Harness()
        h.status()
        h.answer = { _ in .error(ErrorMsg(id: 1, code: "invalid_request", message: "bad domain: x y")) }
        h.model.setBypass(["x y"])
        #expect(h.model.bypassError == "bad domain: x y")
        h.answer = { _ in .error(ErrorMsg(id: 1, code: "ca_missing", message: "")) }
        h.model.createCa()
        #expect(h.model.actionError == "There is no certificate yet. Create it first.")
        // CA removed: state, exchanges and trust reset.
        h.model.apply(.exchanges(ExchangesReply(id: 1, items: [exchange(1)])))
        h.model.trust = .trusted
        h.status(ca: .missing)
        #expect(h.model.exchanges.isEmpty && h.model.trust == .unknown)
    }

    @Test func unavailableWhenDisabledIsNotAnOldDaemon() {
        let h = Harness()
        // Inspection switched off in the daemon's configuration.
        h.model.apply(.tlsiStatus(TlsiStatus(ca: .missing, active: false, inactiveReason: "disabled")))
        h.answer = { _ in .error(ErrorMsg(id: 1, code: "unavailable", message: "TLS inspection is disabled")) }
        h.model.createCa()
        #expect(h.model.actionError == TlsiText.inactive("disabled"))
        h.model.setApps([])
        #expect(h.model.appsError == TlsiText.inactive("disabled"))
        // Any other inactive reason (or none): an old daemon.
        h.model.apply(.tlsiStatus(TlsiStatus(ca: .missing, active: false, inactiveReason: "no_ca")))
        h.model.createCa()
        #expect(h.model.actionError == TlsiText.unsupported)
        let e = RequestError(message: "x", code: .unavailable)
        #expect(TlsiText.requestError(e) == TlsiText.unsupported)
        #expect(TlsiText.requestError(e, inactiveReason: "disabled") == TlsiText.inactive("disabled"))
    }

    /// The Flow inspector finds an exchange filed under the flow's app key.
    @Test func flowInspectorMatchesExchangeUnderFlowAppKey() throws {
        guard case .flowsSnapshot(let snap) = try decode("server_flows_snapshot.json"),
              let flow = snap.flows.first(where: { $0.app != nil && $0.tls?.sni != nil }) else {
            Issue.record("no TLS flow with an app in the fixture"); return
        }
        let key = try #require(flow.app?.statsKey)
        let host = try #require(flow.tls?.sni)
        let h = Harness()
        h.status()
        h.model.apply(.exchanges(ExchangesReply(id: 1, items: [
            exchange(1, key: key, host: host.uppercased()),
            exchange(2, key: "com.apple.WebKit.Networking", host: host),
            exchange(3, key: key, host: "other.example"),
        ])))
        #expect(TlsiModel.exchangeKey(for: flow)?.appKey == key)
        #expect(h.model.exchanges(for: flow).map(\.id) == [1])
    }

    @Test func textHelpers() {
        #expect(TlsiText.inactive("existing_proxy") == "Another proxy is set on this Mac, so inspection stays off.")
        for r in ["disabled", "no_ca", "no_apps", "listener_failed", "proxy_setting_failed", "x"] {
            #expect(!TlsiText.inactive(r).isEmpty)
        }
        let der = TlsiText.der(fromPEM: "-----BEGIN CERTIFICATE-----\nAAEC\nAw==\n-----END CERTIFICATE-----\n")
        #expect(der == Data([0, 1, 2, 3]))
        #expect(TlsiText.der(fromPEM: "nope") == nil)
        #expect(TlsiText.previewSummary(BodyPreview(kind: .binary, contentType: "image/png"), size: 12) == "Binary, 12 bytes, image/png")
        #expect(TlsiText.previewSummary(BodyPreview(kind: .compressed, encoding: "br"), size: 512) == "Compressed (br), 512 bytes")
    }

    // MARK: Trust decision

    private let t0 = Date(timeIntervalSince1970: 1_000_000)
    private func decide(_ user: SslSetting = .none, _ admin: SslSetting = .none, chain: Bool = false,
                        now: Date? = nil, from: Double = -100, to: Double = 100) -> TrustState {
        TrustDecision.decide(now: now ?? t0, notBefore: t0.addingTimeInterval(from), notAfter: t0.addingTimeInterval(to),
                             user: user, admin: admin, chainTrusted: chain)
    }

    @Test func sslDenyBeatsBasicTrust() {
        // X.509 Basic trusted (chain ok) but SSL set to Never Trust.
        let deny = TrustDecision.sslSetting([
            TrustSettingEntry(policyOID: "1.2.840.113635.100.1.2", result: 1),                     // basic: trust
            TrustSettingEntry(policyOID: TrustDecision.sslPolicyOID, result: 3),                   // SSL: deny
        ])
        #expect(deny == .deny)
        #expect(decide(deny, .none, chain: true) == .notTrusted)
        #expect(decide(.none, deny, chain: true) == .notTrusted)
        #expect(decide(.trustRoot, .deny, chain: true) == .notTrusted)
        #expect(decide(.none, .none, chain: true) == .trusted)
        #expect(decide(.trustRoot, .none, chain: false) == .trusted)
        #expect(decide() == .notTrusted)
        #expect(TrustDecision.sslSetting([]) == .trustRoot)
        #expect(TrustDecision.sslSetting([TrustSettingEntry(policyOID: "1.2.3", result: 1)]) == .none)
    }

    @Test func constrainedEntryIgnored() {
        let limited = TrustSettingEntry(policyOID: TrustDecision.sslPolicyOID, constrained: true, result: 1)
        #expect(TrustDecision.sslSetting([limited]) == .none)
        #expect(decide(TrustDecision.sslSetting([limited]), .none, chain: false) == .notTrusted)
        // A constrained deny is not a full SSL decision either; the unconstrained entry counts.
        let both = [TrustSettingEntry(policyOID: TrustDecision.sslPolicyOID, constrained: true, result: 3),
                    TrustSettingEntry(policyOID: nil, result: nil)]
        #expect(TrustDecision.sslSetting(both) == .trustRoot)
    }

    @Test func expiredCaNotTrusted() {
        #expect(decide(.trustRoot, chain: true, to: -1) == .notTrusted)
        #expect(decide(.trustRoot, chain: true, from: 1) == .notTrusted)
        #expect(decide(.trustRoot, chain: true) == .trusted)
    }

    @Test func staleTrustResultIgnored() {
        let h = Harness()
        h.model.apply(.caCert(CaCert(id: 1, pem: "old")))
        // Remove, then Create: a new certificate arrives while the old check is still running.
        h.model.apply(.caCert(CaCert(id: 2, pem: "new")))
        h.model.setTrust(.trusted, forPem: "old")
        #expect(h.model.trust == .unknown)
        h.model.setTrust(.notTrusted, forPem: "new")
        #expect(h.model.trust == .notTrusted)
    }

    @Test func fetchAfterClearDropped() {
        let model = TlsiModel()
        model.supported = true
        var pending: [@MainActor (ServerMessage) -> Void] = []
        var sent: [ClientMessage] = []
        model.send = { make, reply in sent.append(make(1)); pending.append(reply) }
        model.apply(.tlsiStatus(TlsiStatus(ca: .present, active: true)))
        model.apply(.exchanges(ExchangesReply(id: 1, items: [exchange(1)])))
        model.fetchExchanges()                       // in flight
        model.clearExchanges()                       // Clear sent
        #expect(pending.count == 2)
        pending[1](.ok(Pong(id: 1)))                 // Clear completes
        #expect(model.exchanges.isEmpty)
        pending[0](.exchanges(ExchangesReply(id: 1, items: [exchange(2)])))   // late reply from before Clear
        #expect(model.exchanges.isEmpty)
        // A fresh fetch afterwards works.
        model.fetchExchanges()
        pending[2](.exchanges(ExchangesReply(id: 1, items: [exchange(3)])))
        #expect(model.exchanges.map(\.id) == [3])
    }

    @Test func revealedClearedWhenInspectionStops() {
        let h = Harness()
        h.model.apply(.tlsiStatus(TlsiStatus(ca: .present, active: true)))
        h.model.apply(.exchanges(ExchangesReply(id: 1, items: [exchange(101, req: [HttpHeader("Cookie", "<masked>")])])))
        h.answer = { _ in .headerValue(HeaderValue(id: 1, exchangeId: 101, name: "Cookie", value: "s=1")) }
        h.model.reveal(exchangeID: 101, name: "Cookie")
        #expect(!h.model.revealed.isEmpty)
        h.model.apply(.tlsiStatus(TlsiStatus(ca: .present, active: false, inactiveReason: "no_apps")))
        #expect(h.model.revealed.isEmpty)
    }
}
