// Decodes every golden fixture written by the Rust side (schema/fixtures),
// so a protocol change that the Swift models don't follow fails here.

import Foundation
import Testing
@testable import NetsecKit

private let fixturesDir = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()   // NetsecAppTests
    .deletingLastPathComponent()   // Tests
    .deletingLastPathComponent()   // app
    .deletingLastPathComponent()   // repo root
    .appendingPathComponent("schema/fixtures")

private func fixture(_ name: String) throws -> Data {
    try Data(contentsOf: fixturesDir.appendingPathComponent(name))
}

@Suite("Protocol")
struct ProtocolTests {
    @Test("Every server fixture decodes to a known message")
    func allServerFixturesDecode() throws {
        let names = try FileManager.default.contentsOfDirectory(atPath: fixturesDir.path).filter { $0.hasPrefix("server_") }
        #expect(names.count >= 14)
        for name in names {
            let msg = try ServerMessage.decode(try fixture(name))
            if case .unknown(let t) = msg {
                Issue.record("\(name) decoded as unknown type \(t)")
            }
        }
    }

    @Test func flowFieldsMatch() throws {
        guard case .flowsSnapshot(let s) = try ServerMessage.decode(try fixture("server_flows_snapshot.json")) else {
            Issue.record("wrong type"); return
        }
        let f = try #require(s.flows.first)
        #expect(f.id == 812_734)
        #expect(f.proto == .tcp)
        #expect(f.remote.port == 443)
        #expect(f.remoteName.source == .sni)
        #expect(f.tls?.alpn == ["h2", "http/1.1"])
        #expect(f.app?.signing.signingId == "com.apple.Safari")
        #expect(f.app?.signing.platformBinary == true)
        #expect(s.flows[1].app == nil)
    }

    @Test func seriesUsesInOutKeys() throws {
        guard case .appsDelta(let d) = try ServerMessage.decode(try fixture("server_apps_delta.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(d.apps.first?.series.first?.bytesIn == 40_000)
        #expect(d.apps.first?.series.first?.bytesOut == 1000)
    }

    @Test func unknownTypesAndFieldsAreTolerated() throws {
        let msg = try ServerMessage.decode(Data(#"{"type":"future_thing","x":1}"#.utf8))
        guard case .unknown("future_thing") = msg else { Issue.record("expected unknown"); return }
        let pong = try ServerMessage.decode(Data(#"{"type":"pong","id":3,"new_field":true}"#.utf8))
        guard case .pong(let p) = pong else { Issue.record("expected pong"); return }
        #expect(p.id == 3)
    }

    @Test("Client messages match the Rust fixtures field for field")
    func clientMessagesMatchRust() throws {
        func object(_ d: Data) throws -> NSDictionary {
            try #require(JSONSerialization.jsonObject(with: d) as? NSDictionary)
        }
        let hello = try object(ClientMessage.hello(client: "NetsecApp/0.1.0").encoded())
        #expect(hello == (try object(fixture("client_hello.json"))))
        let ping = try object(ClientMessage.ping(id: 4).encoded())
        #expect(ping == (try object(fixture("client_ping.json"))))
        let apps = try object(ClientMessage.getApps(id: 3, windowSecs: 600).encoded())
        #expect(apps == (try object(fixture("client_get_apps.json"))))
        let sub = try object(ClientMessage.subscribe(id: 1, topics: [.flows, .apps, .status]).encoded())
        #expect(sub == (try object(fixture("client_subscribe.json"))))

        let pairs: [(ClientMessage, String)] = [
            (.getFindings(id: 12, limit: 500), "client_get_findings.json"),
            (.ackFindings(id: 16, ids: [1, 2], all: false), "client_ack_findings.json"),
            (.deleteFindings(id: 17, ids: [], all: true), "client_delete_findings.json"),
            (.getRules(id: 13), "client_get_rules.json"),
            (.deleteRule(id: 18, ruleId: 3), "client_delete_rule.json"),
            (.saveRule(id: 14, rule: RuleSpec(
                name: "Block tracker", action: .block, severity: .medium,
                match: RuleMatch(host: "tracker.example", port: 443, proto: .tcp))), "client_save_rule.json"),
        ]
        for (msg, file) in pairs {
            #expect(try object(msg.encoded()) == (try object(fixture(file))), "\(file)")
        }
    }

    @Test func findingDataAndCounters() throws {
        guard case .finding(let f) = try ServerMessage.decode(try fixture("server_finding.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(f.toolId == "scan.detect")
        #expect(f.occurrences == 3)
        #expect(f.latestMs == 1_765_823_030_500)
        #expect(!f.isAcknowledged)
        #expect(f.data?["kind"]?.string == "port_scan")
        #expect(f.data?["source_ip"]?.string == "192.168.1.66")
        #expect(f.data?["sample"]?["ports"]?.display == "21, 22, 23, 80, 443")
    }

    @Test func rulesAndEnforcement() throws {
        guard case .rules(let r) = try ServerMessage.decode(try fixture("server_rules.json")) else {
            Issue.record("wrong type"); return
        }
        let rule = try #require(r.rules.first)
        #expect(rule.action == .block)
        #expect(rule.match.host == "tracker.example")
        #expect(rule.match.port == 443)
        #expect(rule.spec.ruleId == 3)
        #expect(r.enforcement.state == .active)
        guard case .status(let s) = try ServerMessage.decode(try fixture("server_status.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(s.enforcement?.blocked == 2)
        #expect(s.findingsUnacknowledged == 1)
        guard case .ok(let ok) = try ServerMessage.decode(try fixture("server_ok.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(ServerMessage.ok(ok).replyID == 15)
    }

    @Test func olderDaemonStatusStillDecodes() throws {
        let json = #"{"type":"status","uptime_ms":1,"capture_mode":"pktap","interfaces":[],"counters":{"pkts":0,"bytes":0,"dropped_ring":0,"dropped_kernel":0,"parse_errors":0,"flows_evicted":0},"flows_active":0}"#
        guard case .status(let s) = try ServerMessage.decode(Data(json.utf8)) else {
            Issue.record("wrong type"); return
        }
        #expect(s.enforcement == nil)
    }
}

@Suite("Framing")
struct FramingTests {
    @Test func roundTripAcrossChunks() throws {
        var out = Data()
        out.append(try Framing.encode(Data("hello".utf8)))
        out.append(try Framing.encode(Data()))
        var dec = FrameDecoder()
        var frames: [Data] = []
        for byte in out {
            dec.append(Data([byte]))
            while let f = try dec.next() { frames.append(f) }
        }
        #expect(frames == [Data("hello".utf8), Data()])
    }

    @Test func rejectsOversizedFrames() {
        var dec = FrameDecoder()
        dec.append(Data([0x00, 0x20, 0x00, 0x00])) // 2 MiB
        #expect(throws: Framing.FramingError.self) { try dec.next() }
        #expect(throws: Framing.FramingError.self) { try Framing.encode(Data(count: Framing.maxFrameLength + 1)) }
    }
}
