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
        #expect(names.count >= 21)
        for name in names {
            let msg = try ServerMessage.decode(try fixture(name))
            if case .unknown(let t) = msg {
                Issue.record("\(name) decoded as unknown type \(t)")
            }
        }
    }

    @Test func appDetailsDecode() throws {
        guard case .flowsSnapshot(let s) = try ServerMessage.decode(try fixture("server_flows_snapshot.json")) else {
            Issue.record("wrong type"); return
        }
        let d = try #require(s.flows.first?.app?.details)
        #expect(d.ppid == 1)
        #expect(d.parentName == "launchd")
        #expect(d.user == "alex")
        #expect(d.args == ["/Applications/Safari.app/Contents/MacOS/Safari"])
        guard case .status(let st) = try ServerMessage.decode(try fixture("server_status.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(st.interfaces.first?.gateway == "192.168.1.1")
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

    @Test("Devices client messages match the Rust fixtures field for field")
    func deviceClientMessagesMatchRust() throws {
        func object(_ d: Data) throws -> NSDictionary {
            try #require(JSONSerialization.jsonObject(with: d) as? NSDictionary)
        }
        let net = "192.168.1.0/24@a4:91:b1:0c:22:01"
        let pairs: [(ClientMessage, String)] = [
            (.getNetworks(id: 20), "client_get_networks.json"),
            (.startScan(id: 21, target: "192.168.1.0/24", interface: "en0", profile: "quick", expectedNetwork: nil),
             "client_start_scan.json"),
            (.startScan(id: 21, target: "192.168.1.0/24", interface: "en0", profile: "quick", expectedNetwork: net),
             "client_start_scan_expected.json"),
            (.cancelScan(id: 22, scanId: 7), "client_cancel_scan.json"),
            (.getDevices(id: 23, network: net), "client_get_devices.json"),
            (.getDevice(id: 24, network: net, mac: "00:11:32:aa:bb:cc"), "client_get_device.json"),
            (.forgetDevice(id: 25, network: net, mac: "00:11:32:aa:bb:cc"), "client_forget_device.json"),
            (.renameNetwork(id: 26, network: net, name: "Office"), "client_rename_network.json"),
        ]
        for (msg, file) in pairs {
            #expect(try object(msg.encoded()) == (try object(fixture(file))), "\(file)")
        }
        let sub = try object(ClientMessage.subscribe(id: 1, topics: [.devices]).encoded())
        #expect((sub["topics"] as? [String]) == ["devices"])
    }

    @Test func devicesMessagesDecodeFields() throws {
        guard case .networksSnapshot(let n) = try ServerMessage.decode(try fixture("server_networks_snapshot.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(ServerMessage.networksSnapshot(n).replyID == 20)
        #expect(n.networks.first?.key == "192.168.1.0/24@a4:91:b1:0c:22:01")
        #expect(n.networks.first?.openRisks == 2)
        #expect(n.networks.first?.lastScan?.status == "completed")
        #expect(n.activeScan?.scanId == 8)
        guard case .scanFinished(let f) = try ServerMessage.decode(try fixture("server_scan_finished.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(f.scan.message == "network changed")
        guard case .device(let d) = try ServerMessage.decode(try fixture("server_device.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(ServerMessage.device(d).replyID == 24)
        #expect(d.device.summary.topRisk == .high)
        #expect(d.device.names.workgroup == "WORKGROUP")
        #expect(d.device.ports.count == 4)
        #expect(d.device.ports[2].tls?.rsaBits == 2048)
        #expect(d.device.ports[2].http?.passwordForm == true)
        #expect(d.device.ports[3].smb?.dialects.last == 785)
        #expect(d.device.risks[1].state == "acknowledged")
        #expect(d.device.answersAllPorts == false)
        guard case .devicesSnapshot(let s) = try ServerMessage.decode(try fixture("server_devices_snapshot.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(s.devices[1].isSelf)
        #expect(s.devices[1].mac == "ip:192.168.1.20")
        #expect(s.devices[1].topRisk == nil)
    }

    @Test func busyAndUnavailableErrorsDecode() throws {
        for code in ["busy", "unavailable"] {
            let json = #"{"type":"error","id":5,"code":"\#(code)","message":"scanning is off"}"#
            guard case .error(let e) = try ServerMessage.decode(Data(json.utf8)) else {
                Issue.record("wrong type"); return
            }
            #expect(e.errorCode.rawValue == code)
        }
        let future = #"{"type":"error","code":"from_the_future","message":"x"}"#
        guard case .error(let e) = try ServerMessage.decode(Data(future.utf8)) else {
            Issue.record("wrong type"); return
        }
        #expect(e.errorCode == .other)
    }

    @Test func unknownSeverityFailsVisible() throws {
        let json = #"{"type":"device_updated","network":"n","device":{"mac":"aa","ip":"1.2.3.4","open_ports":[],"top_risk":"apocalyptic","online":true,"first_seen_ms":1,"last_seen_ms":2}}"#
        guard case .deviceUpdated(let u) = try ServerMessage.decode(Data(json.utf8)) else {
            Issue.record("wrong type"); return
        }
        #expect(u.device.topRisk == .unknown)
        #expect(u.device.isSelf == false)
        #expect(Severity.unknown > .high)
        #expect(Severity.unknown < .critical)
        #expect(!Severity.allCases.contains(.unknown))
    }

    @Test func ruleNeverSendsUnknownSeverity() {
        let spec = RuleSpec(name: "r", action: .alert, severity: .unknown, match: RuleMatch(host: "a.example"))
        #expect(spec.jsonObject["severity"] as? String == "medium")
        #expect(Severity.unknown.forRule == .medium)
        #expect(Severity.high.forRule == .high)
    }

    @Test func unknownSeverityInsideDeviceRisk() throws {
        let json = #"{"check_id":"x.y","severity":"apocalyptic","title":"t","evidence":"e","remediation":"r","state":"open","first_seen_ms":1,"last_seen_ms":2}"#
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        let risk = try d.decode(DeviceRisk.self, from: Data(json.utf8))
        #expect(risk.severity == .unknown)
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

@MainActor
@Suite("Devices store")
struct DevicesStoreTests {
    private func decode(_ name: String) throws -> ServerMessage {
        try ServerMessage.decode(try fixture(name))
    }

    @Test func deviceUpdatedReplacesSummary() throws {
        let store = NetworkStore(client: DaemonClient(socketPath: "/nonexistent"))
        guard case .devicesSnapshot(let snap) = try decode("server_devices_snapshot.json"),
              case .deviceUpdated(let upd) = try decode("server_device_updated.json") else {
            Issue.record("wrong type"); return
        }
        store.apply(.devicesSnapshot(snap))
        var changed = upd
        changed.device.name = "renamed"
        changed.device.topRisk = nil
        store.apply(.deviceUpdated(changed))
        let rows = try #require(store.devices[snap.network])
        #expect(rows.count == 2)
        #expect(rows.first { $0.mac == "00:11:32:aa:bb:cc" }?.name == "renamed")
        #expect(rows.first { $0.mac == "00:11:32:aa:bb:cc" }?.topRisk == nil)

        // An unseen device is added.
        var fresh = upd
        fresh.device.mac = "aa:bb:cc:dd:ee:ff"
        store.apply(.deviceUpdated(fresh))
        #expect(store.devices[snap.network]?.count == 3)
    }

    @Test func scanLifecycle() throws {
        let store = NetworkStore(client: DaemonClient(socketPath: "/nonexistent"))
        store.apply(try decode("server_networks_snapshot.json"))
        #expect(store.networks.count == 1)
        #expect(store.activeScan?.scanId == 8)

        guard case .scanStarted(let started) = try decode("server_scan_started.json"),
              case .scanProgress(let progress) = try decode("server_scan_progress.json"),
              case .scanFinished(let finished) = try decode("server_scan_finished.json") else {
            Issue.record("wrong type"); return
        }
        store.apply(.scanStarted(started))
        #expect(store.activeScan?.scanId == 7)
        // Progress of some other scan is ignored.
        var stray = progress
        stray.scanId = 99
        store.apply(.scanProgress(stray))
        #expect(store.scanProgress == nil)
        store.apply(.scanProgress(progress))
        #expect(store.scanProgress?.phase == "ports")
        #expect(store.scanProgress?.done == 600)

        #expect(store.lastFinished == nil)
        store.apply(.scanFinished(finished))
        #expect(store.activeScan == nil)
        #expect(store.scanProgress == nil)
        // Kept even when no listed network has the finished scan's key.
        #expect(store.lastFinished?.scan.scanId == 7)
        #expect(store.networks.first?.lastScan?.scanId == 7)
        #expect(store.networks.first?.lastScan?.message == "network changed")
    }

    @Test func detailIsKeptPerNetworkAndDevice() throws {
        let store = NetworkStore(client: DaemonClient(socketPath: "/nonexistent"))
        guard case .device(let d) = try decode("server_device.json") else {
            Issue.record("wrong type"); return
        }
        store.apply(.device(d))
        #expect(store.deviceDetail["\(d.network)/00:11:32:aa:bb:cc"]?.names.model == "DS920+")
        // A fresh scan result for that device makes the cached detail stale.
        guard case .deviceUpdated(let u) = try decode("server_device_updated.json") else {
            Issue.record("wrong type"); return
        }
        store.apply(.deviceUpdated(u))
        #expect(store.deviceDetail.isEmpty)
    }

    @Test func requestErrorKeepsDaemonCode() {
        #expect(RequestError(message: "x").code == nil)
        #expect(RequestError(message: "x", code: .busy).code == .busy)
    }

    private func store() -> NetworkStore { NetworkStore(client: DaemonClient(socketPath: "/nonexistent")) }
    private let net = "192.168.1.0/24@a4:91:b1:0c:22:01"

    @Test func deviceDetailErrorSetThenCleared() throws {
        let store = store()
        let mac = "00:11:32:aa:bb:cc"
        let key = NetworkStore.detailKey(network: net, mac: mac)
        store.loadDevice(network: net, mac: mac)
        store.apply(.error(ErrorMsg(id: 1, code: "not_found", message: "no such device")))
        #expect(store.deviceDetailError[key]?.code == .notFound)
        #expect(store.deviceDetailError[key]?.message == "no such device")
        // A new request clears it, and a success keeps it clear.
        store.loadDevice(network: net, mac: mac)
        #expect(store.deviceDetailError[key] == nil)
        guard case .device(var d) = try decode("server_device.json") else { Issue.record("wrong type"); return }
        d.id = 2
        d.network = net
        store.apply(.device(d))
        #expect(store.deviceDetailError[key] == nil)
        #expect(store.deviceDetail[key] != nil)
    }

    @Test func devicesErrorSetThenCleared() throws {
        let store = store()
        store.loadDevices(network: net)
        store.apply(.error(ErrorMsg(id: 1, code: "not_found", message: "unknown network")))
        #expect(store.devicesError[net]?.code == .notFound)
        store.loadDevices(network: net)
        guard case .devicesSnapshot(var s) = try decode("server_devices_snapshot.json") else { Issue.record("wrong type"); return }
        s.id = 2
        store.apply(.devicesSnapshot(s))
        #expect(store.devicesError[net] == nil)
        #expect(store.devices[net]?.count == 2)
    }

    @Test func deviceUpdatedIgnoredWithoutLoadedList() throws {
        let store = store()
        guard case .deviceUpdated(let u) = try decode("server_device_updated.json") else { Issue.record("wrong type"); return }
        store.apply(.deviceUpdated(u))
        #expect(store.devices[u.network] == nil)
    }

    @Test func networksSnapshotClearsMismatchedProgress() throws {
        let store = store()
        guard case .scanProgress(let p) = try decode("server_scan_progress.json"),
              case .scanStarted(let started) = try decode("server_scan_started.json") else {
            Issue.record("wrong type"); return
        }
        store.apply(.scanStarted(started))
        store.apply(.scanProgress(p))
        #expect(store.scanProgress != nil)
        // Snapshot says scan 8 is active, not 7.
        store.apply(try decode("server_networks_snapshot.json"))
        #expect(store.activeScan?.scanId == 8)
        #expect(store.scanProgress == nil)
        // Matching progress survives a snapshot with the same active scan.
        var same = p
        same.scanId = 8
        store.apply(.scanProgress(same))
        store.apply(try decode("server_networks_snapshot.json"))
        #expect(store.scanProgress?.scanId == 8)
        // No active scan clears it.
        guard case .networksSnapshot(var none) = try decode("server_networks_snapshot.json") else { Issue.record("wrong type"); return }
        none.activeScan = nil
        store.apply(.networksSnapshot(none))
        #expect(store.scanProgress == nil)
    }

    @Test func finishForInactiveScanChangesNothing() throws {
        let store = store()
        store.apply(try decode("server_networks_snapshot.json"))
        guard case .scanProgress(var p) = try decode("server_scan_progress.json"),
              case .scanFinished(let f) = try decode("server_scan_finished.json") else {
            Issue.record("wrong type"); return
        }
        p.scanId = 8
        store.apply(.scanProgress(p))
        store.apply(.scanFinished(f))   // scan 7 finishes, scan 8 is active
        #expect(store.activeScan?.scanId == 8)
        #expect(store.scanProgress?.scanId == 8)
        #expect(store.networks.first?.lastScan?.status == "completed")
    }

    @Test func resubscribeReplacesStaleState() throws {
        let store = store()
        store.apply(try decode("server_networks_snapshot.json"))
        guard case .devicesSnapshot(let s) = try decode("server_devices_snapshot.json"),
              case .device(let d) = try decode("server_device.json") else {
            Issue.record("wrong type"); return
        }
        store.apply(.devicesSnapshot(s))
        store.apply(.device(d))
        store.client.onConnected?()   // reconnect: subscribe resets
        #expect(store.networks.isEmpty)
        #expect(store.activeScan == nil)
        #expect(store.devices.isEmpty)
        #expect(store.deviceDetail.isEmpty)
        guard case .networksSnapshot(var fresh) = try decode("server_networks_snapshot.json") else { Issue.record("wrong type"); return }
        fresh.networks[0].name = "Home"
        fresh.activeScan = nil
        store.apply(.networksSnapshot(fresh))
        #expect(store.networks.map(\.name) == ["Home"])
        #expect(store.activeScan == nil)
    }

    @Test func cancelRenameForgetReportNotConnected() {
        let store = store()
        var results: [Result<Void, RequestError>] = []
        store.rename(network: net, name: "x") { results.append($0) }
        store.forget(network: net, mac: "aa") { results.append($0) }
        store.cancelScan { results.append($0) }
        #expect(results.count == 3)
        #expect(results.allSatisfy { if case .failure = $0 { true } else { false } })
    }
}

@Suite("Resolver protocol")
struct ResolverProtocolTests {
    @Test func decodesResolverStatus() throws {
        guard case .resolverStatus(let r) = try ServerMessage.decode(try fixture("server_resolver_status.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(r.id == 30)
        #expect(r.allowed && r.enabled && r.active)
        #expect(r.upstream == [Endpoint(ip: "192.168.1.1", port: 53)])
        #expect(r.message == nil)
        #expect(r.sinceMs == 1_765_823_000_000)
    }

    @Test func decodesExtendedDnsEvents() throws {
        guard case .dnsEvents(let d) = try ServerMessage.decode(try fixture("server_dns_events.json")) else {
            Issue.record("wrong type"); return
        }
        #expect(d.events.count == 2)
        // Old shape: the new fields are absent.
        #expect(d.events[0].source == nil && d.events[0].seq == nil && d.events[0].blockedBy == nil)
        let e = d.events[1]
        #expect(e.source == .resolver)
        #expect(e.seq == 17)
        #expect(e.upstream == Endpoint(ip: "192.168.1.1", port: 53))
        #expect(e.blockedBy == 3)
        #expect(e.enforced == true)
        #expect(e.durationMs == 2)
        #expect(e.app?.name == "Safari")
    }

    @Test func resolverClientMessagesMatchRust() throws {
        func object(_ d: Data) throws -> NSDictionary {
            try #require(JSONSerialization.jsonObject(with: d) as? NSDictionary)
        }
        #expect(try object(ClientMessage.setResolver(id: 28, enabled: true).encoded())
                == (try object(fixture("client_set_resolver.json"))))
        #expect(try object(ClientMessage.getResolver(id: 29).encoded())
                == (try object(fixture("client_get_resolver.json"))))
    }

    @Test func resolverStatusIsAReply() throws {
        let msg = try ServerMessage.decode(try fixture("server_resolver_status.json"))
        #expect(msg.replyID == 30)
    }
}
