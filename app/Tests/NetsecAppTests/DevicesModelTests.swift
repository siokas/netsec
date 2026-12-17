// View-model logic of the Devices page: sorting, labels, target checks and wording.

import Foundation
import Testing
@testable import NetsecKit

private func dev(_ ip: String, mac: String? = nil, risk: Severity? = nil, name: String? = nil,
                 ports: [UInt16] = [], isSelf: Bool = false) -> DeviceSummary {
    DeviceSummary(mac: mac ?? "02:00:00:00:00:\(ip.split(separator: ".").last!)", ip: ip, name: name,
                  osGuess: nil, openPorts: ports, topRisk: risk, online: true,
                  firstSeenMs: 0, lastSeenMs: 0, isSelf: isSelf)
}

private func net(_ key: String, cidr: String, attached: Bool = true, name: String? = nil,
                 hosts: UInt32 = 254, iface: String = "en0", scanned: Bool = false) -> ScanNetwork {
    ScanNetwork(key: key, name: name ?? "Wi-Fi — \(cidr)", iface: iface, kind: "wifi", cidr: cidr,
                address: "192.168.1.10", hosts: hosts, attached: attached, devices: 0, openRisks: 0,
                lastScan: scanned ? summary(status: "completed") : nil)
}

private func summary(status: String, message: String? = nil, hosts: UInt32 = 3, ports: UInt32 = 5) -> ScanSummary {
    ScanSummary(scanId: 1, target: "192.168.1.0/24", profile: "quick", startedMs: 0, finishedMs: 1,
                status: status, message: message, hostsUp: hosts, openPorts: ports)
}

@Suite("Devices model")
struct DevicesModelTests {
    // MARK: Sorting

    @Test("Default order puts the highest risk first, then sorts by address numerically")
    func defaultSortRiskFirst() {
        let rows = [
            dev("192.168.1.100"),
            dev("192.168.1.20", risk: .medium),
            dev("192.168.1.9"),
            dev("192.168.1.30", risk: .high),
            dev("192.168.1.31", risk: .unknown),
            dev("192.168.1.5", risk: .low),
        ]
        let sorted = DeviceSort.visible(rows.map(DeviceRow.init), query: "", order: DeviceSort.defaultOrder)
        #expect(sorted.map(\.device.ip) == [
            "192.168.1.31", "192.168.1.30", "192.168.1.20", "192.168.1.5", "192.168.1.9", "192.168.1.100",
        ])
    }

    @Test func riskRankOrdersSeverities() {
        #expect(dev("10.0.0.1").riskRank == 0)
        #expect(dev("10.0.0.1", risk: .info).riskRank < dev("10.0.0.1", risk: .low).riskRank)
        #expect(dev("10.0.0.1", risk: .high).riskRank < dev("10.0.0.1", risk: .unknown).riskRank)
        #expect(dev("10.0.0.1", risk: .unknown).riskRank < dev("10.0.0.1", risk: .critical).riskRank)
    }

    @Test func ipSortKeyIsNumeric() {
        #expect(dev("10.0.0.9").ipSortKey < dev("10.0.0.10").ipSortKey)
        #expect(IPv4.parse("192.168.1.1") == 0xC0A8_0101)
        #expect(IPv4.parse("192.168.1") == nil)
        #expect(IPv4.parse("192.168.1.256") == nil)
        #expect(IPv4.parse("a.b.c.d") == nil)
    }

    // MARK: Labels

    @Test func namesAndMacLabels() {
        #expect(dev("10.0.0.1").displayName == "10.0.0.1")
        #expect(dev("10.0.0.1", name: "printer.local").displayName == "printer.local")
        #expect(dev("10.0.0.1", name: "  ").displayName == "10.0.0.1")
        #expect(dev("10.0.0.1", mac: "ip:10.0.0.1", isSelf: true).macLabel == "This Mac")
        #expect(dev("10.0.0.1", mac: "ip:10.0.0.1").macLabel == "Unknown")
        #expect(dev("10.0.0.1", mac: "aa:bb:cc:dd:ee:ff").macLabel == "aa:bb:cc:dd:ee:ff")
        #expect(dev("10.0.0.1", mac: "aa:bb:cc:dd:ee:ff").hardwareAddress == "aa:bb:cc:dd:ee:ff")
        #expect(dev("10.0.0.1", mac: "ip:10.0.0.1").hardwareAddress == nil)
    }

    @Test func portsText() {
        #expect(dev("10.0.0.1").portsText == "None")
        #expect(dev("10.0.0.1", ports: [22]).portsText == "1 (22)")
        #expect(dev("10.0.0.1", ports: [22, 80, 443]).portsText == "3 (22, 80, 443)")
        #expect(dev("10.0.0.1", ports: [22, 80, 443, 445, 8080]).portsText == "5 (22, 80, 443, …)")
    }

    @Test("Device rows carry answers_all_ports; older daemons omit it")
    func answersAllPortsDecodes() throws {
        let base = #"{"mac":"aa:bb:cc:dd:ee:ff","ip":"10.0.0.1","open_ports":[22],"online":true,"first_seen_ms":1,"last_seen_ms":2"#
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        let on = try d.decode(DeviceSummary.self, from: Data((base + #","answers_all_ports":true}"#).utf8))
        let off = try d.decode(DeviceSummary.self, from: Data((base + "}").utf8))
        #expect(on.answersAllPorts)
        #expect(!off.answersAllPorts)
    }

    @Test("4,096 rows sort on their cached keys: risk first, then numeric IP")
    func sortsManyRowsOnCachedKeys() {
        let severities: [Severity?] = [nil, .low, .medium, .high, .unknown, .critical, .info]
        var devices: [DeviceSummary] = []
        for i in 0..<4096 {
            let ip = "10.0.\(i >> 8).\(i & 0xFF)"
            devices.append(dev(ip, mac: String(format: "02:00:00:00:%02x:%02x", i >> 8, i & 0xFF),
                               risk: severities[(i * 7919) % severities.count], name: "host-\(4095 - i)"))
        }
        devices.shuffle()
        let rows = devices.map(DeviceRow.init)
        // Cached keys equal the computed ones.
        for r in rows.prefix(50) {
            #expect(r.ipKey == IPv4.parse(r.device.ip))
            #expect(r.riskRank == r.device.riskRank)
            #expect(r.nameKey == r.device.displayName.lowercased())
        }
        let sorted = DeviceSort.visible(rows, query: "", order: DeviceSort.defaultOrder)
        #expect(sorted.count == 4096)
        for (a, b) in zip(sorted, sorted.dropFirst()) {
            #expect(a.riskRank > b.riskRank || (a.riskRank == b.riskRank && a.ipKey < b.ipKey))
        }
        #expect(sorted.first?.device.topRisk == .critical)
        #expect(sorted.last?.device.topRisk == nil)
        let byName = DeviceSort.visible(rows, query: "", order: [KeyPathComparator(\DeviceRow.nameKey)])
        #expect(byName.first?.name == "host-0")
    }

    @Test func searchUsesTheBlob() {
        let rows = [dev("192.168.1.5", name: "Printer", ports: [631, 80]), dev("192.168.1.6", ports: [8080])]
            .map(DeviceRow.init)
        #expect(DeviceSort.visible(rows, query: "PRINT", order: DeviceSort.defaultOrder).count == 1)
        #expect(DeviceSort.visible(rows, query: "80", order: DeviceSort.defaultOrder).map(\.device.ip) == ["192.168.1.5"])
        #expect(DeviceSort.visible(rows, query: "192.168.1.6", order: DeviceSort.defaultOrder).count == 1)
        #expect(DeviceSort.visible(rows, query: " ", order: DeviceSort.defaultOrder).count == 2)
    }

    @MainActor @Test func tableModelRebuildsOnChange() {
        let m = DeviceTableModel()
        m.setDevices([dev("10.0.0.2"), dev("10.0.0.1", risk: .high)])
        #expect(m.visible.map(\.device.ip) == ["10.0.0.1", "10.0.0.2"])
        m.setQuery("10.0.0.2")
        #expect(m.visible.map(\.device.ip) == ["10.0.0.2"])
        m.setQuery("")
        m.setOrder([KeyPathComparator(\DeviceRow.ipKey, order: .reverse)])
        #expect(m.visible.map(\.device.ip) == ["10.0.0.2", "10.0.0.1"])
    }

    @Test func scanTargetBelongsToNetwork() {
        let n = net("k", cidr: "192.168.1.0/24")
        #expect(NetworkChoice.contains(n, target: "192.168.1.0/24"))
        #expect(NetworkChoice.contains(n, target: "192.168.1.20/32"))
        #expect(!NetworkChoice.contains(n, target: "192.168.2.0/24"))
        #expect(!NetworkChoice.contains(n, target: "192.168.0.0/16"))
    }

    @Test func webURLPrefersHTTPS() {
        #expect(dev("10.0.0.1", ports: [22]).webURL == nil)
        #expect(dev("10.0.0.1", ports: [80, 443]).webURL?.absoluteString == "https://10.0.0.1")
        #expect(dev("10.0.0.1", ports: [80]).webURL?.absoluteString == "http://10.0.0.1")
        #expect(dev("10.0.0.1", ports: [8080, 8443]).webURL?.absoluteString == "https://10.0.0.1:8443")
        #expect(dev("10.0.0.1", ports: [8080]).webURL?.absoluteString == "http://10.0.0.1:8080")
    }

    @Test func networkMenuTitle() {
        #expect(net("k", cidr: "192.168.1.0/24").menuTitle == "Wi-Fi — 192.168.1.0/24, 254 addresses")
        #expect(net("k", cidr: "192.168.1.0/24", name: "Office").menuTitle == "Office — 192.168.1.0/24, 254 addresses")
        #expect(net("k", cidr: "10.0.0.1/32", name: "Lab", hosts: 1).menuTitle == "Lab — 10.0.0.1/32, 1 address")
        #expect(net("k", cidr: "10.0.0.0/20", name: "Big", hosts: 4094).menuTitle == "Big — 10.0.0.0/20, 4,094 addresses")
    }

    @Test func remembered() {
        #expect(!net("k", cidr: "192.168.1.0/24").isRemembered)
        #expect(net("k", cidr: "192.168.1.0/24", scanned: true).isRemembered)
    }

    @Test("A scan names the remembered network it expects; a never-scanned one names none")
    func expectedNetworkKey() {
        let home = "192.168.1.0/24@a4:91:b1:0c:22:01"
        #expect(net(home, cidr: "192.168.1.0/24", scanned: true).expectedKey == home)
        #expect(net("192.168.1.0/24@en0", cidr: "192.168.1.0/24").expectedKey == nil)
    }

    // MARK: Progress and outcome

    @Test func progressText() {
        let p = ScanProgress(scanId: 1, phase: "ports", done: 120, total: 254, hostsUp: 12, openPorts: 30)
        #expect(ScanText.phase("discovery") == "Finding devices")
        #expect(ScanText.phase("ports") == "Checking ports")
        #expect(ScanText.phase("inspection") == "Looking at services")
        #expect(ScanText.phase("later") == "Scanning")
        #expect(ScanText.progress(p) == "Checking ports · 120 of 254")
        #expect(ScanText.found(p) == "12 devices, 30 open ports")
        let one = ScanProgress(scanId: 1, phase: "discovery", done: 0, total: 0, hostsUp: 1, openPorts: 1)
        #expect(ScanText.progress(one) == "Finding devices")
        #expect(ScanText.found(one) == "1 device, 1 open port")
    }

    @Test func outcomeWording() {
        #expect(ScanText.outcome(summary(status: "completed")) == "3 devices, 5 open ports")
        #expect(ScanText.outcome(summary(status: "cancelled")) == "Stopped before it finished")
        #expect(ScanText.outcome(summary(status: "failed", message: "network changed"))
                == "Stopped: this Mac moved to another network")
        #expect(ScanText.outcome(summary(status: "failed", message: "different network"))
                == "Stopped: not the same network")
        #expect(ScanText.outcome(summary(status: "failed", message: "pcap broke")) == "Failed: pcap broke")
        #expect(ScanText.outcome(summary(status: "failed")) == "Failed")
        #expect(ScanText.outcome(summary(status: "running")) == "Running")
    }

    @Test func differentNetworkWording() {
        #expect(ScanText.differentNetwork("Home")
                == "This isn’t the same network as Home. Nothing was scanned beyond finding devices.")
        #expect(ScanText.isDifferentNetwork(summary(status: "failed", message: "different network")))
        #expect(!ScanText.isDifferentNetwork(summary(status: "failed", message: "network changed")))
        #expect(!ScanText.isDifferentNetwork(summary(status: "completed")))
    }

    // MARK: Errors

    @Test func startScanErrorWording() {
        let busy = RequestError(message: "scan running", code: .busy)
        #expect(ScanText.startScanError(busy) == "A scan is already running. Wait for it to finish, or stop it first.")
        let off = RequestError(message: "scanning is off", code: .unavailable)
        #expect(ScanText.startScanError(off) == "Scanning is turned off. This happens in replay mode or when it is disabled in the daemon’s settings.")
        let bad = RequestError(message: "this Mac is not connected to that network", code: .invalidRequest)
        #expect(ScanText.startScanError(bad) == "This range can’t be scanned: this Mac is not connected to that network. Only private addresses on a Wi-Fi or Ethernet network this Mac is on can be scanned.")
        let other = RequestError(message: "Not connected to the daemon.")
        #expect(ScanText.startScanError(other) == "Not connected to the daemon.")
    }

    @Test("Other requests never get scan wording")
    func requestErrorWording() {
        // A busy or invalid rename/forget/load is not about scanning.
        #expect(ScanText.requestError(RequestError(message: "unknown device", code: .notFound)) == "Unknown device.")
        #expect(ScanText.requestError(RequestError(message: "name too long", code: .invalidRequest)) == "Name too long.")
        #expect(ScanText.requestError(RequestError(message: "busy", code: .busy)) == "Busy.")
        #expect(ScanText.requestError(RequestError(message: "Not connected to the daemon.")) == "Not connected to the daemon.")
        #expect(ScanText.requestError(RequestError(message: "  ", code: .other)) == "The daemon refused this request.")
    }

    // MARK: Availability

    @Test func scanAvailability() {
        let a = net("k", cidr: "192.168.1.0/24")
        let away = net("k2", cidr: "10.0.0.0/24", attached: false)
        #expect(ScanAvailability(connected: false, scanningOff: nil, running: false, network: a) == .notConnected)
        #expect(ScanAvailability(connected: true, scanningOff: ScanText.offInReplay, running: false, network: a) == .off(ScanText.offInReplay))
        #expect(ScanAvailability(connected: true, scanningOff: nil, running: true, network: a) == .running)
        #expect(ScanAvailability(connected: true, scanningOff: nil, running: false, network: nil) == .noNetwork)
        #expect(ScanAvailability(connected: true, scanningOff: nil, running: false, network: away) == .notAttached)
        #expect(ScanAvailability(connected: true, scanningOff: nil, running: false, network: a) == .ready)
        #expect(ScanAvailability.ready.canScan)
        #expect(!ScanAvailability.running.canScan)
        #expect(ScanAvailability.running.help == "A scan is already running. Stop it before starting another.")
        #expect(ScanAvailability.off(ScanText.offInReplay).help == "Scanning is off in replay mode.")
        #expect(ScanAvailability.off(ScanText.offOnDaemon).help == "Scanning is turned off on the daemon.")
    }

    // MARK: Selection and confirmation

    @Test("A saved network key resolves to itself, then to the attached network with the same range")
    func resolveSelection() {
        let real = net("192.168.1.0/24@aa:bb:cc:dd:ee:ff", cidr: "192.168.1.0/24", scanned: true)
        let away = net("10.0.0.0/24@11:22:33:44:55:66", cidr: "10.0.0.0/24", attached: false, scanned: true)
        let nets = [away, real]
        #expect(NetworkChoice.resolve(saved: away.key, in: nets)?.key == away.key)
        #expect(NetworkChoice.resolve(saved: "192.168.1.0/24@en0", in: nets)?.key == real.key)
        #expect(NetworkChoice.resolve(saved: "", in: nets)?.key == real.key)
        #expect(NetworkChoice.resolve(saved: "172.16.0.0/24@en1", in: nets)?.key == real.key)
        #expect(NetworkChoice.resolve(saved: "", in: [away])?.key == away.key)
        #expect(NetworkChoice.resolve(saved: "x", in: []) == nil)
    }

    @Test("A remembered network this Mac left gives way to the network it is attached to now")
    func followAttached() {
        let office = net("192.168.1.0/24@aa:bb:cc:dd:ee:ff", cidr: "192.168.1.0/24", attached: false, scanned: true)
        let client = net("10.20.0.0/22@en0", cidr: "10.20.0.0/22")
        #expect(NetworkChoice.follow(current: office, in: [office, client])?.key == client.key)
        #expect(NetworkChoice.follow(current: nil, in: [office, client])?.key == client.key)
        // Already on an attached network, or nothing attached: no change.
        #expect(NetworkChoice.follow(current: client, in: [office, client]) == nil)
        #expect(NetworkChoice.follow(current: office, in: [office]) == nil)
        #expect(NetworkChoice.follow(current: nil, in: []) == nil)
    }

    @Test func confirmedSetRoundTrips() {
        let set: Set<String> = ["192.168.1.0/24@aa:bb:cc:dd:ee:ff", "10.0.0.0/24@en0"]
        let joined = NetworkChoice.joinConfirmed(set)
        #expect(joined == "10.0.0.0/24@en0,192.168.1.0/24@aa:bb:cc:dd:ee:ff")
        #expect(NetworkChoice.parseConfirmed(joined) == set)
        #expect(NetworkChoice.parseConfirmed("") == [])
        #expect(NetworkChoice.parseConfirmed(",a,,b,") == ["a", "b"])
    }

    // MARK: Custom range

    @Test func customRangeChecks() {
        let n = net("k", cidr: "192.168.1.0/24")
        #expect(CustomRange.check("192.168.1.64/26", in: n) == .success("192.168.1.64/26"))
        #expect(CustomRange.check(" 192.168.1.70/26 ", in: n) == .success("192.168.1.64/26"))
        #expect(CustomRange.check("192.168.1.20", in: n) == .success("192.168.1.20/32"))
        #expect(CustomRange.check("192.168.1.0/24", in: n) == .success("192.168.1.0/24"))
        #expect(CustomRange.check("hello", in: n) == .failure(.syntax))
        #expect(CustomRange.check("192.168.1.0/33", in: n) == .failure(.syntax))
        #expect(CustomRange.check("8.8.8.0/24", in: n) == .failure(.notPrivate))
        #expect(CustomRange.check("169.254.1.0/24", in: n) == .failure(.notPrivate))
        #expect(CustomRange.check("192.168.2.0/24", in: n) == .failure(.outside("192.168.1.0/24")))
        #expect(CustomRange.check("192.168.0.0/16", in: n) == .failure(.outside("192.168.1.0/24")))
        let big = net("k", cidr: "10.0.0.0/8")
        #expect(CustomRange.check("10.1.0.0/16", in: big) == .failure(.tooLarge(65_536)))
        #expect(CustomRange.check("10.1.0.0/20", in: big) == .success("10.1.0.0/20"))
        #expect(CustomRangeError.tooLarge(65_536).message == "This range has 65,536 addresses. The most is 4,096.")
        #expect(CustomRangeError.outside("192.168.1.0/24").message == "This range is not inside 192.168.1.0/24.")
    }

    // MARK: Inspector

    @Test func inspectorLabels() {
        #expect(PortText.smbDialect(0x0311) == "3.1.1")
        #expect(PortText.smbDialect(0x0202) == "2.0.2")
        #expect(PortText.smbDialect(0x0210) == "2.1")
        #expect(PortText.smbDialect(0x0300) == "3.0")
        #expect(PortText.smbDialect(0x0302) == "3.0.2")
        #expect(PortText.rdp("nla") == "Network Level Authentication")
        #expect(PortText.rdp("tls") == "TLS without Network Level Authentication")
        #expect(PortText.rdp("standard") == "Standard RDP security")
        #expect(PortText.redis("open") == "Answers without a password")
        #expect(PortText.redis("required") == "Password required")
        #expect(PortText.key("rsa", bits: 2048) == "RSA 2048-bit")
        #expect(PortText.key("ecdsa", bits: nil) == "ECDSA")
    }

    @Test("Risks split into current and resolved, highest severity first")
    func riskPartition() {
        func risk(_ id: String, _ s: Severity, _ state: String) -> DeviceRisk {
            DeviceRisk(checkId: id, port: nil, severity: s, title: id, evidence: "", remediation: "",
                       state: state, firstSeenMs: 0, lastSeenMs: 0)
        }
        let all = [risk("a", .low, "open"), risk("b", .high, "acknowledged"),
                   risk("c", .medium, "resolved"), risk("d", .unknown, "open")]
        let (current, resolved) = RiskList.split(all)
        #expect(current.map(\.checkId) == ["d", "b", "a"])
        #expect(resolved.map(\.checkId) == ["c"])
    }
}
