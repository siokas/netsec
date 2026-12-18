// Pure view-model logic for the Devices page: sorting keys, labels, target
// checks and the plain-language wording of scan states and errors.

import Foundation

// MARK: Addresses

public enum IPv4 {
    /// A dotted IPv4 address as a number, or nil.
    public static func parse(_ s: String) -> UInt32? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard !p.isEmpty, p.count <= 3, p.allSatisfy(\.isASCII), let b = UInt8(p) else { return nil }
            v = v << 8 | UInt32(b)
        }
        return v
    }

    public static func format(_ v: UInt32) -> String {
        "\(v >> 24).\(v >> 16 & 0xFF).\(v >> 8 & 0xFF).\(v & 0xFF)"
    }

    static func mask(_ prefix: Int) -> UInt32 {
        prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix)
    }

    /// `a.b.c.d/n` (or a bare address as /32), masked to the network address.
    static func parseCIDR(_ s: String) -> (addr: UInt32, prefix: Int)? {
        let parts = s.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2, let addr = parse(String(parts[0])) else { return nil }
        var prefix = 32
        if parts.count == 2 {
            guard let p = Int(parts[1]), (0...32).contains(p), parts[1].allSatisfy(\.isASCII) else { return nil }
            prefix = p
        }
        return (addr & mask(prefix), prefix)
    }

    /// RFC 1918 only, the same rule as the daemon.
    static func isPrivate(_ a: UInt32) -> Bool {
        a >> 24 == 10 || a >> 20 == 0xAC1 || a >> 16 == 0xC0A8
    }
}

// MARK: Device rows

extension DeviceSummary {
    /// Best name, else the address.
    public var displayName: String {
        if let n = name?.trimmingCharacters(in: .whitespaces), !n.isEmpty { return n }
        return ip
    }

    /// The real hardware address, or nil for an `ip:` id.
    public var hardwareAddress: String? { mac.hasPrefix("ip:") ? nil : mac }

    public var macLabel: String {
        if isSelf { return "This Mac" }
        return hardwareAddress ?? "Unknown"
    }

    /// 0 for no risk; higher is worse. Follows `Severity`'s order (unknown above high).
    public var riskRank: Int {
        guard let r = topRisk else { return 0 }
        return 1 + [Severity.info, .low, .medium, .high, .unknown, .critical].firstIndex(of: r)!
    }

    public var ipSortKey: UInt32 { IPv4.parse(ip) ?? .max }

    /// Count plus the first few port numbers: "5 (22, 80, 443, …)".
    public var portsText: String {
        guard !openPorts.isEmpty else { return "None" }
        let shown = openPorts.prefix(3).map(String.init).joined(separator: ", ")
        return "\(openPorts.count) (\(shown)\(openPorts.count > 3 ? ", …" : ""))"
    }

    /// The device's web page, HTTPS first.
    public var webURL: URL? {
        let candidates: [(UInt16, String)] = [(443, "https://\(ip)"), (8443, "https://\(ip):8443"),
                                              (80, "http://\(ip)"), (8080, "http://\(ip):8080")]
        guard let hit = candidates.first(where: { openPorts.contains($0.0) }) else { return nil }
        return URL(string: hit.1)
    }
}

/// A device row with its sort and search keys computed once, when the
/// device list changes, instead of on every comparison.
public struct DeviceRow: Identifiable, Hashable, Sendable {
    public let device: DeviceSummary
    public let name: String
    public let nameKey: String
    public let ipKey: UInt32
    public let riskRank: Int
    public let macLabel: String
    public let openPortCount: Int
    public let portsText: String
    public let osGuess: String
    public let maker: String
    public let lastSeenMs: Int64
    let searchBlob: String

    public var id: String { device.mac }

    public init(_ d: DeviceSummary) {
        device = d
        name = d.displayName
        nameKey = name.lowercased()
        ipKey = d.ipSortKey
        riskRank = d.riskRank
        macLabel = d.macLabel
        openPortCount = d.openPorts.count
        portsText = d.portsText
        osGuess = d.osGuess ?? ""
        maker = d.makerLabel
        lastSeenMs = d.lastSeenMs
        searchBlob = [nameKey, d.ip, d.mac.lowercased(), osGuess.lowercased(), maker.lowercased()].joined(separator: "\n")
    }

    /// `query` is lowercased and trimmed. A number also matches an open port exactly.
    public func matches(_ query: String) -> Bool {
        query.isEmpty || searchBlob.contains(query) || UInt16(query).map(device.openPorts.contains) == true
    }
}

public enum DeviceSort {
    /// Highest risk first, then by address.
    public static let defaultOrder: [KeyPathComparator<DeviceRow>] = [
        KeyPathComparator(\DeviceRow.riskRank, order: .reverse),
        KeyPathComparator(\DeviceRow.ipKey),
    ]

    public static func visible(_ rows: [DeviceRow], query: String,
                               order: [KeyPathComparator<DeviceRow>]) -> [DeviceRow] {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        return (q.isEmpty ? rows : rows.filter { $0.matches(q) }).sorted(using: order)
    }
}

/// The device table's rows, rebuilt only when the device list, the search or
/// the sort order changes (never during a view update).
@MainActor
@Observable
public final class DeviceTableModel {
    public private(set) var rows: [DeviceRow] = []
    public private(set) var visible: [DeviceRow] = []
    public private(set) var query = ""
    public private(set) var order = DeviceSort.defaultOrder

    public init() {}

    public func setDevices(_ devices: [DeviceSummary]) {
        rows = devices.map(DeviceRow.init)
        refresh()
    }

    public func setQuery(_ q: String) {
        guard q != query else { return }
        query = q
        refresh()
    }

    public func setOrder(_ o: [KeyPathComparator<DeviceRow>]) {
        guard o != order else { return }
        order = o
        refresh()
    }

    private func refresh() {
        visible = DeviceSort.visible(rows, query: query, order: order)
    }
}

// MARK: Networks

extension ScanNetwork {
    /// "Office — 192.168.1.0/24, 254 addresses".
    public var menuTitle: String {
        let base = name.contains(cidr) ? name : "\(name) — \(cidr)"
        let count = hosts.formatted(.number.locale(Locale(identifier: "en_US")))
        return "\(base), \(count) \(hosts == 1 ? "address" : "addresses")"
    }

    /// Known to the daemon's inventory (scanned before), so it can be renamed and has devices.
    public var isRemembered: Bool { lastScan != nil || devices > 0 }

    /// Sent with `start_scan` as `expected_network`: the daemon stops the scan
    /// right after discovery if the network found is not this one. None for a
    /// network never scanned (its `<cidr>@<iface>` placeholder).
    public var expectedKey: String? { isRemembered ? key : nil }

    public var symbol: String { kind == "wifi" ? "wifi" : "cable.connector" }
}

public enum NetworkChoice {
    /// The network to show for a saved key: the same key, else the attached
    /// network with the same range (a network's key gains its gateway after the
    /// first scan), else the first attached one, else the first one.
    public static func resolve(saved: String, in networks: [ScanNetwork]) -> ScanNetwork? {
        if let n = networks.first(where: { $0.key == saved }) { return n }
        if let cidr = saved.split(separator: "@").first,
           let n = networks.first(where: { $0.attached && $0.cidr == cidr }) {
            return n
        }
        return networks.first(where: \.attached) ?? networks.first
    }

    /// The network to switch to when the one on screen is not attached (a
    /// remembered network this Mac has left): the first attached network.
    /// `nil` means keep the current choice.
    public static func follow(current: ScanNetwork?, in networks: [ScanNetwork]) -> ScanNetwork? {
        if current?.attached == true { return nil }
        return networks.first(where: \.attached)
    }

    /// Whether a scan target (a CIDR) lies inside this network, so a running
    /// scan can be shown on the right page.
    public static func contains(_ network: ScanNetwork, target: String) -> Bool {
        guard let (net, netPrefix) = IPv4.parseCIDR(network.cidr),
              let (addr, prefix) = IPv4.parseCIDR(target) else { return false }
        return prefix >= netPrefix && addr & IPv4.mask(netPrefix) == net
    }

    public static func parseConfirmed(_ s: String) -> Set<String> {
        Set(s.split(separator: ",").map(String.init))
    }

    public static func joinConfirmed(_ set: Set<String>) -> String {
        set.sorted().joined(separator: ",")
    }
}

// MARK: Custom range

public enum CustomRangeError: Error, Equatable, Sendable {
    case syntax
    case notPrivate
    case outside(String)
    case tooLarge(Int)

    public var message: String {
        switch self {
        case .syntax: "Enter a range like 192.168.1.0/26, or one address."
        case .notPrivate: "Only private addresses can be scanned (10.x, 172.16–31.x, 192.168.x)."
        case .outside(let cidr): "This range is not inside \(cidr)."
        case .tooLarge(let n):
            "This range has \(n.formatted(.number.locale(Locale(identifier: "en_US")))) addresses. The most is 4,096."
        }
    }
}

public enum CustomRange {
    public static let maxAddresses = 4096

    /// Checks a typed range with the daemon's rules (private, inside the
    /// network, at most 4,096 addresses) and returns it normalized. The daemon
    /// still has the final word.
    public static func check(_ text: String, in network: ScanNetwork) -> Result<String, CustomRangeError> {
        guard let (addr, prefix) = IPv4.parseCIDR(text.trimmingCharacters(in: .whitespaces)) else {
            return .failure(.syntax)
        }
        let last = addr | ~IPv4.mask(prefix)
        guard IPv4.isPrivate(addr), IPv4.isPrivate(last) else { return .failure(.notPrivate) }
        if let (netAddr, netPrefix) = IPv4.parseCIDR(network.cidr) {
            guard prefix >= netPrefix, addr & IPv4.mask(netPrefix) == netAddr else {
                return .failure(.outside(network.cidr))
            }
        }
        let count = 1 << (32 - prefix)
        guard count <= maxAddresses else { return .failure(.tooLarge(count)) }
        return .success("\(IPv4.format(addr))/\(prefix)")
    }
}

// MARK: Scan state wording

public enum ScanAvailability: Equatable, Sendable {
    case ready
    case notConnected
    /// Scanning is refused by the daemon; the payload is a full sentence saying so.
    case off(String)
    case running
    case noNetwork
    case notAttached

    public init(connected: Bool, scanningOff: String?, running: Bool, network: ScanNetwork?) {
        if !connected { self = .notConnected }
        else if let why = scanningOff { self = .off(why) }
        else if running { self = .running }
        else if let n = network { self = n.attached ? .ready : .notAttached }
        else { self = .noNetwork }
    }

    public var canScan: Bool { self == .ready }

    /// Tooltip for the Scan button.
    public var help: String {
        switch self {
        case .ready: "Look for devices on this network and check their common ports (⌥⌘S)"
        case .notConnected: "Scanning needs the netsecd daemon."
        case .off(let sentence): sentence
        case .running: "A scan is already running. Stop it before starting another."
        case .noNetwork: "Connect this Mac to a Wi-Fi or Ethernet network with a private address."
        case .notAttached: "This Mac isn’t on this network now, so it can’t be scanned."
        }
    }
}

public enum ScanText {
    public static func phase(_ p: String) -> String {
        switch p {
        case "discovery": "Finding devices"
        case "ports": "Checking ports"
        case "inspection": "Looking at services"
        default: "Scanning"
        }
    }

    public static func progress(_ p: ScanProgress) -> String {
        p.total == 0 ? phase(p.phase) : "\(phase(p.phase)) · \(p.done) of \(p.total)"
    }

    public static func found(_ p: ScanProgress) -> String {
        counts(hosts: p.hostsUp, ports: p.openPorts)
    }

    static func counts(hosts: UInt64, ports: UInt64) -> String {
        "\(hosts) \(hosts == 1 ? "device" : "devices"), \(ports) open \(ports == 1 ? "port" : "ports")"
    }

    /// How a finished scan ended, in a few words.
    public static func outcome(_ s: ScanSummary) -> String {
        switch s.status {
        case "completed": return counts(hosts: UInt64(s.hostsUp), ports: UInt64(s.openPorts))
        case "cancelled": return "Stopped before it finished"
        case "running": return "Running"
        default:
            guard let m = s.message, !m.isEmpty else { return "Failed" }
            if m == "network changed" { return "Stopped: this Mac moved to another network" }
            if m == differentNetworkMessage { return "Stopped: not the same network" }
            return "Failed: \(m)"
        }
    }

    /// The daemon's message when discovery found another network than the one chosen.
    static let differentNetworkMessage = "different network"

    /// The scan stopped after discovery: not the network that was chosen.
    public static func isDifferentNetwork(_ s: ScanSummary) -> Bool {
        s.status == "failed" && s.message == differentNetworkMessage
    }

    /// Says what happened when the scan found another network than `name`:
    /// discovery ran (ARP), then the daemon stopped before scanning any port.
    public static func differentNetwork(_ name: String) -> String {
        "This isn’t the same network as \(name). Nothing was scanned beyond finding devices."
    }

    /// Sentences for `ScanAvailability.off`.
    public static let offInReplay = "Scanning is off in replay mode."
    public static let offOnDaemon = "Scanning is turned off on the daemon."

    /// A refused scan start, in plain words.
    public static func startScanError(_ e: RequestError) -> String {
        switch e.code {
        case .busy:
            "A scan is already running. Wait for it to finish, or stop it first."
        case .unavailable:
            "Scanning is turned off. This happens in replay mode or when it is disabled in the daemon’s settings."
        case .invalidRequest:
            "This range can’t be scanned: \(e.message). Only private addresses on a Wi-Fi or Ethernet network this Mac is on can be scanned."
        default:
            requestError(e)
        }
    }

    /// Any other failed request (load, rename, forget, stop): the daemon's
    /// message as a sentence, or a generic one.
    public static func requestError(_ e: RequestError) -> String {
        var m = e.message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = m.first else { return "The daemon refused this request." }
        m = first.uppercased() + m.dropFirst()
        if let last = m.last, !".!?".contains(last) { m += "." }
        return m
    }
}

// MARK: Inspector

public enum PortText {
    /// SMB2 dialect code as a version: 0x0311 → "3.1.1", 0x0210 → "2.1".
    public static func smbDialect(_ d: UInt16) -> String {
        let major = d >> 8, minor = (d >> 4) & 0xF, patch = d & 0xF
        return patch == 0 ? "\(major).\(minor)" : "\(major).\(minor).\(patch)"
    }

    public static func rdp(_ s: String) -> String {
        switch s {
        case "nla": "Network Level Authentication"
        case "tls": "TLS without Network Level Authentication"
        case "standard": "Standard RDP security"
        default: s
        }
    }

    public static func redis(_ s: String) -> String {
        switch s {
        case "open": "Answers without a password"
        case "required": "Password required"
        default: s
        }
    }

    public static func key(_ kind: String, bits: UInt32?) -> String {
        bits.map { "\(kind.uppercased()) \($0)-bit" } ?? kind.uppercased()
    }
}

public enum RiskList {
    /// Current risks (open or acknowledged) and resolved ones, each highest severity first.
    public static func split(_ risks: [DeviceRisk]) -> (current: [DeviceRisk], resolved: [DeviceRisk]) {
        let order: (DeviceRisk, DeviceRisk) -> Bool = { a, b in
            a.severity != b.severity ? a.severity > b.severity : (a.port ?? 0, a.checkId) < (b.port ?? 0, b.checkId)
        }
        return (risks.filter { $0.state != "resolved" }.sorted(by: order),
                risks.filter { $0.state == "resolved" }.sorted(by: order))
    }
}
