// IPC protocol v1 models. Mirrors crates/proto/src/v1 (see schema/v1.json).
// Decoding uses .convertFromSnakeCase; unknown fields are ignored and unknown
// message types decode as `.unknown`, so a newer daemon does not break the app.

import Foundation

public typealias FlowID = UInt64

public enum L4Proto: String, Codable, Sendable, CaseIterable, Hashable {
    case tcp, udp, icmp, other
}

public enum Direction: String, Codable, Sendable, Hashable { case outbound, inbound, unknown }
public enum FlowState: String, Codable, Sendable { case active, closed }
public enum NameSource: String, Codable, Sendable { case sni, dns, none }
public enum SigningStatus: String, Codable, Sendable { case valid, adhoc, unsigned, invalid, unknown }
public enum CaptureMode: String, Codable, Sendable { case pktap, bpf, replay }
public enum Topic: String, Codable, Sendable { case flows, apps, dns, status, findings, rules, devices, assess, tlsi, intel, external }
public enum Severity: String, Codable, Sendable, CaseIterable, Comparable, Hashable {
    case info, low, medium, high, critical
    /// A severity this app does not know (a newer daemon). Shown as a risk, never as clean.
    case unknown

    /// The levels a user can choose (everything except `.unknown`).
    public static var allCases: [Severity] { [.info, .low, .medium, .high, .critical] }

    /// `.unknown` sorts above `.high` (and below `.critical`).
    private var rank: Int {
        switch self {
        case .info: 0
        case .low: 1
        case .medium: 2
        case .high: 3
        case .unknown: 4
        case .critical: 5
        }
    }
    public static func < (a: Self, b: Self) -> Bool { a.rank < b.rank }

    /// The severity to edit or send for a rule: `.unknown` is not a value the daemon accepts.
    public var forRule: Severity { self == .unknown ? .medium : self }

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Severity(rawValue: raw) ?? .unknown
    }
}

public struct Endpoint: Codable, Sendable, Hashable {
    public var ip: String
    public var port: UInt16
}

public struct RemoteName: Codable, Sendable, Hashable {
    public var name: String?
    public var source: NameSource
}

public struct TlsInfo: Codable, Sendable, Hashable {
    public var sni: String?
    public var alpn: [String]
    public var version: String?
    /// JA4 TLS client fingerprint.
    public var ja4: String?
}

public struct Signing: Codable, Sendable, Hashable {
    public var status: SigningStatus
    public var teamId: String?
    public var signingId: String?
    public var platformBinary: Bool
}

public struct AppRef: Codable, Sendable, Hashable {
    public var pid: Int32
    public var name: String
    public var exePath: String?
    public var bundlePath: String?
    public var signing: Signing
    public var details: ProcessDetails?

    /// The key the daemon groups this app's stats under (`AppStats.key`).
    /// Mirrors crates/daemon/src/convert.rs `app_key`: signing ID when the
    /// signature is valid, else the executable path, else the name.
    public var statsKey: String {
        if signing.status == .valid, let id = signing.signingId { return id }
        return exePath ?? name
    }
}

public struct ProcessDetails: Codable, Sendable, Hashable {
    public var ppid: Int32
    public var parentName: String?
    public var uid: UInt32
    public var user: String?
    public var startMs: Int64
    public var args: [String]?
}

public struct Flow: Codable, Sendable, Hashable, Identifiable {
    public var id: FlowID
    public var proto: L4Proto
    public var local: Endpoint
    public var remote: Endpoint
    public var direction: Direction
    public var iface: String
    public var firstSeenMs: Int64
    public var lastSeenMs: Int64
    public var bytesOut: UInt64
    public var bytesIn: UInt64
    public var pktsOut: UInt64
    public var pktsIn: UInt64
    public var state: FlowState
    public var remoteName: RemoteName
    public var tls: TlsInfo?
    public var app: AppRef?
}

public struct SeriesPoint: Codable, Sendable, Hashable {
    public var tMs: Int64
    public var bytesIn: UInt64
    public var bytesOut: UInt64

    enum CodingKeys: String, CodingKey {
        case tMs
        case bytesIn = "in"
        case bytesOut = "out"
    }
}

public struct AppStats: Codable, Sendable, Hashable, Identifiable {
    public var key: String
    public var app: AppRef
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    public var flowsActive: UInt64
    public var flowsTotal: UInt64
    public var series: [SeriesPoint]
    public var id: String { key }
}

public struct DnsEvent: Codable, Sendable, Hashable {
    public var tsMs: Int64
    public var query: String
    public var qtype: String
    public var rcode: String
    public var answers: [String]
    public var server: Endpoint
    public var app: AppRef?
    /// Absent on older daemons (capture).
    public var source: DnsSource?
    /// Resolver events only: a later event with the same `seq` replaces the earlier one.
    public var seq: UInt64?
    /// The upstream server that answered (resolver events).
    public var upstream: Endpoint?
    /// Id of the block rule that matched (resolver events).
    public var blockedBy: UInt64?
    /// With `blockedBy`: whether the block was actually enforced.
    public var enforced: Bool?
    /// Time from query to reply (resolver events).
    public var durationMs: UInt32?
}

public enum DnsSource: String, Codable, Sendable, Hashable {
    case capture, resolver
    /// A source from a newer daemon.
    case unknown

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = DnsSource(rawValue: raw) ?? .unknown
    }
}

/// State of the local resolver. Sent on the `status` topic and as the reply to `get_resolver` / `set_resolver`.
public struct ResolverStatus: Codable, Sendable, Hashable {
    public var id: UInt64?
    /// False when the resolver cannot run at all (`--no-dns`, `allowed = false`, replay).
    public var allowed: Bool
    /// The user's choice.
    public var enabled: Bool
    /// The override is in place and the resolver is answering.
    public var active: Bool
    /// The network's own DNS servers the resolver forwards to.
    public var upstream: [Endpoint]
    /// Why the resolver is off or degraded, when it is.
    public var message: String?
    public var sinceMs: Int64?
}

public struct InterfaceInfo: Codable, Sendable, Hashable {
    public var name: String
    public var up: Bool
    public var gateway: String?
}

public struct Counters: Codable, Sendable, Hashable {
    public var pkts: UInt64
    public var bytes: UInt64
    public var droppedRing: UInt64
    public var droppedKernel: UInt64
    public var parseErrors: UInt64
    public var flowsEvicted: UInt64
}

public struct Status: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var uptimeMs: UInt64
    public var captureMode: CaptureMode
    public var interfaces: [InterfaceInfo]
    public var counters: Counters
    public var flowsActive: UInt64
    /// Absent from daemons older than Phase 2.
    public var enforcement: Enforcement?
    public var findingsUnacknowledged: UInt64?
}

public struct Welcome: Codable, Sendable { public var protocol_: UInt32; public var encoding: String; public var daemon: String; public var capabilities: [String]
    enum CodingKeys: String, CodingKey { case protocol_ = "protocol", encoding, daemon, capabilities }
}
public struct FlowsSnapshot: Codable, Sendable { public var id: UInt64?; public var flows: [Flow] }
public struct FlowsDelta: Codable, Sendable { public var seq: UInt64; public var upserts: [Flow]; public var closed: [FlowID] }
public struct AppsSnapshot: Codable, Sendable { public var id: UInt64?; public var apps: [AppStats] }
public struct AppsDelta: Codable, Sendable { public var seq: UInt64; public var apps: [AppStats] }
public struct DnsEvents: Codable, Sendable { public var id: UInt64?; public var events: [DnsEvent] }
public struct ErrorMsg: Codable, Sendable {
    public var id: UInt64?
    public var code: String
    public var message: String

    /// `code` as a known value; codes from a newer daemon map to `.other`.
    public var errorCode: ErrorCode { ErrorCode(rawValue: code) ?? .other }
}

public enum ErrorCode: String, Sendable, Hashable {
    case unsupportedProtocol = "unsupported_protocol"
    case unsupportedEncoding = "unsupported_encoding"
    case handshakeRequired = "handshake_required"
    case invalidRequest = "invalid_request"
    case rateLimited = "rate_limited"
    case notFound = "not_found"
    case limitReached = "limit_reached"
    case `internal`
    /// Another operation (a scan) is already running.
    case busy
    /// The feature is off or cannot run in this mode.
    case unavailable
    /// A target outside the engagement's scope.
    case outOfScope = "out_of_scope"
    /// The engagement is closed, outside its window or does not allow this.
    case notAuthorised = "not_authorised"
    /// No device inventory: scan the network on the Devices page first.
    case noInventory = "no_inventory"
    /// The CVE database must be updated first.
    case needsUpdate = "needs_update"
    /// The Mac is no longer on the network the run started on.
    case networkChanged = "network_changed"
    /// Another proxy is already set on this Mac, so inspection did not start.
    case existingProxy = "existing_proxy"
    /// The action needs the inspection CA and there is none.
    case caMissing = "ca_missing"
    /// A code this app does not know.
    case other
}
public struct Pong: Codable, Sendable { public var id: UInt64? }

/// Any JSON value (tool-specific finding data).
///
/// Note: the decoder's snake_case conversion may also apply to object keys,
/// so look keys up with `self[key]`, which accepts both spellings.
public enum JSONValue: Codable, Sendable, Hashable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let n = try? c.decode(Double.self) { self = .number(n) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .number(let n): try c.encode(n)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    public subscript(key: String) -> JSONValue? {
        guard case .object(let o) = self else { return nil }
        if let v = o[key] { return v }
        let parts = key.split(separator: "_")
        let camel = (parts.first.map(String.init) ?? "") + parts.dropFirst().map { $0.capitalized }.joined()
        return o[camel]
    }

    public var string: String? { if case .string(let s) = self { s } else { nil } }
    public var number: Double? { if case .number(let n) = self { n } else { nil } }
    public var bool: Bool? { if case .bool(let b) = self { b } else { nil } }
    public var array: [JSONValue]? { if case .array(let a) = self { a } else { nil } }

    /// Short human-readable rendering.
    public var display: String {
        switch self {
        case .null: "—"
        case .bool(let b): b ? "Yes" : "No"
        case .number(let n): n.rounded() == n ? String(Int64(n)) : String(n)
        case .string(let s): s
        case .array(let a): a.map(\.display).joined(separator: ", ")
        case .object(let o): o.keys.sorted().map { "\($0): \(o[$0]!.display)" }.joined(separator: ", ")
        }
    }
}

/// An alert from a detector or a rule.
public struct Finding: Codable, Sendable, Hashable, Identifiable {
    public var findingId: UInt64
    public var toolId: String
    public var severity: Severity
    public var title: String
    public var detail: String
    public var tsMs: Int64
    public var lastTsMs: Int64?
    public var count: UInt64?
    public var acknowledged: Bool?
    public var ruleId: UInt64?
    public var flowId: FlowID?
    public var app: AppRef?
    public var data: JSONValue?

    public var id: UInt64 { findingId }
    public var latestMs: Int64 { max(lastTsMs ?? tsMs, tsMs) }
    public var isAcknowledged: Bool { acknowledged ?? false }
    public var occurrences: UInt64 { count ?? 1 }
}

// MARK: Rules

public enum RuleAction: String, Codable, Sendable, CaseIterable, Hashable { case alert, block }

public struct RuleMatch: Codable, Sendable, Hashable {
    public var app: String?
    public var host: String?
    public var ip: String?
    public var port: UInt16?
    public var proto: L4Proto?
    public var direction: Direction?
    public var ja4: String?

    public init(app: String? = nil, host: String? = nil, ip: String? = nil, port: UInt16? = nil,
                proto: L4Proto? = nil, direction: Direction? = nil, ja4: String? = nil) {
        self.app = app; self.host = host; self.ip = ip; self.port = port
        self.proto = proto; self.direction = direction; self.ja4 = ja4
    }

    /// JSON object with only the set fields (the daemon rejects unknown ones).
    var jsonObject: [String: Any] {
        var o: [String: Any] = [:]
        if let app { o["app"] = app }
        if let host { o["host"] = host }
        if let ip { o["ip"] = ip }
        if let port { o["port"] = port }
        if let proto { o["proto"] = proto.rawValue }
        if let direction { o["direction"] = direction.rawValue }
        if let ja4 { o["ja4"] = ja4 }
        return o
    }
}

/// A rule as edited in the app. `ruleId == nil` creates a new rule.
public struct RuleSpec: Sendable, Hashable {
    public var ruleId: UInt64?
    public var name: String
    public var enabled: Bool
    public var action: RuleAction
    public var severity: Severity
    public var match: RuleMatch

    public init(ruleId: UInt64? = nil, name: String, enabled: Bool = true, action: RuleAction,
                severity: Severity = .medium, match: RuleMatch) {
        self.ruleId = ruleId; self.name = name; self.enabled = enabled
        self.action = action; self.severity = severity; self.match = match
    }

    var jsonObject: [String: Any] {
        var o: [String: Any] = [
            "name": name, "enabled": enabled, "action": action.rawValue,
            "severity": severity.forRule.rawValue, "match": match.jsonObject,
        ]
        if let ruleId { o["rule_id"] = ruleId }
        return o
    }
}

public struct Rule: Codable, Sendable, Hashable, Identifiable {
    public var ruleId: UInt64
    public var name: String
    public var enabled: Bool
    public var action: RuleAction
    public var severity: Severity
    public var match: RuleMatch
    public var createdMs: Int64
    public var updatedMs: Int64
    public var hits: UInt64
    public var lastHitMs: Int64?
    public var blocked: UInt64

    public var id: UInt64 { ruleId }

    public var spec: RuleSpec {
        RuleSpec(ruleId: ruleId, name: name, enabled: enabled, action: action, severity: severity, match: match)
    }
}

public enum EnforcementState: String, Codable, Sendable, Hashable { case disabled, idle, active, unavailable, error }

public struct Enforcement: Codable, Sendable, Hashable {
    public var backend: String
    public var state: EnforcementState
    public var message: String?
    public var blocked: UInt64
}

public struct FindingsSnapshot: Codable, Sendable { public var id: UInt64?; public var findings: [Finding] }
public struct FindingsChanged: Codable, Sendable { public var acknowledged: [UInt64]?; public var removed: [UInt64]? }
public struct Rules: Codable, Sendable { public var id: UInt64?; public var rules: [Rule]; public var enforcement: Enforcement }
public struct RuleSaved: Codable, Sendable { public var id: UInt64?; public var rule: Rule }

// MARK: Devices

public struct ScanSummary: Codable, Sendable, Hashable, Identifiable {
    public var scanId: UInt64
    public var target: String
    /// "quick" or "full".
    public var profile: String
    public var startedMs: Int64
    public var finishedMs: Int64?
    /// "running", "completed", "cancelled" or "failed".
    public var status: String
    /// Why a scan failed ("network changed", ...).
    public var message: String?
    public var hostsUp: UInt32
    public var openPorts: UInt32

    public var id: UInt64 { scanId }
    public var isRunning: Bool { status == "running" }
}

/// A network the Devices tool knows: attached now, or remembered.
public struct ScanNetwork: Codable, Sendable, Hashable, Identifiable {
    /// "<cidr>@<gateway mac>", or "<cidr>@<interface>" without a gateway.
    public var key: String
    public var name: String
    public var iface: String
    /// "wifi" or "ethernet".
    public var kind: String
    public var cidr: String
    public var address: String
    public var hosts: UInt32
    public var attached: Bool
    public var devices: UInt32
    public var openRisks: UInt32
    public var lastScan: ScanSummary?

    public var id: String { key }
}

public struct ScanProgress: Codable, Sendable, Hashable {
    public var scanId: UInt64
    /// "discovery", "ports" or "inspection".
    public var phase: String
    public var done: UInt64
    public var total: UInt64
    public var hostsUp: UInt64
    public var openPorts: UInt64
}

/// One row of the device table. `mac` is an opaque id: a lowercase MAC or `ip:<IPv4>`.
public struct DeviceSummary: Codable, Sendable, Hashable, Identifiable {
    public var mac: String
    public var ip: String
    public var name: String?
    public var osGuess: String?
    public var openPorts: [UInt16]
    public var topRisk: Severity?
    public var online: Bool
    public var firstSeenMs: Int64
    public var lastSeenMs: Int64
    public var isSelf: Bool
    /// The host answers (nearly) every port: more than 256 open ports, or 90 or
    /// more of the top 100 on a quick scan. At most 256 ports are inspected.
    public var answersAllPorts: Bool = false
    /// Maker of the network adapter, from the IEEE registry entry for the MAC address.
    public var vendor: String? = nil
    /// The MAC address is randomised or set by software, so it names no maker.
    public var privateMac: Bool = false

    public var id: String { mac }
}

extension DeviceSummary {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mac = try c.decode(String.self, forKey: .mac)
        ip = try c.decode(String.self, forKey: .ip)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        osGuess = try c.decodeIfPresent(String.self, forKey: .osGuess)
        openPorts = try c.decode([UInt16].self, forKey: .openPorts)
        topRisk = try c.decodeIfPresent(Severity.self, forKey: .topRisk)
        online = try c.decode(Bool.self, forKey: .online)
        firstSeenMs = try c.decode(Int64.self, forKey: .firstSeenMs)
        lastSeenMs = try c.decode(Int64.self, forKey: .lastSeenMs)
        isSelf = try c.decodeIfPresent(Bool.self, forKey: .isSelf) ?? false
        answersAllPorts = try c.decodeIfPresent(Bool.self, forKey: .answersAllPorts) ?? false
        vendor = try c.decodeIfPresent(String.self, forKey: .vendor)
        privateMac = try c.decodeIfPresent(Bool.self, forKey: .privateMac) ?? false
    }

    /// What the Maker column shows.
    public var makerLabel: String {
        if let vendor { return vendor }
        return privateMac ? "Private address" : ""
    }
}

/// One piece of passive fingerprint evidence: something the device sent on its
/// own that this Mac heard. `source` is `tcp`, `dhcp`, `lldp`, `cdp` or `ssdp`.
public struct FingerprintEvidence: Codable, Sendable, Hashable {
    public var source: String
    public var text: String
    public var guess: String?
    public var seenMs: Int64

    /// The protocol as shown.
    public var sourceLabel: String {
        switch source {
        case "tcp": "TCP handshake"
        case "dhcp": "DHCP request"
        case "lldp": "LLDP announcement"
        case "cdp": "CDP announcement"
        case "ssdp": "SSDP (UPnP)"
        default: source
        }
    }
}

public struct DeviceNames: Codable, Sendable, Hashable {
    public var mdns: String?
    public var netbios: String?
    public var workgroup: String?
    public var rdns: String?
    public var services: [String]
    public var model: String?

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mdns = try c.decodeIfPresent(String.self, forKey: .mdns)
        netbios = try c.decodeIfPresent(String.self, forKey: .netbios)
        workgroup = try c.decodeIfPresent(String.self, forKey: .workgroup)
        rdns = try c.decodeIfPresent(String.self, forKey: .rdns)
        services = try c.decodeIfPresent([String].self, forKey: .services) ?? []
        model = try c.decodeIfPresent(String.self, forKey: .model)
    }
}

public struct PortHttp: Codable, Sendable, Hashable {
    public var status: UInt16
    public var server: String?
    public var title: String?
    public var authScheme: String?
    public var location: String?
    public var passwordForm: Bool

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        status = try c.decode(UInt16.self, forKey: .status)
        server = try c.decodeIfPresent(String.self, forKey: .server)
        title = try c.decodeIfPresent(String.self, forKey: .title)
        authScheme = try c.decodeIfPresent(String.self, forKey: .authScheme)
        location = try c.decodeIfPresent(String.self, forKey: .location)
        passwordForm = try c.decodeIfPresent(Bool.self, forKey: .passwordForm) ?? false
    }
}

public struct PortTls: Codable, Sendable, Hashable {
    public var version: String
    public var cipher: String
    public var subject: String
    public var sans: [String]
    public var issuer: String
    public var notBeforeMs: Int64
    public var notAfterMs: Int64
    public var selfSigned: Bool
    public var key: String
    public var rsaBits: UInt32?
    public var sha256: String
}

public struct PortSmb: Codable, Sendable, Hashable {
    /// SMB2 dialect codes offered (0x0311 = 3.1.1).
    public var dialects: [UInt16]
    public var smb1: Bool
    public var signingRequired: Bool
    public var guid: String?
}

/// An open port and what read-only inspection found on it.
public struct PortDetail: Codable, Sendable, Hashable, Identifiable {
    public var port: UInt16
    public var service: String
    public var version: String?
    public var banner: String?
    public var http: PortHttp?
    public var tls: PortTls?
    public var smb: PortSmb?
    /// "standard", "tls" or "nla".
    public var rdp: String?
    /// "open" (no auth) or "required".
    public var redis: String?

    public var id: UInt16 { port }
}

/// A risk found on a device, with its persistent state.
public struct DeviceRisk: Codable, Sendable, Hashable, Identifiable {
    public var checkId: String
    public var port: UInt16?
    public var severity: Severity
    public var title: String
    public var evidence: String
    public var remediation: String
    /// "open", "acknowledged" or "resolved".
    public var state: String
    public var firstSeenMs: Int64
    public var lastSeenMs: Int64

    public var id: String { "\(checkId):\(port.map(String.init) ?? "")" }
}

extension DeviceRisk {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        checkId = try c.decode(String.self, forKey: .checkId)
        port = try c.decodeIfPresent(UInt16.self, forKey: .port)
        severity = try c.decode(Severity.self, forKey: .severity)
        title = try c.decode(String.self, forKey: .title)
        evidence = try c.decode(String.self, forKey: .evidence)
        remediation = try c.decode(String.self, forKey: .remediation)
        state = try c.decode(String.self, forKey: .state)
        firstSeenMs = try c.decode(Int64.self, forKey: .firstSeenMs)
        lastSeenMs = try c.decode(Int64.self, forKey: .lastSeenMs)
    }
}

/// Full detail of one device. Fetched on demand with `get_device`.
public struct DeviceDetail: Codable, Sendable, Hashable {
    public var summary: DeviceSummary
    public var names: DeviceNames
    public var osEvidence: [String]
    public var ports: [PortDetail]
    public var risks: [DeviceRisk]
    /// The host answers (nearly) every port: more than 256 open ports, or 90 or
    /// more of the top 100 on a quick scan. At most 256 ports are inspected.
    public var answersAllPorts: Bool
    /// Passive fingerprint evidence, at most one entry per kind.
    public var fingerprints: [FingerprintEvidence]

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        fingerprints = try c.decodeIfPresent([FingerprintEvidence].self, forKey: .fingerprints) ?? []
        summary = try c.decode(DeviceSummary.self, forKey: .summary)
        names = try c.decode(DeviceNames.self, forKey: .names)
        osEvidence = try c.decodeIfPresent([String].self, forKey: .osEvidence) ?? []
        ports = try c.decode([PortDetail].self, forKey: .ports)
        risks = try c.decode([DeviceRisk].self, forKey: .risks)
        answersAllPorts = try c.decodeIfPresent(Bool.self, forKey: .answersAllPorts) ?? false
    }
}

public struct NetworksSnapshot: Codable, Sendable { public var id: UInt64?; public var networks: [ScanNetwork]; public var activeScan: ScanSummary? }
public struct ScanStarted: Codable, Sendable { public var id: UInt64?; public var scan: ScanSummary }
public struct ScanFinished: Codable, Sendable { public var scan: ScanSummary; public var network: String }
public struct DevicesSnapshot: Codable, Sendable { public var id: UInt64?; public var network: String; public var devices: [DeviceSummary] }
public struct DeviceReply: Codable, Sendable { public var id: UInt64?; public var network: String; public var device: DeviceDetail }
public struct DeviceUpdated: Codable, Sendable { public var network: String; public var device: DeviceSummary }

public enum ServerMessage: Sendable {
    case welcome(Welcome)
    case status(Status)
    case flowsSnapshot(FlowsSnapshot)
    case flowsDelta(FlowsDelta)
    case appsSnapshot(AppsSnapshot)
    case appsDelta(AppsDelta)
    case dnsEvents(DnsEvents)
    case resolverStatus(ResolverStatus)
    case finding(Finding)
    case findingsSnapshot(FindingsSnapshot)
    case findingsChanged(FindingsChanged)
    case rules(Rules)
    case ruleSaved(RuleSaved)
    case networksSnapshot(NetworksSnapshot)
    case scanStarted(ScanStarted)
    case scanProgress(ScanProgress)
    case scanFinished(ScanFinished)
    case devicesSnapshot(DevicesSnapshot)
    case device(DeviceReply)
    case deviceUpdated(DeviceUpdated)
    case engagements(EngagementsReply)
    case assessmentStatus(AssessmentStatus)
    case assessFindings(AssessFindings)
    case cveDbStatus(CveDbStatus)
    case report(ReportReply)
    case tlsiStatus(TlsiStatus)
    case caCert(CaCert)
    case exchanges(ExchangesReply)
    case headerValue(HeaderValue)
    case intelStatus(IntelStatus)
    /// Reply to `start_external` / `get_external`; pushed on the `external` topic.
    case externalPosture(ExternalPosture)
    /// Reply to `get_nis2` / `set_nis2_answer`.
    case nis2(Nis2Snapshot)
    /// Reply to `get_nis2_report`.
    case nis2Report(ReportReply)
    /// Reply to `get_ai_usage`, `start_ai_sample`, `stop_ai_sample`, `delete_ai_sample` and `set_ai_approved`.
    case aiUsage(AiUsageView)
    /// Reply to `list_capture_interfaces`.
    case captureInterfaces(CaptureInterfaces)
    /// Reply to `get_ai_usage_report`.
    case aiUsageReport(ReportReply)
    /// Replies of the result import (`import_begin`, `import_finish`, `import_commit`, `get_imports`).
    case importSession(ImportSession)
    case importPreview(ImportPreview)
    case importResult(ImportResult)
    case imports(Imports)
    case ok(Pong)
    case pong(Pong)
    case error(ErrorMsg)
    case unknown(String)

    /// Correlation id of a reply.
    public var replyID: UInt64? {
        switch self {
        case .findingsSnapshot(let m): m.id
        case .rules(let m): m.id
        case .ruleSaved(let m): m.id
        case .networksSnapshot(let m): m.id
        case .scanStarted(let m): m.id
        case .devicesSnapshot(let m): m.id
        case .device(let m): m.id
        case .resolverStatus(let m): m.id
        case .engagements(let m): m.id
        case .assessmentStatus(let m): m.id
        case .assessFindings(let m): m.id
        case .cveDbStatus(let m): m.id
        case .report(let m): m.id
        case .tlsiStatus(let m): m.id
        case .caCert(let m): m.id
        case .exchanges(let m): m.id
        case .headerValue(let m): m.id
        case .intelStatus(let m): m.id
        case .externalPosture(let m): m.id
        case .nis2(let m): m.id
        case .nis2Report(let m): m.id
        case .aiUsage(let m): m.id
        case .captureInterfaces(let m): m.id
        case .aiUsageReport(let m): m.id
        case .importSession(let m): m.id
        case .importPreview(let m): m.id
        case .importResult(let m): m.id
        case .imports(let m): m.id
        case .ok(let m), .pong(let m): m.id
        case .error(let m): m.id
        default: nil
        }
    }
}

extension ServerMessage: Decodable {
    private struct TypeTag: Decodable { var type: String }

    public init(from decoder: Decoder) throws {
        let tag = try TypeTag(from: decoder).type
        switch tag {
        case "welcome": self = .welcome(try Welcome(from: decoder))
        case "status": self = .status(try Status(from: decoder))
        case "flows_snapshot": self = .flowsSnapshot(try FlowsSnapshot(from: decoder))
        case "flows_delta": self = .flowsDelta(try FlowsDelta(from: decoder))
        case "apps_snapshot": self = .appsSnapshot(try AppsSnapshot(from: decoder))
        case "apps_delta": self = .appsDelta(try AppsDelta(from: decoder))
        case "dns_events": self = .dnsEvents(try DnsEvents(from: decoder))
        case "resolver_status": self = .resolverStatus(try ResolverStatus(from: decoder))
        case "finding": self = .finding(try Finding(from: decoder))
        case "findings_snapshot": self = .findingsSnapshot(try FindingsSnapshot(from: decoder))
        case "findings_changed": self = .findingsChanged(try FindingsChanged(from: decoder))
        case "rules": self = .rules(try Rules(from: decoder))
        case "rule_saved": self = .ruleSaved(try RuleSaved(from: decoder))
        case "networks_snapshot": self = .networksSnapshot(try NetworksSnapshot(from: decoder))
        case "scan_started": self = .scanStarted(try ScanStarted(from: decoder))
        case "scan_progress": self = .scanProgress(try ScanProgress(from: decoder))
        case "scan_finished": self = .scanFinished(try ScanFinished(from: decoder))
        case "devices_snapshot": self = .devicesSnapshot(try DevicesSnapshot(from: decoder))
        case "device": self = .device(try DeviceReply(from: decoder))
        case "device_updated": self = .deviceUpdated(try DeviceUpdated(from: decoder))
        case "engagements": self = .engagements(try EngagementsReply(from: decoder))
        case "assessment_status": self = .assessmentStatus(try AssessmentStatus(from: decoder))
        case "findings": self = .assessFindings(try AssessFindings(from: decoder))
        case "cve_db_status": self = .cveDbStatus(try CveDbStatus(from: decoder))
        case "report": self = .report(try ReportReply(from: decoder))
        case "tlsi_status": self = .tlsiStatus(try TlsiStatus(from: decoder))
        case "ca_cert": self = .caCert(try CaCert(from: decoder))
        case "exchanges": self = .exchanges(try ExchangesReply(from: decoder))
        case "header_value": self = .headerValue(try HeaderValue(from: decoder))
        case "intel_status": self = .intelStatus(try IntelStatus(from: decoder))
        case "external_posture": self = .externalPosture(try ExternalPosture(from: decoder))
        case "nis2": self = .nis2(try Nis2Snapshot(from: decoder))
        case "nis2_report": self = .nis2Report(try ReportReply(from: decoder))
        case "ai_usage": self = .aiUsage(try AiUsageView(from: decoder))
        case "capture_interfaces": self = .captureInterfaces(try CaptureInterfaces(from: decoder))
        case "ai_usage_report": self = .aiUsageReport(try ReportReply(from: decoder))
        case "import_session": self = .importSession(try ImportSession(from: decoder))
        case "import_preview": self = .importPreview(try ImportPreview(from: decoder))
        case "import_result": self = .importResult(try ImportResult(from: decoder))
        case "imports": self = .imports(try Imports(from: decoder))
        case "ok": self = .ok(try Pong(from: decoder))
        case "pong": self = .pong(try Pong(from: decoder))
        case "error": self = .error(try ErrorMsg(from: decoder))
        default: self = .unknown(tag)
        }
    }

    public static func decode(_ data: Data) throws -> ServerMessage {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return try d.decode(ServerMessage.self, from: data)
    }
}

/// Client → daemon messages. Encoded by hand so field names match the
/// daemon exactly (it rejects unknown fields).
public enum ClientMessage: Sendable {
    case hello(client: String)
    case subscribe(id: UInt64, topics: [Topic])
    case unsubscribe(id: UInt64, topics: [Topic])
    case getApps(id: UInt64, windowSecs: UInt32)
    case ping(id: UInt64)
    case getFindings(id: UInt64, limit: UInt32)
    case ackFindings(id: UInt64, ids: [UInt64], all: Bool)
    case deleteFindings(id: UInt64, ids: [UInt64], all: Bool)
    case getRules(id: UInt64)
    case saveRule(id: UInt64, rule: RuleSpec)
    case deleteRule(id: UInt64, ruleId: UInt64)
    case getNetworks(id: UInt64)
    /// `expectedNetwork`: the remembered network's key, or nil for one never scanned.
    case startScan(id: UInt64, target: String, interface: String, profile: String, expectedNetwork: String?)
    case cancelScan(id: UInt64, scanId: UInt64)
    case getDevices(id: UInt64, network: String)
    case getDevice(id: UInt64, network: String, mac: String)
    case forgetDevice(id: UInt64, network: String, mac: String)
    case renameNetwork(id: UInt64, network: String, name: String)
    case setResolver(id: UInt64, enabled: Bool)
    case getResolver(id: UInt64)
    case listEngagements(id: UInt64)
    case createEngagement(id: UInt64, draft: EngagementDraft)
    case closeEngagement(id: UInt64, engagementId: String)
    case setIntrusive(id: UInt64, engagementId: String, checks: [String])
    case startAssessment(id: UInt64, engagementId: String, devices: [String])
    case cancelAssessment(id: UInt64)
    /// Without `offset` and `limit` the reply is the whole list (what a daemon without `import` understands).
    case getAssessFindings(id: UInt64, engagementId: String, offset: UInt32? = nil, limit: UInt32? = nil)
    case acknowledgeFinding(id: UInt64, engagementId: String, key: String)
    /// `nvdApiKey` is optional and is sent in this one request only. Never log it.
    case updateCveDb(id: UInt64, nvdApiKey: String?)
    case cancelCveUpdate(id: UInt64)
    case getCveDbStatus(id: UInt64)
    case getReport(id: UInt64, engagementId: String)
    case getTlsiStatus(id: UInt64)
    case createCa(id: UInt64)
    case removeCa(id: UInt64)
    case exportCaCert(id: UInt64)
    case setInspectedApps(id: UInt64, apps: [String])
    case setBypassDomains(id: UInt64, domains: [String])
    /// `limit` is 1...1000; `sinceId` returns only newer exchanges.
    case getExchanges(id: UInt64, appKey: String?, host: String?, sinceId: UInt64?, limit: UInt32)
    case revealHeader(id: UInt64, exchangeId: UInt64, name: String)
    case clearExchanges(id: UInt64)
    case getIntelStatus(id: UInt64)
    /// `abuseChKey` is optional and is sent in this one request only. Never log it.
    case updateIntel(id: UInt64, abuseChKey: String?)
    case cancelIntelUpdate(id: UInt64)
    case startExternal(id: UInt64, engagementId: String)
    case cancelExternal(id: UInt64)
    case getExternal(id: UInt64, engagementId: String)
    /// `update_engagement` with only `domains` and `public_addresses` (each replaces the stored list).
    /// Send only to a daemon with the `external` capability.
    case updateExternalScope(id: UInt64, engagementId: String, domains: [String], publicAddresses: [String])
    // Import of Nmap and Nessus results. Send only to a daemon with the `import` capability.
    /// Opens a session for one file; replies `import_session`.
    /// The NIS2 messages go only to a daemon with the `nis2` capability.
    case getNis2(id: UInt64, engagementID: String)
    /// `answer: nil` clears the answer (encoded as `"answer": null`).
    case setNis2Answer(id: UInt64, engagementID: String, controlID: String, answer: Nis2Answer?)
    case getNis2Report(id: UInt64, engagementID: String)
    // AI usage sample. Send only to a daemon with the `ai_usage` capability.
    /// Only the sample named by `sampleId` comes with its rows.
    case getAiUsage(id: UInt64, engagementId: String, sampleId: String?)
    case listCaptureInterfaces(id: UInt64)
    case startAiSample(id: UInt64, engagementId: String, interface: String, durationS: UInt32)
    case stopAiSample(id: UInt64)
    case deleteAiSample(id: UInt64, engagementId: String, sampleId: String)
    /// `approved: nil` is "not set" (encoded as `"approved": null`).
    case setAiApproved(id: UInt64, engagementId: String, serviceId: String, approved: Bool?)
    case getAiUsageReport(id: UInt64, engagementId: String, sampleId: String, showDeviceNames: Bool)
    case importBegin(id: UInt64, engagementId: String, tool: ImportTool, fileName: String, fileSha256: String,
                     minSeverity: Severity, scanner: String?, scanStartedMs: Int64?, scanEndedMs: Int64?)
    /// At most 512 hosts.
    case importBatch(id: UInt64, importId: UInt64, hosts: [ImportHost])
    /// Ends the batches; replies `import_preview`.
    /// The scanner and times are what the full pass found; each present one replaces the value from `importBegin`.
    case importFinish(id: UInt64, importId: UInt64, hostsIpv6: UInt32,
                      scanner: String? = nil, scanStartedMs: Int64? = nil, scanEndedMs: Int64? = nil)
    case importCommit(id: UInt64, importId: UInt64)
    case importCancel(id: UInt64, importId: UInt64)
    case rematchImports(id: UInt64, engagementId: String)
    case removeImport(id: UInt64, engagementId: String, tool: ImportTool)
    case getImports(id: UInt64, engagementId: String)

    public static let protocolVersion: UInt32 = 1

    public func encoded() throws -> Data {
        let obj: [String: Any] = switch self {
        case .hello(let client):
            ["type": "hello", "protocol": Self.protocolVersion, "encodings": ["json"], "client": client]
        case .subscribe(let id, let topics):
            ["type": "subscribe", "id": id, "topics": topics.map(\.rawValue)]
        case .unsubscribe(let id, let topics):
            ["type": "unsubscribe", "id": id, "topics": topics.map(\.rawValue)]
        case .getApps(let id, let windowSecs):
            ["type": "get_apps", "id": id, "window_secs": windowSecs]
        case .ping(let id):
            ["type": "ping", "id": id]
        case .getFindings(let id, let limit):
            ["type": "get_findings", "id": id, "limit": limit]
        case .ackFindings(let id, let ids, let all):
            ["type": "ack_findings", "id": id, "finding_ids": ids, "all": all]
        case .deleteFindings(let id, let ids, let all):
            ["type": "delete_findings", "id": id, "finding_ids": ids, "all": all]
        case .getRules(let id):
            ["type": "get_rules", "id": id]
        case .saveRule(let id, let rule):
            ["type": "save_rule", "id": id, "rule": rule.jsonObject]
        case .deleteRule(let id, let ruleId):
            ["type": "delete_rule", "id": id, "rule_id": ruleId]
        case .getNetworks(let id):
            ["type": "get_networks", "id": id]
        case .startScan(let id, let target, let interface, let profile, let expected):
            ["type": "start_scan", "id": id, "target": target, "interface": interface, "profile": profile]
                .merging(expected.map { ["expected_network": $0] } ?? [:]) { a, _ in a }
        case .cancelScan(let id, let scanId):
            ["type": "cancel_scan", "id": id, "scan_id": scanId]
        case .getDevices(let id, let network):
            ["type": "get_devices", "id": id, "network": network]
        case .getDevice(let id, let network, let mac):
            ["type": "get_device", "id": id, "network": network, "mac": mac]
        case .forgetDevice(let id, let network, let mac):
            ["type": "forget_device", "id": id, "network": network, "mac": mac]
        case .renameNetwork(let id, let network, let name):
            ["type": "rename_network", "id": id, "network": network, "name": name]
        case .setResolver(let id, let enabled):
            ["type": "set_resolver", "id": id, "enabled": enabled]
        case .getResolver(let id):
            ["type": "get_resolver", "id": id]
        case .listEngagements(let id):
            ["type": "list_engagements", "id": id]
        case .createEngagement(let id, let d):
            d.jsonObject.merging(["type": "create_engagement", "id": id]) { a, _ in a }
        case .closeEngagement(let id, let eid):
            ["type": "close_engagement", "id": id, "engagement_id": eid]
        case .setIntrusive(let id, let eid, let checks):
            ["type": "set_intrusive", "id": id, "engagement_id": eid, "checks": checks]
        case .startAssessment(let id, let eid, let devices):
            ["type": "start_assessment", "id": id, "engagement_id": eid, "devices": devices]
        case .cancelAssessment(let id):
            ["type": "cancel_assessment", "id": id]
        case .getAssessFindings(let id, let eid, let offset, let limit):
            ["type": "get_assess_findings", "id": id, "engagement_id": eid]
                .merging(offset.map { ["offset": $0] } ?? [:]) { a, _ in a }
                .merging(limit.map { ["limit": $0] } ?? [:]) { a, _ in a }
        case .acknowledgeFinding(let id, let eid, let key):
            ["type": "acknowledge_finding", "id": id, "engagement_id": eid, "key": key]
        case .updateCveDb(let id, let key):
            ["type": "update_cve_db", "id": id].merging(key.map { ["nvd_api_key": $0] } ?? [:]) { a, _ in a }
        case .cancelCveUpdate(let id):
            ["type": "cancel_cve_update", "id": id]
        case .getCveDbStatus(let id):
            ["type": "get_cve_db_status", "id": id]
        case .getReport(let id, let eid):
            ["type": "get_report", "id": id, "engagement_id": eid]
        case .getTlsiStatus(let id):
            ["type": "get_tlsi_status", "id": id]
        case .createCa(let id):
            ["type": "create_ca", "id": id]
        case .removeCa(let id):
            ["type": "remove_ca", "id": id]
        case .exportCaCert(let id):
            ["type": "export_ca_cert", "id": id]
        case .setInspectedApps(let id, let apps):
            ["type": "set_inspected_apps", "id": id, "apps": apps]
        case .setBypassDomains(let id, let domains):
            ["type": "set_bypass_domains", "id": id, "domains": domains]
        case .getExchanges(let id, let appKey, let host, let sinceId, let limit):
            ["type": "get_exchanges", "id": id, "limit": limit]
                .merging(appKey.map { ["app_key": $0] } ?? [:]) { a, _ in a }
                .merging(host.map { ["host": $0] } ?? [:]) { a, _ in a }
                .merging(sinceId.map { ["since_id": $0] } ?? [:]) { a, _ in a }
        case .revealHeader(let id, let exchangeId, let name):
            ["type": "reveal_header", "id": id, "exchange_id": exchangeId, "name": name]
        case .clearExchanges(let id):
            ["type": "clear_exchanges", "id": id]
        case .getIntelStatus(let id):
            ["type": "get_intel_status", "id": id]
        case .updateIntel(let id, let key):
            ["type": "update_intel", "id": id].merging(key.map { ["abuse_ch_key": $0] } ?? [:]) { a, _ in a }
        case .cancelIntelUpdate(let id):
            ["type": "cancel_intel_update", "id": id]
        case .startExternal(let id, let eid):
            ["type": "start_external", "id": id, "engagement_id": eid]
        case .cancelExternal(let id):
            ["type": "cancel_external", "id": id]
        case .getExternal(let id, let eid):
            ["type": "get_external", "id": id, "engagement_id": eid]
        case .updateExternalScope(let id, let eid, let domains, let addresses):
            ["type": "update_engagement", "id": id, "engagement_id": eid,
             "domains": domains, "public_addresses": addresses]
        case .getNis2(let id, let eid):
            ["type": "get_nis2", "id": id, "engagement_id": eid]
        case .setNis2Answer(let id, let eid, let cid, let answer):
            ["type": "set_nis2_answer", "id": id, "engagement_id": eid, "control_id": cid,
             "answer": answer?.wireObject ?? NSNull()]
        case .getNis2Report(let id, let eid):
            ["type": "get_nis2_report", "id": id, "engagement_id": eid]
        case .getAiUsage(let id, let eid, let sid):
            ["type": "get_ai_usage", "id": id, "engagement_id": eid]
                .merging(sid.map { ["sample_id": $0] } ?? [:]) { a, _ in a }
        case .listCaptureInterfaces(let id):
            ["type": "list_capture_interfaces", "id": id]
        case .startAiSample(let id, let eid, let interface, let duration):
            ["type": "start_ai_sample", "id": id, "engagement_id": eid, "interface": interface,
             "duration_s": duration]
        case .stopAiSample(let id):
            ["type": "stop_ai_sample", "id": id]
        case .deleteAiSample(let id, let eid, let sid):
            ["type": "delete_ai_sample", "id": id, "engagement_id": eid, "sample_id": sid]
        case .setAiApproved(let id, let eid, let service, let approved):
            ["type": "set_ai_approved", "id": id, "engagement_id": eid, "service_id": service,
             "approved": approved.map { $0 as Any } ?? NSNull()]
        case .getAiUsageReport(let id, let eid, let sid, let names):
            ["type": "get_ai_usage_report", "id": id, "engagement_id": eid, "sample_id": sid,
             "show_device_names": names]
        case .importBegin(let id, let eid, let tool, let fileName, let sha, let minSeverity,
                          let scanner, let started, let ended):
            ["type": "import_begin", "id": id, "engagement_id": eid, "tool": tool.rawValue,
             "file_name": fileName, "file_sha256": sha, "min_severity": minSeverity.forRule.rawValue]
                .merging(scanner.map { ["scanner": $0] } ?? [:]) { a, _ in a }
                .merging(started.map { ["scan_started_ms": $0] } ?? [:]) { a, _ in a }
                .merging(ended.map { ["scan_ended_ms": $0] } ?? [:]) { a, _ in a }
        case .importBatch(let id, let importId, let hosts):
            ["type": "import_batch", "id": id, "import_id": importId,
             "hosts": try JSONSerialization.jsonObject(with: JSONEncoder().encode(hosts))]
        case .importFinish(let id, let importId, let ipv6, let scanner, let started, let ended):
            ["type": "import_finish", "id": id, "import_id": importId, "hosts_ipv6": ipv6]
                .merging(scanner.map { ["scanner": $0] } ?? [:]) { a, _ in a }
                .merging(started.map { ["scan_started_ms": $0] } ?? [:]) { a, _ in a }
                .merging(ended.map { ["scan_ended_ms": $0] } ?? [:]) { a, _ in a }
        case .importCommit(let id, let importId):
            ["type": "import_commit", "id": id, "import_id": importId]
        case .importCancel(let id, let importId):
            ["type": "import_cancel", "id": id, "import_id": importId]
        case .rematchImports(let id, let eid):
            ["type": "rematch_imports", "id": id, "engagement_id": eid]
        case .removeImport(let id, let eid, let tool):
            ["type": "remove_import", "id": id, "engagement_id": eid, "tool": tool.rawValue]
        case .getImports(let id, let eid):
            ["type": "get_imports", "id": id, "engagement_id": eid]
        }
        return try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    }
}

/// Prints only the message type, so a request can never leak its contents (the NVD API key,
/// the abuse.ch Auth-Key)
/// into a log or a debugger line.
extension ClientMessage: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        guard let data = try? encoded(),
              let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let t = o["type"] as? String else { return "ClientMessage" }
        return "ClientMessage(\(t))"
    }
    public var debugDescription: String { description }
}

// MARK: Assessment

public enum EngagementState: String, Codable, Sendable, Hashable { case active, closed }

public enum AssessConfidence: String, Codable, Sendable, Hashable, CaseIterable {
    case potential, likely, confirmed

    /// An unknown value from a newer daemon counts as needing confirmation.
    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = AssessConfidence(rawValue: raw) ?? .potential
    }
}

public struct Engagement: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var client: String
    public var scope: [String]
    public var authorisedBy: String
    public var authorisationNote: String?
    public var startsMs: Int64
    public var endsMs: Int64
    public var intrusive: [String]
    public var createdMs: Int64
    public var state: EngagementState
    /// Public DNS names for the external checks (empty from a daemon without `external`).
    public var domains: [String]
    /// Public IPv4 addresses for the external lookups (empty from a daemon without `external`).
    public var publicAddresses: [String]

    public init(id: String, client: String, scope: [String], authorisedBy: String, authorisationNote: String? = nil,
                startsMs: Int64, endsMs: Int64, intrusive: [String] = [], createdMs: Int64 = 0,
                state: EngagementState = .active, domains: [String] = [], publicAddresses: [String] = []) {
        self.id = id; self.client = client; self.scope = scope; self.authorisedBy = authorisedBy
        self.authorisationNote = authorisationNote; self.startsMs = startsMs; self.endsMs = endsMs
        self.intrusive = intrusive; self.createdMs = createdMs; self.state = state
        self.domains = domains; self.publicAddresses = publicAddresses
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        client = try c.decode(String.self, forKey: .client)
        scope = try c.decode([String].self, forKey: .scope)
        authorisedBy = try c.decode(String.self, forKey: .authorisedBy)
        authorisationNote = try c.decodeIfPresent(String.self, forKey: .authorisationNote)
        startsMs = try c.decode(Int64.self, forKey: .startsMs)
        endsMs = try c.decode(Int64.self, forKey: .endsMs)
        intrusive = try c.decodeIfPresent([String].self, forKey: .intrusive) ?? []
        createdMs = try c.decodeIfPresent(Int64.self, forKey: .createdMs) ?? 0
        state = try c.decodeIfPresent(EngagementState.self, forKey: .state) ?? .active
        domains = try c.decodeIfPresent([String].self, forKey: .domains) ?? []
        publicAddresses = try c.decodeIfPresent([String].self, forKey: .publicAddresses) ?? []
    }
}

/// What the create form sends (`create_engagement`).
public struct EngagementDraft: Sendable, Hashable {
    public var client: String
    public var scope: [String]
    public var authorisedBy: String
    public var note: String?
    public var startsMs: Int64
    public var endsMs: Int64
    public var intrusive: [String]
    /// Sent only when not empty, so a daemon without `external` never sees the key.
    public var domains: [String]
    /// Sent only when not empty, so a daemon without `external` never sees the key.
    public var publicAddresses: [String]

    public init(client: String, scope: [String], authorisedBy: String, note: String? = nil,
                startsMs: Int64, endsMs: Int64, intrusive: [String] = [],
                domains: [String] = [], publicAddresses: [String] = []) {
        self.client = client; self.scope = scope; self.authorisedBy = authorisedBy; self.note = note
        self.startsMs = startsMs; self.endsMs = endsMs; self.intrusive = intrusive
        self.domains = domains; self.publicAddresses = publicAddresses
    }

    var jsonObject: [String: Any] {
        var o: [String: Any] = [
            "client": client, "scope": scope, "authorised_by": authorisedBy,
            "starts_ms": startsMs, "ends_ms": endsMs, "intrusive": intrusive,
        ]
        if let note, !note.isEmpty { o["note"] = note }
        if !domains.isEmpty { o["domains"] = domains }
        if !publicAddresses.isEmpty { o["public_addresses"] = publicAddresses }
        return o
    }
}

public struct AssessFinding: Codable, Sendable, Hashable, Identifiable {
    public var checkId: String
    public var port: UInt16?
    public var severity: Severity
    public var title: String
    public var evidence: String
    public var remediation: String
    public var deviceIp: String
    public var deviceMac: String
    public var cveId: String?
    public var cvss: Float?
    public var kev: Bool
    /// EPSS probability of exploitation in the next 30 days, 0 to 1.
    public var epss: Float?
    public var epssPercentile: Float?
    public var confidence: AssessConfidence
    /// "open", "acknowledged" or "resolved".
    public var state: String
    public var firstSeenMs: Int64
    public var lastSeenMs: Int64
    public var sources: [String]
    /// CVE ids an imported finding names; empty for device checks and from older daemons.
    public var cves: [String]

    public init(checkId: String, port: UInt16? = nil, severity: Severity, title: String, evidence: String = "",
                remediation: String = "", deviceIp: String, deviceMac: String = "", cveId: String? = nil,
                cvss: Float? = nil, kev: Bool = false, epss: Float? = nil, epssPercentile: Float? = nil,
                confidence: AssessConfidence, state: String = "open",
                firstSeenMs: Int64 = 0, lastSeenMs: Int64 = 0, sources: [String] = [], cves: [String] = []) {
        self.checkId = checkId; self.port = port; self.severity = severity; self.title = title
        self.evidence = evidence; self.remediation = remediation; self.deviceIp = deviceIp
        self.deviceMac = deviceMac; self.cveId = cveId; self.cvss = cvss; self.kev = kev
        self.epss = epss; self.epssPercentile = epssPercentile
        self.confidence = confidence; self.state = state; self.firstSeenMs = firstSeenMs
        self.lastSeenMs = lastSeenMs; self.sources = sources; self.cves = cves
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        checkId = try c.decode(String.self, forKey: .checkId)
        port = try c.decodeIfPresent(UInt16.self, forKey: .port)
        severity = try c.decode(Severity.self, forKey: .severity)
        title = try c.decode(String.self, forKey: .title)
        evidence = try c.decodeIfPresent(String.self, forKey: .evidence) ?? ""
        remediation = try c.decodeIfPresent(String.self, forKey: .remediation) ?? ""
        deviceIp = try c.decode(String.self, forKey: .deviceIp)
        deviceMac = try c.decodeIfPresent(String.self, forKey: .deviceMac) ?? ""
        cveId = try c.decodeIfPresent(String.self, forKey: .cveId)
        cvss = try c.decodeIfPresent(Float.self, forKey: .cvss)
        kev = try c.decodeIfPresent(Bool.self, forKey: .kev) ?? false
        epss = try c.decodeIfPresent(Float.self, forKey: .epss)
        epssPercentile = try c.decodeIfPresent(Float.self, forKey: .epssPercentile)
        confidence = try c.decodeIfPresent(AssessConfidence.self, forKey: .confidence) ?? .potential
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? "open"
        firstSeenMs = try c.decodeIfPresent(Int64.self, forKey: .firstSeenMs) ?? 0
        lastSeenMs = try c.decodeIfPresent(Int64.self, forKey: .lastSeenMs) ?? 0
        sources = try c.decodeIfPresent([String].self, forKey: .sources) ?? []
        cves = try c.decodeIfPresent([String].self, forKey: .cves) ?? []
    }

    /// The key `acknowledge_finding` expects (mirrors `ProtoFinding::key()` in the daemon).
    public var key: String {
        let p = port.map(String.init) ?? "0"
        if let cveId { return "\(deviceIp)|\(p)|cve|\(cveId)" }
        return "\(deviceIp)|\(p)|check|\(checkId)"
    }

    public var id: String { key }
    public var isAcknowledged: Bool { state == "acknowledged" }

    private static let posix = Locale(identifier: "en_US_POSIX")

    /// The remediation text as steps, one per non-empty line (older findings have one).
    public var remediationSteps: [String] {
        remediation.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// Handle before the others: known exploited, or EPSS at or above 10% (the report's rule).
    public var fixFirst: Bool { kev || (epss ?? 0) >= 0.10 }

    /// "EPSS 94.4%", the same text as the report; nil without a score.
    public var epssLabel: String? {
        guard let epss else { return nil }
        return "EPSS " + String(format: "%.1f%%", locale: Self.posix, Double(epss) * 100)
    }

    /// "94.4% (99.9th percentile)" for the detail row; nil without a score. The percentile is
    /// cut, not rounded, to one decimal so that a score just below the top never reads 100.0th.
    public var epssDetail: String? {
        guard let epss else { return nil }
        var text = String(format: "%.1f%%", locale: Self.posix, Double(epss) * 100)
        if let p = epssPercentile {
            let tenths = Int((Double(p) * 100_000).rounded()) / 100
            text += String(format: " (%d.%dth percentile)", locale: Self.posix, tenths / 10, tenths % 10)
        }
        return text
    }
}

public struct EngagementsReply: Codable, Sendable { public var id: UInt64?; public var items: [Engagement] }
public struct AssessFindings: Codable, Sendable {
    public var id: UInt64?
    public var engagementId: String
    public var items: [AssessFinding]
    /// How many findings the engagement has; only in a reply to a paged request.
    public var total: UInt32?
}
public struct AssessmentStatus: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var engagementId: String
    /// "running", "done" or "cancelled".
    public var state: String
    public var deviceDone: UInt32
    public var deviceTotal: UInt32
    public var findingCount: UInt32

    public init(id: UInt64? = nil, engagementId: String, state: String, deviceDone: UInt32,
                deviceTotal: UInt32, findingCount: UInt32) {
        self.id = id; self.engagementId = engagementId; self.state = state
        self.deviceDone = deviceDone; self.deviceTotal = deviceTotal; self.findingCount = findingCount
    }

    public var isRunning: Bool { state == "running" }
}
public struct CveDbStatus: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var cves: UInt64
    public var kev: UInt64
    public var nvdLastMs: Int64?
    public var kevLastMs: Int64?
    /// Number of EPSS scores loaded (0 when the daemon sends none).
    public var epss: UInt64
    public var epssLastMs: Int64?
    /// Why the last EPSS download failed, when it did.
    public var epssError: String?
    public var updating: Bool
    public var progress: String?
    /// NVD records fetched / expected so far in the running update.
    public var progressDone: UInt64?
    public var progressTotal: UInt64?
    /// Estimated seconds until the NVD download finishes.
    public var etaSecs: UInt64?

    public init(id: UInt64? = nil, cves: UInt64, kev: UInt64, nvdLastMs: Int64? = nil, kevLastMs: Int64? = nil,
                epss: UInt64 = 0, epssLastMs: Int64? = nil, epssError: String? = nil, updating: Bool = false, progress: String? = nil,
                progressDone: UInt64? = nil, progressTotal: UInt64? = nil, etaSecs: UInt64? = nil) {
        self.id = id; self.cves = cves; self.kev = kev; self.nvdLastMs = nvdLastMs
        self.kevLastMs = kevLastMs; self.updating = updating; self.progress = progress
        self.progressDone = progressDone; self.progressTotal = progressTotal; self.etaSecs = etaSecs
        self.epss = epss; self.epssLastMs = epssLastMs; self.epssError = epssError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UInt64.self, forKey: .id)
        cves = try c.decode(UInt64.self, forKey: .cves)
        kev = try c.decode(UInt64.self, forKey: .kev)
        nvdLastMs = try c.decodeIfPresent(Int64.self, forKey: .nvdLastMs)
        kevLastMs = try c.decodeIfPresent(Int64.self, forKey: .kevLastMs)
        epss = try c.decodeIfPresent(UInt64.self, forKey: .epss) ?? 0
        epssLastMs = try c.decodeIfPresent(Int64.self, forKey: .epssLastMs)
        epssError = try c.decodeIfPresent(String.self, forKey: .epssError)
        updating = try c.decode(Bool.self, forKey: .updating)
        progress = try c.decodeIfPresent(String.self, forKey: .progress)
        progressDone = try c.decodeIfPresent(UInt64.self, forKey: .progressDone)
        progressTotal = try c.decodeIfPresent(UInt64.self, forKey: .progressTotal)
        etaSecs = try c.decodeIfPresent(UInt64.self, forKey: .etaSecs)
    }
}
public struct ReportReply: Codable, Sendable { public var id: UInt64?; public var html: String }

// MARK: AI usage

/// One AI service of the catalogue. `kind` is `chat`, `api`, `coding` or `other`.
public struct AiService: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var vendor: String
    public var kind: String

    public init(id: String, name: String, vendor: String, kind: String) {
        self.id = id; self.name = name; self.vendor = vendor; self.kind = kind
    }
}

/// Totals of a whole run.
public struct AiTotals: Codable, Sendable, Hashable {
    public var devices: UInt64
    public var connectionsSeen: UInt64
    public var connectionsMatched: UInt64
    public var overLimit: UInt64
    public var ipv6Unattributed: UInt64
    public var sharedAddress: UInt64
    public var captureDropped: UInt64

    public init(devices: UInt64 = 0, connectionsSeen: UInt64 = 0, connectionsMatched: UInt64 = 0,
                overLimit: UInt64 = 0, ipv6Unattributed: UInt64 = 0, sharedAddress: UInt64 = 0,
                captureDropped: UInt64 = 0) {
        self.devices = devices; self.connectionsSeen = connectionsSeen
        self.connectionsMatched = connectionsMatched; self.overLimit = overLimit
        self.ipv6Unattributed = ipv6Unattributed; self.sharedAddress = sharedAddress
        self.captureDropped = captureDropped
    }
}

/// One device's use of one service. `device` is a MAC, or an IPv4 address behind a router.
public struct AiRow: Codable, Sendable, Hashable {
    public var device: String
    public var name: String?
    public var ip: String
    public var serviceId: String
    public var connections: UInt64
    public var lookups: UInt64
    public var bytesUp: UInt64
    public var bytesDown: UInt64
    public var firstMs: Int64
    public var lastMs: Int64

    public init(device: String, name: String? = nil, ip: String, serviceId: String, connections: UInt64,
                lookups: UInt64, bytesUp: UInt64, bytesDown: UInt64, firstMs: Int64, lastMs: Int64) {
        self.device = device; self.name = name; self.ip = ip; self.serviceId = serviceId
        self.connections = connections; self.lookups = lookups; self.bytesUp = bytesUp
        self.bytesDown = bytesDown; self.firstMs = firstMs; self.lastMs = lastMs
    }
}

/// One saved sample. `state` is `running`, `done`, `stopped` or `interrupted`.
public struct AiSample: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var interface: String
    public var startedMs: Int64
    public var endedMs: Int64?
    public var plannedEndMs: Int64
    public var state: String
    public var byAddressOnly: Bool
    public var totals: AiTotals
    /// Empty unless `get_ai_usage` named this sample; the daemon may leave rows out.
    public var rows: [AiRow]
    /// How many rows the sample has, whether or not they are sent.
    public var rowsTotal: UInt64

    public init(id: String, interface: String, startedMs: Int64, endedMs: Int64? = nil, plannedEndMs: Int64,
                state: String, byAddressOnly: Bool, totals: AiTotals, rows: [AiRow], rowsTotal: UInt64) {
        self.id = id; self.interface = interface; self.startedMs = startedMs; self.endedMs = endedMs
        self.plannedEndMs = plannedEndMs; self.state = state; self.byAddressOnly = byAddressOnly
        self.totals = totals; self.rows = rows; self.rowsTotal = rowsTotal
    }
}

/// The sample in progress, of this or another engagement.
public struct AiRunning: Codable, Sendable, Hashable {
    public var sampleId: String
    public var engagementId: String
    public var interface: String
    public var startedMs: Int64
    public var plannedEndMs: Int64
    public var totals: AiTotals

    public init(sampleId: String, engagementId: String, interface: String, startedMs: Int64,
                plannedEndMs: Int64, totals: AiTotals) {
        self.sampleId = sampleId; self.engagementId = engagementId; self.interface = interface
        self.startedMs = startedMs; self.plannedEndMs = plannedEndMs; self.totals = totals
    }
}

/// An engagement's AI usage: its samples (newest first), approvals and the running sample.
public struct AiUsageView: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var engagementId: String
    public var catalogueVersion: String
    /// `draft` while the service catalogue has not been reviewed.
    public var catalogueStatus: String
    public var services: [AiService]
    /// Service id to the client's answer; an absent service is not set.
    public var approved: [String: Bool]
    public var samples: [AiSample]
    public var running: AiRunning?
    /// Why samples cannot be read or started, when they cannot.
    public var unavailable: String?

    public init(id: UInt64? = nil, engagementId: String, catalogueVersion: String, catalogueStatus: String,
                services: [AiService], approved: [String: Bool], samples: [AiSample],
                running: AiRunning? = nil, unavailable: String? = nil) {
        self.id = id; self.engagementId = engagementId; self.catalogueVersion = catalogueVersion
        self.catalogueStatus = catalogueStatus; self.services = services; self.approved = approved
        self.samples = samples; self.running = running; self.unavailable = unavailable
    }
}

/// An interface a sample can run on.
public struct CaptureInterface: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var description: String?
    public var wired: Bool
    /// A mirror port adapter usually has none.
    public var hasAddress: Bool
    public var id: String { name }
}

public struct CaptureInterfaces: Codable, Sendable {
    public var id: UInt64?
    public var interfaces: [CaptureInterface]
}

// MARK: TLS inspection

public enum TlsiCaState: String, Codable, Sendable, Hashable {
    case missing, present
    /// A value from a newer daemon: treated as no usable CA.
    case unknown

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = TlsiCaState(rawValue: raw) ?? .unknown
    }
}

/// An app and host pair (pinned, or a server that cannot be decrypted).
public struct TlsiHostRef: Codable, Sendable, Hashable {
    public var appKey: String
    public var host: String
    public init(appKey: String, host: String) { self.appKey = appKey; self.host = host }
}

public struct TlsiCertError: Codable, Sendable, Hashable {
    public var appKey: String
    public var host: String
    public var reason: String
    public var atMs: Int64
    public init(appKey: String, host: String, reason: String, atMs: Int64) {
        self.appKey = appKey; self.host = host; self.reason = reason; self.atMs = atMs
    }
}

public struct TlsiCounters: Codable, Sendable, Hashable {
    public var intercepted: UInt64
    public var tunneled: UInt64
    public var exchanges: UInt64
    public var droppedEvents: UInt64
    public init(intercepted: UInt64 = 0, tunneled: UInt64 = 0, exchanges: UInt64 = 0, droppedEvents: UInt64 = 0) {
        self.intercepted = intercepted; self.tunneled = tunneled
        self.exchanges = exchanges; self.droppedEvents = droppedEvents
    }
}

public struct TlsiStatus: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var ca: TlsiCaState
    public var caFingerprint: String?
    public var active: Bool
    public var inactiveReason: String?
    public var port: UInt16?
    public var apps: [String]
    public var bypass: [String]
    public var pinned: [TlsiHostRef]
    public var tlsFailed: [TlsiHostRef]
    public var certErrors: [TlsiCertError]
    public var counters: TlsiCounters

    public init(id: UInt64? = nil, ca: TlsiCaState, caFingerprint: String? = nil, active: Bool,
                inactiveReason: String? = nil, port: UInt16? = nil, apps: [String] = [], bypass: [String] = [],
                pinned: [TlsiHostRef] = [], tlsFailed: [TlsiHostRef] = [], certErrors: [TlsiCertError] = [],
                counters: TlsiCounters = TlsiCounters()) {
        self.id = id; self.ca = ca; self.caFingerprint = caFingerprint; self.active = active
        self.inactiveReason = inactiveReason; self.port = port; self.apps = apps; self.bypass = bypass
        self.pinned = pinned; self.tlsFailed = tlsFailed; self.certErrors = certErrors; self.counters = counters
    }
}

public struct CaCert: Codable, Sendable, Hashable { public var id: UInt64?; public var pem: String }

/// One header as the daemon sends it: a `[name, value]` pair.
public struct HttpHeader: Codable, Sendable, Hashable {
    public var name: String
    public var value: String

    /// What the daemon sends in place of a credential header's value.
    public static let maskedValue = "<masked>"
    public var isMasked: Bool { value == Self.maskedValue }

    public init(_ name: String, _ value: String) { self.name = name; self.value = value }

    public init(from decoder: Decoder) throws {
        var c = try decoder.unkeyedContainer()
        name = try c.decode(String.self)
        value = try c.decode(String.self)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.unkeyedContainer()
        try c.encode(name)
        try c.encode(value)
    }
}

public enum PreviewKind: String, Codable, Sendable, Hashable {
    case none, text, binary, compressed
    case unknown

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = PreviewKind(rawValue: raw) ?? .unknown
    }
}

public struct BodyPreview: Codable, Sendable, Hashable {
    public var kind: PreviewKind
    public var text: String?
    public var contentType: String?
    public var encoding: String?
    public var truncated: Bool

    public init(kind: PreviewKind, text: String? = nil, contentType: String? = nil,
                encoding: String? = nil, truncated: Bool = false) {
        self.kind = kind; self.text = text; self.contentType = contentType
        self.encoding = encoding; self.truncated = truncated
    }
}

public enum ExchangeState: String, Codable, Sendable, Hashable {
    case complete, partial, unparsed
    case unknown

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = ExchangeState(rawValue: raw) ?? .unknown
    }
}

public struct Exchange: Codable, Sendable, Hashable, Identifiable {
    public var id: UInt64
    public var appKey: String
    public var appName: String
    public var pid: Int32
    public var host: String
    public var port: UInt16
    public var method: String
    public var target: String
    public var status: UInt16?
    public var reqHeaders: [HttpHeader]
    public var respHeaders: [HttpHeader]
    public var reqSize: UInt64
    public var respSize: UInt64
    public var startedMs: Int64
    public var durationMs: UInt64?
    public var reqPreview: BodyPreview
    public var respPreview: BodyPreview
    public var state: ExchangeState

    public init(id: UInt64, appKey: String, appName: String, pid: Int32 = 0, host: String, port: UInt16 = 443,
                method: String, target: String, status: UInt16? = nil,
                reqHeaders: [HttpHeader] = [], respHeaders: [HttpHeader] = [],
                reqSize: UInt64 = 0, respSize: UInt64 = 0, startedMs: Int64 = 0, durationMs: UInt64? = nil,
                reqPreview: BodyPreview = BodyPreview(kind: .none), respPreview: BodyPreview = BodyPreview(kind: .none),
                state: ExchangeState = .complete) {
        self.id = id; self.appKey = appKey; self.appName = appName; self.pid = pid; self.host = host
        self.port = port; self.method = method; self.target = target; self.status = status
        self.reqHeaders = reqHeaders; self.respHeaders = respHeaders; self.reqSize = reqSize
        self.respSize = respSize; self.startedMs = startedMs; self.durationMs = durationMs
        self.reqPreview = reqPreview; self.respPreview = respPreview; self.state = state
    }
}

public struct ExchangesReply: Codable, Sendable { public var id: UInt64?; public var items: [Exchange] }

/// Reply to `reveal_header` only.
public struct HeaderValue: Codable, Sendable { public var id: UInt64?; public var exchangeId: UInt64; public var name: String; public var value: String }

// MARK: Threat intel

public enum IntelFeedState: String, Codable, Sendable, Hashable {
    case ok, needsKey = "needs_key", failed, never
    /// A state this app does not know (a newer daemon).
    case unknown

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = IntelFeedState(rawValue: raw) ?? .unknown
    }
}

/// One abuse.ch list as the daemon holds it.
public struct IntelFeedStatus: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var entries: UInt64
    public var updatedMs: Int64?
    public var state: IntelFeedState
    /// Why the last update of this list failed; never holds a URL.
    public var error: String?

    public init(id: String, name: String, entries: UInt64, updatedMs: Int64? = nil,
                state: IntelFeedState, error: String? = nil) {
        self.id = id; self.name = name; self.entries = entries
        self.updatedMs = updatedMs; self.state = state; self.error = error
    }
}

public struct IntelStatus: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var feeds: [IntelFeedStatus]
    public var updating: Bool
    public var total: UInt64
    /// The list being downloaded, or a note on the last update.
    public var progress: String?

    public init(id: UInt64? = nil, feeds: [IntelFeedStatus], updating: Bool = false, total: UInt64,
                progress: String? = nil) {
        self.id = id; self.feeds = feeds; self.updating = updating; self.total = total; self.progress = progress
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UInt64.self, forKey: .id)
        feeds = try c.decodeIfPresent([IntelFeedStatus].self, forKey: .feeds) ?? []
        updating = try c.decodeIfPresent(Bool.self, forKey: .updating) ?? false
        total = try c.decodeIfPresent(UInt64.self, forKey: .total) ?? 0
        progress = try c.decodeIfPresent(String.self, forKey: .progress)
    }
}

// MARK: External posture

public enum ExternalStepState: String, Codable, Sendable, Hashable {
    case ok, failed, skipped
    /// A state this app does not know (a newer daemon).
    case unknown

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = ExternalStepState(rawValue: raw) ?? .unknown
    }
}

/// One step of an external run: `email`, `ct` or `exposure`.
public struct ExternalStep: Codable, Sendable, Hashable {
    public var step: String
    public var state: ExternalStepState
    public var message: String?
    public var atMs: Int64

    public init(step: String, state: ExternalStepState, message: String? = nil, atMs: Int64 = 0) {
        self.step = step; self.state = state; self.message = message; self.atMs = atMs
    }
}

/// Hostnames of one domain found in public certificate logs.
public struct ExternalHostnames: Codable, Sendable, Hashable {
    public var domain: String
    public var names: [String]
    public var truncated: Bool

    public init(domain: String, names: [String], truncated: Bool = false) {
        self.domain = domain; self.names = names; self.truncated = truncated
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        domain = try c.decode(String.self, forKey: .domain)
        names = try c.decodeIfPresent([String].self, forKey: .names) ?? []
        truncated = try c.decodeIfPresent(Bool.self, forKey: .truncated) ?? false
    }
}

/// One external finding; `key` is `<target>|<check_id>|<condition>`.
public struct ExternalFinding: Codable, Sendable, Hashable, Identifiable {
    public var key: String
    public var checkId: String
    public var target: String
    public var severity: Severity
    public var title: String
    public var evidence: String
    public var remediation: String
    public var state: String
    public var firstSeenMs: Int64
    public var lastSeenMs: Int64
    public var id: String { key }

    public init(key: String, checkId: String, target: String, severity: Severity, title: String,
                evidence: String = "", remediation: String = "", state: String = "open",
                firstSeenMs: Int64 = 0, lastSeenMs: Int64 = 0) {
        self.key = key; self.checkId = checkId; self.target = target; self.severity = severity
        self.title = title; self.evidence = evidence; self.remediation = remediation; self.state = state
        self.firstSeenMs = firstSeenMs; self.lastSeenMs = lastSeenMs
    }
}

/// An engagement's external posture: the stored result of its latest run, plus whether one runs now.
public struct ExternalPosture: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var engagementId: String
    public var running: Bool
    public var progress: String?
    public var startedMs: Int64?
    public var finishedMs: Int64?
    public var state: String?
    public var steps: [ExternalStep]
    public var hostnames: [ExternalHostnames]
    public var findings: [ExternalFinding]
    public var crtsh: Bool
    public var internetdb: Bool

    public init(id: UInt64? = nil, engagementId: String, running: Bool = false, progress: String? = nil,
                startedMs: Int64? = nil, finishedMs: Int64? = nil, state: String? = nil,
                steps: [ExternalStep] = [], hostnames: [ExternalHostnames] = [],
                findings: [ExternalFinding] = [], crtsh: Bool = true, internetdb: Bool = false) {
        self.id = id; self.engagementId = engagementId; self.running = running; self.progress = progress
        self.startedMs = startedMs; self.finishedMs = finishedMs; self.state = state; self.steps = steps
        self.hostnames = hostnames; self.findings = findings; self.crtsh = crtsh; self.internetdb = internetdb
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UInt64.self, forKey: .id)
        engagementId = try c.decode(String.self, forKey: .engagementId)
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        progress = try c.decodeIfPresent(String.self, forKey: .progress)
        startedMs = try c.decodeIfPresent(Int64.self, forKey: .startedMs)
        finishedMs = try c.decodeIfPresent(Int64.self, forKey: .finishedMs)
        state = try c.decodeIfPresent(String.self, forKey: .state)
        steps = try c.decodeIfPresent([ExternalStep].self, forKey: .steps) ?? []
        hostnames = try c.decodeIfPresent([ExternalHostnames].self, forKey: .hostnames) ?? []
        findings = try c.decodeIfPresent([ExternalFinding].self, forKey: .findings) ?? []
        crtsh = try c.decodeIfPresent(Bool.self, forKey: .crtsh) ?? true
        internetdb = try c.decodeIfPresent(Bool.self, forKey: .internetdb) ?? false
    }
}

// MARK: - Result import

public enum ImportTool: String, Codable, Sendable, Hashable {
    case nmap, nessus
}

public enum ImportProto: String, Codable, Sendable, Hashable {
    case tcp, udp
}

/// One host of an import batch. `ip` is a dotted IPv4 address; the daemon's limits
/// (8 names, 1024 ports, 2000 findings) are applied by the parser.
public struct ImportHost: Codable, Sendable, Hashable {
    public var ip: String
    public var mac: String?
    public var names: [String]
    public var ports: [ImportPort]
    public var findings: [ImportFinding]

    public init(ip: String, mac: String? = nil, names: [String] = [], ports: [ImportPort] = [],
                findings: [ImportFinding] = []) {
        self.ip = ip; self.mac = mac; self.names = names; self.ports = ports; self.findings = findings
    }
}

public struct ImportPort: Codable, Sendable, Hashable {
    public var port: UInt16
    public var proto: ImportProto
    public var service: String
    public var product: String?
    public var version: String?
    public var cpes: [String]
    public var banner: String?
    public var httpServer: String?
    public var httpTitle: String?

    public init(port: UInt16, proto: ImportProto, service: String, product: String? = nil, version: String? = nil,
                cpes: [String] = [], banner: String? = nil, httpServer: String? = nil, httpTitle: String? = nil) {
        self.port = port; self.proto = proto; self.service = service; self.product = product
        self.version = version; self.cpes = cpes; self.banner = banner
        self.httpServer = httpServer; self.httpTitle = httpTitle
    }

    enum CodingKeys: String, CodingKey {
        case port, proto, service, product, version, cpes, banner
        case httpServer = "http_server"
        case httpTitle = "http_title"
    }
}

public struct ImportFinding: Codable, Sendable, Hashable {
    public var port: UInt16?
    public var proto: ImportProto?
    /// The tool's own id for the finding (a plugin id, a script name), `a-z 0-9 -`.
    public var ref: String
    public var title: String
    public var severity: Severity
    public var confidence: AssessConfidence
    public var cvss: Float?
    public var cves: [String]
    public var synopsis: String?
    public var solution: String?

    public init(port: UInt16? = nil, proto: ImportProto? = nil, ref: String, title: String, severity: Severity,
                confidence: AssessConfidence, cvss: Float? = nil, cves: [String] = [],
                synopsis: String? = nil, solution: String? = nil) {
        self.port = port; self.proto = proto; self.ref = ref; self.title = title; self.severity = severity
        self.confidence = confidence; self.cvss = cvss; self.cves = cves
        self.synopsis = synopsis; self.solution = solution
    }
}

public struct ImportCounts: Codable, Sendable, Hashable {
    public var hostsKept: UInt32
    public var hostsOutOfScope: UInt32
    public var hostsIpv6: UInt32
    public var ports: UInt32
    public var findingsKept: UInt32
    public var findingsBelowMin: UInt32
}

public struct ImportSession: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var importId: UInt64
}

public struct ImportPreview: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var importId: UInt64
    public var counts: ImportCounts
    /// Kept findings per severity: info, low, medium, high, critical.
    public var bySeverity: [UInt32]
    public var droppedSample: [String]
    public var warnings: [String]
}

public struct ImportResult: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var engagementId: String
    public var counts: ImportCounts
    public var added: UInt32
    public var updated: UInt32
    public var resolved: UInt32
    public var removed: UInt32
    /// Absent when there is nothing to say (older daemons never send it).
    public var warnings: [String]?
}

public struct ImportRecordInfo: Codable, Sendable, Hashable {
    public var tool: ImportTool
    public var scanner: String?
    public var fileName: String
    public var fileSha256: String
    public var scanStartedMs: Int64?
    public var importedMs: Int64
    public var minSeverity: Severity
    public var counts: ImportCounts
}

public struct Imports: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var engagementId: String
    public var records: [ImportRecordInfo]
    public var nmapHosts: UInt32
    public var nessusHosts: UInt32
}
