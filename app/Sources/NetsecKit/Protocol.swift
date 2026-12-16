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
public enum Topic: String, Codable, Sendable { case flows, apps, dns, status, findings, rules }
public enum Severity: String, Codable, Sendable, CaseIterable, Comparable, Hashable {
    case info, low, medium, high, critical

    private var rank: Int { Self.allCases.firstIndex(of: self) ?? 0 }
    public static func < (a: Self, b: Self) -> Bool { a.rank < b.rank }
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
}

public struct InterfaceInfo: Codable, Sendable, Hashable {
    public var name: String
    public var up: Bool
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
public struct ErrorMsg: Codable, Sendable { public var id: UInt64?; public var code: String; public var message: String }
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
            "severity": severity.rawValue, "match": match.jsonObject,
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

public enum ServerMessage: Sendable {
    case welcome(Welcome)
    case status(Status)
    case flowsSnapshot(FlowsSnapshot)
    case flowsDelta(FlowsDelta)
    case appsSnapshot(AppsSnapshot)
    case appsDelta(AppsDelta)
    case dnsEvents(DnsEvents)
    case finding(Finding)
    case findingsSnapshot(FindingsSnapshot)
    case findingsChanged(FindingsChanged)
    case rules(Rules)
    case ruleSaved(RuleSaved)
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
        case "finding": self = .finding(try Finding(from: decoder))
        case "findings_snapshot": self = .findingsSnapshot(try FindingsSnapshot(from: decoder))
        case "findings_changed": self = .findingsChanged(try FindingsChanged(from: decoder))
        case "rules": self = .rules(try Rules(from: decoder))
        case "rule_saved": self = .ruleSaved(try RuleSaved(from: decoder))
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
        }
        return try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    }
}
