use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Unique for the lifetime of one daemon process.
pub type FlowId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum L4Proto {
    Tcp,
    Udp,
    Icmp,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    Active,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Endpoint {
    /// Textual IPv4 or IPv6 address.
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    Sni,
    Dns,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RemoteName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub source: NameSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    /// Negotiated version from the ServerHello when seen ("1.2", "1.3"), else the
    /// highest version offered by the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// JA4 fingerprint of the ClientHello.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Flow {
    pub id: FlowId,
    pub proto: L4Proto,
    pub local: Endpoint,
    pub remote: Endpoint,
    pub direction: Direction,
    pub iface: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub pkts_out: u64,
    pub pkts_in: u64,
    pub state: FlowState,
    pub remote_name: RemoteName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningStatus {
    Valid,
    Adhoc,
    Unsigned,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Signing {
    pub status: SigningStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    pub platform_binary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppRef {
    pub pid: i32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    /// Enclosing `.app` bundle, used by the client to look up the icon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    pub signing: Signing,
    /// Parent, user, start time and redacted command line; absent when the
    /// process had already exited or could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<ProcessDetails>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProcessDetails {
    pub ppid: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_name: Option<String>,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Process start time, Unix epoch milliseconds.
    pub start_ms: i64,
    /// Command line with secret values redacted, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SeriesPoint {
    pub t_ms: i64,
    #[serde(rename = "in")]
    pub bytes_in: u64,
    #[serde(rename = "out")]
    pub bytes_out: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AppStats {
    /// Stable grouping key: signing identifier when known, else executable path,
    /// else process name.
    pub key: String,
    pub app: AppRef,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub flows_active: u64,
    pub flows_total: u64,
    /// 10 second buckets, oldest first.
    pub series: Vec<SeriesPoint>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DnsEvent {
    pub ts_ms: i64,
    pub query: String,
    pub qtype: String,
    pub rcode: String,
    /// Addresses and CNAME targets from the answer section.
    pub answers: Vec<String>,
    pub server: Endpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppRef>,
    /// Where the event came from; absent on older daemons (capture).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<DnsSource>,
    /// Resolver events only: a later event with the same `seq` replaces the earlier one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// The upstream server that answered (resolver events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<Endpoint>,
    /// Id of the block rule that matched (resolver events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_by: Option<u64>,
    /// With `blocked_by`: whether the block was actually enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    /// Time from query to reply (resolver events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsSource {
    Capture,
    Resolver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    Pktap,
    Bpf,
    Replay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterfaceInfo {
    pub name: String,
    pub up: bool,
    /// IPv4 default gateway of this interface, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Counters {
    pub pkts: u64,
    pub bytes: u64,
    /// Packets dropped because the capture → analysis ring was full.
    pub dropped_ring: u64,
    /// Packets the kernel BPF buffer dropped.
    pub dropped_kernel: u64,
    pub parse_errors: u64,
    /// Flows evicted because the flow table was full.
    pub flows_evicted: u64,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

fn one() -> u64 {
    1
}

/// Generic result of any analyzer ("tool") or rule: an alert. Tools put
/// their specific data in `data`; clients without a dedicated view show
/// `title`/`detail`. The same `finding_id` is pushed again when the alert is
/// updated (it happened again: `count` and `last_ts_ms` grow).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    pub finding_id: u64,
    /// `"scan.detect"`, `"rules"`, ...
    pub tool_id: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// First occurrence.
    pub ts_ms: i64,
    /// Latest occurrence.
    #[serde(default)]
    pub last_ts_ms: i64,
    #[serde(default = "one")]
    pub count: u64,
    #[serde(default)]
    pub acknowledged: bool,
    /// Set for findings produced by a rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<FlowId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppRef>,
    #[serde(default)]
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ToolInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}

// ---------------------------------------------------------------- rules

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Raise an alert when a flow matches.
    Alert,
    /// Block the remote address (pf) and raise an alert.
    Block,
}

/// Conditions of a rule. All given conditions must hold; at least one of
/// `app`, `host`, `ip`, `port` or `ja4` is required.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    /// App key (signing identifier or executable path) or app name, case-insensitive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// Domain; matches the name and all its subdomains (`*.` prefix optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Remote address or network (`203.0.113.7`, `198.51.100.0/24`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Remote port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<L4Proto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    /// JA4 TLS client fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
}

/// A rule as sent by a client. Without `rule_id` it creates a rule; with one
/// it replaces that rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<u64>,
    pub name: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub severity: Severity,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
}

/// A stored rule with its runtime counters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Rule {
    pub rule_id: u64,
    pub name: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub severity: Severity,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    pub created_ms: i64,
    pub updated_ms: i64,
    /// Flows matched since the daemon started.
    pub hits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit_ms: Option<i64>,
    /// Addresses this rule currently blocks.
    pub blocked: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementState {
    /// Blocking is switched off in the configuration.
    #[default]
    Disabled,
    /// Ready; nothing to block right now (pf untouched).
    Idle,
    /// Block rules are installed in the pf anchor.
    Active,
    /// The backend cannot be used (for example the daemon is not root).
    /// Block rules still raise alerts, marked as not enforced.
    Unavailable,
    /// The last update failed; `message` says why.
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Enforcement {
    /// `"pf"` or `"none"`.
    pub backend: String,
    pub state: EnforcementState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Addresses currently blocked.
    pub blocked: u64,
}

// ---------------------------------------------------------------- devices

/// A network the Devices tool knows: attached now, or remembered in the inventory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScanNetwork {
    /// `<cidr>@<gateway mac>`, or `<cidr>@<interface>` when there is no gateway.
    pub key: String,
    /// Display name: set by the user, else "Wi-Fi — 192.168.1.0/24".
    pub name: String,
    pub iface: String,
    /// `"wifi"` or `"ethernet"`.
    pub kind: String,
    pub cidr: String,
    /// This Mac's address on the network.
    pub address: String,
    /// Scannable addresses in `cidr`.
    pub hosts: u32,
    /// The Mac is on this network now.
    pub attached: bool,
    /// Devices remembered.
    pub devices: u32,
    /// Risks in state `open`.
    pub open_risks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan: Option<ScanSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScanSummary {
    pub scan_id: u64,
    /// IPv4 CIDR that was scanned.
    pub target: String,
    /// `"quick"` or `"full"`.
    pub profile: String,
    pub started_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_ms: Option<i64>,
    /// `"running"`, `"completed"`, `"cancelled"` or `"failed"`.
    pub status: String,
    /// Why a scan failed (`"network changed"`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub hosts_up: u32,
    pub open_ports: u32,
}

/// One row of the device table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceSummary {
    /// Device id within the network: the MAC address (lowercase, colon hex), or
    /// `ip:<address>` for a device without one (this Mac).
    pub mac: String,
    pub ip: String,
    /// Best name: mDNS, else NetBIOS, else reverse DNS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_guess: Option<String>,
    pub open_ports: Vec<u16>,
    /// Highest severity among risks not resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_risk: Option<Severity>,
    /// Answered in the latest scan that covered its address.
    pub online: bool,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    #[serde(default)]
    pub is_self: bool,
    /// The host answers (nearly) every port, a firewall or trap: more than 256
    /// open ports, or 90 or more of the top 100 on a quick scan. At most the
    /// lowest 256 open ports are inspected, and checks that go by port number
    /// alone need a banner or a recognised service. Same as
    /// `DeviceDetail::answers_all_ports`. Omitted when false, so a 4,096-row
    /// snapshot still fits in one frame.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub answers_all_ports: bool,
    /// Maker of the network adapter, from the IEEE registry entry for the
    /// MAC address. Absent when the address is not registered, the bundled
    /// table is empty, or the address is a private one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// The MAC address is locally administered: randomised by the device or
    /// set by software, so it names no maker. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_mac: bool,
}

/// One piece of passive fingerprint evidence: something the device sent on
/// its own that this Mac heard. Nothing was sent to obtain it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FingerprintEvidence {
    /// `"tcp"`, `"dhcp"`, `"lldp"`, `"cdp"` or `"ssdp"`.
    pub source: String,
    /// The raw value, printable ASCII, at most 256 bytes. For `tcp` it is
    /// `SYN` or `SYN+ACK` and a p0f-style signature.
    pub text: String,
    /// Operating system or model the value points to. Starts with
    /// `"probably "` when only a broad rule matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guess: Option<String>,
    /// When it was last heard.
    pub seen_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceNames {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdns: Option<String>,
    /// mDNS service types.
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// Full detail of one device, fetched when the inspector opens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceDetail {
    pub summary: DeviceSummary,
    pub names: DeviceNames,
    /// Facts the OS guess is based on.
    #[serde(default)]
    pub os_evidence: Vec<String>,
    pub ports: Vec<PortDetail>,
    pub risks: Vec<DeviceRisk>,
    /// The host answers (nearly) every port: more than 256 open ports, or 90
    /// or more of the top 100 on a quick scan. See `DeviceSummary`.
    #[serde(default)]
    pub answers_all_ports: bool,
    /// Passive fingerprint evidence, at most one entry per kind (TCP SYN,
    /// TCP SYN+ACK, DHCP, LLDP, CDP, SSDP server, SSDP user agent).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprints: Vec<FingerprintEvidence>,
}

/// An open port and what read-only inspection found on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PortDetail {
    pub port: u16,
    /// `"ssh"`, `"http"`, `"https"`, ... or `"unknown"`.
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// At most 1 KB of printable ASCII.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<PortHttp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<PortTls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb: Option<PortSmb>,
    /// RDP security the server selected: `"standard"`, `"tls"` or `"nla"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp: Option<String>,
    /// Redis `PING` result: `"open"` (no auth) or `"required"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PortHttp {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// At most 256 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// `WWW-Authenticate` scheme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default)]
    pub password_form: bool,
}

/// The server's TLS parameters and leaf certificate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PortTls {
    pub version: String,
    pub cipher: String,
    pub subject: String,
    /// At most 32 names.
    pub sans: Vec<String>,
    pub issuer: String,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub self_signed: bool,
    /// Key type, for example `"RSA"` or `"EC P-256"`.
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_bits: Option<u32>,
    /// SHA-256 fingerprint of the leaf certificate, hex.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PortSmb {
    /// SMB2 dialect codes the server offered (`0x0311` = 3.1.1).
    pub dialects: Vec<u16>,
    /// SMB1 negotiate accepted.
    pub smb1: bool,
    pub signing_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
}

/// A risk found on a device, with its persistent state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceRisk {
    /// `"telnet.open"`, `"smb.v1"`, ...
    pub check_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    /// `"open"`, `"acknowledged"` or `"resolved"`.
    pub state: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

// ---------------------------------------------------------------- Phase 6: assessment

/// An engagement: the authorisation envelope every active check runs inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EngagementState {
    Active,
    Closed,
}

/// How sure the daemon is that a finding applies (`potential` < `likely` < `confirmed`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Potential,
    Likely,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProtoEngagement {
    pub id: String,
    pub client: String,
    /// Private IPv4 CIDRs, `"a.b.c.d/p"`.
    pub scope: Vec<String>,
    pub authorised_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorisation_note: Option<String>,
    pub starts_ms: i64,
    pub ends_ms: i64,
    /// Intrusive check ids opted in.
    pub intrusive: Vec<String>,
    pub created_ms: i64,
    pub state: EngagementState,
    /// Public DNS names authorised for external checks.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Public IPv4 addresses authorised for external lookups, dotted quads.
    #[serde(default)]
    pub public_addresses: Vec<String>,
}

/// One assessment finding. Never carries any secret.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProtoFinding {
    pub check_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    pub device_ip: String,
    pub device_mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub kev: bool,
    /// EPSS exploit probability, 0 to 1, when the CVE database has a score for the CVE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    /// EPSS percentile, 0 to 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f32>,
    pub confidence: Confidence,
    /// `"open"`, `"acknowledged"` or `"resolved"`.
    pub state: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    /// Where the finding came from (check ids, `nvd`, `kev`, ...).
    #[serde(default)]
    pub sources: Vec<String>,
    /// CVE ids the finding names (imported results); empty for device checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
}

impl ProtoFinding {
    /// The key `acknowledge_finding` takes: `"<ip>|<port>|cve|<cve_id>"` when
    /// `cve_id` is present, else `"<ip>|<port>|check|<check_id>"`. A missing
    /// port is written as `0`.
    pub fn key(&self) -> String {
        let port = self.port.unwrap_or(0);
        match &self.cve_id {
            Some(cve) => format!("{}|{port}|cve|{cve}", self.device_ip),
            None => format!("{}|{port}|check|{}", self.device_ip, self.check_id),
        }
    }
}

/// Creates an engagement; replies `engagements` (the full list).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateEngagement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub client: String,
    /// Private IPv4 CIDRs.
    pub scope: Vec<String>,
    pub authorised_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub starts_ms: i64,
    pub ends_ms: i64,
    /// Intrusive check ids opted in.
    #[serde(default)]
    pub intrusive: Vec<String>,
    /// Public DNS names for external checks. Send only to a daemon with the
    /// `external` capability.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Public IPv4 addresses for external lookups. Send only to a daemon with
    /// the `external` capability.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_addresses: Vec<String>,
}

/// Changes an active engagement. Omitted fields stay as they are.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateEngagement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorised_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_ms: Option<i64>,
    /// Replaces the domains (an empty list clears them). Send only to a daemon
    /// with the `external` capability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    /// Replaces the public addresses (an empty list clears them). Send only to
    /// a daemon with the `external` capability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_addresses: Option<Vec<String>>,
}

/// Names one engagement (`close_engagement`, `get_assess_findings`, `get_report`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EngagementRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
}

/// Replaces the engagement's list of opted-in intrusive checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetIntrusive {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub checks: Vec<String>,
}

/// Runs an assessment of the engagement's devices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartAssessment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    /// Device IPv4 addresses to assess; empty means every device in scope.
    #[serde(default)]
    pub devices: Vec<String>,
}

/// Acknowledges one assessment finding.
///
/// `key` format (binding): `"<ip>|<port>|cve|<cve_id>"` when the finding has
/// a `cve_id`, else `"<ip>|<port>|check|<check_id>"`. A finding without a
/// port uses `0`. See [`ProtoFinding::key`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeFinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub key: String,
}

/// Updates the local CVE database (NVD and CISA KEV). Replies `cve_db_status`.
///
/// `nvd_api_key` is a secret: it may appear in this request only. It is
/// never echoed in any reply, push, finding, report or log, and `Debug`
/// prints it as `<redacted>`.
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateCveDb {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvd_api_key: Option<String>,
}

impl std::fmt::Debug for UpdateCveDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateCveDb")
            .field("id", &self.id)
            .field(
                "nvd_api_key",
                &self.nvd_api_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Reply to the engagement requests: every engagement, newest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EngagementsReply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub items: Vec<ProtoEngagement>,
}

/// Reply to `start_assessment`, and pushed on the `assess` topic as it runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AssessmentStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    /// `"running"`, `"done"` or `"cancelled"`.
    pub state: String,
    pub device_done: u32,
    pub device_total: u32,
    pub finding_count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AssessFindings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub items: Vec<ProtoFinding>,
    /// Number of findings the engagement has; present when the request paged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u32>,
}

/// State of the local CVE database. Never carries the NVD API key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CveDbStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub cves: u64,
    pub kev: u64,
    /// CVEs with an EPSS score in the database.
    #[serde(default)]
    pub epss: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvd_last_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_last_ms: Option<i64>,
    /// When the EPSS scores were last fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_last_ms: Option<i64>,
    /// Why the last EPSS step failed, when it did. The update itself still succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_error: Option<String>,
    pub updating: bool,
    /// Human-readable progress while `updating`, for example `"NVD 2000/9000"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
    /// NVD records fetched so far in the running update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_done: Option<u64>,
    /// NVD records the running update expects so far. During an incremental update over
    /// several date windows this grows as each window reports its own total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_total: Option<u64>,
    /// Estimated seconds until the NVD download finishes, from the rate seen so far.
    /// Absent until there is enough to estimate from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta_secs: Option<u64>,
}

// ---------------------------------------------------------------- threat intel

/// Downloads the abuse.ch lists (Feodo Tracker, URLhaus, ThreatFox). Replies
/// `intel_status`; progress is pushed on the `intel` topic.
///
/// `abuse_ch_key` is a secret: it may appear in this request only. It is
/// never echoed in any reply, push, alert or log, and `Debug` prints it as
/// `<redacted>`. Without it, URLhaus and ThreatFox are skipped (`needs_key`).
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateIntel {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abuse_ch_key: Option<String>,
}

impl std::fmt::Debug for UpdateIntel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateIntel")
            .field("id", &self.id)
            .field(
                "abuse_ch_key",
                &self.abuse_ch_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Outcome of a list's last update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IntelFeedState {
    Ok,
    /// Skipped: the list needs an abuse.ch Auth-Key and none was given.
    NeedsKey,
    /// The last download failed; the previous entries are still used.
    Failed,
    /// Never downloaded.
    Never,
}

/// One list in `intel_status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct IntelFeedStatus {
    /// `"feodo"`, `"urlhaus"` or `"threatfox"`.
    pub id: String,
    pub name: String,
    /// Entries in use for matching.
    pub entries: u64,
    /// When the entries were last downloaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_ms: Option<i64>,
    pub state: IntelFeedState,
    /// Why the last update failed; names the list, never a URL or key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// State of the threat-intel lists. Never carries the Auth-Key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct IntelStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub feeds: Vec<IntelFeedStatus>,
    pub updating: bool,
    /// Entries over all lists.
    pub total: u64,
    /// While `updating`: the list being downloaded, for example `"URLhaus"`.
    /// Otherwise a note on the last update, such as `"update cancelled"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
}

/// The HTML report. The daemon returns the content and never writes a client path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub html: String,
}

// ---------------------------------------------------------------- external posture

/// Runs the external checks of an engagement's domains and public addresses.
/// Replies `external_posture` (running); progress is pushed on the `external` topic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartExternal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
}

/// How one step of an external run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExternalStepState {
    Ok,
    Failed,
    Skipped,
}

/// One step of an external run: `"email"`, `"ct"` or `"exposure"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalStep {
    pub step: String,
    pub state: ExternalStepState,
    /// Why the step failed or was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When the step ended.
    pub at_ms: i64,
}

/// Hostnames of one domain found in public certificate logs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalHostnames {
    pub domain: String,
    pub names: Vec<String>,
    /// The list was cut (at 500 hostnames, or to fit one message).
    #[serde(default)]
    pub truncated: bool,
}

/// One external finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProtoExternalFinding {
    /// `"<target>|<check_id>|<condition>"`.
    pub key: String,
    /// `ext.spf`, `ext.dmarc`, `ext.dkim`, `ext.ct` or `ext.exposure`.
    pub check_id: String,
    /// The domain, hostname or address.
    pub target: String,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    /// Steps, one per line.
    pub remediation: String,
    /// `"open"` or `"resolved"`.
    pub state: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// An engagement's external posture: the stored result of its latest run,
/// plus whether a run is in progress.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalPosture {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub running: bool,
    /// While running: what the run is doing, for example `"email: example.com"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_ms: Option<i64>,
    /// How the last run ended: `"done"`, `"cancelled"` or `"failed"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default)]
    pub steps: Vec<ExternalStep>,
    #[serde(default)]
    pub hostnames: Vec<ExternalHostnames>,
    #[serde(default)]
    pub findings: Vec<ProtoExternalFinding>,
    /// crt.sh lookups are switched on in the daemon's config.
    pub crtsh: bool,
    /// Shodan InternetDB lookups are switched on in the daemon's config.
    pub internetdb: bool,
}

// ---------------------------------------------------------------- Phase 5: TLS inspection

/// Whether the local inspection CA exists. Never carries key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaState {
    Missing,
    Present,
}

/// A host the proxy relays untouched for one app (certificate pinning or a
/// server that cannot speak HTTP/1.1 through the proxy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PinnedHost {
    pub app_key: String,
    pub host: String,
}

/// An upstream certificate the proxy refused; the client's connection failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CertError {
    pub app_key: String,
    pub host: String,
    pub reason: String,
    pub at_ms: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsiCounters {
    pub intercepted: u64,
    pub tunneled: u64,
    pub exchanges: u64,
    pub dropped_events: u64,
}

/// State of TLS inspection. Reply to `get_tlsi_status` and the CA / app /
/// bypass requests; pushed on the `tlsi` topic when it changes.
///
/// `inactive_reason` is one of `"disabled"`, `"no_ca"`, `"no_apps"`,
/// `"existing_proxy"`, `"listener_failed"`, `"proxy_setting_failed"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TlsiStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub ca: CaState,
    /// SHA-256 of the CA certificate, uppercase hex pairs separated by colons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_fingerprint: Option<String>,
    /// The proxy is listening and the system proxy entry is in place.
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive_reason: Option<String>,
    /// The loopback port of the proxy while `active`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// App keys selected for inspection.
    pub apps: Vec<String>,
    /// Bypass entries: hostnames or `*.suffix`.
    pub bypass: Vec<String>,
    /// Hosts relayed untouched because they pin their certificate.
    pub pinned: Vec<PinnedHost>,
    /// Hosts relayed untouched because the server could not speak HTTP/1.1
    /// through the proxy or failed repeatedly.
    pub tls_failed: Vec<PinnedHost>,
    /// Recent upstream certificate failures, newest last.
    pub cert_errors: Vec<CertError>,
    pub counters: TlsiCounters,
}

/// Reply to `export_ca_cert`: the public certificate only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaCert {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub pem: String,
}

/// Selects the apps whose HTTPS traffic is inspected (replaces the list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetInspectedApps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub apps: Vec<String>,
}

/// Hosts never decrypted (replaces the list): hostnames or `*.suffix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetBypassDomains {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetExchanges {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Only exchanges with an id greater than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_id: Option<u64>,
    pub limit: u32,
}

/// Asks for the unmasked value of one header of one exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevealHeader {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub exchange_id: u64,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreviewKind {
    None,
    Text,
    Binary,
    Compressed,
}

/// A body preview (at most 16 KiB per direction, after decompression).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProtoPreview {
    pub kind: PreviewKind,
    /// The text, for `kind: text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// For `binary`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// For `compressed`: the `Content-Encoding` that could not be shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    /// The preview is shorter than the full content.
    pub truncated: bool,
}

impl std::fmt::Debug for ProtoPreview {
    /// Kind and length only; never the decrypted content.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtoPreview")
            .field("kind", &self.kind)
            .field("text_len", &self.text.as_ref().map(String::len))
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExchangeStateWire {
    Complete,
    Partial,
    Unparsed,
}

/// One HTTP/1.1 request and response seen on an intercepted connection.
/// Credential header values (`Authorization`, `Proxy-Authorization`,
/// `Cookie`, `Set-Cookie`) are the literal `"<masked>"`; `reveal_header`
/// returns one real value.
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProtoExchange {
    pub id: u64,
    pub app_key: String,
    pub app_name: String,
    pub pid: i32,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// `[name, value]` pairs in wire order.
    pub req_headers: Vec<(String, String)>,
    pub resp_headers: Vec<(String, String)>,
    pub req_size: u64,
    pub resp_size: u64,
    pub started_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u32>,
    pub req_preview: ProtoPreview,
    pub resp_preview: ProtoPreview,
    pub state: ExchangeStateWire,
}

impl std::fmt::Debug for ProtoExchange {
    /// Ids and sizes only; never headers, target or content.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtoExchange")
            .field("id", &self.id)
            .field("app_key", &self.app_key)
            .field("host", &self.host)
            .field("status", &self.status)
            .field("req_size", &self.req_size)
            .field("resp_size", &self.resp_size)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Reply to `get_exchanges`, oldest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Exchanges {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub items: Vec<ProtoExchange>,
}

/// Reply to `reveal_header` only; never pushed on a topic.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HeaderValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub exchange_id: u64,
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for HeaderValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderValue")
            .field("id", &self.id)
            .field("exchange_id", &self.exchange_id)
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

// ---------------------------------------------------------------- import

/// Where an imported result came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportTool {
    Nmap,
    Nessus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportProto {
    Tcp,
    Udp,
}

/// `get_assess_findings`: the findings of one engagement, optionally one page.
/// Without `offset` and `limit` the reply is the whole list, as before.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAssessFindings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// 1..=200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Opens an import session for one file. Replies `import_session`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportBegin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub tool: ImportTool,
    pub file_name: String,
    /// SHA-256 of the file, 64 lower-case hex characters.
    pub file_sha256: String,
    pub min_severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_started_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_ended_ms: Option<i64>,
}

/// One batch of hosts of an open session (at most 512).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportBatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub import_id: u64,
    pub hosts: Vec<ImportHost>,
}

/// Ends the batches. Replies `import_preview`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportFinish {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub import_id: u64,
    /// Hosts the app skipped because they have no IPv4 address.
    pub hosts_ipv6: u32,
    /// What the full pass over the file found; each one that is present replaces the value
    /// from `import_begin` (which only knew the file's header).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_started_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_ended_ms: Option<i64>,
}

/// `import_commit` and `import_cancel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub import_id: u64,
}

/// `remove_import`: forgets everything one tool imported into an engagement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportToolRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub tool: ImportTool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportHost {
    /// Dotted IPv4 address.
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub ports: Vec<ImportPort>,
    #[serde(default)]
    pub findings: Vec<ImportFinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportPort {
    pub port: u16,
    pub proto: ImportProto,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub cpes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportFinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<ImportProto>,
    /// The tool's own id for the finding (a plugin id, a script name), `a-z 0-9 -`.
    #[serde(rename = "ref")]
    pub reference: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub cves: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synopsis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solution: Option<String>,
}

/// What an import kept and what it left out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportCounts {
    pub hosts_kept: u32,
    pub hosts_out_of_scope: u32,
    pub hosts_ipv6: u32,
    pub ports: u32,
    pub findings_kept: u32,
    pub findings_below_min: u32,
}

/// Reply to `import_begin`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportSession {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub import_id: u64,
}

/// Reply to `import_finish`: what a commit would store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportPreview {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub import_id: u64,
    pub counts: ImportCounts,
    /// Kept findings per severity: info, low, medium, high, critical.
    pub by_severity: [u32; 5],
    /// At most 20 dropped addresses, for the screen only.
    pub dropped_sample: Vec<String>,
    pub warnings: Vec<String>,
}

/// Reply to `import_commit`, `rematch_imports` and `remove_import`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub counts: ImportCounts,
    pub added: u32,
    pub updated: u32,
    pub resolved: u32,
    pub removed: u32,
    /// What the user should know about this result (at most 8, each at most 256 bytes),
    /// e.g. that known-vulnerability matching was skipped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// One stored import, as the list shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportRecordInfo {
    pub tool: ImportTool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<String>,
    pub file_name: String,
    pub file_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_started_ms: Option<i64>,
    pub imported_ms: i64,
    pub min_severity: Severity,
    pub counts: ImportCounts,
}

/// Reply to `get_imports`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Imports {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub records: Vec<ImportRecordInfo>,
    pub nmap_hosts: u32,
    pub nessus_hosts: u32,
}

// ---------------------------------------------------------------- NIS2 readiness

/// Records, replaces or (with `answer: null`) clears one workshop answer.
/// Replies `nis2` with the refreshed snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetNis2Answer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub control_id: String,
    /// `null` clears the answer.
    pub answer: Option<Nis2Answer>,
}

/// A workshop answer. Statuses and priorities travel as snake_case strings:
/// `status` is `met`, `partly_met`, `not_met` or `not_applicable`; `priority` is
/// `high`, `medium` or `low`. The daemon converts and checks them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Nis2Answer {
    pub status: String,
    pub note: String,
    pub owner: String,
    pub priority: String,
    /// `YYYY-MM-DD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_date: Option<String>,
    /// Required when the answer overrides an automatic control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    pub updated_ms: i64,
}

/// One Article 21(2) measure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Nis2Measure {
    pub id: String,
    pub article: String,
    pub title: String,
}

/// What netsec's stored results say about an automatic control. `status` is
/// `met`, `partly_met`, `not_met` or `not_assessed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Nis2Auto {
    pub status: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ms: Option<i64>,
}

/// One control with its computed result, its answer and the status that counts.
/// `kind` is `auto` or `manual`; `effective` is `met`, `partly_met`, `not_met`,
/// `not_applicable`, `not_assessed` or `not_answered`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Nis2Control {
    pub id: String,
    pub measure: String,
    pub kind: String,
    pub title: String,
    pub question: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<Nis2Auto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Nis2Answer>,
    pub effective: String,
}

/// An engagement's NIS2 readiness: the catalogue merged with automatic results
/// and answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Nis2Snapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub catalogue_version: String,
    /// The catalogue has not been reviewed yet; clients show it.
    pub draft: bool,
    pub measures: Vec<Nis2Measure>,
    pub controls: Vec<Nis2Control>,
}

// ---------------------------------------------------------------- AI usage sample

/// An engagement's samples, approvals and the running sample. Replies `ai_usage`,
/// with rows only for the sample named by `sample_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAiUsage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_id: Option<String>,
}

/// Starts a timed sample on an interface connected to a switch mirror port.
/// Replies `ai_usage`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartAiSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub interface: String,
    /// Seconds, 900 to 86400.
    pub duration_s: u32,
}

/// Removes one saved sample. Replies `ai_usage`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteAiSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub sample_id: String,
}

/// Records whether the client approves a service; `approved: null` puts it back
/// to not set. Replies `ai_usage`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetAiApproved {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub service_id: String,
    pub approved: Option<bool>,
}

/// The HTML report of one sample. Replies `ai_usage_report`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAiUsageReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub sample_id: String,
    /// Inventory names instead of "Device 1…n".
    #[serde(default)]
    pub show_device_names: bool,
}

/// One AI service of the catalogue. `kind` is `chat`, `api`, `coding` or `other`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AiService {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub kind: String,
}

/// Totals of a whole run: the only trace of traffic that is not an AI service's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AiTotals {
    /// Devices seen in scope.
    pub devices: u64,
    /// Connections of those devices to public addresses.
    pub connections_seen: u64,
    /// Connections counted for an AI service.
    pub connections_matched: u64,
    /// Connections and lookups not counted because a limit was reached.
    pub over_limit: u64,
    /// AI connections over IPv6 that could not be tied to a device.
    pub ipv6_unattributed: u64,
    /// Connections not counted because the address also answers for other names.
    pub shared_address: u64,
    /// Packets lost by the capture.
    pub capture_dropped: u64,
}

/// One device's use of one service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AiRow {
    /// Stable key: the MAC, or the IPv4 address behind a router or while the MAC is unknown.
    pub device: String,
    /// The inventory's name for the device, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Latest IPv4 address.
    pub ip: String,
    pub service_id: String,
    pub connections: u64,
    /// DNS lookups (A and AAAA).
    pub lookups: u64,
    /// Bytes of IP packets, client to server.
    pub bytes_up: u64,
    /// Bytes of IP packets, server to client.
    pub bytes_down: u64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// One saved sample. `state` is `running`, `done`, `stopped` or `interrupted`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AiSample {
    pub id: String,
    pub interface: String,
    pub started_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_ms: Option<i64>,
    pub planned_end_ms: i64,
    pub state: String,
    /// A router sits between the mirror port and some devices, so they are told
    /// apart by address only.
    pub by_address_only: bool,
    pub totals: AiTotals,
    /// Empty unless `get_ai_usage` named this sample; then at most 2,000,
    /// the ones that uploaded most.
    pub rows: Vec<AiRow>,
    /// How many rows the sample has, whether or not they are sent.
    pub rows_total: u64,
}

/// The sample in progress, of this or another engagement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AiRunning {
    pub sample_id: String,
    pub engagement_id: String,
    pub interface: String,
    pub started_ms: i64,
    pub planned_end_ms: i64,
    pub totals: AiTotals,
}

/// An engagement's AI usage: its samples, approvals and the running sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AiUsageView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub engagement_id: String,
    pub catalogue_version: String,
    /// `draft` while the catalogue has not been reviewed; clients show it.
    pub catalogue_status: String,
    pub services: Vec<AiService>,
    /// Service id to the client's answer; a service that is absent is not set.
    pub approved: BTreeMap<String, bool>,
    pub samples: Vec<AiSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<AiRunning>,
    /// Why samples cannot be read or started, when they cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

/// An interface a sample can run on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureInterface {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub wired: bool,
    /// A mirror port adapter usually has none.
    pub has_address: bool,
}

/// Reply to `list_capture_interfaces`, wired first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureInterfaces {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub interfaces: Vec<CaptureInterface>,
}
