use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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
