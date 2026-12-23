//! Protocol version 1 messages.
//!
//! Conventions: field names are `snake_case`, timestamps are Unix epoch
//! milliseconds (`i64`), byte/packet counters are `u64`. Every message is a
//! JSON object whose `type` field selects the variant. Requests may carry an
//! `id`; the matching response echoes it. Pushed events have no `id`.
//!
//! The daemon rejects unknown fields in client input; clients should ignore
//! unknown fields in daemon output so the daemon can add fields compatibly.

mod types;
mod validate;

pub use types::*;
pub use validate::{ValidationError, is_format_char, limits};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------- client → daemon

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Hello(Hello),
    Subscribe(Subscribe),
    Unsubscribe(Subscribe),
    GetFlows(GetFlows),
    GetApps(GetApps),
    GetDns(GetDns),
    GetStatus(Simple),
    GetTools(Simple),
    Ping(Simple),
    GetFindings(GetFindings),
    AckFindings(SelectFindings),
    DeleteFindings(SelectFindings),
    GetRules(Simple),
    SaveRule(SaveRule),
    DeleteRule(DeleteRule),
    GetNetworks(Simple),
    StartScan(StartScan),
    CancelScan(CancelScan),
    GetDevices(GetDevices),
    GetDevice(DeviceRef),
    ForgetDevice(DeviceRef),
    RenameNetwork(RenameNetwork),
    SetResolver(SetResolver),
    GetResolver(Simple),
    // Phase 6: vulnerability assessment (see `docs/PROTOCOL.md`, "Assessment").
    ListEngagements(Simple),
    CreateEngagement(CreateEngagement),
    UpdateEngagement(UpdateEngagement),
    CloseEngagement(EngagementRef),
    SetIntrusive(SetIntrusive),
    StartAssessment(StartAssessment),
    CancelAssessment(Simple),
    /// Assessment findings of one engagement (`get_findings` is the alerts).
    GetAssessFindings(GetAssessFindings),
    AcknowledgeFinding(AcknowledgeFinding),
    UpdateCveDb(UpdateCveDb),
    CancelCveUpdate(Simple),
    GetCveDbStatus(Simple),
    GetReport(EngagementRef),
    // Phase 5: TLS inspection (see `docs/PROTOCOL.md`, "TLS inspection").
    GetTlsiStatus(Simple),
    CreateCa(Simple),
    RemoveCa(Simple),
    ExportCaCert(Simple),
    SetInspectedApps(SetInspectedApps),
    SetBypassDomains(SetBypassDomains),
    GetExchanges(GetExchanges),
    RevealHeader(RevealHeader),
    ClearExchanges(Simple),
    // Threat intel (see `docs/PROTOCOL.md`, "Threat intel").
    GetIntelStatus(Simple),
    UpdateIntel(UpdateIntel),
    CancelIntelUpdate(Simple),
    // External posture (see `docs/PROTOCOL.md`, "Assessment"). Capability `external`.
    StartExternal(StartExternal),
    CancelExternal(Simple),
    GetExternal(EngagementRef),
    // NIS2 readiness (see `docs/PROTOCOL.md`, "NIS2 readiness"). Capability `nis2`.
    GetNis2(EngagementRef),
    /// Boxed: the answer would otherwise make every `ClientMessage` larger.
    SetNis2Answer(Box<SetNis2Answer>),
    GetNis2Report(EngagementRef),
    // AI usage sample (see `docs/PROTOCOL.md`, "AI usage"). Capability `ai_usage`.
    GetAiUsage(EngagementRef),
    ListCaptureInterfaces(Simple),
    StartAiSample(StartAiSample),
    StopAiSample(Simple),
    DeleteAiSample(DeleteAiSample),
    SetAiApproved(SetAiApproved),
    GetAiUsageReport(GetAiUsageReport),
    // Import of Nmap and Nessus results (see `docs/PROTOCOL.md`). Capability `import`.
    ImportBegin(ImportBegin),
    ImportBatch(ImportBatch),
    ImportFinish(ImportFinish),
    ImportCommit(ImportRef),
    ImportCancel(ImportRef),
    RematchImports(EngagementRef),
    RemoveImport(ImportToolRef),
    GetImports(EngagementRef),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub protocol: u32,
    pub encodings: Vec<String>,
    pub client: String,
}

/// A request with no parameters besides the optional correlation id.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Simple {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
}

/// Turn the local DNS resolver on or off (the user's choice, saved by the daemon).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetResolver {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Subscribe {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub topics: Vec<Topic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    Flows,
    Apps,
    Dns,
    Status,
    /// Alerts: `finding` pushes and `findings_changed`.
    Findings,
    /// `rules` pushes whenever rules or enforcement change.
    Rules,
    /// Device scans: `networks_snapshot` on subscribe, then `scan_progress`,
    /// `device_updated` and `scan_finished`.
    Devices,
    /// Assessment: `assessment_status` and `cve_db_status` pushes.
    Assess,
    /// TLS inspection: `tlsi_status` on subscribe, then whenever it changes.
    /// Exchanges are fetched with `get_exchanges`, never pushed.
    Tlsi,
    /// Threat intel: `intel_status` on subscribe, then during and after an update.
    Intel,
    /// External posture: `external_posture` on subscribe while a run is in
    /// progress, then during and at the end of each run.
    External,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFlows {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<FlowFilter>,
    pub limit: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowFilter {
    /// Case-insensitive substring over process name, remote name and remote IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<L4Proto>,
    #[serde(default)]
    pub active_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetApps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub window_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDns {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFindings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub limit: u32,
    /// Only findings updated at or after this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<i64>,
}

/// Selects findings by id, or all of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectFindings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default)]
    pub finding_ids: Vec<u64>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub rule: RuleSpec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub rule_id: u64,
}

/// Scans a network the Mac is on (or a part of it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartScan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// IPv4 CIDR, for example `"192.168.1.0/24"`.
    pub target: String,
    pub interface: String,
    /// `"quick"` (top 100 ports of every host) or `"full"` (all ports of one
    /// host; the target must be a `/32`).
    pub profile: String,
    /// Key of the remembered network the client means to scan. When the
    /// network found by discovery has another key, the scan stops right
    /// after discovery (`failed`, message `"different network"`): no ports
    /// are scanned and nothing is recorded. Omit for a network never
    /// scanned (its `<cidr>@<iface>` placeholder).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_network: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelScan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub scan_id: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDevices {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// Network key.
    pub network: String,
}

/// Names one device of a network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// Network key.
    pub network: String,
    /// Device id: MAC address (lowercase colon hex) or `ip:<address>`.
    pub mac: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameNetwork {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// Network key.
    pub network: String,
    pub name: String,
}

// ---------------------------------------------------------------- daemon → client

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Welcome(Welcome),
    Status(Status),
    FlowsSnapshot(FlowsSnapshot),
    FlowsDelta(FlowsDelta),
    AppsSnapshot(AppsSnapshot),
    AppsDelta(AppsDelta),
    DnsEvents(DnsEvents),
    ResolverStatus(ResolverStatus),
    Finding(Finding),
    FindingsSnapshot(FindingsSnapshot),
    FindingsChanged(FindingsChanged),
    Rules(Rules),
    RuleSaved(RuleSaved),
    Tools(Tools),
    NetworksSnapshot(NetworksSnapshot),
    ScanStarted(ScanStarted),
    ScanProgress(ScanProgress),
    ScanFinished(ScanFinished),
    DevicesSnapshot(DevicesSnapshot),
    Device(DeviceReply),
    DeviceUpdated(DeviceUpdated),
    Pong(Simple),
    /// Success reply to requests that return nothing else.
    Ok(Simple),
    Error(ErrorMsg),
    // Phase 6: vulnerability assessment.
    Engagements(EngagementsReply),
    AssessmentStatus(AssessmentStatus),
    /// Reply to `get_assess_findings`.
    Findings(AssessFindings),
    CveDbStatus(CveDbStatus),
    Report(Report),
    // Phase 5: TLS inspection.
    TlsiStatus(TlsiStatus),
    CaCert(CaCert),
    Exchanges(Exchanges),
    /// Reply to `reveal_header` only.
    HeaderValue(HeaderValue),
    // Threat intel.
    IntelStatus(IntelStatus),
    /// Reply to `start_external` and `get_external`; pushed on the `external` topic.
    ExternalPosture(ExternalPosture),
    /// Reply to `get_nis2` and `set_nis2_answer`.
    Nis2(Nis2Snapshot),
    /// Reply to `get_nis2_report`.
    Nis2Report(Report),
    /// Reply to `get_ai_usage` and the requests that change a sample or an approval.
    AiUsage(AiUsageView),
    /// Reply to `list_capture_interfaces`.
    CaptureInterfaces(CaptureInterfaces),
    /// Reply to `get_ai_usage_report`.
    AiUsageReport(Report),
    /// Reply to `import_begin`.
    ImportSession(ImportSession),
    /// Reply to `import_finish`.
    ImportPreview(ImportPreview),
    /// Reply to `import_commit`, `rematch_imports` and `remove_import`.
    ImportResult(ImportResult),
    /// Reply to `get_imports`.
    Imports(Imports),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FindingsSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// Most recently updated first.
    pub findings: Vec<Finding>,
}

/// Findings acknowledged or deleted by any client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FindingsChanged {
    #[serde(default)]
    pub acknowledged: Vec<u64>,
    #[serde(default)]
    pub removed: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Rules {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub rules: Vec<Rule>,
    pub enforcement: Enforcement,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RuleSaved {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub rule: Rule,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Welcome {
    pub protocol: u32,
    pub encoding: String,
    pub daemon: String,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Status {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub uptime_ms: u64,
    pub capture_mode: CaptureMode,
    pub interfaces: Vec<InterfaceInfo>,
    pub counters: Counters,
    pub flows_active: u64,
    #[serde(default)]
    pub enforcement: Enforcement,
    /// Alerts not yet acknowledged.
    #[serde(default)]
    pub findings_unacknowledged: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FlowsSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub flows: Vec<Flow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FlowsDelta {
    pub seq: u64,
    pub upserts: Vec<Flow>,
    pub closed: Vec<FlowId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AppsSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub apps: Vec<AppStats>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AppsDelta {
    pub seq: u64,
    pub apps: Vec<AppStats>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DnsEvents {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub events: Vec<DnsEvent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ResolverStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// False when the resolver cannot run at all (`--no-dns`, `allowed = false`, replay).
    pub allowed: bool,
    /// The user's choice.
    pub enabled: bool,
    /// The override is in place and the resolver is answering.
    pub active: bool,
    /// The network's own DNS servers the resolver forwards to.
    pub upstream: Vec<Endpoint>,
    /// Why the resolver is off or degraded, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When `active` last changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Tools {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub tools: Vec<ToolInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NetworksSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub networks: Vec<ScanNetwork>,
    /// The scan in progress, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_scan: Option<ScanSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScanStarted {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub scan: ScanSummary,
}

/// Pushed at most 4 times a second during a scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScanProgress {
    pub scan_id: u64,
    /// `"discovery"`, `"ports"` or `"inspection"`.
    pub phase: String,
    pub done: u64,
    pub total: u64,
    pub hosts_up: u64,
    pub open_ports: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScanFinished {
    pub scan: ScanSummary,
    /// Network key.
    pub network: String,
}

/// Summary rows of one network's devices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DevicesSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub network: String,
    pub devices: Vec<DeviceSummary>,
}

/// Reply to `get_device`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceReply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub network: String,
    pub device: DeviceDetail,
}

/// Pushed as each host's inspection finishes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceUpdated {
    pub network: String,
    pub device: DeviceSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorMsg {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UnsupportedProtocol,
    UnsupportedEncoding,
    HandshakeRequired,
    InvalidRequest,
    RateLimited,
    /// The referenced rule or finding does not exist.
    NotFound,
    /// A limit such as the maximum number of rules was reached.
    LimitReached,
    Internal,
    /// Another operation (a scan) is already running.
    Busy,
    /// The feature is switched off or cannot run in this mode.
    Unavailable,
    // Phase 6: vulnerability assessment.
    /// The target is outside the engagement's scope.
    OutOfScope,
    /// No active engagement covers this action (none, closed or outside its window).
    NotAuthorised,
    /// No device inventory exists yet: scan the network first.
    NoInventory,
    /// The CVE database is empty or too old: run `update_cve_db`.
    NeedsUpdate,
    /// The Mac is no longer on the network the assessment started on.
    NetworkChanged,
    // Phase 5: TLS inspection.
    /// Another proxy is already configured on this Mac; inspection will not override it.
    ExistingProxy,
    /// The action needs the inspection CA, and none exists: run `create_ca`.
    CaMissing,
}

/// Root type used only for JSON Schema export.
#[derive(JsonSchema)]
#[allow(dead_code)]
pub struct ProtocolV1 {
    pub client: ClientMessage,
    pub server: ServerMessage,
}

/// JSON Schema for the whole v1 protocol, pretty-printed with a trailing newline.
pub fn schema_json() -> String {
    let schema = schemars::schema_for!(ProtocolV1);
    let mut s = serde_json::to_string_pretty(&schema).expect("schema serializes");
    s.push('\n');
    s
}

impl ClientMessage {
    /// Correlation id of a request, if any.
    pub fn id(&self) -> Option<u64> {
        match self {
            Self::Hello(_) => None,
            Self::Subscribe(m) | Self::Unsubscribe(m) => m.id,
            Self::GetFlows(m) => m.id,
            Self::GetApps(m) => m.id,
            Self::GetDns(m) => m.id,
            Self::GetStatus(m) | Self::GetTools(m) | Self::Ping(m) | Self::GetRules(m) => m.id,
            Self::GetFindings(m) => m.id,
            Self::AckFindings(m) | Self::DeleteFindings(m) => m.id,
            Self::SaveRule(m) => m.id,
            Self::DeleteRule(m) => m.id,
            Self::GetNetworks(m) => m.id,
            Self::StartScan(m) => m.id,
            Self::CancelScan(m) => m.id,
            Self::GetDevices(m) => m.id,
            Self::GetDevice(m) | Self::ForgetDevice(m) => m.id,
            Self::RenameNetwork(m) => m.id,
            Self::SetResolver(m) => m.id,
            Self::GetResolver(m) => m.id,
            Self::ListEngagements(m)
            | Self::CancelAssessment(m)
            | Self::CancelCveUpdate(m)
            | Self::GetCveDbStatus(m) => m.id,
            Self::CreateEngagement(m) => m.id,
            Self::UpdateEngagement(m) => m.id,
            Self::CloseEngagement(m) | Self::GetReport(m) => m.id,
            Self::GetAssessFindings(m) => m.id,
            Self::SetIntrusive(m) => m.id,
            Self::StartAssessment(m) => m.id,
            Self::AcknowledgeFinding(m) => m.id,
            Self::UpdateCveDb(m) => m.id,
            Self::GetTlsiStatus(m)
            | Self::CreateCa(m)
            | Self::RemoveCa(m)
            | Self::ExportCaCert(m)
            | Self::ClearExchanges(m) => m.id,
            Self::SetInspectedApps(m) => m.id,
            Self::SetBypassDomains(m) => m.id,
            Self::GetExchanges(m) => m.id,
            Self::RevealHeader(m) => m.id,
            Self::GetIntelStatus(m) | Self::CancelIntelUpdate(m) => m.id,
            Self::UpdateIntel(m) => m.id,
            Self::StartExternal(m) => m.id,
            Self::CancelExternal(m) => m.id,
            Self::GetExternal(m)
            | Self::GetNis2(m)
            | Self::GetNis2Report(m)
            | Self::RematchImports(m)
            | Self::GetImports(m) => m.id,
            Self::SetNis2Answer(m) => m.id,
            Self::GetAiUsage(m) => m.id,
            Self::ListCaptureInterfaces(m) | Self::StopAiSample(m) => m.id,
            Self::StartAiSample(m) => m.id,
            Self::DeleteAiSample(m) => m.id,
            Self::SetAiApproved(m) => m.id,
            Self::GetAiUsageReport(m) => m.id,
            Self::ImportBegin(m) => m.id,
            Self::ImportBatch(m) => m.id,
            Self::ImportFinish(m) => m.id,
            Self::ImportCommit(m) | Self::ImportCancel(m) => m.id,
            Self::RemoveImport(m) => m.id,
        }
    }
}
