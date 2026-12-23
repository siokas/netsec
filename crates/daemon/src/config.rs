//! Daemon configuration (TOML). Unknown keys are rejected so typos surface.

use serde::Deserialize;
use std::path::PathBuf;

/// Where the daemon keeps its configuration and state (root-owned).
pub const CONF_DIR: &str = "/usr/local/etc/netsec";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub socket: SocketConfig,
    pub capture: CaptureConfig,
    pub flows: FlowsConfig,
    pub log: LogConfig,
    pub rules: RulesConfig,
    pub enforce: EnforceConfig,
    pub alerts: AlertsConfig,
    pub scan: ScanSection,
    pub devices: DevicesConfig,
    pub fingerprint: FingerprintConfig,
    pub dns: DnsConfig,
    pub assess: AssessConfig,
    pub tlsi: TlsiConfig,
    pub intel: IntelConfig,
    pub external: ExternalConfig,
    pub import: ImportConfig,
    pub nis2: Nis2Config,
    pub ai_usage: AiUsageConfig,
}

/// Which dynamic-store key carries the temporary system proxy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyTargetConfig {
    /// `State:/Network/Service/netsec/Proxies` (our own service id).
    Own,
    /// `State:/Network/Service/<primary service>/Proxies`, only when that
    /// service has no proxy value of its own.
    Primary,
}

/// TLS inspection (the `tlsi` actor). Watch-only and opt-in per app: it is
/// inactive until a CA exists and at least one app is selected in the app.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsiConfig {
    /// `false` (or `--no-tlsi`, or replay mode): inspection never starts.
    pub enabled: bool,
    /// Loopback port of the proxy (`127.0.0.1` and `::1` only).
    pub port: u16,
    pub max_exchanges: usize,
    pub max_bytes: usize,
    /// Intercepted connections at once; beyond it they are tunnelled.
    pub max_conns: usize,
    /// Tunnelled (and not yet decided) connections at once; beyond it new
    /// connections are closed.
    pub max_tunnels: usize,
    /// Bypass list used until the user edits it in the app.
    pub bypass_default: Vec<String>,
    pub proxy_target: ProxyTargetConfig,
    /// CA key (0600) and certificate.
    pub ca_dir: PathBuf,
    /// Selected apps and bypass list, written by the daemon (root, 0600).
    pub state_path: PathBuf,
}

impl Default for TlsiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: 39443,
            max_exchanges: 5000,
            max_bytes: 64 << 20,
            max_conns: 512,
            max_tunnels: 1024,
            bypass_default: [
                "*.apple.com",
                "*.icloud.com",
                "*.mzstatic.com",
                "*.apple-cloudkit.com",
            ]
            .map(String::from)
            .to_vec(),
            // macOS applies only the primary service's proxy settings, so an
            // entry on our own service id is published but not used.
            proxy_target: ProxyTargetConfig::Primary,
            ca_dir: CONF_DIR.into(),
            state_path: PathBuf::from(CONF_DIR).join("tlsi.json"),
        }
    }
}

/// The local DNS resolver. Whether it is on is the user's saved choice
/// (`state_path`), not a config key: config only says whether it may run.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnsConfig {
    /// `false`: the resolver can never be turned on (like `--no-dns`).
    pub allowed: bool,
    pub upstream_timeout_ms: u64,
    /// Queries in flight; the excess is answered SERVFAIL.
    pub max_in_flight: usize,
    /// DNS events kept in memory.
    pub log_len: usize,
    /// The on/off choice, written by the daemon (root, mode 0600).
    pub state_path: PathBuf,
    /// Present while the resolver is on; left behind by an unclean stop.
    pub marker_path: PathBuf,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            allowed: true,
            upstream_timeout_ms: 1000,
            max_in_flight: 512,
            log_len: 10_000,
            state_path: "/usr/local/etc/netsec/resolver.json".into(),
            marker_path: "/usr/local/var/netsec/resolver.marker".into(),
        }
    }
}

/// Passive fingerprinting: evidence about devices from traffic the capture
/// already hears (TCP handshakes, DHCP, LLDP, CDP, SSDP). Nothing is sent.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FingerprintConfig {
    /// `false` leaves the analyzer out; devices keep the evidence they have.
    pub enabled: bool,
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// The Devices tool: on-demand scans of attached private networks.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DevicesConfig {
    pub enabled: bool,
    /// Largest target in addresses; bigger targets are refused.
    pub max_hosts: usize,
    /// New TCP connects per second.
    pub rate_per_sec: u32,
    /// TCP connects in flight.
    pub max_in_flight: usize,
    pub connect_timeout_ms: u64,
    /// Inventory file, written by the daemon (root, mode 0600).
    pub path: PathBuf,
}

impl Default for DevicesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_hosts: 4096,
            rate_per_sec: 500,
            max_in_flight: 256,
            connect_timeout_ms: 1500,
            path: "/usr/local/etc/netsec/inventory.json".into(),
        }
    }
}

impl DevicesConfig {
    /// `dns`: where the scan's reverse-DNS server comes from (the DNS actor).
    pub fn job_config(&self, dns: netsec_scan::DnsServers) -> netsec_scan::JobConfig {
        let d = netsec_scan::Limits::default();
        let mut cfg = netsec_scan::JobConfig::new(
            netsec_scan::Limits {
                rate_per_sec: self.rate_per_sec,
                max_in_flight: self.max_in_flight,
                per_host: d.per_host.min(self.max_in_flight),
                connect_timeout: std::time::Duration::from_millis(self.connect_timeout_ms),
            },
            self.max_hosts,
        );
        cfg.dns_servers = dns;
        cfg
    }
}

/// Vulnerability assessment (the `assess` actor). The engagement gate is
/// enforced by the daemon; `nvd_api_key` is a credential: it is never logged,
/// echoed in a status or written to a report.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AssessConfig {
    pub enabled: bool,
    pub engagements_path: PathBuf,
    pub assessments_path: PathBuf,
    pub cve_db_path: PathBuf,
    pub audit_path: PathBuf,
    /// Re-probes (connects) per second during a run.
    pub rate_per_sec: u32,
    /// Kept for the configuration surface; checks run one probe at a time.
    pub max_in_flight: usize,
    pub connect_timeout_ms: u64,
    /// Most requests `nuclei.http` sends to one web port in a run.
    pub nuclei_max_requests_per_port: usize,
    /// Optional; raises the NVD update rate. Empty means none.
    pub nvd_api_key: String,
}

impl Default for AssessConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            engagements_path: "/usr/local/etc/netsec/engagements.json".into(),
            assessments_path: "/usr/local/etc/netsec/assessments.json".into(),
            cve_db_path: "/usr/local/etc/netsec/cve.db".into(),
            audit_path: "/usr/local/var/netsec/assess-audit.log".into(),
            rate_per_sec: 20,
            max_in_flight: 64,
            connect_timeout_ms: 3000,
            nuclei_max_requests_per_port: 200,
            nvd_api_key: String::new(),
        }
    }
}

impl std::fmt::Debug for AssessConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssessConfig")
            .field("enabled", &self.enabled)
            .field("engagements_path", &self.engagements_path)
            .field("assessments_path", &self.assessments_path)
            .field("cve_db_path", &self.cve_db_path)
            .field("audit_path", &self.audit_path)
            .field("rate_per_sec", &self.rate_per_sec)
            .field("max_in_flight", &self.max_in_flight)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field(
                "nuclei_max_requests_per_port",
                &self.nuclei_max_requests_per_port,
            )
            .field(
                "nvd_api_key",
                &if self.nvd_api_key.is_empty() {
                    "<unset>"
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

/// Threat intel (the `intel` actor): the abuse.ch lists, downloaded only when
/// the user presses Update, and matched against this Mac's connections.
/// `abuse_ch_key` is a credential: it is never logged or shown in a status.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IntelConfig {
    /// `false`: no matching, and updates are refused.
    pub enabled: bool,
    /// The stored lists, written by the daemon (root, mode 0600).
    pub path: PathBuf,
    /// Download addresses; `{key}` is replaced by the Auth-Key.
    pub feodo_url: String,
    pub urlhaus_url: String,
    pub threatfox_url: String,
    /// Optional; URLhaus and ThreatFox need it. Empty means none.
    pub abuse_ch_key: String,
}

impl Default for IntelConfig {
    fn default() -> Self {
        let u = netsec_intel::FeedUrls::default();
        Self {
            enabled: true,
            path: PathBuf::from(CONF_DIR).join("intel.json"),
            feodo_url: u.feodo,
            urlhaus_url: u.urlhaus,
            threatfox_url: u.threatfox,
            abuse_ch_key: String::new(),
        }
    }
}

impl IntelConfig {
    pub fn urls(&self) -> netsec_intel::FeedUrls {
        netsec_intel::FeedUrls {
            feodo: self.feodo_url.clone(),
            urlhaus: self.urlhaus_url.clone(),
            threatfox: self.threatfox_url.clone(),
        }
    }
}

/// Import of Nmap and Nessus results (run by the `assess` actor). The daemon
/// never reads the file: the app sends bounded records.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ImportConfig {
    /// `false`: import requests are refused.
    pub enabled: bool,
    /// Stored imported hosts and import records (root, mode 0600).
    pub path: PathBuf,
}

impl Default for ImportConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: PathBuf::from(CONF_DIR).join("imports.json"),
        }
    }
}

/// NIS2 readiness (run by the `assess` actor): workshop answers per engagement.
/// Nothing is sent on the network.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Nis2Config {
    /// `false`: NIS2 requests are refused.
    pub enabled: bool,
    /// Stored answers (root, mode 0600).
    pub path: PathBuf,
}

impl Default for Nis2Config {
    fn default() -> Self {
        Self {
            enabled: true,
            path: PathBuf::from(CONF_DIR).join("nis2.json"),
        }
    }
}

/// The AI usage sample (the `aiusage` actor): a timed capture on a switch mirror port that
/// counts which devices used which AI services. No content is recorded.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AiUsageConfig {
    /// `false`: AI usage requests are refused.
    pub enabled: bool,
    /// Stored samples and approved services (root, mode 0600).
    pub path: PathBuf,
    /// Longest sample a client may ask for, in seconds.
    pub max_duration_s: u32,
}

impl Default for AiUsageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: PathBuf::from(CONF_DIR).join("ai-usage.json"),
            max_duration_s: 86_400,
        }
    }
}

/// External posture checks (run by the `assess` actor): the engagement's
/// domains and public addresses, looked up at third parties only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExternalConfig {
    /// `false`: external runs are refused.
    pub enabled: bool,
    /// Stored results, written by the daemon (root, mode 0600).
    pub path: PathBuf,
    pub crtsh: bool,
    /// `{domain}` is replaced by the domain.
    pub crtsh_url: String,
    /// Shodan InternetDB is free for non-commercial use; Shodan says that if
    /// you use the InternetDB API to make money you need an enterprise
    /// licence. Off by default.
    pub internetdb: bool,
    /// `{address}` is replaced by the address.
    pub internetdb_url: String,
    /// Tried after the built-in list of common selectors.
    pub dkim_selectors: Vec<String>,
    /// DNS resolvers for the email checks. Empty: this Mac's system resolvers.
    pub resolvers: Vec<String>,
}

impl Default for ExternalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: PathBuf::from(CONF_DIR).join("external.json"),
            crtsh: true,
            crtsh_url: netsec_assess::external::DEFAULT_CRTSH_URL.into(),
            internetdb: false,
            internetdb_url: netsec_assess::external::DEFAULT_INTERNETDB_URL.into(),
            dkim_selectors: Vec::new(),
            resolvers: Vec::new(),
        }
    }
}

impl ExternalConfig {
    pub fn settings(&self) -> netsec_assess::ExternalSettings {
        netsec_assess::ExternalSettings {
            crtsh: self.crtsh,
            crtsh_url: self.crtsh_url.clone(),
            internetdb: self.internetdb,
            internetdb_url: self.internetdb_url.clone(),
            dkim_selectors: self.dkim_selectors.clone(),
            ..netsec_assess::ExternalSettings::default()
        }
    }

    /// The configured resolvers that parse (all of them, after `validate`).
    pub fn resolver_ips(&self) -> Vec<std::net::IpAddr> {
        self.resolvers
            .iter()
            .filter_map(|r| r.parse().ok())
            .collect()
    }

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.path.is_absolute(), "external.path must be absolute");
        for (n, u, ph) in [
            ("crtsh_url", &self.crtsh_url, "{domain}"),
            ("internetdb_url", &self.internetdb_url, "{address}"),
        ] {
            anyhow::ensure!(
                u.starts_with("https://")
                    && u.len() <= 512
                    && !u.chars().any(char::is_whitespace)
                    && u.matches(ph).count() == 1,
                "external.{n} must be an https:// address containing {ph}"
            );
        }
        anyhow::ensure!(
            self.dkim_selectors.len() <= 32
                && self.dkim_selectors.iter().all(|s| {
                    (1..=63).contains(&s.len())
                        && s.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'.' | b'_' | b'-')
                        })
                }),
            "external.dkim_selectors holds at most 32 selectors of [a-z0-9._-]"
        );
        anyhow::ensure!(
            self.resolvers.len() <= 8,
            "external.resolvers holds at most 8 IP addresses"
        );
        for r in &self.resolvers {
            let Ok(ip) = r.parse::<std::net::IpAddr>() else {
                anyhow::bail!("external.resolvers: {r:?} is not an IP address");
            };
            anyhow::ensure!(
                !ip.is_loopback(),
                "external.resolvers: {r} is a loopback address"
            );
        }
        Ok(())
    }
}

impl std::fmt::Debug for IntelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntelConfig")
            .field("enabled", &self.enabled)
            .field("path", &self.path)
            .field("feodo_url", &self.feodo_url)
            .field("urlhaus_url", &self.urlhaus_url)
            .field("threatfox_url", &self.threatfox_url)
            .field(
                "abuse_ch_key",
                &if self.abuse_ch_key.is_empty() {
                    "<unset>"
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RulesConfig {
    /// Rules file, written by the daemon (root, mode 0600).
    pub path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// pf anchor `com.apple/netsec`.
    Pf,
    /// No blocking; block rules only raise alerts.
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EnforceConfig {
    pub backend: Backend,
    /// Where the pf enable token is kept so it can be released after a crash.
    pub token_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AlertsConfig {
    /// Alerts kept in memory (oldest acknowledged ones go first).
    pub max: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScanSection {
    pub enabled: bool,
    pub window_secs: u32,
    pub port_threshold: u32,
    pub host_threshold: u32,
    pub arp_threshold: u32,
    pub ping_threshold: u32,
    /// Sources never reported, e.g. your router.
    pub allow: Vec<String>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            path: "/usr/local/etc/netsec/rules.json".into(),
        }
    }
}

impl Default for EnforceConfig {
    fn default() -> Self {
        Self {
            backend: Backend::Pf,
            token_file: "/var/run/netsecd.pftoken".into(),
        }
    }
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self { max: 2000 }
    }
}

impl Default for ScanSection {
    fn default() -> Self {
        let d = netsec_core::analyzer::ScanConfig::default();
        Self {
            enabled: true,
            window_secs: d.window_secs,
            port_threshold: d.port_threshold,
            host_threshold: d.host_threshold,
            arp_threshold: d.arp_threshold,
            ping_threshold: d.ping_threshold,
            allow: Vec::new(),
        }
    }
}

impl ScanSection {
    pub fn to_core(&self) -> Option<netsec_core::analyzer::ScanConfig> {
        self.enabled.then(|| netsec_core::analyzer::ScanConfig {
            window_secs: self.window_secs,
            port_threshold: self.port_threshold,
            host_threshold: self.host_threshold,
            arp_threshold: self.arp_threshold,
            ping_threshold: self.ping_threshold,
            allow: self.allow.iter().filter_map(|a| a.parse().ok()).collect(),
            ..Default::default()
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SocketConfig {
    pub path: PathBuf,
    /// The only non-root user allowed to connect (set by `make install`).
    pub allowed_uid: Option<u32>,
    pub max_clients: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureMode {
    /// pktap if it opens, else per-interface BPF.
    Auto,
    Pktap,
    Bpf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    pub mode: CaptureMode,
    /// Packet buffers between capture and analysis (per capture thread).
    pub pool_slots: usize,
    /// Interfaces never captured in BPF mode (prefix match).
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FlowsConfig {
    pub max_flows: usize,
    pub tcp_idle_secs: i64,
    pub udp_idle_secs: i64,
    pub other_idle_secs: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    pub dir: PathBuf,
    /// tracing filter, e.g. "info" or "netsecd=debug,info".
    pub level: String,
    pub keep_days: usize,
}

impl Default for SocketConfig {
    fn default() -> Self {
        Self {
            path: "/var/run/netsecd.sock".into(),
            allowed_uid: None,
            max_clients: 8,
        }
    }
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            mode: CaptureMode::Auto,
            pool_slots: 8192,
            exclude: vec!["awdl".into(), "llw".into(), "anpi".into()],
        }
    }
}

impl Default for FlowsConfig {
    fn default() -> Self {
        Self {
            max_flows: 65_536,
            tcp_idle_secs: 300,
            udp_idle_secs: 60,
            other_idle_secs: 30,
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            dir: "/var/log/netsec".into(),
            level: "info".into(),
            keep_days: 7,
        }
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        let cfg: Config = toml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("parsing {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.socket.path.is_absolute(),
            "socket.path must be absolute"
        );
        anyhow::ensure!(
            (1..=64).contains(&self.socket.max_clients),
            "socket.max_clients must be 1..=64"
        );
        anyhow::ensure!(
            (256..=1 << 20).contains(&self.capture.pool_slots),
            "capture.pool_slots must be 256..=1048576"
        );
        anyhow::ensure!(
            (1024..=4_000_000).contains(&self.flows.max_flows),
            "flows.max_flows must be 1024..=4000000"
        );
        for (n, v) in [
            ("tcp_idle_secs", self.flows.tcp_idle_secs),
            ("udp_idle_secs", self.flows.udp_idle_secs),
            ("other_idle_secs", self.flows.other_idle_secs),
        ] {
            anyhow::ensure!((5..=86_400).contains(&v), "flows.{n} must be 5..=86400");
        }
        anyhow::ensure!(self.log.dir.is_absolute(), "log.dir must be absolute");
        anyhow::ensure!(
            (1..=365).contains(&self.log.keep_days),
            "log.keep_days must be 1..=365"
        );
        anyhow::ensure!(self.rules.path.is_absolute(), "rules.path must be absolute");
        anyhow::ensure!(
            self.enforce.token_file.is_absolute(),
            "enforce.token_file must be absolute"
        );
        anyhow::ensure!(
            (100..=100_000).contains(&self.alerts.max),
            "alerts.max must be 100..=100000"
        );
        let sc = &self.scan;
        anyhow::ensure!(
            (1..=300).contains(&sc.window_secs),
            "scan.window_secs must be 1..=300"
        );
        for (n, v) in [
            ("port_threshold", sc.port_threshold),
            ("host_threshold", sc.host_threshold),
            ("arp_threshold", sc.arp_threshold),
            ("ping_threshold", sc.ping_threshold),
        ] {
            anyhow::ensure!((2..=65_535).contains(&v), "scan.{n} must be 2..=65535");
        }
        let dv = &self.devices;
        anyhow::ensure!(
            (1..=4096).contains(&dv.max_hosts),
            "devices.max_hosts must be 1..=4096"
        );
        anyhow::ensure!(
            (10..=2000).contains(&dv.rate_per_sec),
            "devices.rate_per_sec must be 10..=2000"
        );
        anyhow::ensure!(
            (1..=1024).contains(&dv.max_in_flight),
            "devices.max_in_flight must be 1..=1024"
        );
        anyhow::ensure!(
            (200..=10_000).contains(&dv.connect_timeout_ms),
            "devices.connect_timeout_ms must be 200..=10000"
        );
        anyhow::ensure!(dv.path.is_absolute(), "devices.path must be absolute");
        let a = &self.assess;
        for (n, p) in [
            ("engagements_path", &a.engagements_path),
            ("assessments_path", &a.assessments_path),
            ("cve_db_path", &a.cve_db_path),
            ("audit_path", &a.audit_path),
        ] {
            anyhow::ensure!(p.is_absolute(), "assess.{n} must be absolute");
        }
        anyhow::ensure!(
            (1..=500).contains(&a.rate_per_sec),
            "assess.rate_per_sec must be 1..=500"
        );
        anyhow::ensure!(
            (1..=256).contains(&a.max_in_flight),
            "assess.max_in_flight must be 1..=256"
        );
        anyhow::ensure!(
            (200..=10_000).contains(&a.connect_timeout_ms),
            "assess.connect_timeout_ms must be 200..=10000"
        );
        anyhow::ensure!(
            (1..=2000).contains(&a.nuclei_max_requests_per_port),
            "assess.nuclei_max_requests_per_port must be 1..=2000"
        );
        anyhow::ensure!(
            a.nvd_api_key.len() <= 128 && a.nvd_api_key.chars().all(|c| c.is_ascii_graphic()),
            "assess.nvd_api_key must be at most 128 printable characters"
        );
        let dn = &self.dns;
        anyhow::ensure!(
            (1..=4096).contains(&dn.max_in_flight),
            "dns.max_in_flight must be 1..=4096"
        );
        anyhow::ensure!(
            (100..=10_000).contains(&dn.upstream_timeout_ms),
            "dns.upstream_timeout_ms must be 100..=10000"
        );
        anyhow::ensure!(
            (100..=100_000).contains(&dn.log_len),
            "dns.log_len must be 100..=100000"
        );
        anyhow::ensure!(
            dn.state_path.is_absolute(),
            "dns.state_path must be absolute"
        );
        anyhow::ensure!(
            dn.marker_path.is_absolute(),
            "dns.marker_path must be absolute"
        );
        let t = &self.tlsi;
        anyhow::ensure!(t.port >= 1024, "tlsi.port must be 1024..=65535");
        anyhow::ensure!(
            (1..=100_000).contains(&t.max_exchanges),
            "tlsi.max_exchanges must be 1..=100000"
        );
        anyhow::ensure!(
            ((1 << 20)..=(1 << 30)).contains(&t.max_bytes),
            "tlsi.max_bytes must be 1 MiB..=1 GiB"
        );
        anyhow::ensure!(
            (1..=4096).contains(&t.max_conns),
            "tlsi.max_conns must be 1..=4096"
        );
        anyhow::ensure!(
            (1..=65_536).contains(&t.max_tunnels),
            "tlsi.max_tunnels must be 1..=65536"
        );
        anyhow::ensure!(
            t.bypass_default.len() <= 256,
            "tlsi.bypass_default holds at most 256 entries"
        );
        for b in &t.bypass_default {
            anyhow::ensure!(
                crate::tlsi::valid_bypass(b),
                "tlsi.bypass_default: {b:?} is not a hostname or *.suffix"
            );
        }
        anyhow::ensure!(t.ca_dir.is_absolute(), "tlsi.ca_dir must be absolute");
        anyhow::ensure!(
            t.state_path.is_absolute(),
            "tlsi.state_path must be absolute"
        );
        let i = &self.intel;
        anyhow::ensure!(i.path.is_absolute(), "intel.path must be absolute");
        for (n, u) in [
            ("feodo_url", &i.feodo_url),
            ("urlhaus_url", &i.urlhaus_url),
            ("threatfox_url", &i.threatfox_url),
        ] {
            anyhow::ensure!(
                u.starts_with("https://") && u.len() <= 512 && !u.chars().any(char::is_whitespace),
                "intel.{n} must be an https:// address"
            );
        }
        anyhow::ensure!(
            !i.feodo_url.contains(netsec_intel::update::KEY_PLACEHOLDER),
            "intel.feodo_url must not contain {{key}}: Feodo Tracker needs no key"
        );
        anyhow::ensure!(
            i.abuse_ch_key.is_empty() || netsec_intel::update::valid_key(&i.abuse_ch_key),
            "intel.abuse_ch_key must be at most 128 characters from A-Z a-z 0-9 - _ ."
        );
        for a in &sc.allow {
            anyhow::ensure!(
                a.parse::<std::net::IpAddr>().is_ok(),
                "scan.allow: {a:?} is not an IP address"
            );
        }
        self.external.validate()?;
        anyhow::ensure!(
            self.import.path.is_absolute(),
            "import.path must be absolute"
        );
        anyhow::ensure!(self.nis2.path.is_absolute(), "nis2.path must be absolute");
        anyhow::ensure!(
            self.ai_usage.path.is_absolute(),
            "ai_usage.path must be absolute"
        );
        anyhow::ensure!(
            (900..=86_400).contains(&self.ai_usage.max_duration_s),
            "ai_usage.max_duration_s must be 900..=86400"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../packaging/netsecd.toml.example");
        let cfg: Config = toml::from_str(text).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.socket.allowed_uid, Some(501));
        let d = DevicesConfig::default();
        assert_eq!(cfg.devices.enabled, d.enabled);
        assert_eq!(cfg.devices.max_hosts, d.max_hosts);
        assert_eq!(cfg.devices.rate_per_sec, d.rate_per_sec);
        assert_eq!(cfg.devices.max_in_flight, d.max_in_flight);
        assert_eq!(cfg.devices.connect_timeout_ms, d.connect_timeout_ms);
        assert_eq!(cfg.devices.path, d.path);
        assert!(text.contains("[devices]"));
        assert!(text.contains("[fingerprint]"));
        assert_eq!(
            cfg.fingerprint.enabled,
            FingerprintConfig::default().enabled
        );
        let d = DnsConfig::default();
        assert!(text.contains("[dns]"));
        assert_eq!(cfg.dns.allowed, d.allowed);
        assert_eq!(cfg.dns.upstream_timeout_ms, d.upstream_timeout_ms);
        assert_eq!(cfg.dns.max_in_flight, d.max_in_flight);
        assert_eq!(cfg.dns.log_len, d.log_len);
        assert_eq!(cfg.dns.state_path, d.state_path);
        assert_eq!(cfg.dns.marker_path, d.marker_path);
        let d = AssessConfig::default();
        assert!(text.contains("[assess]"));
        assert_eq!(cfg.assess.enabled, d.enabled);
        assert_eq!(cfg.assess.engagements_path, d.engagements_path);
        assert_eq!(cfg.assess.assessments_path, d.assessments_path);
        assert_eq!(cfg.assess.cve_db_path, d.cve_db_path);
        assert_eq!(cfg.assess.audit_path, d.audit_path);
        assert_eq!(cfg.assess.rate_per_sec, d.rate_per_sec);
        assert!(cfg.assess.nvd_api_key.is_empty());
        let d = TlsiConfig::default();
        assert!(text.contains("[tlsi]"));
        assert_eq!(cfg.tlsi.enabled, d.enabled);
        assert_eq!(cfg.tlsi.port, d.port);
        assert_eq!(cfg.tlsi.max_exchanges, d.max_exchanges);
        assert_eq!(cfg.tlsi.max_bytes, d.max_bytes);
        assert_eq!(cfg.tlsi.max_conns, d.max_conns);
        assert_eq!(cfg.tlsi.max_tunnels, d.max_tunnels);
        assert_eq!(cfg.tlsi.bypass_default, d.bypass_default);
        assert_eq!(cfg.tlsi.proxy_target, d.proxy_target);
        assert_eq!(cfg.tlsi.ca_dir, d.ca_dir);
        assert_eq!(cfg.tlsi.state_path, d.state_path);
        let d = IntelConfig::default();
        assert!(text.contains("[intel]"));
        assert_eq!(cfg.intel.enabled, d.enabled);
        assert_eq!(cfg.intel.path, d.path);
        assert_eq!(cfg.intel.feodo_url, d.feodo_url);
        assert_eq!(cfg.intel.urlhaus_url, d.urlhaus_url);
        assert_eq!(cfg.intel.threatfox_url, d.threatfox_url);
        assert!(cfg.intel.abuse_ch_key.is_empty());
    }

    #[test]
    fn example_config_has_external_section() {
        let text = include_str!("../../../packaging/netsecd.toml.example");
        assert!(text.contains("[external]"));
        assert!(text.contains("enterprise licence"));
        let cfg: Config = toml::from_str(text).unwrap();
        cfg.validate().unwrap();
        let d = ExternalConfig::default();
        assert_eq!(
            cfg.external.path,
            PathBuf::from("/usr/local/etc/netsec/external.json")
        );
        assert!(!cfg.external.internetdb);
        assert_eq!(cfg.external.enabled, d.enabled);
        assert_eq!(cfg.external.crtsh, d.crtsh);
        assert_eq!(cfg.external.crtsh_url, d.crtsh_url);
        assert_eq!(cfg.external.internetdb_url, d.internetdb_url);
        assert!(cfg.external.dkim_selectors.is_empty());
        assert!(cfg.external.resolvers.is_empty());
    }

    #[test]
    fn example_config_has_import_section() {
        let text = include_str!("../../../packaging/netsecd.toml.example");
        assert!(text.contains("[import]"));
        let cfg: Config = toml::from_str(text).unwrap();
        cfg.validate().unwrap();
        let d = ImportConfig::default();
        assert!(d.enabled);
        assert_eq!(d.path, PathBuf::from("/usr/local/etc/netsec/imports.json"));
        assert_eq!(cfg.import.enabled, d.enabled);
        assert_eq!(cfg.import.path, d.path);
        assert!(toml::from_str::<Config>("[import]\nmax_hosts = 1").is_err());
    }

    #[test]
    fn import_path_must_be_absolute() {
        let cfg: Config = toml::from_str("[import]\npath = \"imports.json\"").unwrap();
        assert!(cfg.validate().is_err());
        let cfg: Config = toml::from_str("[import]\nenabled = false").unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.import.enabled);
    }

    #[test]
    fn example_config_has_nis2_section() {
        let text = include_str!("../../../packaging/netsecd.toml.example");
        assert!(text.contains("[nis2]"));
        let cfg: Config = toml::from_str(text).unwrap();
        cfg.validate().unwrap();
        let d = Nis2Config::default();
        assert!(d.enabled);
        assert_eq!(d.path, PathBuf::from("/usr/local/etc/netsec/nis2.json"));
        assert_eq!(cfg.nis2.enabled, d.enabled);
        assert_eq!(cfg.nis2.path, d.path);
        assert!(toml::from_str::<Config>("[nis2]\nmax_hosts = 1").is_err());
    }

    #[test]
    fn nis2_path_must_be_absolute() {
        let cfg: Config = toml::from_str("[nis2]\npath = \"nis2.json\"").unwrap();
        assert!(cfg.validate().is_err());
        let cfg: Config = toml::from_str("[nis2]\nenabled = false").unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.nis2.enabled);
    }

    #[test]
    fn example_config_has_ai_usage_section() {
        let text = include_str!("../../../packaging/netsecd.toml.example");
        assert!(text.contains("[ai_usage]"));
        let cfg: Config = toml::from_str(text).unwrap();
        cfg.validate().unwrap();
        let d = AiUsageConfig::default();
        assert!(d.enabled);
        assert_eq!(d.path, PathBuf::from("/usr/local/etc/netsec/ai-usage.json"));
        assert_eq!(d.max_duration_s, 86_400);
        assert_eq!(cfg.ai_usage.enabled, d.enabled);
        assert_eq!(cfg.ai_usage.path, d.path);
        assert_eq!(cfg.ai_usage.max_duration_s, d.max_duration_s);
        assert!(toml::from_str::<Config>("[ai_usage]\nmax_hosts = 1").is_err());
    }

    #[test]
    fn ai_usage_section_is_range_checked() {
        let valid = |body: &str| {
            let cfg: Config = toml::from_str(&format!("[ai_usage]\n{body}")).unwrap();
            cfg.validate().is_ok()
        };
        assert!(valid("max_duration_s = 900"));
        assert!(!valid("max_duration_s = 899"));
        assert!(!valid("max_duration_s = 86401"));
        assert!(!valid("path = \"ai-usage.json\""));
        assert!(valid("enabled = false"));
    }

    #[test]
    fn devices_section_is_range_checked() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.devices.enabled);
        assert_eq!(cfg.devices.max_hosts, 4096);
        assert_eq!(cfg.devices.rate_per_sec, 500);
        assert_eq!(cfg.devices.max_in_flight, 256);
        assert_eq!(cfg.devices.connect_timeout_ms, 1500);
        assert_eq!(
            cfg.devices.path,
            PathBuf::from("/usr/local/etc/netsec/inventory.json")
        );
        for bad in [
            "max_hosts = 0",
            "max_hosts = 4097",
            "rate_per_sec = 9",
            "rate_per_sec = 2001",
            "max_in_flight = 0",
            "max_in_flight = 1025",
            "connect_timeout_ms = 199",
            "connect_timeout_ms = 10001",
            "path = \"inventory.json\"",
        ] {
            let cfg: Config = toml::from_str(&format!("[devices]\n{bad}")).unwrap();
            assert!(cfg.validate().is_err(), "{bad} accepted");
        }
        assert!(toml::from_str::<Config>("[devices]\nports = [22]").is_err());
        let cfg: Config = toml::from_str("[devices]\nmax_in_flight = 4").unwrap();
        cfg.validate().unwrap();
        let j = cfg.devices.job_config(std::sync::Arc::new(Vec::new));
        assert_eq!(j.limits.per_host, 4);
        assert_eq!(j.max_hosts, 4096);
    }

    #[test]
    fn assess_defaults_limits_and_secret() {
        let cfg: Config = toml::from_str("").unwrap();
        let a = &cfg.assess;
        assert!(a.enabled);
        assert_eq!(a.rate_per_sec, 20);
        assert_eq!(a.max_in_flight, 64);
        assert_eq!(a.connect_timeout_ms, 3000);
        assert_eq!(a.nuclei_max_requests_per_port, 200);
        assert_eq!(
            a.engagements_path,
            PathBuf::from("/usr/local/etc/netsec/engagements.json")
        );
        assert_eq!(
            a.audit_path,
            PathBuf::from("/usr/local/var/netsec/assess-audit.log")
        );
        assert!(a.nvd_api_key.is_empty());
        cfg.validate().unwrap();
        for bad in [
            "engagements_path = \"e.json\"",
            "assessments_path = \"a.json\"",
            "cve_db_path = \"cve.db\"",
            "audit_path = \"audit.log\"",
            "rate_per_sec = 0",
            "rate_per_sec = 501",
            "max_in_flight = 0",
            "max_in_flight = 257",
            "connect_timeout_ms = 199",
            "connect_timeout_ms = 10001",
            "nuclei_max_requests_per_port = 0",
            "nuclei_max_requests_per_port = 2001",
            "nvd_api_key = \"has space\"",
        ] {
            let cfg: Config = toml::from_str(&format!("[assess]\n{bad}")).unwrap();
            assert!(cfg.validate().is_err(), "{bad} accepted");
        }
        assert!(toml::from_str::<Config>("[assess]\nports = [22]").is_err());
        // The key never shows in Debug output of the config.
        let cfg: Config = toml::from_str("[assess]\nnvd_api_key = \"SECRET-KEY-VALUE\"").unwrap();
        cfg.validate().unwrap();
        let shown = format!("{cfg:?} {:?}", cfg.assess);
        assert!(!shown.contains("SECRET-KEY-VALUE"));
        assert!(shown.contains("<redacted>"));
    }

    #[test]
    fn intel_defaults_limits_and_secret() {
        let cfg: Config = toml::from_str("").unwrap();
        let i = &cfg.intel;
        assert!(i.enabled);
        assert_eq!(i.path, PathBuf::from("/usr/local/etc/netsec/intel.json"));
        assert_eq!(
            i.feodo_url,
            "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
        );
        assert_eq!(
            i.urlhaus_url,
            "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
        );
        assert_eq!(
            i.threatfox_url,
            "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
        );
        assert!(i.abuse_ch_key.is_empty());
        cfg.validate().unwrap();
        for bad in [
            "path = \"intel.json\"",
            "feodo_url = \"http://feodotracker.abuse.ch/x.csv\"",
            "urlhaus_url = \"ftp://x/{key}\"",
            "threatfox_url = \"https://x/ {key}\"",
            "feodo_url = \"https://x/{key}/a.csv\"",
            "abuse_ch_key = \"has space\"",
            "abuse_ch_key = \"a/b\"",
        ] {
            let cfg: Config = toml::from_str(&format!("[intel]\n{bad}")).unwrap();
            assert!(cfg.validate().is_err(), "{bad} accepted");
        }
        assert!(toml::from_str::<Config>("[intel]\nsslbl_url = \"https://x\"").is_err());
        let cfg: Config = toml::from_str(
            "[intel]\nenabled = false\nurlhaus_url = \"https://example.org/{key}/r.csv\"",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.intel.enabled);
        assert_eq!(cfg.intel.urls().urlhaus, "https://example.org/{key}/r.csv");
        // The key never shows in Debug output of the config.
        let cfg: Config = toml::from_str("[intel]\nabuse_ch_key = \"SECRETABUSEKEY\"").unwrap();
        cfg.validate().unwrap();
        let shown = format!("{cfg:?} {:?}", cfg.intel);
        assert!(!shown.contains("SECRETABUSEKEY"));
        assert!(shown.contains("<redacted>"));
    }

    #[test]
    fn dns_defaults_and_limits() {
        let cfg: Config = toml::from_str("").unwrap();
        let d = &cfg.dns;
        assert!(d.allowed);
        assert_eq!(d.upstream_timeout_ms, 1000);
        assert_eq!(d.max_in_flight, 512);
        assert_eq!(d.log_len, 10_000);
        assert_eq!(
            d.state_path,
            PathBuf::from("/usr/local/etc/netsec/resolver.json")
        );
        assert_eq!(
            d.marker_path,
            PathBuf::from("/usr/local/var/netsec/resolver.marker")
        );
        cfg.validate().unwrap();
        for bad in [
            "max_in_flight = 0",
            "max_in_flight = 4097",
            "upstream_timeout_ms = 99",
            "upstream_timeout_ms = 10001",
            "log_len = 99",
            "log_len = 100001",
            "state_path = \"resolver.json\"",
            "marker_path = \"resolver.marker\"",
        ] {
            let cfg: Config = toml::from_str(&format!("[dns]\n{bad}")).unwrap();
            assert!(cfg.validate().is_err(), "{bad} accepted");
        }
        assert!(toml::from_str::<Config>("[dns]\nenabled = true").is_err());
        let cfg: Config =
            toml::from_str("[dns]\nallowed = false\nmax_in_flight = 1\nlog_len = 100").unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.dns.allowed);
    }

    #[test]
    fn tlsi_defaults_and_limits() {
        let cfg: Config = toml::from_str("").unwrap();
        let t = &cfg.tlsi;
        assert!(t.enabled);
        assert_eq!(t.port, 39443);
        assert_eq!(t.max_exchanges, 5000);
        assert_eq!(t.max_bytes, 64 * 1024 * 1024);
        assert_eq!(t.max_conns, 512);
        assert_eq!(t.max_tunnels, 1024);
        assert_eq!(
            t.bypass_default,
            [
                "*.apple.com",
                "*.icloud.com",
                "*.mzstatic.com",
                "*.apple-cloudkit.com"
            ]
        );
        assert_eq!(t.proxy_target, ProxyTargetConfig::Primary);
        assert_eq!(t.ca_dir, PathBuf::from("/usr/local/etc/netsec"));
        assert_eq!(
            t.state_path,
            PathBuf::from("/usr/local/etc/netsec/tlsi.json")
        );
        cfg.validate().unwrap();
        for bad in [
            "port = 80",
            "max_exchanges = 0",
            "max_bytes = 1",
            "max_conns = 0",
            "max_tunnels = 0",
            "max_tunnels = 70000",
            "bypass_default = [\"bad host\"]",
            "ca_dir = \"ca\"",
            "state_path = \"tlsi.json\"",
            "proxy_target = \"other\"",
        ] {
            let ok = toml::from_str::<Config>(&format!("[tlsi]\n{bad}"))
                .map(|c| c.validate().is_ok())
                .unwrap_or(false);
            assert!(!ok, "{bad} accepted");
        }
        let cfg: Config = toml::from_str("[tlsi]\nproxy_target = \"primary\"").unwrap();
        assert_eq!(cfg.tlsi.proxy_target, ProxyTargetConfig::Primary);
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(toml::from_str::<Config>("[socket]\npth = \"/x\"").is_err());
        let cfg: Config = toml::from_str("[socket]\npath = \"relative.sock\"").unwrap();
        assert!(cfg.validate().is_err());
        let cfg: Config = toml::from_str("[flows]\ntcp_idle_secs = 1").unwrap();
        assert!(cfg.validate().is_err());
        let cfg: Config = toml::from_str("[scan]\nallow = [\"router\"]").unwrap();
        assert!(cfg.validate().is_err());
        let cfg: Config = toml::from_str("[enforce]\nbackend = \"none\"").unwrap();
        assert_eq!(cfg.enforce.backend, Backend::None);
    }

    #[test]
    fn external_defaults() {
        let e = ExternalConfig::default();
        assert!(e.enabled);
        assert_eq!(e.path, PathBuf::from("/usr/local/etc/netsec/external.json"));
        assert!(e.crtsh);
        assert_eq!(e.crtsh_url, netsec_assess::external::DEFAULT_CRTSH_URL);
        assert!(!e.internetdb);
        assert_eq!(
            e.internetdb_url,
            netsec_assess::external::DEFAULT_INTERNETDB_URL
        );
        assert!(e.dkim_selectors.is_empty());
        assert!(e.resolvers.is_empty());
        assert!(e.resolver_ips().is_empty());
        Config::default().validate().unwrap();
        let cfg: Config = toml::from_str(
            "[external]
enabled = false",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.external.enabled);
    }

    #[test]
    fn external_rejects_bad_values() {
        let long = format!(
            "crtsh_url = \"https://crt.sh/{}{{domain}}\"",
            "a".repeat(600)
        );
        for bad in [
            "path = \"external.json\"",
            "crtsh_url = \"http://crt.sh/?q={domain}\"",
            "crtsh_url = \"https://crt.sh/\"",
            "crtsh_url = \"https://crt.sh/?q={domain}&x={domain}\"",
            "crtsh_url = \"https://crt.sh/?q= {domain}\"",
            long.as_str(),
            "internetdb_url = \"https://x/{domain}\"",
            "internetdb_url = \"http://x/{address}\"",
            "dkim_selectors = [\"Bad Sel\"]",
            "dkim_selectors = [\"\"]",
            "resolvers = [\"x\"]",
            "resolvers = [\"127.0.0.1\"]",
            "resolvers = [\"::1\"]",
            "resolvers = [\"1.1.1.1\", \"1.1.1.2\", \"1.1.1.3\", \"1.1.1.4\", \"1.1.1.5\", \"1.1.1.6\", \"1.1.1.7\", \"1.1.1.8\", \"1.1.1.9\"]",
            "shodan = true",
        ] {
            let ok = toml::from_str::<Config>(&format!("[external]\n{bad}"))
                .map(|c| c.validate().is_ok())
                .unwrap_or(false);
            assert!(!ok, "{bad} accepted");
        }
        let many: Vec<String> = (0..33).map(|i| format!("\"s{i}\"")).collect();
        let cfg: Config = toml::from_str(&format!(
            "[external]\ndkim_selectors = [{}]",
            many.join(",")
        ))
        .unwrap();
        assert!(cfg.validate().is_err());
        let cfg: Config = toml::from_str(
            "[external]\ndkim_selectors = [\"s-1.a_b\"]\nresolvers = [\"9.9.9.9\", \"2620:fe::fe\"]",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.external.resolver_ips().len(), 2);
    }

    #[test]
    fn external_settings_from_config() {
        let cfg: Config =
            toml::from_str("[external]\ninternetdb = true\ndkim_selectors = [\"custom\"]").unwrap();
        cfg.validate().unwrap();
        let s = cfg.external.settings();
        assert!(s.internetdb);
        assert!(s.crtsh);
        assert_eq!(s.dkim_selectors, ["custom"]);
        assert_eq!(s.pace, std::time::Duration::from_secs(1));
        assert_eq!(s.crtsh_url, cfg.external.crtsh_url);
        assert_eq!(s.internetdb_url, cfg.external.internetdb_url);
    }
}
