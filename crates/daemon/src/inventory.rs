//! Persistent device inventory of the Devices tool (spec §7.5).
//!
//! One entry per network, keyed by `<cidr>@<gateway mac>` (or `<cidr>@<iface>`
//! without a gateway). Partial scans merge into what is known: a scan only
//! updates the addresses and ports it checked. Risks keep a state (`open`,
//! `acknowledged`, `resolved`) across scans and restarts; change detection
//! (`change.new_device`, `change.new_port`) only fires where an earlier scan
//! looked and saw something different.
//!
//! Stored as JSON, written atomically with mode 0600. A file that cannot be
//! parsed is moved aside as `<name>.bad-<ms>`, like the rules file.

use crate::alerts::NewAlert;
use netsec_fingerprint::{Observation, Slot, oui};
use netsec_proto::v1 as p;
use netsec_scan::job::{HostResult, JobOutcome, JobStatus, PortSet, Profile};
use netsec_scan::ports::TOP_100;
use netsec_scan::probe::{PortInfo, RdpProto, RedisAuth, Service};
use netsec_scan::risk::{Risk, Severity, port_confirmed};
use netsec_scan::target::{Attached, IfaceKind, Ipv4Net};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Networks remembered. Scanning another one evicts the network scanned longest ago.
pub const MAX_NETWORKS: usize = 8;
pub const MAX_DEVICES: usize = 4096;
/// Scan summaries kept per network.
pub const MAX_SCANS: usize = 20;
pub const TOOL_ID: &str = "devices.scan";

const BANNER_MAX: usize = 1024;
const TITLE_MAX: usize = 256;
const SANS_MAX: usize = 32;

const RUNNING: &str = "running";
const COMPLETED: &str = "completed";
const CANCELLED: &str = "cancelled";
const FAILED: &str = "failed";

const OPEN: &str = "open";
const ACKNOWLEDGED: &str = "acknowledged";
const RESOLVED: &str = "resolved";

const NEW_DEVICE: &str = "change.new_device";
const NEW_PORT: &str = "change.new_port";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InventoryError {
    #[error("at most {MAX_DEVICES} devices are remembered per network")]
    TooManyDevices,
    #[error("unknown network")]
    UnknownNetwork,
    #[error("no scan is running on this network")]
    NotRunning,
}

/// What one host result changed.
pub struct Applied {
    pub summary: p::DeviceSummary,
    /// Alerts to raise: new or returning risks, and change alerts.
    pub alerts: Vec<NewAlert>,
    /// Alert keys of risks that are gone; their alerts are removed.
    pub resolved: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct InventoryFile {
    version: u32,
    next_scan_id: u64,
    #[serde(default)]
    networks: BTreeMap<String, Network>,
}

#[derive(Serialize, Deserialize)]
struct Network {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    cidr: String,
    iface: String,
    /// `"wifi"` or `"ethernet"`.
    kind: String,
    /// This Mac's address when last scanned.
    address: String,
    /// Inclusive address ranges covered by completed scans, sorted, disjoint.
    #[serde(default)]
    covered: Vec<[Ipv4Addr; 2]>,
    /// Oldest first.
    #[serde(default)]
    scans: Vec<p::ScanSummary>,
    #[serde(default)]
    devices: BTreeMap<String, Device>,
}

#[derive(Serialize, Deserialize)]
struct Device {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
    ip: Ipv4Addr,
    #[serde(default)]
    is_self: bool,
    #[serde(default)]
    names: p::DeviceNames,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    os_guess: Option<String>,
    #[serde(default)]
    os_evidence: Vec<String>,
    first_seen_ms: i64,
    last_seen_ms: i64,
    last_scan_id: u64,
    #[serde(default)]
    online: bool,
    /// The open set: every port seen open by the latest scan that checked it.
    #[serde(default)]
    ports: BTreeMap<u16, p::PortDetail>,
    /// When the top-100 set was last checked (a full scan checks it too).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checked_top100_ms: Option<i64>,
    /// When all 65,535 ports were last checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checked_all_ms: Option<i64>,
    #[serde(default)]
    answers_all_ports: bool,
    #[serde(default)]
    risks: Vec<p::DeviceRisk>,
    /// Passive fingerprint evidence, at most one entry per slot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    heard: Vec<Heard>,
}

/// One piece of passive fingerprint evidence as stored: an
/// [`Observation`] without its MAC address, and when it was last heard.
#[derive(Serialize, Deserialize)]
struct Heard {
    /// [`Slot::id`]. An entry whose slot this version does not know is kept
    /// in the file and not shown.
    slot: String,
    text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    guess: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    broad: bool,
    seen_ms: i64,
}

impl Heard {
    fn observation(&self) -> Option<Observation> {
        Some(Observation {
            mac: [0; 6],
            slot: Slot::from_id(&self.slot)?,
            text: self.text.clone(),
            guess: self.guess.clone(),
            name: self.name.clone(),
            broad: self.broad,
        })
    }
}

pub struct Inventory {
    path: Option<PathBuf>,
    file: InventoryFile,
}

pub(crate) fn mac_str(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// `<cidr>@<gateway mac>`, or `<cidr>@<iface>` without a gateway MAC.
pub fn network_key(cidr: Ipv4Net, gateway_mac: Option<[u8; 6]>, iface: &str) -> String {
    match gateway_mac {
        Some(m) => format!("{cidr}@{}", mac_str(m)),
        None => format!("{cidr}@{iface}"),
    }
}

/// Device id within a network: the MAC, or `ip:<addr>` for this Mac, for
/// devices without one and for a MAC that answered at several addresses in
/// this scan (it identifies none of them). This Mac keeps the id it was first
/// stored under (see `apply_host`).
fn device_id(h: &HostResult) -> String {
    match h.mac {
        Some(m) if !h.is_self && !h.shared_mac => mac_str(m),
        _ => format!("ip:{}", h.ip),
    }
}

fn alert_key(network: &str, device: &str, check: &str, port: Option<u16>) -> String {
    match port {
        Some(port) => format!("device:{network}:{device}:{check}:{port}"),
        None => format!("device:{network}:{device}:{check}"),
    }
}

fn severity(s: Severity) -> p::Severity {
    match s {
        Severity::Low => p::Severity::Low,
        Severity::Medium => p::Severity::Medium,
        Severity::High => p::Severity::High,
    }
}

fn in_top100(port: u16) -> bool {
    TOP_100.binary_search(&port).is_ok()
}

/// At most `max` bytes, cut on a character boundary.
fn cap(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn service_name(s: Service) -> &'static str {
    match s {
        Service::Ssh => "ssh",
        Service::Ftp => "ftp",
        Service::Smtp => "smtp",
        Service::Pop3 => "pop3",
        Service::Imap => "imap",
        Service::Mysql => "mysql",
        Service::Vnc => "vnc",
        Service::Http => "http",
        Service::Https => "https",
        Service::Smb => "smb",
        Service::Rdp => "rdp",
        Service::Redis => "redis",
        Service::Telnet => "telnet",
        Service::Unknown => "unknown",
    }
}

/// Protocol view of an inspected port, with the protocol's detail caps.
pub fn port_detail(pi: &PortInfo) -> p::PortDetail {
    p::PortDetail {
        port: pi.port,
        service: service_name(pi.service).into(),
        version: pi.version.clone(),
        banner: pi.banner.as_deref().map(|b| cap(b, BANNER_MAX)),
        http: pi.http.as_ref().map(|h| p::PortHttp {
            status: h.status,
            server: h.server.clone(),
            title: h.title.as_deref().map(|t| cap(t, TITLE_MAX)),
            auth_scheme: h.auth_scheme.clone(),
            location: h.location.clone(),
            password_form: h.password_form,
        }),
        tls: pi.tls.as_ref().map(|t| p::PortTls {
            version: t.version.clone(),
            cipher: t.cipher.clone(),
            subject: t.subject.clone(),
            sans: t.sans.iter().take(SANS_MAX).cloned().collect(),
            issuer: t.issuer.clone(),
            not_before_ms: t.not_before_ms,
            not_after_ms: t.not_after_ms,
            self_signed: t.self_signed,
            key: t.key.clone(),
            rsa_bits: t.rsa_bits,
            sha256: t.sha256.clone(),
        }),
        smb: pi.smb.as_ref().map(|s| p::PortSmb {
            dialects: s.dialects.clone(),
            smb1: s.smb1,
            signing_required: s.signing_required,
            guid: s.guid.clone(),
        }),
        rdp: pi.rdp.map(|r| {
            match r {
                RdpProto::Standard => "standard",
                RdpProto::Tls => "tls",
                RdpProto::Nla => "nla",
            }
            .into()
        }),
        redis: pi.redis.map(|r| {
            match r {
                RedisAuth::Open => "open",
                RedisAuth::Required => "required",
            }
            .into()
        }),
    }
}

pub(crate) fn kind_str(k: IfaceKind) -> &'static str {
    match k {
        IfaceKind::WiFi => "wifi",
        IfaceKind::Ethernet => "ethernet",
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Risks of one device, for an alert.
struct AlertCtx<'a> {
    network: &'a str,
    device: &'a str,
    ip: Ipv4Addr,
}

impl AlertCtx<'_> {
    #[allow(clippy::too_many_arguments)]
    fn alert(
        &self,
        check_id: &str,
        port: Option<u16>,
        sev: p::Severity,
        title: String,
        detail: String,
        evidence: &str,
        remediation: &str,
        ts_ms: i64,
    ) -> NewAlert {
        NewAlert {
            key: Some(alert_key(self.network, self.device, check_id, port)),
            tool_id: TOOL_ID.into(),
            severity: sev,
            title,
            detail,
            ts_ms,
            flow_id: None,
            app: None,
            rule_id: None,
            data: serde_json::json!({
                "network": self.network,
                "mac": self.device,
                "ip": self.ip.to_string(),
                "check_id": check_id,
                "port": port,
                "evidence": evidence,
                "remediation": remediation,
            }),
        }
    }

    fn risk_alert(&self, r: &p::DeviceRisk, ts_ms: i64) -> NewAlert {
        let detail = match r.port {
            Some(port) => format!("{}:{port}: {}", self.ip, r.evidence),
            None => format!("{}: {}", self.ip, r.evidence),
        };
        self.alert(
            &r.check_id,
            r.port,
            r.severity,
            r.title.clone(),
            detail,
            &r.evidence,
            &r.remediation,
            ts_ms,
        )
    }
}

impl Network {
    fn covers(&self, ip: Ipv4Addr) -> bool {
        self.covered.iter().any(|[lo, hi]| *lo <= ip && ip <= *hi)
    }

    fn add_covered(&mut self, net: Ipv4Net) {
        let lo = u32::from(net.addr());
        let size = 1u64 << (32 - u32::from(net.prefix()));
        let hi = u32::try_from(u64::from(lo) + size - 1).unwrap_or(u32::MAX);
        let mut ranges: Vec<(u32, u32)> = self
            .covered
            .iter()
            .map(|[a, b]| (u32::from(*a), u32::from(*b)))
            .collect();
        ranges.push((lo, hi));
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (a, b) in ranges {
            match merged.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        self.covered = merged
            .into_iter()
            .map(|(a, b)| [Ipv4Addr::from(a), Ipv4Addr::from(b)])
            .collect();
    }

    fn running_mut(&mut self) -> Option<&mut p::ScanSummary> {
        self.scans.iter_mut().rev().find(|s| s.status == RUNNING)
    }

    fn display_name(&self) -> String {
        if let Some(n) = &self.name {
            return n.clone();
        }
        let kind = if self.kind == "wifi" {
            "Wi-Fi"
        } else {
            "Ethernet"
        };
        format!("{kind} — {}", self.cidr)
    }

    fn open_risks(&self) -> u32 {
        to_u32(
            self.devices
                .values()
                .flat_map(|d| &d.risks)
                .filter(|r| r.state == OPEN)
                .count(),
        )
    }
}

impl Device {
    fn new(h: &HostResult, now_ms: i64) -> Self {
        Self {
            mac: h.mac.filter(|_| !h.is_self).map(mac_str),
            ip: h.ip,
            is_self: h.is_self,
            names: p::DeviceNames::default(),
            os_guess: None,
            os_evidence: Vec::new(),
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            last_scan_id: 0,
            online: true,
            ports: BTreeMap::new(),
            checked_top100_ms: None,
            checked_all_ms: None,
            answers_all_ports: false,
            risks: Vec::new(),
            heard: Vec::new(),
        }
    }

    /// The stored passive evidence, in the order it is shown.
    fn observations(&self) -> Vec<(Observation, i64)> {
        let mut all: Vec<(Observation, i64)> = self
            .heard
            .iter()
            .filter_map(|h| Some((h.observation()?, h.seen_ms)))
            .collect();
        all.sort_by_key(|(o, _)| Slot::ALL.iter().position(|s| *s == o.slot));
        all
    }

    /// Stores `obs` in its slot. Returns whether what is shown changed (the
    /// time alone does not count).
    fn hear(&mut self, obs: &Observation, seen_ms: i64) -> bool {
        let new = Heard {
            slot: obs.slot.id().to_string(),
            text: obs.text.clone(),
            guess: obs.guess.clone(),
            name: obs.name.clone(),
            broad: obs.broad,
            seen_ms,
        };
        match self.heard.iter_mut().find(|h| h.slot == new.slot) {
            Some(old) => {
                // An older copy from the in-memory store never replaces a newer one.
                if seen_ms < old.seen_ms {
                    return false;
                }
                let changed = old.text != new.text
                    || old.guess != new.guess
                    || old.name != new.name
                    || old.broad != new.broad;
                *old = new;
                changed
            }
            None => {
                self.heard.push(new);
                true
            }
        }
    }

    /// Whether an earlier scan of this device checked `port`.
    fn checked_before(&self, port: u16) -> bool {
        self.checked_all_ms.is_some() || (self.checked_top100_ms.is_some() && in_top100(port))
    }

    fn summary(&self, id: &str) -> p::DeviceSummary {
        let n = &self.names;
        let heard = self.observations();
        let heard = || heard.iter().map(|(o, _)| o);
        // The maker comes from the device's own MAC address; a device listed
        // by address (this Mac, a shared MAC) has none to look up.
        let mac = self
            .mac
            .as_deref()
            .filter(|m| *m == id)
            .and_then(netsec_fingerprint::parse_mac);
        p::DeviceSummary {
            mac: id.to_string(),
            ip: self.ip.to_string(),
            name: n
                .mdns
                .clone()
                .or(n.netbios.clone())
                .or(n.rdns.clone())
                .or_else(|| netsec_fingerprint::best_name(heard()).map(str::to_string)),
            // What a scan read from the device itself comes first.
            os_guess: self
                .os_guess
                .clone()
                .or_else(|| netsec_fingerprint::best_guess(heard())),
            open_ports: self.ports.keys().copied().collect(),
            top_risk: self
                .risks
                .iter()
                .filter(|r| r.state != RESOLVED)
                .map(|r| r.severity)
                .max(),
            online: self.online,
            first_seen_ms: self.first_seen_ms,
            last_seen_ms: self.last_seen_ms,
            is_self: self.is_self,
            answers_all_ports: self.answers_all_ports,
            vendor: mac.and_then(oui::vendor).map(str::to_string),
            private_mac: mac.is_some_and(oui::is_private),
        }
    }

    fn fingerprints(&self) -> Vec<p::FingerprintEvidence> {
        self.observations()
            .into_iter()
            .map(|(o, seen_ms)| p::FingerprintEvidence {
                source: o.slot.source().to_string(),
                guess: o.label(),
                text: o.text,
                seen_ms,
            })
            .collect()
    }

    fn merge_names(&mut self, h: &HostResult) {
        let n = &h.names;
        let d = &mut self.names;
        for (dst, src) in [
            (&mut d.mdns, &n.mdns),
            (&mut d.netbios, &n.netbios),
            (&mut d.workgroup, &n.workgroup),
            (&mut d.rdns, &n.rdns),
            (&mut d.model, &n.model),
        ] {
            if src.is_some() {
                dst.clone_from(src);
            }
        }
        if !n.services.is_empty() {
            d.services.clone_from(&n.services);
        }
        if let Some((guess, evidence)) = &h.os {
            self.os_guess = Some(guess.clone());
            self.os_evidence.clone_from(evidence);
        }
    }
}

/// Whether this host result checked the port a risk is about.
/// Whether this host result checked a risk: its port is now closed, or the
/// port is open and carries the inspection detail the check needs. A probe
/// that failed on a port that is still open checks nothing, so the risk keeps
/// its state.
fn risk_checked(h: &HostResult, check_id: &str, port: Option<u16>) -> bool {
    let Some(port) = port else {
        return true;
    };
    if h.ports_checked != PortSet::All && !in_top100(port) {
        return false;
    }
    match h.open.iter().find(|pi| pi.port == port) {
        // Closed, unless the host answers every port and this one lies above
        // the 256 that were inspected (open, just not reported).
        None => !h.answers_all_ports || h.open.last().is_some_and(|last| port <= last.port),
        Some(pi) => has_detail(check_id, pi, h.answers_all_ports),
    }
}

/// Whether `pi` carries what check `check_id` looks at. On a host answering
/// every port, an open port number alone checks nothing.
fn has_detail(check_id: &str, pi: &PortInfo, answers_all: bool) -> bool {
    let family = check_id.split('.').next().unwrap_or_default();
    match (family, check_id) {
        ("smb", _) => pi.smb.is_some(),
        ("rdp", _) => pi.rdp.is_some(),
        ("redis", _) => pi.redis.is_some(),
        ("http", _) => pi.http.is_some(),
        ("tls", _) => pi.tls.is_some(),
        (_, "vnc.open") => pi.service == Service::Vnc,
        (_, "ftp.open") => pi.service == Service::Ftp,
        (_, "telnet.open" | "db.exposed") => !answers_all || port_confirmed(pi),
        // Unknown checks are never resolved by absence.
        _ => false,
    }
}

fn stored_risk(r: &Risk, now_ms: i64) -> p::DeviceRisk {
    p::DeviceRisk {
        check_id: r.check_id.to_string(),
        port: r.port,
        severity: severity(r.severity),
        title: r.title.clone(),
        evidence: r.evidence.clone(),
        remediation: r.remediation.to_string(),
        state: OPEN.into(),
        first_seen_ms: now_ms,
        last_seen_ms: now_ms,
    }
}

impl Inventory {
    pub fn empty(path: Option<PathBuf>) -> Self {
        Self {
            path,
            file: InventoryFile {
                version: 1,
                next_scan_id: 1,
                networks: BTreeMap::new(),
            },
        }
    }

    /// Loads the inventory. A missing file means an empty inventory; a file
    /// that cannot be parsed is moved aside. A scan recorded as running (the
    /// daemon stopped mid-scan) becomes `cancelled`.
    pub fn load(path: &Path) -> Self {
        let mut inv = Self::empty(Some(path.to_owned()));
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return inv,
            Err(e) => {
                tracing::error!(path = %path.display(), error = %e, "cannot read inventory; starting empty");
                inv.path = None; // do not overwrite a file we could not read
                return inv;
            }
        };
        let mut file: InventoryFile = match serde_json::from_str(&text) {
            Ok(f) => f,
            Err(e) => {
                let aside = path.with_extension(format!("bad-{}", now_ms()));
                tracing::error!(path = %path.display(), moved_to = %aside.display(), error = %e, "inventory file is invalid; moved aside");
                let _ = std::fs::rename(path, &aside);
                return inv;
            }
        };
        if file.version > 1 {
            tracing::error!(path = %path.display(), version = file.version, "inventory written by a newer netsecd; using it read-only");
            inv.path = None; // never overwrite a newer format
        }
        // Enforce the limits on whatever was stored.
        while file.networks.len() > MAX_NETWORKS {
            file.networks.pop_last();
        }
        let mut max_id = 0;
        for n in file.networks.values_mut() {
            while n.devices.len() > MAX_DEVICES {
                n.devices.pop_last();
            }
            let extra = n.scans.len().saturating_sub(MAX_SCANS);
            n.scans.drain(..extra);
            max_id = n.scans.iter().map(|s| s.scan_id).fold(max_id, u64::max);
        }
        file.next_scan_id = file.next_scan_id.max(max_id + 1).max(1);
        inv.file = file;
        inv.interrupt_running();
        tracing::info!(networks = inv.file.networks.len(), "inventory loaded");
        inv
    }

    /// Writes the inventory atomically (temp file + rename, mode 0600).
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let body = serde_json::to_vec(&self.file).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        // A leftover temp file may have other permissions: start fresh.
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }

    /// Records a new scan of `target` as running, creating the network entry
    /// if needed.
    #[cfg(test)] // the devices actor uses begin_scan_as / its own state
    pub fn begin_scan(
        &mut self,
        key: &str,
        att: &Attached,
        target: Ipv4Net,
        profile: Profile,
        now_ms: i64,
    ) -> Result<p::ScanSummary, InventoryError> {
        let id = self.file.next_scan_id;
        self.begin_scan_as(key, att, target, profile, id, now_ms)
            .map(|(scan, _)| scan)
    }

    /// Takes the next scan id, for a scan whose network is not known yet
    /// (the devices actor learns the gateway only after discovery).
    pub fn reserve_scan_id(&mut self) -> u64 {
        let id = self.file.next_scan_id;
        self.file.next_scan_id += 1;
        id
    }

    /// [`Self::begin_scan`] with an id from [`Self::reserve_scan_id`].
    pub fn begin_scan_as(
        &mut self,
        key: &str,
        att: &Attached,
        target: Ipv4Net,
        profile: Profile,
        scan_id: u64,
        now_ms: i64,
    ) -> Result<(p::ScanSummary, Option<String>), InventoryError> {
        let nets = &mut self.file.networks;
        // A new network beyond the limit evicts the one scanned longest ago,
        // with its devices. The caller removes its alerts.
        let mut evicted = None;
        if !nets.contains_key(key) && nets.len() >= MAX_NETWORKS {
            let last_scan = |n: &Network| {
                n.scans
                    .last()
                    .map_or(i64::MIN, |s| s.finished_ms.unwrap_or(s.started_ms))
            };
            if let Some(old) = nets
                .iter()
                .min_by_key(|(_, n)| last_scan(n))
                .map(|(k, _)| k.clone())
            {
                let n = nets.remove(&old);
                tracing::info!(network = %old, devices = n.map_or(0, |n| n.devices.len()), max = MAX_NETWORKS, "network limit reached; forgot the network scanned longest ago");
                evicted = Some(old);
            }
        }
        let net = nets.entry(key.to_string()).or_insert_with(|| Network {
            name: None,
            cidr: att.net.to_string(),
            iface: String::new(),
            kind: String::new(),
            address: String::new(),
            covered: Vec::new(),
            scans: Vec::new(),
            devices: BTreeMap::new(),
        });
        net.iface.clone_from(&att.iface);
        net.kind = kind_str(att.kind).into();
        net.address = att.addr.to_string();
        // One scan at a time: anything still marked running was interrupted.
        while let Some(s) = net.running_mut() {
            s.status = CANCELLED.into();
            s.finished_ms = Some(now_ms);
        }
        let scan = p::ScanSummary {
            scan_id,
            target: target.to_string(),
            profile: match profile {
                Profile::Quick => "quick",
                Profile::Full => "full",
            }
            .into(),
            started_ms: now_ms,
            finished_ms: None,
            status: RUNNING.into(),
            message: None,
            hosts_up: 0,
            open_ports: 0,
        };
        self.file.next_scan_id = self.file.next_scan_id.max(scan_id + 1);
        net.scans.push(scan.clone());
        let extra = net.scans.len().saturating_sub(MAX_SCANS);
        net.scans.drain(..extra);
        Ok((scan, evicted))
    }

    /// Merges one host result of the running scan into the inventory.
    pub fn apply_host(
        &mut self,
        key: &str,
        h: &HostResult,
        now_ms: i64,
    ) -> Result<Applied, InventoryError> {
        let net = self
            .file
            .networks
            .get_mut(key)
            .ok_or(InventoryError::UnknownNetwork)?;
        let scan_id = net.running_mut().ok_or(InventoryError::NotRunning)?.scan_id;
        // This Mac is one device whatever address DHCP gave it.
        let id = net
            .devices
            .iter()
            .find(|(_, d)| h.is_self && d.is_self)
            .map_or_else(|| device_id(h), |(k, _)| k.clone());
        let is_new = !net.devices.contains_key(&id);
        if is_new && net.devices.len() >= MAX_DEVICES {
            return Err(InventoryError::TooManyDevices);
        }
        let ctx = AlertCtx {
            network: key,
            device: &id,
            ip: h.ip,
        };
        let mut alerts = Vec::new();
        let mut resolved = Vec::new();

        // change.new_device: an earlier scan looked at this address and did not
        // find this device there. Never on a network's first scan.
        let earlier_scan = net.scans.iter().any(|s| s.scan_id != scan_id);
        if is_new
            && !h.is_self
            && earlier_scan
            && (net.covers(h.ip)
                || net
                    .devices
                    .values()
                    .any(|d| d.ip == h.ip && d.last_scan_id != scan_id))
        {
            let evidence = format!("{id} answered at {}", h.ip);
            alerts.push(ctx.alert(
                NEW_DEVICE,
                None,
                p::Severity::Low,
                "New device on the network".into(),
                format!("{id} at {} was not seen here before.", h.ip),
                &evidence,
                "Check that you recognise this device.",
                now_ms,
            ));
        }

        if let Some(s) = net.running_mut() {
            s.hosts_up = s.hosts_up.saturating_add(1);
            s.open_ports = s.open_ports.saturating_add(to_u32(h.open.len()));
        }
        let dev = net
            .devices
            .entry(id.clone())
            .or_insert_with(|| Device::new(h, now_ms));

        // A host answering all ports (SYN proxy, tarpit), as the job decided
        // (`job::answers_all_ports`): no new-port signal from it.
        let answers_all = h.answers_all_ports;

        // change.new_port: open now, checked and not open by the previous scan
        // that checked it. A host answering every port gives no signal.
        if !is_new && !answers_all && !dev.answers_all_ports {
            for pi in &h.open {
                if dev.checked_before(pi.port) && !dev.ports.contains_key(&pi.port) {
                    let evidence = format!("port {} open; closed or filtered before", pi.port);
                    alerts.push(ctx.alert(
                        NEW_PORT,
                        Some(pi.port),
                        p::Severity::Medium,
                        format!("New open port {}", pi.port),
                        format!(
                            "Port {} is open on {}; it was closed or filtered in the previous scan.",
                            pi.port, h.ip
                        ),
                        &evidence,
                        "Close the port if the service is not needed.",
                        now_ms,
                    ));
                }
            }
        }

        // Ports: replace what this scan checked, keep the rest.
        match h.ports_checked {
            PortSet::All => {
                dev.ports.clear();
                dev.checked_all_ms = Some(now_ms);
                dev.checked_top100_ms = Some(now_ms);
                dev.answers_all_ports = answers_all;
            }
            PortSet::Top100 => {
                dev.ports.retain(|port, _| !in_top100(*port));
                dev.checked_top100_ms = Some(now_ms);
                dev.answers_all_ports |= answers_all;
            }
        }
        for pi in &h.open {
            dev.ports.insert(pi.port, port_detail(pi));
        }

        // Risks: new or returning ones alert; known ones keep their state.
        for r in &h.risks {
            let found = dev
                .risks
                .iter_mut()
                .find(|s| s.check_id == r.check_id && s.port == r.port);
            match found {
                Some(s) => {
                    s.severity = severity(r.severity);
                    s.title.clone_from(&r.title);
                    s.evidence.clone_from(&r.evidence);
                    s.remediation = r.remediation.to_string();
                    s.last_seen_ms = now_ms;
                    if s.state == RESOLVED {
                        s.state = OPEN.into();
                        alerts.push(ctx.risk_alert(s, now_ms));
                    }
                }
                None => {
                    let s = stored_risk(r, now_ms);
                    alerts.push(ctx.risk_alert(&s, now_ms));
                    dev.risks.push(s);
                }
            }
        }
        for s in dev.risks.iter_mut().filter(|s| s.state != RESOLVED) {
            let present = h
                .risks
                .iter()
                .any(|r| r.check_id == s.check_id && r.port == s.port);
            if !present && risk_checked(h, &s.check_id, s.port) {
                s.state = RESOLVED.into();
                resolved.push(alert_key(key, &id, &s.check_id, s.port));
            }
        }

        dev.ip = h.ip;
        dev.is_self = h.is_self;
        if !h.is_self && h.mac.is_some() {
            dev.mac = h.mac.map(mac_str);
        }
        dev.merge_names(h);
        dev.online = true;
        dev.last_seen_ms = now_ms;
        dev.last_scan_id = scan_id;

        Ok(Applied {
            summary: dev.summary(&id),
            alerts,
            resolved,
        })
    }

    /// Ends the running scan of `key`. A completed scan marks its target as
    /// covered and the devices in it that did not answer as offline.
    pub fn finish_scan(
        &mut self,
        key: &str,
        outcome: &JobOutcome,
        now_ms: i64,
    ) -> Option<p::ScanSummary> {
        let net = self.file.networks.get_mut(key)?;
        let s = net.running_mut()?;
        let (status, message) = match &outcome.status {
            JobStatus::Completed => (COMPLETED, None),
            JobStatus::Cancelled => (CANCELLED, None),
            JobStatus::Failed(m) => (FAILED, Some(m.clone())),
        };
        s.status = status.into();
        s.message = message;
        s.finished_ms = Some(now_ms);
        s.hosts_up = to_u32(outcome.hosts_up);
        s.open_ports = to_u32(outcome.open_ports);
        let summary = s.clone();
        if outcome.status == JobStatus::Completed
            && let Ok(target) = summary.target.parse::<Ipv4Net>()
        {
            net.add_covered(target);
            for d in net.devices.values_mut() {
                if target.contains(d.ip) && d.last_scan_id != summary.scan_id {
                    d.online = false;
                }
            }
        }
        Some(summary)
    }

    /// Marks every running scan `cancelled`. Called on load and at shutdown.
    /// True if any scan was running.
    pub fn interrupt_running(&mut self) -> bool {
        let now = now_ms();
        let mut changed = false;
        for n in self.file.networks.values_mut() {
            while let Some(s) = n.running_mut() {
                s.status = CANCELLED.into();
                s.finished_ms = Some(now);
                s.message = Some("interrupted".into());
                changed = true;
            }
        }
        changed
    }

    /// The scan in progress, with its network key.
    #[cfg(test)] // the devices actor uses begin_scan_as / its own state
    pub fn running(&self) -> Option<(String, p::ScanSummary)> {
        self.file.networks.iter().find_map(|(k, n)| {
            n.scans
                .iter()
                .rev()
                .find(|s| s.status == RUNNING)
                .map(|s| (k.clone(), s.clone()))
        })
    }

    /// Acknowledges the risk behind a `devices.scan` alert. False if no open
    /// or acknowledged risk has that key.
    pub fn acknowledge(&mut self, alert: &str) -> bool {
        for (k, n) in &mut self.file.networks {
            for (id, d) in &mut n.devices {
                for r in &mut d.risks {
                    if r.state != RESOLVED && alert_key(k, id, &r.check_id, r.port) == alert {
                        r.state = ACKNOWLEDGED.into();
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Alerts for every `open` risk (not acknowledged ones), to raise again
    /// after a restart.
    pub fn open_risk_alerts(&self) -> Vec<NewAlert> {
        let mut out = Vec::new();
        for (k, n) in &self.file.networks {
            for (id, d) in &n.devices {
                let ctx = AlertCtx {
                    network: k,
                    device: id,
                    ip: d.ip,
                };
                out.extend(
                    d.risks
                        .iter()
                        .filter(|r| r.state == OPEN)
                        .map(|r| ctx.risk_alert(r, r.last_seen_ms)),
                );
            }
        }
        out
    }

    pub fn forget(&mut self, key: &str, device: &str) -> bool {
        self.file
            .networks
            .get_mut(key)
            .is_some_and(|n| n.devices.remove(device).is_some())
    }

    pub fn rename(&mut self, key: &str, name: &str) -> bool {
        let Some(n) = self.file.networks.get_mut(key) else {
            return false;
        };
        n.name = Some(name.trim().to_string());
        true
    }

    pub fn summaries(&self, key: &str) -> Option<Vec<p::DeviceSummary>> {
        let n = self.file.networks.get(key)?;
        Some(n.devices.iter().map(|(id, d)| d.summary(id)).collect())
    }

    pub fn detail(&self, key: &str, device: &str) -> Option<p::DeviceDetail> {
        let d = self.file.networks.get(key)?.devices.get(device)?;
        Some(p::DeviceDetail {
            summary: d.summary(device),
            names: d.names.clone(),
            os_evidence: d.os_evidence.clone(),
            ports: d.ports.values().cloned().collect(),
            risks: d.risks.clone(),
            answers_all_ports: d.answers_all_ports,
            fingerprints: d.fingerprints(),
        })
    }

    /// Adds passive fingerprint evidence to every device known by the MAC
    /// address it was heard from, in any network. No device is created: a
    /// MAC no scan has found changes nothing. Returns the rows to show again
    /// (network key and summary) where the shown evidence changed.
    pub fn apply_observation(
        &mut self,
        obs: &Observation,
        seen_ms: i64,
    ) -> Vec<(String, p::DeviceSummary)> {
        let id = mac_str(obs.mac);
        let mut changed = Vec::new();
        for (key, net) in &mut self.file.networks {
            // Devices are keyed by MAC; one listed by address (`ip:...`)
            // shares its MAC with others and is left alone.
            if let Some(d) = net.devices.get_mut(&id)
                && d.hear(obs, seen_ms)
            {
                changed.push((key.clone(), d.summary(&id)));
            }
        }
        changed
    }

    /// Scan summaries of a network, oldest first.
    #[cfg(test)] // the devices actor uses begin_scan_as / its own state
    pub fn scans(&self, key: &str) -> Vec<p::ScanSummary> {
        self.file
            .networks
            .get(key)
            .map(|n| n.scans.clone())
            .unwrap_or_default()
    }

    /// Remembered networks. `attached` is always false here: the caller
    /// knows which networks the Mac is on.
    pub fn networks(&self) -> Vec<p::ScanNetwork> {
        self.file
            .networks
            .iter()
            .map(|(k, n)| p::ScanNetwork {
                key: k.clone(),
                name: n.display_name(),
                iface: n.iface.clone(),
                kind: n.kind.clone(),
                cidr: n.cidr.clone(),
                address: n.address.clone(),
                hosts: n.cidr.parse::<Ipv4Net>().map_or(0, |c| to_u32(c.len())),
                attached: false,
                devices: to_u32(n.devices.len()),
                open_risks: n.open_risks(),
                last_scan: n.scans.last().cloned(),
            })
            .collect()
    }
}

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsec_scan::job::{JobOutcome, JobStatus};
    use netsec_scan::names::Names;
    use netsec_scan::probe::{HttpInfo, PortInfo, Service, TlsInfo};
    use netsec_scan::risk::{Risk, Severity};
    use netsec_scan::target::IfaceKind;

    const GW1: [u8; 6] = [0xa4, 0x91, 0xb1, 0x0c, 0x22, 0x01];
    const GW2: [u8; 6] = [0xa4, 0x91, 0xb1, 0x0c, 0x22, 0x02];

    fn net(cidr: &str) -> Ipv4Net {
        cidr.parse().unwrap()
    }

    fn attached(cidr: &str) -> Attached {
        Attached {
            iface: "en0".into(),
            kind: IfaceKind::WiFi,
            addr: "192.168.1.20".parse().unwrap(),
            net: net(cidr),
        }
    }

    fn mac(n: u8) -> [u8; 6] {
        [0x02, 0, 0, 0, 0, n]
    }

    fn mac_s(n: u8) -> String {
        format!("02:00:00:00:00:{n:02x}")
    }

    fn port(p: u16) -> PortInfo {
        PortInfo {
            port: p,
            service: Service::Unknown,
            version: None,
            banner: None,
            http: None,
            tls: None,
            smb: None,
            rdp: None,
            redis: None,
        }
    }

    fn host(last: u8, m: u8, open: &[u16], set: PortSet) -> HostResult {
        HostResult {
            ip: Ipv4Addr::new(192, 168, 1, last),
            mac: Some(mac(m)),
            is_self: false,
            ports_checked: set,
            open: open.iter().map(|&p| port(p)).collect(),
            names: Names::default(),
            os: None,
            risks: Vec::new(),
            answers_all_ports: false,
            shared_mac: false,
        }
    }

    fn telnet_risk() -> Risk {
        Risk {
            check_id: "telnet.open",
            port: Some(23),
            severity: Severity::High,
            title: "Telnet is open".into(),
            evidence: "port 23 accepts connections".into(),
            remediation: "Turn off Telnet and use SSH.",
        }
    }

    fn completed() -> JobOutcome {
        JobOutcome {
            status: JobStatus::Completed,
            gateway_mac: Some(GW1),
            hosts_up: 0,
            open_ports: 0,
        }
    }

    /// Runs one completed scan of `target` with `hosts`; returns every `Applied`.
    fn scan(inv: &mut Inventory, key: &str, target: &str, hosts: &[HostResult]) -> Vec<Applied> {
        let profile = if hosts.iter().any(|h| h.ports_checked == PortSet::All) {
            Profile::Full
        } else {
            Profile::Quick
        };
        inv.begin_scan(
            key,
            &attached("192.168.1.0/24"),
            net(target),
            profile,
            1_000,
        )
        .unwrap();
        let out = hosts
            .iter()
            .map(|h| inv.apply_host(key, h, 2_000).unwrap())
            .collect();
        inv.finish_scan(key, &completed(), 3_000).unwrap();
        out
    }

    fn keys(applied: &[Applied]) -> Vec<String> {
        applied
            .iter()
            .flat_map(|a| a.alerts.iter().filter_map(|x| x.key.clone()))
            .collect()
    }

    fn key1() -> String {
        network_key(net("192.168.1.0/24"), Some(GW1), "en0")
    }

    #[test]
    fn reserved_scan_id_is_used_once() {
        let mut inv = Inventory::empty(None);
        let id = inv.reserve_scan_id();
        let (s, _) = inv
            .begin_scan_as(
                &key1(),
                &attached("192.168.1.0/24"),
                net("192.168.1.0/24"),
                Profile::Quick,
                id,
                5,
            )
            .unwrap();
        assert_eq!((s.scan_id, s.started_ms), (id, 5));
        inv.finish_scan(&key1(), &completed(), 6).unwrap();
        // A reserved id that never began a scan is not handed out again.
        let skipped = inv.reserve_scan_id();
        let next = inv
            .begin_scan(
                &key1(),
                &attached("192.168.1.0/24"),
                net("192.168.1.0/24"),
                Profile::Quick,
                7,
            )
            .unwrap();
        assert!(next.scan_id > skipped && skipped > id);
    }

    #[test]
    fn same_cidr_different_gateway_are_separate() {
        let k1 = key1();
        let k2 = network_key(net("192.168.1.0/24"), Some(GW2), "en0");
        assert_eq!(k1, "192.168.1.0/24@a4:91:b1:0c:22:01");
        assert_ne!(k1, k2);
        assert_eq!(
            network_key(net("192.168.1.0/24"), None, "en0"),
            "192.168.1.0/24@en0"
        );
        let mut inv = Inventory::empty(None);
        scan(
            &mut inv,
            &k1,
            "192.168.1.0/24",
            &[host(5, 5, &[22], PortSet::Top100)],
        );
        scan(
            &mut inv,
            &k2,
            "192.168.1.0/24",
            &[host(6, 6, &[80], PortSet::Top100)],
        );
        let d1 = inv.summaries(&k1).unwrap();
        let d2 = inv.summaries(&k2).unwrap();
        assert_eq!(d1.len(), 1);
        assert_eq!(d1[0].mac, mac_s(5));
        assert_eq!(d2.len(), 1);
        assert_eq!(d2[0].mac, mac_s(6));
        assert_eq!(inv.networks().len(), 2);
    }

    #[test]
    fn first_scan_no_new_device_alerts() {
        let mut inv = Inventory::empty(None);
        let a = scan(
            &mut inv,
            &key1(),
            "192.168.1.0/24",
            &[
                host(5, 5, &[22], PortSet::Top100),
                host(6, 6, &[], PortSet::Top100),
            ],
        );
        assert!(keys(&a).is_empty(), "{:?}", keys(&a));
    }

    #[test]
    fn new_device_alert_only_in_covered_range() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        scan(
            &mut inv,
            &k,
            "192.168.1.0/26",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[
                host(5, 5, &[], PortSet::Top100),
                // newly appears inside the range covered before
                host(10, 10, &[], PortSet::Top100),
                // never covered before
                host(70, 70, &[], PortSet::Top100),
                host(254, 254, &[], PortSet::Top100),
            ],
        );
        assert_eq!(
            keys(&a),
            vec![format!("device:{k}:{}:change.new_device", mac_s(10))]
        );
        // A new MAC at an address where another device was seen.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.64/26",
            &[host(70, 71, &[], PortSet::Top100)],
        );
        assert_eq!(
            keys(&a),
            vec![format!("device:{k}:{}:change.new_device", mac_s(71))]
        );
        // .70 (mac 70) did not answer the latest scan that covered it.
        let s = inv.summaries(&k).unwrap();
        let d70 = s.iter().find(|d| d.mac == mac_s(70)).unwrap();
        assert!(!d70.online);
        let d5 = s.iter().find(|d| d.mac == mac_s(5)).unwrap();
        assert!(d5.online, "not covered by the last scan, stays online");
    }

    #[test]
    fn quick_after_full_keeps_extra_ports() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        scan(
            &mut inv,
            &k,
            "192.168.1.5/32",
            &[host(5, 5, &[22, 8123], PortSet::All)],
        );
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[22], PortSet::Top100)],
        );
        assert_eq!(inv.summaries(&k).unwrap()[0].open_ports, vec![22, 8123]);
        // 22 closed in a quick scan: dropped. 8123 was not checked: kept.
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        assert_eq!(inv.summaries(&k).unwrap()[0].open_ports, vec![8123]);
        // A full scan replaces everything.
        scan(
            &mut inv,
            &k,
            "192.168.1.5/32",
            &[host(5, 5, &[80], PortSet::All)],
        );
        assert_eq!(inv.summaries(&k).unwrap()[0].open_ports, vec![80]);
    }

    #[test]
    fn new_port_only_if_previously_checked_closed() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[80], PortSet::Top100)],
        );
        // 8123 was never checked before: recorded without an alert.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.5/32",
            &[host(5, 5, &[80, 8123], PortSet::All)],
        );
        assert!(keys(&a).is_empty(), "{:?}", keys(&a));
        // 22 was checked (and closed) by both earlier scans.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[22, 80], PortSet::Top100)],
        );
        assert_eq!(
            keys(&a),
            vec![format!("device:{k}:{}:change.new_port:22", mac_s(5))]
        );
        let alert = &a[0].alerts[0];
        assert_eq!(alert.tool_id, "devices.scan");
        assert_eq!(alert.severity, p::Severity::Medium);
        assert_eq!(alert.data["port"], 22);
        // Still open next time: no new alert.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[22, 80], PortSet::Top100)],
        );
        assert!(keys(&a).is_empty());
    }

    #[test]
    fn known_risk_stays_acknowledged() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut h = host(5, 5, &[23], PortSet::Top100);
        h.risks = vec![telnet_risk()];
        let a = scan(&mut inv, &k, "192.168.1.0/24", std::slice::from_ref(&h));
        let rk = format!("device:{k}:{}:telnet.open:23", mac_s(5));
        assert_eq!(keys(&a), vec![rk.clone()]);
        let alert = &a[0].alerts[0];
        assert_eq!(alert.severity, p::Severity::High);
        assert_eq!(alert.title, "Telnet is open");
        assert_eq!(alert.data["check_id"], "telnet.open");
        assert_eq!(alert.data["mac"], mac_s(5));
        assert_eq!(alert.data["ip"], "192.168.1.5");
        assert_eq!(alert.data["network"], k);
        assert!(alert.flow_id.is_none() && alert.app.is_none() && alert.rule_id.is_none());
        assert_eq!(a[0].summary.top_risk, Some(p::Severity::High));

        assert!(inv.acknowledge(&rk));
        assert!(!inv.acknowledge("device:nope"));
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[h]);
        assert!(keys(&a).is_empty(), "known risk is not raised again");
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        assert_eq!(d.risks.len(), 1);
        assert_eq!(d.risks[0].state, "acknowledged");
        assert_eq!(d.risks[0].first_seen_ms, 2_000);
        assert!(inv.open_risk_alerts().is_empty());
    }

    #[test]
    fn resolved_risk_removes_alert() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut h = host(5, 5, &[23], PortSet::Top100);
        h.risks = vec![telnet_risk()];
        scan(&mut inv, &k, "192.168.1.0/24", std::slice::from_ref(&h));
        let rk = format!("device:{k}:{}:telnet.open:23", mac_s(5));
        // A quick scan checks 23 and finds it closed: the risk is gone.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        assert_eq!(a[0].resolved, vec![rk.clone()]);
        assert!(keys(&a).is_empty());
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        assert_eq!(d.risks[0].state, "resolved");
        assert_eq!(d.summary.top_risk, None);
        // Resolved stays resolved without another alert or resolution.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        assert!(a[0].resolved.is_empty());
        // It comes back: open again and alerted again (port 23 reopening is
        // also a new port: it was checked and closed by the previous scan).
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[h]);
        assert_eq!(
            keys(&a),
            vec![format!("device:{k}:{}:change.new_port:23", mac_s(5)), rk]
        );
        assert_eq!(inv.detail(&k, &mac_s(5)).unwrap().risks[0].state, "open");
    }

    #[test]
    fn unchecked_port_risk_is_kept() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut h = host(5, 5, &[8123], PortSet::All);
        h.risks = vec![Risk {
            check_id: "http.login_cleartext",
            port: Some(8123),
            severity: Severity::Medium,
            title: "Login over HTTP".into(),
            evidence: "password form".into(),
            remediation: "Use HTTPS.",
        }];
        scan(&mut inv, &k, "192.168.1.5/32", &[h]);
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        assert!(a[0].resolved.is_empty(), "a quick scan does not check 8123");
        assert_eq!(inv.detail(&k, &mac_s(5)).unwrap().risks[0].state, "open");
    }

    #[test]
    fn open_risks_reraised_after_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let k = key1();
        let mut inv = Inventory::load(&path);
        let mut h = host(5, 5, &[23], PortSet::Top100);
        h.risks = vec![telnet_risk()];
        let mut h2 = host(6, 6, &[23], PortSet::Top100);
        h2.risks = vec![telnet_risk()];
        scan(&mut inv, &k, "192.168.1.0/24", &[h, h2]);
        assert!(inv.acknowledge(&format!("device:{k}:{}:telnet.open:23", mac_s(6))));
        inv.save().unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let inv = Inventory::load(&path);
        let again = inv.open_risk_alerts();
        assert_eq!(again.len(), 1, "only open risks, not acknowledged ones");
        assert_eq!(
            again[0].key.as_deref(),
            Some(format!("device:{k}:{}:telnet.open:23", mac_s(5)).as_str())
        );
        assert_eq!(again[0].tool_id, TOOL_ID);
        assert_eq!(inv.networks()[0].open_risks, 1);
    }

    #[test]
    fn limits_enforced() {
        let mut inv = Inventory::empty(None);
        let att = attached("192.168.1.0/24");
        for i in 0..MAX_NETWORKS {
            let k = format!("192.168.1.0/24@en{i}");
            inv.begin_scan(&k, &att, att.net, Profile::Quick, 1)
                .unwrap();
            inv.finish_scan(&k, &completed(), 2);
        }
        // A ninth network makes room by evicting the one scanned longest ago.
        assert!(
            inv.begin_scan("192.168.1.0/24@en9", &att, att.net, Profile::Quick, 1)
                .is_ok()
        );
        assert_eq!(inv.networks().len(), MAX_NETWORKS);

        let k = "192.168.1.0/24@en0";
        inv.begin_scan(k, &att, att.net, Profile::Quick, 1).unwrap();
        for i in 0..MAX_DEVICES as u32 {
            let mut h = host(1, 0, &[], PortSet::Top100);
            let b = i.to_be_bytes();
            h.mac = Some([0x02, 0, b[0], b[1], b[2], b[3]]);
            inv.apply_host(k, &h, 5).unwrap();
        }
        let mut h = host(1, 0, &[], PortSet::Top100);
        h.mac = Some([0x02, 0xff, 0, 0, 0, 0]);
        let r = inv.apply_host(k, &h, 5);
        assert!(matches!(r, Err(InventoryError::TooManyDevices)));
        // A known device is still updated.
        let mut h = host(2, 0, &[], PortSet::Top100);
        h.mac = Some([0x02, 0, 0, 0, 0, 1]);
        assert!(inv.apply_host(k, &h, 6).is_ok());
        assert!(matches!(
            inv.apply_host("nope", &h, 6),
            Err(InventoryError::UnknownNetwork)
        ));
        // Forgetting a device makes room.
        assert!(inv.forget(k, "02:00:00:00:00:01"));
        assert!(!inv.forget(k, "02:00:00:00:00:01"));
        let mut h = host(1, 0, &[], PortSet::Top100);
        h.mac = Some([0x02, 0xff, 0, 0, 0, 0]);
        assert!(inv.apply_host(k, &h, 7).is_ok());
    }

    #[test]
    fn corrupt_file_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        std::fs::write(&path, "{not json").unwrap();
        let mut inv = Inventory::load(&path);
        assert!(inv.networks().is_empty());
        assert!(!path.exists());
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1);
        assert!(names[0].starts_with("inventory.bad-"), "{names:?}");
        // The next save writes a fresh file in its place.
        scan(
            &mut inv,
            &key1(),
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        inv.save().unwrap();
        assert_eq!(Inventory::load(&path).networks().len(), 1);
    }

    #[test]
    fn save_during_scan_is_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let k = key1();
        let mut inv = Inventory::load(&path);
        let att = attached("192.168.1.0/24");
        let s = inv
            .begin_scan(&k, &att, att.net, Profile::Quick, 1_000)
            .unwrap();
        assert_eq!(s.status, "running");
        assert_eq!(s.profile, "quick");
        assert_eq!(s.target, "192.168.1.0/24");
        assert_eq!(inv.running().unwrap().1.scan_id, s.scan_id);
        inv.apply_host(&k, &host(5, 5, &[22], PortSet::Top100), 2_000)
            .unwrap();
        inv.save().unwrap();
        // The daemon stops here. The file parses, and the scan is cancelled.
        let inv = Inventory::load(&path);
        assert!(inv.running().is_none());
        let scans = inv.scans(&k);
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].status, "cancelled");
        assert!(scans[0].finished_ms.is_some());
        let n = &inv.networks()[0];
        assert_eq!(n.last_scan.as_ref().unwrap().status, "cancelled");
        assert_eq!(n.devices, 1);
        let d = inv.summaries(&k).unwrap();
        assert_eq!(d[0].mac, mac_s(5));
        assert_eq!(d[0].open_ports, vec![22]);
        // Shutdown path: interrupt_running on a live inventory.
        let mut inv = inv;
        inv.begin_scan(&k, &att, att.net, Profile::Quick, 4_000)
            .unwrap();
        assert!(inv.interrupt_running(), "a running scan was interrupted");
        assert!(!inv.interrupt_running(), "nothing left to interrupt");
        assert!(inv.running().is_none());
        assert_eq!(inv.scans(&k).last().unwrap().status, "cancelled");
        assert!(inv.scans(&k).last().unwrap().finished_ms.is_some());
        // Scan ids keep growing across reloads.
        assert!(inv.scans(&k).last().unwrap().scan_id > s.scan_id);
    }

    #[test]
    fn scan_history_is_capped() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        for _ in 0..(MAX_SCANS + 5) {
            scan(&mut inv, &k, "192.168.1.0/24", &[]);
        }
        assert_eq!(inv.scans(&k).len(), MAX_SCANS);
    }

    #[test]
    fn self_and_macless_devices_keyed_by_ip() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        scan(&mut inv, &k, "192.168.1.0/24", &[]);
        let mut me = host(20, 20, &[], PortSet::Top100);
        me.is_self = true;
        let mut nomac = host(30, 0, &[], PortSet::Top100);
        nomac.mac = None;
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[me, nomac]);
        assert_eq!(a[0].summary.mac, "ip:192.168.1.20");
        assert!(a[0].summary.is_self);
        assert!(a[0].alerts.is_empty(), "never alert about this Mac");
        assert_eq!(a[1].summary.mac, "ip:192.168.1.30");
        assert!(inv.detail(&k, "ip:192.168.1.20").is_some());
    }

    #[test]
    fn port_detail_is_capped_and_names_merge() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut h = host(5, 5, &[443], PortSet::Top100);
        h.open[0].service = Service::Https;
        h.open[0].banner = Some("b".repeat(5000));
        h.open[0].http = Some(HttpInfo {
            status: 200,
            server: Some("nginx".into()),
            title: Some("t".repeat(1000)),
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        h.open[0].tls = Some(TlsInfo {
            version: "1.3".into(),
            cipher: "x".into(),
            subject: "CN=a".into(),
            sans: (0..100).map(|i| format!("n{i}")).collect(),
            issuer: "CN=a".into(),
            not_before_ms: 0,
            not_after_ms: 1,
            self_signed: true,
            key: "RSA".into(),
            rsa_bits: Some(2048),
            sha256: "00".into(),
        });
        h.names.mdns = Some("nas.local".into());
        h.os = Some(("Linux".into(), vec!["SSH banner".into()]));
        scan(&mut inv, &k, "192.168.1.0/24", &[h]);
        let mut h2 = host(5, 5, &[443], PortSet::Top100);
        h2.names.netbios = Some("NAS".into());
        scan(&mut inv, &k, "192.168.1.0/24", &[h2]);
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        // The second scan's plain port replaced the first one's detail.
        assert_eq!(d.ports[0].service, "unknown");
        assert_eq!(d.names.mdns.as_deref(), Some("nas.local"), "kept");
        assert_eq!(d.names.netbios.as_deref(), Some("NAS"));
        assert_eq!(d.summary.name.as_deref(), Some("nas.local"));
        assert_eq!(d.summary.os_guess.as_deref(), Some("Linux"));
        assert_eq!(d.os_evidence, vec!["SSH banner".to_string()]);

        let mut big = port(443);
        big.service = Service::Https;
        big.banner = Some("b".repeat(5000));
        big.http = Some(HttpInfo {
            status: 200,
            server: None,
            title: Some("t".repeat(1000)),
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        big.tls = Some(TlsInfo {
            version: "1.3".into(),
            cipher: "x".into(),
            subject: "CN=a".into(),
            sans: (0..100).map(|i| format!("n{i}")).collect(),
            issuer: "CN=a".into(),
            not_before_ms: 0,
            not_after_ms: 1,
            self_signed: true,
            key: "RSA".into(),
            rsa_bits: Some(2048),
            sha256: "00".into(),
        });
        let pd = port_detail(&big);
        assert_eq!(pd.service, "https");
        assert_eq!(pd.banner.unwrap().len(), 1024);
        assert_eq!(pd.http.unwrap().title.unwrap().len(), 256);
        assert_eq!(pd.tls.unwrap().sans.len(), 32);
    }

    fn smb_v1_risk() -> Risk {
        Risk {
            check_id: "smb.v1",
            port: Some(445),
            severity: Severity::High,
            title: "SMB1 accepted".into(),
            evidence: "SMB1 negotiate accepted".into(),
            remediation: "Turn off SMB1.",
        }
    }

    fn smb_port(smb1: bool) -> PortInfo {
        let mut p = port(445);
        p.service = Service::Smb;
        p.smb = Some(netsec_scan::probe::SmbInfo {
            dialects: vec![0x0202],
            smb1,
            signing_required: true,
            guid: None,
        });
        p
    }

    #[test]
    fn failed_probe_keeps_risk_state() {
        let k = key1();
        let rk = format!("device:{k}:{}:smb.v1:445", mac_s(5));
        let mut inv = Inventory::empty(None);
        let mut h = host(5, 5, &[], PortSet::Top100);
        h.open = vec![smb_port(true)];
        h.risks = vec![smb_v1_risk()];
        scan(&mut inv, &k, "192.168.1.0/24", std::slice::from_ref(&h));
        assert!(inv.acknowledge(&rk));
        // 445 still open, but the SMB probe failed this time: not checked.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[445], PortSet::Top100)],
        );
        assert!(a[0].resolved.is_empty());
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        assert_eq!(d.risks[0].state, "acknowledged");
        assert_eq!(d.risks[0].last_seen_ms, 2_000);
        // 445 closed: checked and gone.
        let a = scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        assert_eq!(a[0].resolved, vec![rk.clone()]);
        assert_eq!(
            inv.detail(&k, &mac_s(5)).unwrap().risks[0].state,
            "resolved"
        );
        // Back again: open and alerted.
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[h]);
        assert!(keys(&a).contains(&rk), "{:?}", keys(&a));
        assert_eq!(inv.detail(&k, &mac_s(5)).unwrap().risks[0].state, "open");
        // SMB answered and no longer accepts SMB1: checked and gone.
        let mut fixed = host(5, 5, &[], PortSet::Top100);
        fixed.open = vec![smb_port(false)];
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[fixed]);
        assert_eq!(a[0].resolved, vec![rk]);
    }

    #[test]
    fn quick_scan_of_tarpit_gives_no_new_ports() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[22, 80, 443], PortSet::Top100)],
        );
        // The job flags a quick scan with 90+ of the top 100 open (job::answers_all_ports).
        let mut tarpit = host(5, 5, &TOP_100, PortSet::Top100);
        tarpit.answers_all_ports = true;
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[tarpit]);
        assert!(keys(&a).is_empty(), "{:?}", keys(&a));
        assert!(inv.detail(&k, &mac_s(5)).unwrap().answers_all_ports);
        // The table row carries the flag too.
        assert!(inv.summaries(&k).unwrap()[0].answers_all_ports);
    }

    #[test]
    fn ninth_network_evicts_the_one_scanned_longest_ago() {
        let mut inv = Inventory::empty(None);
        let att = attached("192.168.1.0/24");
        // en3 was scanned first; the others later, in order.
        let order = [3, 0, 1, 2, 4, 5, 6, 7];
        for (t, i) in order.iter().enumerate() {
            let k = format!("192.168.1.0/24@en{i}");
            let at = 100 * i64::try_from(t).unwrap();
            inv.begin_scan(&k, &att, att.net, Profile::Quick, at)
                .unwrap();
            inv.apply_host(&k, &host(5, 5, &[], PortSet::Top100), at)
                .unwrap();
            inv.finish_scan(&k, &completed(), at + 10).unwrap();
        }
        // en0 is scanned again: it is now the most recent, not a candidate.
        let k0 = "192.168.1.0/24@en0";
        inv.begin_scan(k0, &att, att.net, Profile::Quick, 5_000)
            .unwrap();
        inv.finish_scan(k0, &completed(), 5_010).unwrap();
        let id = inv.reserve_scan_id();
        let (scan, evicted) = inv
            .begin_scan_as(
                "192.168.1.0/24@en9",
                &att,
                att.net,
                Profile::Quick,
                id,
                6_000,
            )
            .unwrap();
        assert_eq!(scan.status, "running");
        assert_eq!(evicted.as_deref(), Some("192.168.1.0/24@en3"));
        let keys: Vec<String> = inv.networks().into_iter().map(|n| n.key).collect();
        assert_eq!(keys.len(), MAX_NETWORKS);
        assert!(!keys.contains(&"192.168.1.0/24@en3".to_string()));
        assert!(keys.contains(&"192.168.1.0/24@en9".to_string()));
        // Its devices are gone with it.
        assert!(inv.summaries("192.168.1.0/24@en3").is_none());
        // A known network evicts nothing.
        let id = inv.reserve_scan_id();
        let (_, evicted) = inv
            .begin_scan_as(k0, &att, att.net, Profile::Quick, id, 7_000)
            .unwrap();
        assert_eq!(evicted, None);
    }

    #[test]
    fn hosts_sharing_a_mac_are_separate_devices() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let pair = || {
            let mut a = host(5, 9, &[22], PortSet::Top100);
            let mut b = host(6, 9, &[80], PortSet::Top100);
            a.shared_mac = true;
            b.shared_mac = true;
            [a, b]
        };
        let first = scan(&mut inv, &k, "192.168.1.0/24", &pair());
        let mut ids: Vec<String> = first.iter().map(|a| a.summary.mac.clone()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["ip:192.168.1.5", "ip:192.168.1.6"]);
        assert_eq!(inv.summaries(&k).unwrap().len(), 2);
        // The same answer again: no port "moves" between them.
        let again = scan(&mut inv, &k, "192.168.1.0/24", &pair());
        assert!(keys(&again).is_empty(), "{:?}", keys(&again));
        let d = inv.detail(&k, "ip:192.168.1.5").unwrap();
        assert_eq!(d.summary.open_ports, vec![22]);
        assert_eq!(
            inv.detail(&k, "ip:192.168.1.6").unwrap().summary.open_ports,
            vec![80]
        );
    }

    #[test]
    fn this_mac_is_one_device_across_address_changes() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let me = |last: u8| {
            let mut h = host(last, 20, &[22], PortSet::Top100);
            h.is_self = true;
            h
        };
        scan(&mut inv, &k, "192.168.1.0/24", &[me(20)]);
        // DHCP gave this Mac another address.
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[me(21)]);
        assert!(keys(&a).is_empty(), "{:?}", keys(&a));
        let all = inv.summaries(&k).unwrap();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].is_self && all[0].online);
        assert_eq!(all[0].ip, "192.168.1.21");
    }

    #[test]
    fn unconfirmed_port_on_tarpit_keeps_risk_state() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut h = host(5, 5, &[23], PortSet::Top100);
        h.risks = vec![telnet_risk()];
        scan(&mut inv, &k, "192.168.1.0/24", &[h]);
        // Now the host answers every port: 23 is open, no banner, and the job raised no
        // risk for it. That says nothing about Telnet, so the risk is not resolved.
        let mut t = host(5, 5, &TOP_100, PortSet::Top100);
        t.answers_all_ports = true;
        let a = scan(&mut inv, &k, "192.168.1.0/24", &[t]);
        assert!(a[0].resolved.is_empty(), "{:?}", a[0].resolved);
        assert_eq!(inv.detail(&k, &mac_s(5)).unwrap().risks[0].state, "open");
    }

    #[test]
    fn apply_without_running_scan_is_refused() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        scan(&mut inv, &k, "192.168.1.0/24", &[]);
        let r = inv.apply_host(&k, &host(5, 5, &[], PortSet::Top100), 9);
        assert!(matches!(r, Err(InventoryError::NotRunning)));
    }

    fn heard(m: u8, slot: Slot, text: &str, guess: Option<&str>) -> Observation {
        Observation {
            mac: mac(m),
            slot,
            text: text.into(),
            guess: guess.map(str::to_string),
            name: None,
            broad: false,
        }
    }

    #[test]
    fn fingerprint_only_enriches_known_devices() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        // Heard from a MAC no scan has found: nothing changes, nothing is created.
        let stranger = heard(9, Slot::Dhcp, "vendor class \"MSFT 5.0\"", Some("Windows"));
        assert!(inv.apply_observation(&stranger, 5_000).is_empty());
        assert_eq!(inv.summaries(&k).unwrap().len(), 1);
        assert!(inv.detail(&k, &mac_s(9)).is_none());

        let o = heard(5, Slot::Dhcp, "vendor class \"MSFT 5.0\"", Some("Windows"));
        let changed = inv.apply_observation(&o, 5_000);
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].0, k);
        assert_eq!(changed[0].1.os_guess.as_deref(), Some("Windows"));
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        assert_eq!(
            d.fingerprints,
            vec![p::FingerprintEvidence {
                source: "dhcp".into(),
                text: "vendor class \"MSFT 5.0\"".into(),
                guess: Some("Windows".into()),
                seen_ms: 5_000,
            }]
        );
        // The same value again only moves the time; an older copy changes nothing.
        assert!(inv.apply_observation(&o, 6_000).is_empty());
        assert!(inv.apply_observation(&o, 1_000).is_empty());
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        assert_eq!(d.fingerprints[0].seen_ms, 6_000);
        // A new value in the same slot replaces the old one.
        let newer = heard(
            5,
            Slot::Dhcp,
            "vendor class \"udhcp 1.31.1\"",
            Some("Linux (BusyBox)"),
        );
        assert_eq!(inv.apply_observation(&newer, 7_000).len(), 1);
        assert_eq!(inv.detail(&k, &mac_s(5)).unwrap().fingerprints.len(), 1);
    }

    #[test]
    fn os_guess_prefers_scan_then_dhcp_then_tcp() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut scanned = host(6, 6, &[], PortSet::Top100);
        scanned.os = Some(("Ubuntu".into(), vec!["SSH banner".into()]));
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100), scanned],
        );
        let broad = Observation {
            broad: true,
            ..heard(
                5,
                Slot::TcpSynAck,
                "SYN+ACK 4:128:0:1460:8192,*:mss:df,id+:0",
                Some("Windows"),
            )
        };
        inv.apply_observation(&broad, 4_000);
        let os = |inv: &Inventory, m: u8| {
            let rows = inv.summaries(&k).unwrap();
            rows.into_iter()
                .find(|d| d.mac == mac_s(m))
                .unwrap()
                .os_guess
        };
        assert_eq!(os(&inv, 5).as_deref(), Some("probably Windows"));
        let exact = heard(
            5,
            Slot::TcpSyn,
            "SYN 4:128:0:1460:64240,8:mss,nop,ws,nop,nop,sok:df,id+:0",
            Some("Windows 7 or newer"),
        );
        inv.apply_observation(&exact, 4_100);
        assert_eq!(os(&inv, 5).as_deref(), Some("Windows 7 or newer"));
        inv.apply_observation(
            &heard(5, Slot::Dhcp, "vendor class \"MSFT 5.0\"", Some("Windows")),
            4_200,
        );
        assert_eq!(os(&inv, 5).as_deref(), Some("Windows"));
        // Evidence is listed DHCP first, then TCP SYN, then TCP SYN+ACK.
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        let sources: Vec<&str> = d.fingerprints.iter().map(|f| f.source.as_str()).collect();
        assert_eq!(sources, ["dhcp", "tcp", "tcp"]);
        assert_eq!(d.fingerprints[2].guess.as_deref(), Some("probably Windows"));

        // What the scan read from the device wins over anything heard.
        inv.apply_observation(
            &heard(6, Slot::Dhcp, "vendor class \"MSFT 5.0\"", Some("Windows")),
            4_300,
        );
        assert_eq!(os(&inv, 6).as_deref(), Some("Ubuntu"));
    }

    #[test]
    fn dhcp_name_is_last_resort_and_private_mac_is_flagged() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut named = host(6, 6, &[], PortSet::Top100);
        named.names.rdns = Some("printer.lan".into());
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100), named],
        );
        for m in [5, 6] {
            let o = Observation {
                name: Some("pc-7".into()),
                ..heard(m, Slot::Dhcp, "host name \"pc-7\"", None)
            };
            inv.apply_observation(&o, 4_000);
        }
        let rows = inv.summaries(&k).unwrap();
        let row = |m: u8| rows.iter().find(|d| d.mac == mac_s(m)).unwrap();
        assert_eq!(row(5).name.as_deref(), Some("pc-7"));
        assert_eq!(row(6).name.as_deref(), Some("printer.lan"));
        // 02:... is a locally administered address: no maker is looked up.
        assert!(row(5).private_mac);
        assert_eq!(row(5).vendor, None);
    }

    #[test]
    fn fingerprints_survive_a_reload_and_old_files_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let k = key1();
        let mut inv = Inventory::load(&path);
        scan(
            &mut inv,
            &k,
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        inv.save().unwrap();
        // A file written before fingerprints existed has no `heard` field.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("heard"));
        let mut inv = Inventory::load(&path);
        assert!(inv.detail(&k, &mac_s(5)).unwrap().fingerprints.is_empty());

        let o = heard(
            5,
            Slot::SsdpServer,
            "server \"Linux/4.4 UPnP/1.0 X/1\"",
            Some("Linux 4.4"),
        );
        inv.apply_observation(&o, 5_000);
        inv.save().unwrap();
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["version"], 1);
        // An entry from a later version, with a slot this one does not know,
        // is kept in the file and not shown.
        let dev = &mut v["networks"][&k]["devices"][mac_s(5)];
        dev["heard"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "slot": "future.proto", "text": "x", "seen_ms": 1
            }));
        std::fs::write(&path, v.to_string()).unwrap();
        let inv = Inventory::load(&path);
        let d = inv.detail(&k, &mac_s(5)).unwrap();
        assert_eq!(d.fingerprints.len(), 1);
        assert_eq!(d.fingerprints[0].source, "ssdp");
        assert_eq!(d.summary.os_guess.as_deref(), Some("Linux 4.4"));
        inv.save().unwrap();
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("future.proto")
        );
    }

    #[test]
    fn rescan_keeps_fingerprints_and_forget_drops_them() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let hosts = [host(5, 5, &[], PortSet::Top100)];
        scan(&mut inv, &k, "192.168.1.0/24", &hosts);
        let o = heard(5, Slot::Dhcp, "vendor class \"MSFT 5.0\"", Some("Windows"));
        inv.apply_observation(&o, 5_000);
        let applied = scan(&mut inv, &k, "192.168.1.0/24", &hosts);
        assert_eq!(applied[0].summary.os_guess.as_deref(), Some("Windows"));
        assert!(inv.forget(&k, &mac_s(5)));
        assert!(inv.apply_observation(&o, 6_000).is_empty());
    }

    #[test]
    fn shared_mac_devices_get_no_fingerprints() {
        let k = key1();
        let mut inv = Inventory::empty(None);
        let mut a = host(5, 5, &[], PortSet::Top100);
        let mut b = host(6, 5, &[], PortSet::Top100);
        a.shared_mac = true;
        b.shared_mac = true;
        scan(&mut inv, &k, "192.168.1.0/24", &[a, b]);
        let o = heard(5, Slot::Dhcp, "vendor class \"MSFT 5.0\"", Some("Windows"));
        assert!(inv.apply_observation(&o, 5_000).is_empty());
        let rows = inv.summaries(&k).unwrap();
        assert!(rows.iter().all(|d| d.os_guess.is_none() && !d.private_mac));
    }

    #[test]
    fn newer_version_file_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let mut inv = Inventory::load(&path);
        scan(
            &mut inv,
            &key1(),
            "192.168.1.0/24",
            &[host(5, 5, &[], PortSet::Top100)],
        );
        inv.save().unwrap();
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        v["version"] = 2.into();
        let body = v.to_string();
        std::fs::write(&path, &body).unwrap();
        let mut inv = Inventory::load(&path);
        assert_eq!(inv.networks().len(), 1, "still loaded in memory");
        scan(&mut inv, &key1(), "192.168.1.0/24", &[]);
        inv.save().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    }

    #[test]
    fn save_replaces_leftover_temp_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, "junk").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut inv = Inventory::load(&path);
        scan(&mut inv, &key1(), "192.168.1.0/24", &[]);
        inv.save().unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!tmp.exists());
    }
}
