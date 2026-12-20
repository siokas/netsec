//! Results imported from other tools (Nmap, Nessus): the stored hosts, one
//! file per engagement (`imports.json`), and the staging area of a session.
//!
//! Only hosts inside the engagement's scope are ever kept. Findings are
//! staged in memory and never written here.

pub mod apply;
pub mod convert;
pub mod stage;

use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use netsec_proto::v1::{ImportCounts, ImportProto, ImportTool, Severity};
use serde::{Deserialize, Serialize};

use crate::cvedb::r#match::Confidence;
use crate::error::AssessError;

pub const MAX_STAGED_HOSTS: usize = 4096;
pub const MAX_STAGED_FINDINGS: usize = 5000;
pub const MAX_STAGED_PORTS: usize = 65_536;
pub const MAX_RECORDS: usize = 20;
pub const MAX_HOST_PORTS: usize = 1024;
pub const MAX_HOST_FINDINGS: usize = 2000;
pub const MAX_NAMES: usize = 8;
pub const MAX_CPES: usize = 8;
pub const MAX_CVES: usize = 100;

pub const MAX_TITLE: usize = 256;
pub const MAX_TEXT: usize = 1024;
pub const MAX_HTTP: usize = 256;
pub const MAX_SERVICE: usize = 32;
pub const MAX_PRODUCT: usize = 128;
pub const MAX_FILE_NAME: usize = 128;
pub const MAX_SCANNER: usize = 64;
const MAX_NAME: usize = 255;
const MAX_MAC: usize = 64;
const MAX_REF: usize = 128;

/// Printable ASCII only (everything else is dropped), cut to `max` bytes.
pub fn printable(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| (' '..='~').contains(c))
        .take(max)
        .collect()
}

fn printable_opt(s: &Option<String>, max: usize) -> Option<String> {
    s.as_deref()
        .map(|v| printable(v, max))
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    Nmap,
    Nessus,
}

impl Tool {
    /// The reporting party's name on a stored finding part.
    pub fn party(self) -> &'static str {
        match self {
            Tool::Nmap => "import.nmap",
            Tool::Nessus => "import.nessus",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Tool::Nmap => "Nmap",
            Tool::Nessus => "Nessus",
        }
    }
}

impl From<ImportTool> for Tool {
    fn from(t: ImportTool) -> Self {
        match t {
            ImportTool::Nmap => Tool::Nmap,
            ImportTool::Nessus => Tool::Nessus,
        }
    }
}

impl From<Tool> for ImportTool {
    fn from(t: Tool) -> Self {
        match t {
            Tool::Nmap => ImportTool::Nmap,
            Tool::Nessus => ImportTool::Nessus,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

impl From<ImportProto> for Proto {
    fn from(p: ImportProto) -> Self {
        match p {
            ImportProto::Tcp => Proto::Tcp,
            ImportProto::Udp => Proto::Udp,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileLabel {
    pub tool: Tool,
    pub file_name: String,
    pub file_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_started_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_ended_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportedPort {
    pub port: u16,
    pub proto: Proto,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_title: Option<String>,
}

impl ImportedPort {
    /// From a protocol port, text reduced to printable ASCII and cut to its cap.
    pub fn sanitised(p: &netsec_proto::v1::ImportPort) -> Self {
        Self {
            port: p.port,
            proto: p.proto.into(),
            service: printable(&p.service, MAX_SERVICE),
            product: printable_opt(&p.product, MAX_PRODUCT),
            version: printable_opt(&p.version, MAX_PRODUCT),
            cpes: p
                .cpes
                .iter()
                .take(MAX_CPES)
                .map(|c| printable(c, MAX_PRODUCT))
                .collect(),
            banner: printable_opt(&p.banner, MAX_TEXT),
            http_server: printable_opt(&p.http_server, MAX_HTTP),
            http_title: printable_opt(&p.http_title, MAX_HTTP),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportedFinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<Proto>,
    pub reference: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synopsis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solution: Option<String>,
}

impl ImportedFinding {
    pub fn sanitised(f: &netsec_proto::v1::ImportFinding) -> Self {
        use netsec_proto::v1::Confidence as C;
        Self {
            port: f.port,
            proto: f.proto.map(Proto::from),
            reference: printable(&f.reference, MAX_REF),
            title: printable(&f.title, MAX_TITLE),
            severity: f.severity,
            confidence: match f.confidence {
                C::Potential => Confidence::Potential,
                C::Likely => Confidence::Likely,
                C::Confirmed => Confidence::Confirmed,
            },
            cvss: f.cvss,
            cves: f
                .cves
                .iter()
                .take(MAX_CVES)
                .map(|c| printable(c, MAX_PRODUCT))
                .collect(),
            synopsis: printable_opt(&f.synopsis, MAX_TEXT),
            solution: printable_opt(&f.solution, MAX_TEXT),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportedHost {
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub ports: Vec<ImportedPort>,
    /// Staged only, never stored.
    #[serde(skip)]
    pub findings: Vec<ImportedFinding>,
}

impl ImportedHost {
    pub fn sanitised_name(n: &str) -> String {
        printable(n, MAX_NAME)
    }

    pub fn sanitised_mac(m: &str) -> String {
        printable(m, MAX_MAC)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub hosts_kept: u32,
    pub hosts_out_of_scope: u32,
    pub hosts_ipv6: u32,
    pub ports: u32,
    pub findings_kept: u32,
    pub findings_below_min: u32,
}

impl From<Counts> for ImportCounts {
    fn from(c: Counts) -> Self {
        ImportCounts {
            hosts_kept: c.hosts_kept,
            hosts_out_of_scope: c.hosts_out_of_scope,
            hosts_ipv6: c.hosts_ipv6,
            ports: c.ports,
            findings_kept: c.findings_kept,
            findings_below_min: c.findings_below_min,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportRecord {
    pub label: FileLabel,
    pub imported_ms: i64,
    pub min_severity: Severity,
    pub counts: Counts,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EngagementImports {
    pub engagement_id: String,
    #[serde(default)]
    pub records: Vec<ImportRecord>,
    #[serde(default)]
    pub nmap_hosts: Vec<ImportedHost>,
    #[serde(default)]
    pub nessus_hosts: Vec<ImportedHost>,
}

impl EngagementImports {
    pub fn hosts(&self, t: Tool) -> &[ImportedHost] {
        match t {
            Tool::Nmap => &self.nmap_hosts,
            Tool::Nessus => &self.nessus_hosts,
        }
    }

    fn hosts_mut(&mut self, t: Tool) -> &mut Vec<ImportedHost> {
        match t {
            Tool::Nmap => &mut self.nmap_hosts,
            Tool::Nessus => &mut self.nessus_hosts,
        }
    }

    /// Replaces the tool's entry for each host in `hosts`, keeps its other hosts,
    /// drops ports for Nessus, pushes `record` and keeps the newest MAX_RECORDS.
    /// Staged findings are never kept.
    pub fn absorb(&mut self, t: Tool, hosts: &[ImportedHost], record: ImportRecord) {
        let stored = self.hosts_mut(t);
        for h in hosts {
            let mut h = h.clone();
            h.findings.clear();
            if t == Tool::Nessus {
                h.ports.clear();
            }
            match stored.iter_mut().find(|x| x.ip == h.ip) {
                Some(x) => *x = h,
                None => stored.push(h),
            }
        }
        self.records.push(record);
        if self.records.len() > MAX_RECORDS {
            let extra = self.records.len() - MAX_RECORDS;
            self.records.drain(..extra);
        }
    }

    /// Forgets the tool's hosts and records.
    pub fn remove_tool(&mut self, t: Tool) {
        self.hosts_mut(t).clear();
        self.records.retain(|r| r.label.tool != t);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImportStore {
    #[serde(default)]
    imports: Vec<EngagementImports>,
}

impl ImportStore {
    /// A missing file is an empty store; a damaged one is `Err(Parse)`.
    pub fn load(path: &Path) -> Result<Self, AssessError> {
        match std::fs::read(path) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| AssessError::Parse(format!("imports: {e}")))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomic write (temp file + rename, mode 0600). A stale temp file is
    /// removed first, so its mode never carries over.
    pub fn save(&self, path: &Path) -> Result<(), AssessError> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|e| AssessError::Parse(format!("imports: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn get(&self, engagement_id: &str) -> Option<&EngagementImports> {
        self.imports
            .iter()
            .find(|i| i.engagement_id == engagement_id)
    }

    /// The engagement's entry, created empty when missing.
    pub fn entry(&mut self, engagement_id: &str) -> &mut EngagementImports {
        let at = match self
            .imports
            .iter()
            .position(|i| i.engagement_id == engagement_id)
        {
            Some(i) => i,
            None => {
                self.imports.push(EngagementImports {
                    engagement_id: engagement_id.into(),
                    ..Default::default()
                });
                self.imports.len() - 1
            }
        };
        &mut self.imports[at]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("netsec-imp-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("imports.json")
    }

    fn host(ip: &str, mac: &str) -> ImportedHost {
        ImportedHost {
            ip: ip.parse().unwrap(),
            mac: mac.into(),
            names: vec![],
            ports: vec![ImportedPort {
                port: 80,
                proto: Proto::Tcp,
                service: "http".into(),
                product: None,
                version: None,
                cpes: vec![],
                banner: None,
                http_server: None,
                http_title: None,
            }],
            findings: vec![ImportedFinding {
                port: None,
                proto: None,
                reference: "1".into(),
                title: "t".into(),
                severity: Severity::High,
                confidence: Confidence::Likely,
                cvss: None,
                cves: vec![],
                synopsis: None,
                solution: None,
            }],
        }
    }

    fn record(tool: Tool, n: i64) -> ImportRecord {
        ImportRecord {
            label: FileLabel {
                tool,
                file_name: format!("f{n}"),
                file_sha256: "0".repeat(64),
                scanner: None,
                scan_started_ms: None,
                scan_ended_ms: None,
            },
            imported_ms: n,
            min_severity: Severity::Low,
            counts: Counts::default(),
        }
    }

    #[test]
    fn absorb_replaces_only_hosts_in_the_file() {
        let mut e = EngagementImports::default();
        e.absorb(
            Tool::Nmap,
            &[host("10.0.0.1", "aa"), host("10.0.0.2", "bb")],
            record(Tool::Nmap, 1),
        );
        e.absorb(Tool::Nmap, &[host("10.0.0.2", "cc")], record(Tool::Nmap, 2));
        let h = e.hosts(Tool::Nmap);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].mac, "aa");
        assert_eq!(h[1].mac, "cc");
        assert!(h.iter().all(|x| x.findings.is_empty()));
        assert!(e.hosts(Tool::Nessus).is_empty());
    }

    #[test]
    fn absorb_keeps_no_ports_for_nessus_and_at_most_20_records() {
        let mut e = EngagementImports::default();
        for n in 0..25 {
            e.absorb(
                Tool::Nessus,
                &[host("10.0.0.1", "aa")],
                record(Tool::Nessus, n),
            );
        }
        assert!(e.hosts(Tool::Nessus)[0].ports.is_empty());
        assert_eq!(e.records.len(), MAX_RECORDS);
        assert_eq!(e.records[0].imported_ms, 5);
        e.remove_tool(Tool::Nessus);
        assert!(e.hosts(Tool::Nessus).is_empty() && e.records.is_empty());
    }

    #[test]
    fn stored_file_never_holds_findings() {
        let p = tmp("nofind");
        let mut s = ImportStore::default();
        s.entry("e1")
            .absorb(Tool::Nmap, &[host("10.0.0.1", "aa")], record(Tool::Nmap, 1));
        // Even a host that still carries findings is written without them.
        s.entry("e1").nmap_hosts[0].findings = host("10.0.0.1", "aa").findings;
        s.save(&p).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("\"findings\""));
        assert!(!text.contains("\"reference\""));
        let back = ImportStore::load(&p).unwrap();
        assert_eq!(back.get("e1").unwrap().nmap_hosts.len(), 1);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn damaged_file_is_an_error() {
        let p = tmp("bad");
        std::fs::write(&p, b"{not json").unwrap();
        assert!(matches!(ImportStore::load(&p), Err(AssessError::Parse(_))));
        let missing = std::env::temp_dir().join("netsec-imports-does-not-exist.json");
        assert!(ImportStore::load(&missing).unwrap().get("x").is_none());
    }

    #[test]
    fn tool_serialises_snake_case() {
        assert_eq!(serde_json::to_string(&Tool::Nessus).unwrap(), "\"nessus\"");
        assert_eq!(Tool::Nmap.party(), "import.nmap");
    }

    #[test]
    fn sanitised_applies_the_caps_and_drops_empty_options() {
        use netsec_proto::v1::{Confidence as C, ImportFinding, ImportPort, ImportProto};
        let p = ImportPort {
            port: 1,
            proto: ImportProto::Tcp,
            service: "s".repeat(100),
            product: Some("\u{1b}".into()),
            version: Some("v".repeat(500)),
            cpes: (0..20).map(|i| format!("cpe{i}")).collect(),
            banner: Some("b".repeat(5000)),
            http_server: None,
            http_title: Some("t".repeat(999)),
        };
        let q = ImportedPort::sanitised(&p);
        assert_eq!(q.service.len(), MAX_SERVICE);
        assert_eq!(q.product, None);
        assert_eq!(q.version.unwrap().len(), MAX_PRODUCT);
        assert_eq!(q.cpes.len(), MAX_CPES);
        assert_eq!(q.banner.unwrap().len(), MAX_TEXT);
        assert_eq!(q.http_title.unwrap().len(), MAX_HTTP);
        let f = ImportFinding {
            port: None,
            proto: None,
            reference: "1".into(),
            title: "t".repeat(999),
            severity: Severity::Low,
            confidence: C::Likely,
            cvss: None,
            cves: (0..300).map(|i| format!("CVE-2020-{i}")).collect(),
            synopsis: Some("s".repeat(5000)),
            solution: Some(String::new()),
        };
        let g = ImportedFinding::sanitised(&f);
        assert_eq!(g.title.len(), MAX_TITLE);
        assert_eq!(g.cves.len(), MAX_CVES);
        assert_eq!(g.synopsis.unwrap().len(), MAX_TEXT);
        assert_eq!(g.solution, None);
    }
}
