//! The in-memory staging area of one import session: batches in, scope and
//! severity filter, counts for the preview. Nothing here touches the disk.

use std::net::Ipv4Addr;

use netsec_proto::v1::{ImportHost, Severity};

use super::{
    Counts, FileLabel, ImportedFinding, ImportedHost, ImportedPort, MAX_CPES, MAX_HOST_FINDINGS,
    MAX_HOST_PORTS, MAX_NAMES, MAX_STAGED_FINDINGS, MAX_STAGED_HOSTS, MAX_STAGED_PORTS, Tool,
};
use crate::engagement::Engagement;
use crate::gate::import_in_scope;

const MAX_DROPPED_SAMPLE: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageError {
    TooManyHosts,
    TooManyFindings,
    TooManyPorts,
}

pub struct Staging {
    pub engagement_id: String,
    pub label: FileLabel,
    pub min_severity: Severity,
    hosts: Vec<ImportedHost>,
    out_of_scope: u32,
    below_min: u32,
    ipv6: u32,
    kept_findings: usize,
    kept_ports: usize,
    dropped: Vec<String>,
    finished: bool,
}

fn severity_index(s: Severity) -> usize {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

impl Staging {
    pub fn new(engagement_id: &str, label: FileLabel, min_severity: Severity) -> Self {
        Self {
            engagement_id: engagement_id.into(),
            label,
            min_severity,
            hosts: Vec::new(),
            out_of_scope: 0,
            below_min: 0,
            ipv6: 0,
            kept_findings: 0,
            kept_ports: 0,
            dropped: Vec::new(),
            finished: false,
        }
    }

    /// Keeps in-scope hosts and (Nessus) findings at or above the minimum; a host seen twice is merged
    /// (ports and findings appended up to the per-host caps).
    pub fn push(&mut self, eng: &Engagement, hosts: Vec<ImportHost>) -> Result<(), StageError> {
        for h in hosts {
            let Ok(ip) = h.ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if !import_in_scope(eng, ip) {
                self.out_of_scope = self.out_of_scope.saturating_add(1);
                let shown = ip.to_string();
                if self.dropped.len() < MAX_DROPPED_SAMPLE && !self.dropped.contains(&shown) {
                    self.dropped.push(shown);
                }
                continue;
            }
            let at = match self.hosts.iter().position(|x| x.ip == ip) {
                Some(i) => i,
                None => {
                    if self.hosts.len() >= MAX_STAGED_HOSTS {
                        return Err(StageError::TooManyHosts);
                    }
                    self.hosts.push(ImportedHost {
                        ip,
                        mac: String::new(),
                        names: Vec::new(),
                        ports: Vec::new(),
                        findings: Vec::new(),
                        label: None,
                        min_severity: None,
                    });
                    self.hosts.len() - 1
                }
            };
            let Some(host) = self.hosts.get_mut(at) else {
                continue;
            };
            if host.mac.is_empty()
                && let Some(m) = &h.mac
            {
                host.mac = ImportedHost::sanitised_mac(m);
            }
            for n in &h.names {
                let n = ImportedHost::sanitised_name(n);
                if host.names.len() < MAX_NAMES && !n.is_empty() && !host.names.contains(&n) {
                    host.names.push(n);
                }
            }
            for p in &h.ports {
                if host.ports.len() >= MAX_HOST_PORTS {
                    break;
                }
                let mut p = ImportedPort::sanitised(p);
                p.cpes.truncate(MAX_CPES);
                if host
                    .ports
                    .iter()
                    .any(|x| x.port == p.port && x.proto == p.proto)
                {
                    continue;
                }
                if self.kept_ports >= MAX_STAGED_PORTS {
                    return Err(StageError::TooManyPorts);
                }
                host.ports.push(p);
                self.kept_ports += 1;
            }
            let tool = self.label.tool;
            for f in &h.findings {
                // An Nmap script result's severity is only known once the CVE store was read
                // (known-exploited makes it High), so the minimum is applied at commit.
                if tool == Tool::Nessus && f.severity < self.min_severity {
                    self.below_min = self.below_min.saturating_add(1);
                    continue;
                }
                if host.findings.len() >= MAX_HOST_FINDINGS {
                    continue;
                }
                if self.kept_findings >= MAX_STAGED_FINDINGS {
                    return Err(StageError::TooManyFindings);
                }
                host.findings.push(ImportedFinding::sanitised(tool, f));
                self.kept_findings += 1;
            }
        }
        Ok(())
    }

    pub fn finish(&mut self, hosts_ipv6: u32) {
        self.ipv6 = hosts_ipv6;
        self.finished = true;
    }

    pub fn finished(&self) -> bool {
        self.finished
    }

    pub fn counts(&self) -> Counts {
        counts_of(&self.hosts, self.out_of_scope, self.below_min, self.ipv6)
    }

    /// Kept findings per severity: info, low, medium, high, critical.
    pub fn by_severity(&self) -> [u32; 5] {
        let mut out = [0u32; 5];
        for f in self.hosts.iter().flat_map(|h| &h.findings) {
            if let Some(n) = out.get_mut(severity_index(f.severity)) {
                *n += 1;
            }
        }
        out
    }

    /// The staged hosts as kept so far (scope as it was when each batch arrived).
    pub fn hosts(&self) -> &[ImportedHost] {
        &self.hosts
    }

    /// At most 20 dropped addresses, memory only.
    pub fn dropped_sample(&self) -> &[String] {
        &self.dropped
    }

    /// Drops hosts no longer in scope and returns what is left with the corrected counts.
    pub fn take(self, eng: &Engagement) -> (Vec<ImportedHost>, Counts) {
        let before = self.hosts.len();
        let hosts: Vec<ImportedHost> = self
            .hosts
            .into_iter()
            .filter(|h| import_in_scope(eng, h.ip))
            .collect();
        let left = u32::try_from(before - hosts.len()).unwrap_or(u32::MAX);
        let counts = counts_of(
            &hosts,
            self.out_of_scope.saturating_add(left),
            self.below_min,
            self.ipv6,
        );
        (hosts, counts)
    }
}

fn counts_of(hosts: &[ImportedHost], out_of_scope: u32, below_min: u32, ipv6: u32) -> Counts {
    let n = |v: usize| u32::try_from(v).unwrap_or(u32::MAX);
    Counts {
        hosts_kept: n(hosts.len()),
        hosts_out_of_scope: out_of_scope,
        hosts_ipv6: ipv6,
        ports: n(hosts.iter().map(|h| h.ports.len()).sum()),
        findings_kept: n(hosts.iter().map(|h| h.findings.len()).sum()),
        findings_below_min: below_min,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::EngagementState;
    use netsec_proto::v1::{Confidence, ImportFinding, ImportPort, ImportProto};

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn eng() -> Engagement {
        Engagement {
            id: "e1".into(),
            client: "Acme".into(),
            scope: vec!["10.0.0.0/16".parse().unwrap()],
            authorised_by: "x".into(),
            authorisation_note: None,
            starts_ms: 0,
            ends_ms: 10,
            intrusive: vec![],
            created_ms: 0,
            state: EngagementState::Active,
            domains: vec![],
            public_addresses: vec![],
        }
    }

    fn staging(min: Severity) -> Staging {
        staging_of(Tool::Nessus, min)
    }

    fn staging_of(tool: Tool, min: Severity) -> Staging {
        Staging::new(
            "e1",
            FileLabel {
                tool,
                file_name: "f.nessus".into(),
                file_sha256: "0".repeat(64),
                scanner: None,
                scan_started_ms: None,
                scan_ended_ms: None,
            },
            min,
        )
    }

    fn finding(sev: Severity, title: &str) -> ImportFinding {
        ImportFinding {
            port: None,
            proto: None,
            reference: "1".into(),
            title: title.into(),
            severity: sev,
            confidence: Confidence::Likely,
            cvss: None,
            cves: vec![],
            synopsis: None,
            solution: None,
        }
    }

    fn host(addr: &str, findings: Vec<ImportFinding>) -> ImportHost {
        ImportHost {
            ip: addr.into(),
            mac: None,
            names: vec![],
            ports: vec![],
            findings,
        }
    }

    fn port(n: u16) -> ImportPort {
        ImportPort {
            port: n,
            proto: ImportProto::Tcp,
            service: "http".into(),
            product: None,
            version: None,
            cpes: vec![],
            banner: None,
            http_server: None,
            http_title: None,
        }
    }

    #[test]
    fn out_of_scope_host_is_counted_not_kept() {
        let e = eng();
        let mut s = staging(Severity::Info);
        s.push(
            &e,
            vec![host("10.0.0.5", vec![]), host("192.168.9.9", vec![])],
        )
        .unwrap();
        assert_eq!(s.counts().hosts_kept, 1);
        assert_eq!(s.counts().hosts_out_of_scope, 1);
        assert_eq!(s.dropped_sample(), ["192.168.9.9"]);
        let (hosts, _) = s.take(&e);
        assert!(hosts.iter().all(|h| h.ip != ip("192.168.9.9")));
    }

    #[test]
    fn findings_below_the_minimum_are_counted_not_kept() {
        let e = eng();
        let mut s = staging(Severity::Medium);
        s.push(
            &e,
            vec![host(
                "10.0.0.5",
                vec![finding(Severity::Low, "l"), finding(Severity::High, "h")],
            )],
        )
        .unwrap();
        assert_eq!(s.counts().findings_kept, 1);
        assert_eq!(s.counts().findings_below_min, 1);
        assert_eq!(s.by_severity(), [0, 0, 0, 1, 0]);
    }

    #[test]
    fn host_5001st_finding_fails_the_session() {
        let e = eng();
        let mut s = staging(Severity::Info);
        for h in 0..2 {
            let fs = (0..2000).map(|_| finding(Severity::Low, "x")).collect();
            s.push(&e, vec![host(&format!("10.0.0.{}", h + 1), fs)])
                .unwrap();
        }
        let fs = (0..1000).map(|_| finding(Severity::Low, "x")).collect();
        s.push(&e, vec![host("10.0.0.3", fs)]).unwrap();
        assert_eq!(s.counts().findings_kept, 5000);
        let r = s.push(
            &e,
            vec![host("10.0.0.4", vec![finding(Severity::Low, "x")])],
        );
        assert_eq!(r, Err(StageError::TooManyFindings));
    }

    #[test]
    fn host_4097_fails_the_session() {
        let e = eng();
        let mut s = staging(Severity::Info);
        let hosts: Vec<_> = (0..4096)
            .map(|i| host(&format!("10.0.{}.{}", i / 256, i % 256), vec![]))
            .collect();
        s.push(&e, hosts).unwrap();
        assert_eq!(s.counts().hosts_kept, 4096);
        // A host already staged is merged, not counted again.
        s.push(&e, vec![host("10.0.0.0", vec![])]).unwrap();
        assert_eq!(
            s.push(&e, vec![host("10.0.16.0", vec![])]),
            Err(StageError::TooManyHosts)
        );
    }

    #[test]
    fn dropped_sample_stops_at_20() {
        let e = eng();
        let mut s = staging(Severity::Info);
        let hosts: Vec<_> = (0..30)
            .map(|i| host(&format!("172.16.0.{i}"), vec![]))
            .collect();
        s.push(&e, hosts).unwrap();
        assert_eq!(s.dropped_sample().len(), 20);
        assert_eq!(s.counts().hosts_out_of_scope, 30);
    }

    #[test]
    fn take_drops_hosts_that_left_the_scope() {
        let mut e = eng();
        let mut s = staging(Severity::Info);
        s.push(
            &e,
            vec![
                host("10.0.0.5", vec![finding(Severity::High, "a")]),
                host("10.0.1.5", vec![finding(Severity::High, "b")]),
            ],
        )
        .unwrap();
        s.finish(2);
        assert!(s.finished());
        e.scope = vec!["10.0.0.0/24".parse().unwrap()];
        let (hosts, c) = s.take(&e);
        assert_eq!(hosts.len(), 1);
        assert_eq!(c.hosts_kept, 1);
        assert_eq!(c.hosts_out_of_scope, 1);
        assert_eq!(c.findings_kept, 1);
        assert_eq!(c.hosts_ipv6, 2);
    }

    #[test]
    fn text_is_reduced_to_printable_ascii() {
        let e = eng();
        let mut s = staging(Severity::Info);
        s.push(
            &e,
            vec![host(
                "10.0.0.5",
                vec![finding(Severity::Low, "a\u{1b}[31mb\u{e9}")],
            )],
        )
        .unwrap();
        let (hosts, _) = s.take(&e);
        assert_eq!(hosts[0].findings[0].title, "a[31mb");
    }

    #[test]
    fn host_seen_twice_is_merged_up_to_the_caps() {
        let e = eng();
        let mut s = staging(Severity::Info);
        let mut h = host("10.0.0.5", vec![]);
        h.ports = (0..1000).map(port).collect();
        s.push(&e, vec![h.clone()]).unwrap();
        let mut h2 = h.clone();
        h2.ports = (500..1500).map(port).collect();
        s.push(&e, vec![h2]).unwrap();
        assert_eq!(s.counts().hosts_kept, 1);
        assert_eq!(s.counts().ports, 1024);
    }

    #[test]
    fn host_seen_twice_keeps_at_most_2000_findings() {
        let e = eng();
        let mut s = staging(Severity::Info);
        for _ in 0..2 {
            let fs = (0..1500).map(|_| finding(Severity::Low, "x")).collect();
            s.push(&e, vec![host("10.0.0.5", fs)]).unwrap();
        }
        assert_eq!(s.counts().findings_kept, 2000);
    }

    #[test]
    fn repeated_port_is_not_appended_again() {
        let e = eng();
        let mut s = staging(Severity::Info);
        let mut h = host("10.0.0.5", vec![]);
        h.ports = vec![port(80), port(443)];
        s.push(&e, vec![h.clone()]).unwrap();
        s.push(&e, vec![h]).unwrap();
        assert_eq!(s.counts().ports, 2);
    }

    #[test]
    fn staged_ports_are_capped_across_the_session() {
        let e = eng();
        let mut s = staging(Severity::Info);
        for i in 0..64 {
            let mut h = host(&format!("10.0.0.{}", i + 1), vec![]);
            h.ports = (0..1024).map(port).collect();
            s.push(&e, vec![h]).unwrap();
        }
        assert_eq!(s.counts().ports, 65_536);
        let mut h = host("10.0.0.200", vec![]);
        h.ports = vec![port(1)];
        assert_eq!(s.push(&e, vec![h]), Err(StageError::TooManyPorts));
    }

    #[test]
    fn dropped_sample_has_no_duplicates() {
        let e = eng();
        let mut s = staging(Severity::Info);
        s.push(
            &e,
            vec![host("172.16.0.1", vec![]), host("172.16.0.1", vec![])],
        )
        .unwrap();
        assert_eq!(s.dropped_sample(), ["172.16.0.1"]);
    }

    #[test]
    fn nmap_findings_are_not_filtered_at_staging() {
        let e = eng();
        let mut s = staging_of(Tool::Nmap, Severity::High);
        s.push(
            &e,
            vec![host("10.0.0.5", vec![finding(Severity::Medium, "m")])],
        )
        .unwrap();
        assert_eq!(s.counts().findings_kept, 1);
        assert_eq!(s.counts().findings_below_min, 0);
    }

    #[test]
    fn confidence_is_the_tools() {
        use crate::cvedb::r#match::Confidence as Stored;
        let e = eng();
        let with = |c: Confidence| {
            let mut f = finding(Severity::High, "x");
            f.confidence = c;
            f
        };
        let all = || {
            vec![host(
                "10.0.0.5",
                vec![
                    with(Confidence::Confirmed),
                    with(Confidence::Likely),
                    with(Confidence::Potential),
                ],
            )]
        };
        let mut ne = staging_of(Tool::Nessus, Severity::Info);
        ne.push(&e, all()).unwrap();
        let got: Vec<_> = ne.hosts()[0]
            .findings
            .iter()
            .map(|f| f.confidence)
            .collect();
        assert_eq!(got, [Stored::Likely, Stored::Likely, Stored::Likely]);
        let mut nm = staging_of(Tool::Nmap, Severity::Info);
        nm.push(&e, all()).unwrap();
        let got: Vec<_> = nm.hosts()[0]
            .findings
            .iter()
            .map(|f| f.confidence)
            .collect();
        assert_eq!(got, [Stored::Likely, Stored::Likely, Stored::Potential]);
    }
}
