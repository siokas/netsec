//! The engagement record: the authorisation envelope for active checks.

use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use netsec_scan::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::error::AssessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngagementState {
    Active,
    Closed,
}

/// Serialises `Ipv4Net` lists as `"a.b.c.d/p"` strings.
mod cidr_list {
    use super::Ipv4Net;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[Ipv4Net], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|n| n.to_string()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Ipv4Net>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| s.parse().map_err(serde::de::Error::custom))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engagement {
    pub id: String,
    pub client: String,
    #[serde(with = "cidr_list")]
    pub scope: Vec<Ipv4Net>,
    pub authorised_by: String,
    pub authorisation_note: Option<String>,
    pub starts_ms: i64,
    pub ends_ms: i64,
    pub intrusive: Vec<String>,
    pub created_ms: i64,
    pub state: EngagementState,
    /// Public DNS names the customer authorised external checks for.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Public IPv4 addresses the customer authorised external lookups for.
    #[serde(default)]
    pub public_addresses: Vec<Ipv4Addr>,
}

/// Most domains one engagement may list.
pub const MAX_DOMAINS: usize = 16;
/// Most public addresses one engagement may list.
pub const MAX_PUBLIC_ADDRESSES: usize = 32;

/// Suffixes that name a local network, never a public domain.
const LOCAL_SUFFIXES: [&str; 5] = ["local", "lan", "internal", "home.arpa", "localhost"];

/// `name` is one of [`LOCAL_SUFFIXES`] or under one (a local network's name,
/// never a public domain).
pub fn local_name(name: &str) -> bool {
    LOCAL_SUFFIXES
        .iter()
        .any(|s| name == *s || name.ends_with(&format!(".{s}")))
}

/// Syntax only: 1..=253 bytes, labels 1..=63 of `[a-z0-9-]` not starting or
/// ending with `-`, at least two labels.
pub fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let mut labels = 0usize;
    for label in name.split('.') {
        labels += 1;
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    labels >= 2
}

/// Trims, lower-cases, drops one trailing dot and removes duplicates (first
/// kept); refuses IP addresses, single labels, non-ASCII names and local
/// suffixes.
pub fn parse_domains(items: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let t = item.trim();
        let d = t.strip_suffix('.').unwrap_or(t).to_ascii_lowercase();
        if d.parse::<Ipv4Addr>().is_ok() || !valid_dns_name(&d) {
            return Err(format!(
                "{d:?} is not a domain name (letters, digits and hyphens; IDNs in xn-- form)"
            ));
        }
        if local_name(&d) {
            return Err(format!("{d} is a local name, not a public domain"));
        }
        if !out.contains(&d) {
            out.push(d);
        }
        if out.len() > MAX_DOMAINS {
            return Err(format!("at most {MAX_DOMAINS} domains"));
        }
    }
    Ok(out)
}

/// False for private, loopback, link-local, CGNAT, multicast, reserved,
/// benchmarking and documentation ranges.
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    const BLOCKED: [([u8; 4], u8); 14] = [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([224, 0, 0, 0], 4),
        ([240, 0, 0, 0], 4),
    ];
    let a = u32::from(ip);
    !BLOCKED.iter().any(|(net, len)| {
        let mask = u32::MAX << (32 - u32::from(*len));
        a & mask == u32::from(Ipv4Addr::from(*net))
    })
}

/// Parses single public IPv4 addresses; duplicates are dropped (first kept).
pub fn parse_public_addresses(items: &[String]) -> Result<Vec<Ipv4Addr>, String> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for item in items {
        let t = item.trim();
        let Ok(a) = t.parse::<Ipv4Addr>() else {
            return Err(format!("{t:?} is not a single IPv4 address"));
        };
        if !is_public_ipv4(a) {
            return Err(format!("{a} is not a public address"));
        }
        if !out.contains(&a) {
            out.push(a);
        }
        if out.len() > MAX_PUBLIC_ADDRESSES {
            return Err(format!("at most {MAX_PUBLIC_ADDRESSES} public addresses"));
        }
    }
    Ok(out)
}

impl Engagement {
    /// `"ranges: 192.168.1.0/24; domains: example.com; public addresses: none"`.
    pub fn scope_text(&self) -> String {
        fn list<T: std::fmt::Display>(v: &[T]) -> String {
            if v.is_empty() {
                "none".to_string()
            } else {
                v.iter()
                    .map(|x| x.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        format!(
            "ranges: {}; domains: {}; public addresses: {}",
            list(&self.scope),
            list(&self.domains),
            list(&self.public_addresses)
        )
    }

    /// No range, domain or address.
    pub fn is_unscoped(&self) -> bool {
        self.scope.is_empty() && self.domains.is_empty() && self.public_addresses.is_empty()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engagements {
    engagements: Vec<Engagement>,
}

impl Engagements {
    /// Loads the file; a missing file yields an empty set.
    pub fn load(path: &Path) -> Result<Self, AssessError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| AssessError::Parse(format!("engagements: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes atomically (temp file + rename, mode 0600).
    pub fn save(&self, path: &Path) -> Result<(), AssessError> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|e| AssessError::Parse(format!("engagements: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Adds an engagement (state `Active`) and returns it, or `None` if the
    /// id is already taken (ids must be unique so close/update hit one record).
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &mut self,
        id: String,
        client: String,
        scope: Vec<Ipv4Net>,
        authorised_by: String,
        authorisation_note: Option<String>,
        starts_ms: i64,
        ends_ms: i64,
        created_ms: i64,
    ) -> Option<&Engagement> {
        if self.get(&id).is_some() {
            return None;
        }
        self.engagements.push(Engagement {
            id,
            client,
            scope,
            authorised_by,
            authorisation_note,
            starts_ms,
            ends_ms,
            intrusive: Vec::new(),
            created_ms,
            state: EngagementState::Active,
            domains: Vec::new(),
            public_addresses: Vec::new(),
        });
        self.engagements.last()
    }

    pub fn get(&self, id: &str) -> Option<&Engagement> {
        self.engagements.iter().find(|e| e.id == id)
    }

    pub fn list(&self) -> &[Engagement] {
        &self.engagements
    }

    /// Edits an engagement in place. Returns false if the id is unknown.
    pub fn update(&mut self, id: &str, f: impl FnOnce(&mut Engagement)) -> bool {
        match self.engagements.iter_mut().find(|e| e.id == id) {
            Some(e) => {
                f(e);
                true
            }
            None => false,
        }
    }

    pub fn close(&mut self, id: &str) -> bool {
        self.update(id, |e| e.state = EngagementState::Closed)
    }

    /// Replaces the opted-in intrusive check list.
    pub fn set_intrusive(&mut self, id: &str, checks: Vec<String>) -> bool {
        self.update(id, |e| e.intrusive = checks)
    }

    /// Replaces the domains and public addresses.
    pub fn set_external_scope(
        &mut self,
        id: &str,
        domains: Vec<String>,
        addresses: Vec<Ipv4Addr>,
    ) -> bool {
        self.update(id, |e| {
            e.domains = domains;
            e.public_addresses = addresses;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample() -> Engagements {
        let mut s = Engagements::default();
        s.create(
            "e1".into(),
            "Acme Ltd".into(),
            vec!["192.168.1.0/24".parse().unwrap()],
            "J. Doe".into(),
            Some("SOW-12".into()),
            100,
            200,
            50,
        )
        .unwrap();
        s
    }

    #[test]
    fn save_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("netsec-eng-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagements.json");
        let s = sample();
        s.save(&path).unwrap();
        assert_eq!(Engagements::load(&path).unwrap(), s);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn duplicate_id_rejected() {
        let mut s = sample();
        let dup = s.create(
            "e1".into(),
            "Other".into(),
            vec![],
            "x".into(),
            None,
            1,
            2,
            3,
        );
        assert!(dup.is_none());
        assert_eq!(s.list().len(), 1);
        assert_eq!(s.get("e1").unwrap().client, "Acme Ltd");
    }

    #[test]
    fn missing_file_is_empty() {
        let p = std::env::temp_dir().join("netsec-eng-does-not-exist.json");
        assert!(Engagements::load(&p).unwrap().list().is_empty());
    }

    #[test]
    fn set_intrusive_replaces_and_close_works() {
        let mut s = sample();
        assert!(s.set_intrusive("e1", vec!["a".into(), "b".into()]));
        assert!(s.set_intrusive("e1", vec!["c".into()]));
        assert_eq!(s.get("e1").unwrap().intrusive, vec!["c".to_string()]);
        assert!(s.close("e1"));
        assert_eq!(s.get("e1").unwrap().state, EngagementState::Closed);
        assert!(!s.close("nope"));
    }

    #[test]
    fn current_engagements_json_loads() {
        let json = r#"{"engagements":[{"id":"e1","client":"Acme Ltd","scope":["192.168.1.0/24"],"authorised_by":"J. Doe","authorisation_note":null,"starts_ms":100,"ends_ms":200,"intrusive":[],"created_ms":50,"state":"active"}]}"#;
        let dir = std::env::temp_dir().join(format!("netsec-eng-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagements.json");
        std::fs::write(&path, json).unwrap();
        let e = Engagements::load(&path).unwrap();
        assert!(e.get("e1").unwrap().domains.is_empty());
        assert!(e.get("e1").unwrap().public_addresses.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_domains_normalises_and_dedups() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_domains(&v(&[
                "Example.COM.",
                "example.com",
                "mail.example.co.uk",
                "xn--bcher-kva.de"
            ]))
            .unwrap(),
            ["example.com", "mail.example.co.uk", "xn--bcher-kva.de"]
        );
    }

    #[test]
    fn parse_domains_refuses_bad_and_local_names() {
        for bad in [
            "example",
            "1.2.3.4",
            "printer.local",
            "nas.lan",
            "x.internal",
            "router.home.arpa",
            "foo.localhost",
            "localhost",
            "-a.example.com",
            "a_b.example.com",
            "exa mple.com",
            "ex*.com",
            "bücher.de",
            "",
        ] {
            assert!(parse_domains(&[bad.into()]).is_err(), "{bad}");
        }
        assert!(parse_domains(&[format!("{}.com", "a".repeat(64))]).is_err());
        assert!(parse_domains(&[format!("{}.com", "a.".repeat(126))]).is_err()); // > 253 bytes
        let many: Vec<String> = (0..17).map(|i| format!("d{i}.example.com")).collect();
        assert_eq!(parse_domains(&many).unwrap_err(), "at most 16 domains");
        assert_eq!(
            parse_domains(&["nas.lan".into()]).unwrap_err(),
            "nas.lan is a local name, not a public domain"
        );
    }

    #[test]
    fn parse_public_addresses_refuses_non_public() {
        assert_eq!(
            parse_public_addresses(&["1.1.1.1".into(), "8.8.8.8".into()])
                .unwrap()
                .len(),
            2
        );
        for bad in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "192.0.0.1",
            "1.1.1.0/24",
            "::1",
            "x",
        ] {
            assert!(parse_public_addresses(&[bad.into()]).is_err(), "{bad}");
        }
        let many: Vec<String> = (1..=33).map(|i| format!("1.1.1.{i}")).collect();
        assert_eq!(
            parse_public_addresses(&many).unwrap_err(),
            "at most 32 public addresses"
        );
        assert_eq!(
            parse_public_addresses(&["10.0.0.1".into()]).unwrap_err(),
            "10.0.0.1 is not a public address"
        );
    }

    #[test]
    fn external_scope_round_trips_and_scope_text() {
        let mut s = sample();
        assert!(s.set_external_scope(
            "e1",
            vec!["example.com".into()],
            vec!["1.1.1.1".parse().unwrap()]
        ));
        let e = s.get("e1").unwrap();
        assert_eq!(
            e.scope_text(),
            "ranges: 192.168.1.0/24; domains: example.com; public addresses: 1.1.1.1"
        );
        assert!(!e.is_unscoped());
        let dir = std::env::temp_dir().join(format!("netsec-eng-ext-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagements.json");
        s.save(&path).unwrap();
        assert_eq!(Engagements::load(&path).unwrap(), s);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!s.set_external_scope("nope", vec![], vec![]));
        let mut e = s.get("e1").unwrap().clone();
        e.scope.clear();
        e.domains.clear();
        e.public_addresses.clear();
        assert!(e.is_unscoped());
        assert_eq!(
            e.scope_text(),
            "ranges: none; domains: none; public addresses: none"
        );
    }
}
