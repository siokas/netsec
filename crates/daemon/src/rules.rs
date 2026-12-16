//! Rule storage, evaluation bookkeeping and the block set derived from rules.
//!
//! Rules are persisted as JSON (written atomically, mode 0600). Counters and
//! learned block targets live in memory only: after a restart, targets are
//! learned again from DNS answers and new flows.

use netsec_core::net::IpNet;
use netsec_core::rules::{Dir, Matcher, Proto, Subject};
use netsec_core::verdict::{L4, Target};
use netsec_proto::v1::{self as p, ErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const MAX_RULES: usize = 512;
/// Learned targets per rule; the oldest are dropped beyond this.
pub const MAX_TARGETS_PER_RULE: usize = 1024;
pub const MAX_TARGETS_TOTAL: usize = netsec_enforce_pf::MAX_TARGETS;

#[derive(Serialize, Deserialize)]
struct StoredRule {
    rule_id: u64,
    name: String,
    enabled: bool,
    action: p::RuleAction,
    severity: p::Severity,
    #[serde(rename = "match")]
    matcher: p::RuleMatch,
    created_ms: i64,
    updated_ms: i64,
}

#[derive(Serialize, Deserialize)]
struct RulesFile {
    version: u32,
    next_id: u64,
    rules: Vec<StoredRule>,
}

struct Entry {
    rule: p::Rule,
    matcher: Matcher,
    /// Set for block rules that only name addresses.
    static_target: Option<Target>,
    /// Learned targets in insertion order.
    learned: Vec<Target>,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub rule_id: u64,
    pub name: String,
    pub action: p::RuleAction,
    pub severity: p::Severity,
    pub matcher: p::RuleMatch,
}

pub struct RuleSet {
    path: Option<PathBuf>,
    next_id: u64,
    entries: BTreeMap<u64, Entry>,
}

pub type RuleError = (ErrorCode, String);

pub fn l4(p: Option<p::L4Proto>) -> Option<Proto> {
    p.map(|p| match p {
        p::L4Proto::Tcp => Proto::Tcp,
        p::L4Proto::Udp => Proto::Udp,
        p::L4Proto::Icmp => Proto::Icmp,
        p::L4Proto::Other => Proto::Other,
    })
}

pub fn dir(d: p::Direction) -> Dir {
    match d {
        p::Direction::Outbound => Dir::Outbound,
        p::Direction::Inbound => Dir::Inbound,
        p::Direction::Unknown => Dir::Unknown,
    }
}

fn compile(m: &p::RuleMatch) -> Result<Matcher, RuleError> {
    let net =
        m.ip.as_deref()
            .map(|s| s.trim().parse::<IpNet>())
            .transpose()
            .map_err(|e| (ErrorCode::InvalidRequest, format!("rule.match.ip: {e}")))?;
    Ok(Matcher::new(
        m.app.as_deref(),
        m.host.as_deref(),
        net,
        m.port,
        l4(m.proto),
        m.direction.map(dir),
        m.ja4.as_deref(),
    ))
}

fn target_proto(p: Option<Proto>) -> L4 {
    match p {
        Some(Proto::Tcp) => L4::Tcp,
        Some(Proto::Udp) => L4::Udp,
        _ => L4::Any,
    }
}

fn static_target(rule: &p::Rule, m: &Matcher) -> Option<Target> {
    (rule.action == p::RuleAction::Block)
        .then(|| m.static_net())
        .flatten()
        .map(|net| Target {
            net,
            proto: target_proto(m.proto),
            port: m.port,
        })
}

impl RuleSet {
    pub fn empty(path: Option<PathBuf>) -> Self {
        Self {
            path,
            next_id: 1,
            entries: BTreeMap::new(),
        }
    }

    /// Loads rules from `path`. A missing file means no rules. A file that
    /// cannot be parsed is moved aside (never silently overwritten).
    pub fn load(path: &Path) -> Self {
        let mut set = Self::empty(Some(path.to_owned()));
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return set,
            Err(e) => {
                tracing::error!(path = %path.display(), error = %e, "cannot read rules; starting without rules");
                set.path = None; // do not overwrite a file we could not read
                return set;
            }
        };
        let file: RulesFile = match serde_json::from_str(&text) {
            Ok(f) => f,
            Err(e) => {
                let aside = path.with_extension(format!("bad-{}", now_ms()));
                tracing::error!(path = %path.display(), moved_to = %aside.display(), error = %e, "rules file is invalid; moved aside");
                let _ = std::fs::rename(path, &aside);
                return set;
            }
        };
        set.next_id = file.next_id.max(1);
        for r in file.rules.into_iter().take(MAX_RULES) {
            let spec = p::RuleSpec {
                rule_id: Some(r.rule_id),
                name: r.name,
                enabled: r.enabled,
                action: r.action,
                severity: r.severity,
                matcher: r.matcher,
            };
            if let Err(e) = spec.validate() {
                tracing::warn!(rule_id = r.rule_id, error = %e, "skipping invalid stored rule");
                continue;
            }
            let rule = p::Rule {
                rule_id: r.rule_id,
                name: spec.name,
                enabled: spec.enabled,
                action: spec.action,
                severity: spec.severity,
                matcher: spec.matcher,
                created_ms: r.created_ms,
                updated_ms: r.updated_ms,
                hits: 0,
                last_hit_ms: None,
                blocked: 0,
            };
            if let Err(e) = set.insert(rule) {
                tracing::warn!(rule_id = r.rule_id, error = %e.1, "skipping stored rule");
            }
            set.next_id = set.next_id.max(r.rule_id + 1);
        }
        tracing::info!(rules = set.entries.len(), "rules loaded");
        set
    }

    fn insert(&mut self, mut rule: p::Rule) -> Result<(), RuleError> {
        let matcher = compile(&rule.matcher)?;
        let static_target = static_target(&rule, &matcher);
        rule.blocked = u64::from(static_target.is_some() && rule.enabled);
        self.entries.insert(
            rule.rule_id,
            Entry {
                rule,
                matcher,
                static_target,
                learned: Vec::new(),
            },
        );
        Ok(())
    }

    /// Writes the rules file atomically (temp file + rename, mode 0600).
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = RulesFile {
            version: 1,
            next_id: self.next_id,
            rules: self
                .entries
                .values()
                .map(|e| StoredRule {
                    rule_id: e.rule.rule_id,
                    name: e.rule.name.clone(),
                    enabled: e.rule.enabled,
                    action: e.rule.action,
                    severity: e.rule.severity,
                    matcher: e.rule.matcher.clone(),
                    created_ms: e.rule.created_ms,
                    updated_ms: e.rule.updated_ms,
                })
                .collect(),
        };
        let body = serde_json::to_vec_pretty(&file).map_err(std::io::Error::other)?;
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
        std::fs::rename(&tmp, path)
    }

    pub fn list(&self) -> Vec<p::Rule> {
        self.entries.values().map(|e| e.rule.clone()).collect()
    }

    pub fn get(&self, id: u64) -> Option<&p::Rule> {
        self.entries.get(&id).map(|e| &e.rule)
    }

    /// Creates or replaces a rule (input already validated). Counters and
    /// learned targets are reset when a rule changes.
    pub fn upsert(&mut self, spec: p::RuleSpec, now: i64) -> Result<p::Rule, RuleError> {
        let (rule_id, created_ms) = match spec.rule_id {
            Some(id) => match self.entries.get(&id) {
                Some(e) => (id, e.rule.created_ms),
                None => return Err((ErrorCode::NotFound, format!("no rule {id}"))),
            },
            None => {
                if self.entries.len() >= MAX_RULES {
                    return Err((
                        ErrorCode::LimitReached,
                        format!("at most {MAX_RULES} rules"),
                    ));
                }
                let id = self.next_id;
                self.next_id += 1;
                (id, now)
            }
        };
        let rule = p::Rule {
            rule_id,
            name: spec.name.trim().to_owned(),
            enabled: spec.enabled,
            action: spec.action,
            severity: spec.severity,
            matcher: spec.matcher,
            created_ms,
            updated_ms: now,
            hits: 0,
            last_hit_ms: None,
            blocked: 0,
        };
        self.insert(rule)?;
        Ok(self.entries[&rule_id].rule.clone())
    }

    pub fn delete(&mut self, id: u64) -> bool {
        self.entries.remove(&id).is_some()
    }

    /// Enabled rules matching `s`, skipping rules in `already` (one hit per
    /// flow and rule). Updates hit counters.
    pub fn evaluate(&mut self, s: &Subject<'_>, already: &[u64], now: i64) -> Vec<Hit> {
        let mut hits = Vec::new();
        for e in self.entries.values_mut() {
            if !e.rule.enabled || already.contains(&e.rule.rule_id) || !e.matcher.matches(s) {
                continue;
            }
            e.rule.hits += 1;
            e.rule.last_hit_ms = Some(now);
            hits.push(Hit {
                rule_id: e.rule.rule_id,
                name: e.rule.name.clone(),
                action: e.rule.action,
                severity: e.rule.severity,
                matcher: e.rule.matcher.clone(),
            });
        }
        hits
    }

    /// Counts a match that did not go through [`RuleSet::evaluate`] (DNS).
    pub fn note_hit(&mut self, rule_id: u64, now: i64) {
        if let Some(e) = self.entries.get_mut(&rule_id) {
            e.rule.hits += 1;
            e.rule.last_hit_ms = Some(now);
        }
    }

    /// Adds a learned target to a block rule. Returns true if the block set changed.
    pub fn add_target(&mut self, rule_id: u64, t: Target) -> bool {
        let Some(e) = self.entries.get_mut(&rule_id) else {
            return false;
        };
        if !e.rule.enabled
            || e.rule.action != p::RuleAction::Block
            || t.net.is_dangerous()
            || e.static_target.is_some_and(|s| s == t)
            || e.learned.contains(&t)
        {
            return false;
        }
        e.learned.push(t);
        if e.learned.len() > MAX_TARGETS_PER_RULE {
            e.learned.remove(0);
        }
        e.rule.blocked = (e.learned.len() + usize::from(e.static_target.is_some())) as u64;
        true
    }

    /// Enabled block rules whose only traffic condition is a host (they can
    /// be applied from DNS answers, before a connection exists).
    pub fn dns_block_rules(&self, name: &str) -> Vec<(u64, L4, Option<u16>)> {
        self.entries
            .values()
            .filter(|e| {
                let m = &e.matcher;
                e.rule.enabled
                    && e.rule.action == p::RuleAction::Block
                    && m.app.is_none()
                    && m.ja4.is_none()
                    && m.net.is_none()
                    && m.direction.is_none()
                    && m.host
                        .as_deref()
                        .is_some_and(|h| netsec_core::rules::host_matches(h, name))
            })
            .map(|e| {
                (
                    e.rule.rule_id,
                    target_proto(e.matcher.proto),
                    e.matcher.port,
                )
            })
            .collect()
    }

    /// Enabled block rules whose only condition is a host, by ascending id:
    /// the resolver answers NXDOMAIN for them without asking upstream.
    pub fn dns_host_rules(&self) -> Vec<(u64, String)> {
        self.entries
            .values()
            .filter(|e| {
                let m = &e.matcher;
                e.rule.enabled
                    && e.rule.action == p::RuleAction::Block
                    && m.app.is_none()
                    && m.ja4.is_none()
                    && m.net.is_none()
                    && m.direction.is_none()
                    && m.proto.is_none()
                    && m.port.is_none()
            })
            .filter_map(|e| Some((e.rule.rule_id, e.matcher.host.clone()?)))
            .collect()
    }

    /// The complete, sorted block set of all enabled block rules.
    pub fn targets(&self) -> Vec<Target> {
        let mut all = BTreeSet::new();
        for e in self.entries.values().filter(|e| e.rule.enabled) {
            all.extend(e.static_target);
            all.extend(e.learned.iter().copied());
        }
        all.into_iter().take(MAX_TARGETS_TOTAL).collect()
    }

    pub fn ids(&self) -> HashSet<u64> {
        self.entries.keys().copied().collect()
    }
}

/// The resolver's view of the rules: host-only block rules (from
/// [`RuleSet::dns_host_rules`]) and whether blocking is enforced.
pub struct RulePolicy {
    rules: Vec<(u64, String)>,
    enforcing: bool,
}

impl RulePolicy {
    /// `rules` must be sorted by ascending rule id (the first match wins).
    pub fn new(rules: Vec<(u64, String)>, enforcing: bool) -> Self {
        Self { rules, enforcing }
    }
}

impl netsec_dns::Policy for RulePolicy {
    fn decide(&self, qname: &str) -> netsec_dns::Decision {
        use netsec_dns::Decision;
        match self
            .rules
            .iter()
            .find(|(_, host)| netsec_core::rules::host_matches(host, qname))
        {
            Some(&(rule_id, _)) if self.enforcing => Decision::Block { rule_id },
            Some(&(rule_id, _)) => Decision::WouldBlock { rule_id },
            None => Decision::Allow,
        }
    }
}

/// The block target for a flow that matched a block rule: the remote
/// address, narrowed to protocol and port when the rule names them, and
/// always for app rules (pf cannot tell apps apart, so an app rule blocks
/// only the exact service the app used).
pub fn flow_target(hit: &Hit, ip: std::net::IpAddr, port: u16, proto: Proto) -> Target {
    let narrow = hit.matcher.app.is_some() || hit.matcher.port.is_some();
    Target {
        net: IpNet::host(ip),
        proto: if narrow {
            target_proto(Some(proto))
        } else {
            target_proto(l4(hit.matcher.proto))
        },
        port: if narrow { Some(port) } else { None },
    }
}

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, action: p::RuleAction, m: p::RuleMatch) -> p::RuleSpec {
        p::RuleSpec {
            rule_id: None,
            name: name.into(),
            enabled: true,
            action,
            severity: p::Severity::Medium,
            matcher: m,
        }
    }

    fn subject<'a>(hosts: &'a [&'a str]) -> Subject<'a> {
        Subject {
            app_key: Some("com.example.app"),
            app_name: Some("Example"),
            hosts,
            remote_ip: "203.0.113.9".parse().unwrap(),
            remote_port: 443,
            proto: Proto::Tcp,
            direction: Dir::Outbound,
            ja4: None,
        }
    }

    #[test]
    fn persist_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let mut s = RuleSet::load(&path);
        let r = s
            .upsert(
                spec(
                    "ssh",
                    p::RuleAction::Block,
                    p::RuleMatch {
                        ip: Some("198.51.100.0/24".into()),
                        port: Some(22),
                        ..Default::default()
                    },
                ),
                100,
            )
            .unwrap();
        assert_eq!(r.blocked, 1);
        s.save().unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let s2 = RuleSet::load(&path);
        assert_eq!(s2.list().len(), 1);
        assert_eq!(s2.targets().len(), 1);
        assert_eq!(s2.targets()[0].to_string(), "198.51.100.0/24 port 22");
        // New ids continue after the stored ones.
        let mut s2 = s2;
        let r2 = s2
            .upsert(
                spec(
                    "x",
                    p::RuleAction::Alert,
                    p::RuleMatch {
                        port: Some(1),
                        ..Default::default()
                    },
                ),
                1,
            )
            .unwrap();
        assert_eq!(r2.rule_id, r.rule_id + 1);
    }

    #[test]
    fn invalid_file_is_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(&path, "{not json").unwrap();
        let s = RuleSet::load(&path);
        assert!(s.list().is_empty());
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn hits_once_per_flow_and_learned_targets() {
        let mut s = RuleSet::empty(None);
        let r = s
            .upsert(
                spec(
                    "block host",
                    p::RuleAction::Block,
                    p::RuleMatch {
                        host: Some("example.net".into()),
                        ..Default::default()
                    },
                ),
                1,
            )
            .unwrap();
        let hosts = ["cdn.example.net"];
        let hits = s.evaluate(&subject(&hosts), &[], 5);
        assert_eq!(hits.len(), 1);
        assert!(s.evaluate(&subject(&hosts), &[r.rule_id], 6).is_empty());
        let t = flow_target(&hits[0], "203.0.113.9".parse().unwrap(), 443, Proto::Tcp);
        assert_eq!(t.to_string(), "203.0.113.9");
        assert!(s.add_target(r.rule_id, t));
        assert!(!s.add_target(r.rule_id, t), "duplicate");
        assert!(
            !s.add_target(
                r.rule_id,
                Target {
                    net: IpNet::host("127.0.0.1".parse().unwrap()),
                    proto: L4::Any,
                    port: None
                }
            ),
            "loopback refused"
        );
        assert_eq!(s.get(r.rule_id).unwrap().hits, 1);
        assert_eq!(s.get(r.rule_id).unwrap().blocked, 1);
        assert_eq!(s.dns_block_rules("a.example.net").len(), 1);
        assert!(s.dns_block_rules("example.org").is_empty());
        // Disabling a rule removes its targets from the block set.
        let mut sp = spec(
            "block host",
            p::RuleAction::Block,
            p::RuleMatch {
                host: Some("example.net".into()),
                ..Default::default()
            },
        );
        sp.rule_id = Some(r.rule_id);
        sp.enabled = false;
        s.upsert(sp, 9).unwrap();
        assert!(s.targets().is_empty());
    }

    #[test]
    fn app_rules_block_narrowly() {
        let hit = Hit {
            rule_id: 1,
            name: "n".into(),
            action: p::RuleAction::Block,
            severity: p::Severity::Low,
            matcher: p::RuleMatch {
                app: Some("curl".into()),
                ..Default::default()
            },
        };
        let t = flow_target(&hit, "203.0.113.9".parse().unwrap(), 8443, Proto::Tcp);
        assert_eq!(t.to_string(), "203.0.113.9 tcp port 8443");
    }

    #[test]
    fn limits() {
        let mut s = RuleSet::empty(None);
        for i in 0..MAX_RULES {
            s.upsert(
                spec(
                    &format!("r{i}"),
                    p::RuleAction::Alert,
                    p::RuleMatch {
                        port: Some(1),
                        ..Default::default()
                    },
                ),
                0,
            )
            .unwrap();
        }
        let e = s
            .upsert(
                spec(
                    "one more",
                    p::RuleAction::Alert,
                    p::RuleMatch {
                        port: Some(1),
                        ..Default::default()
                    },
                ),
                0,
            )
            .unwrap_err();
        assert_eq!(e.0, ErrorCode::LimitReached);
        let mut sp = spec(
            "x",
            p::RuleAction::Alert,
            p::RuleMatch {
                port: Some(1),
                ..Default::default()
            },
        );
        sp.rule_id = Some(999_999);
        assert_eq!(s.upsert(sp, 0).unwrap_err().0, ErrorCode::NotFound);
    }

    #[test]
    fn dns_host_rules_only_host_only_rules() {
        let mut s = RuleSet::empty(None);
        let host = |h: &str| p::RuleMatch {
            host: Some(h.into()),
            ..Default::default()
        };
        let kept = s
            .upsert(spec("host", p::RuleAction::Block, host("ads.example")), 1)
            .unwrap();
        s.upsert(
            spec(
                "host+port",
                p::RuleAction::Block,
                p::RuleMatch {
                    port: Some(443),
                    ..host("port.example")
                },
            ),
            1,
        )
        .unwrap();
        s.upsert(
            spec(
                "host+app",
                p::RuleAction::Block,
                p::RuleMatch {
                    app: Some("curl".into()),
                    ..host("app.example")
                },
            ),
            1,
        )
        .unwrap();
        let mut off = spec("disabled", p::RuleAction::Block, host("off.example"));
        off.enabled = false;
        s.upsert(off, 1).unwrap();
        s.upsert(
            spec("alert", p::RuleAction::Alert, host("alert.example")),
            1,
        )
        .unwrap();
        assert_eq!(
            s.dns_host_rules(),
            vec![(kept.rule_id, "ads.example".to_string())]
        );
    }

    #[test]
    fn rule_policy_first_rule_wins_and_follows_enforcing() {
        use netsec_dns::{Decision, Policy};
        let rules = vec![
            (2, "example.com".to_string()),
            (5, "ads.example.com".to_string()),
        ];
        let p = RulePolicy::new(rules.clone(), true);
        assert_eq!(
            p.decide("x.ads.example.com"),
            Decision::Block { rule_id: 2 }
        );
        assert_eq!(p.decide("example.org"), Decision::Allow);
        assert_eq!(p.decide("notexample.com"), Decision::Allow);
        let p = RulePolicy::new(rules, false);
        assert_eq!(p.decide("example.com"), Decision::WouldBlock { rule_id: 2 });
    }
}
