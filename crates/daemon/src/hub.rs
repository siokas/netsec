//! The hub owns the client-visible state (flows, per-app stats, DNS log,
//! alerts, rules, status), applies deltas from the analysis thread and
//! attribution results, runs the rules, and fans out pre-serialized events to
//! IPC sessions.

use crate::alerts::{AlertStore, NewAlert};
use crate::attrib::{AttribReq, AttribRes};
use crate::convert;
use crate::enforce::EnforceHandle;
use crate::engine::CaptureRegistry;
use crate::frames;
use crate::rules::{self, RuleSet};
use bytes::Bytes;
use netsec_core::flow::{FlowView, L4Kind};
use netsec_core::net::IpNet;
use netsec_core::pipeline::{Delta, PipelineCounters};
use netsec_core::rules::Subject;
use netsec_core::source::IfaceNames;
use netsec_core::verdict::Target;
use netsec_dns::{Decision, Policy, QueryRecord};
use netsec_procmap::SockProto;
use netsec_proto::v1::ClientMessage;
use netsec_proto::v1::{self as p, ServerMessage, Topic};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

const SERIES_BUCKET_MS: i64 = 10_000;
/// One hour of 10 s buckets per app.
const SERIES_LEN: usize = 360;
/// Resolver answers and queries are remembered this long, to attribute new
/// flows to them and to recognise captured copies of resolver traffic.
const RESOLVER_WINDOW_MS: i64 = 2_000;
/// Bound on what is remembered within the window.
const RESOLVER_RECENT_MAX: usize = 8_192;
/// Closed flows stay visible this long so the UI can show them finishing.
const CLOSED_VISIBLE: Duration = Duration::from_secs(10);

/// A message for every subscriber of `topic`, already encoded.
#[derive(Clone, Debug)]
pub struct Event {
    pub topic: Topic,
    pub payload: Bytes,
}

pub enum HubReq {
    Flows {
        filter: Option<p::FlowFilter>,
        limit: usize,
        reply: oneshot::Sender<Vec<p::Flow>>,
    },
    Apps {
        window_secs: u32,
        reply: oneshot::Sender<Vec<p::AppStats>>,
    },
    Dns {
        limit: usize,
        since_ms: Option<i64>,
        reply: oneshot::Sender<Vec<p::DnsEvent>>,
    },
    Status {
        reply: oneshot::Sender<p::Status>,
    },
    /// Alert and rule requests, answered with one message.
    Call {
        msg: ClientMessage,
        reply: oneshot::Sender<ServerMessage>,
    },
    /// Alerts from the devices actor (new or returning risks, changes).
    RaiseAlerts(Vec<NewAlert>),
    /// Alerts to raise only if no alert with that key is held (re-raised
    /// open risks after a restart).
    RestoreAlerts(Vec<NewAlert>),
    /// Removes the alerts with these keys (resolved device risks).
    RemoveAlerts(Vec<String>),
    /// Removes every alert whose key starts with this (a forgotten device:
    /// `device:<network>:<id>:`).
    RemoveAlertPrefix(String),
    /// Queries answered by the local resolver.
    #[allow(dead_code, reason = "sent by the DNS actor, wired in the next task")]
    ResolverRecords(Vec<QueryRecord>),
    /// The resolver started or stopped, or its upstream servers changed.
    #[allow(dead_code, reason = "sent by the DNS actor, wired in the next task")]
    ResolverActive {
        active: bool,
        upstreams: Vec<SocketAddr>,
    },
}

/// Values remembered for [`RESOLVER_WINDOW_MS`]; the newest value per key wins.
struct Recent<K> {
    map: HashMap<K, (u64, i64)>,
    order: VecDeque<(i64, K)>,
}

impl<K: Hash + Eq + Clone> Recent<K> {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, k: K, v: u64, now: i64) {
        while self
            .order
            .front()
            .is_some_and(|(t, _)| now - t > RESOLVER_WINDOW_MS)
            || self.order.len() >= RESOLVER_RECENT_MAX
        {
            let Some((t, old)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|(_, mt)| *mt == t) {
                self.map.remove(&old);
            }
        }
        self.map.insert(k.clone(), (v, now));
        self.order.push_back((now, k));
    }

    fn get(&self, k: &K, now: i64) -> Option<u64> {
        self.map
            .get(k)
            .filter(|(_, t)| (now - t).abs() <= RESOLVER_WINDOW_MS)
            .map(|(v, _)| *v)
    }
}

/// Acknowledges alerts; returns the ids that changed and, of those, the
/// device alert keys to forward to the devices actor.
fn acknowledge_alerts(alerts: &mut AlertStore, ids: &[u64], all: bool) -> (Vec<u64>, Vec<String>) {
    let ids = alerts.acknowledge(ids, all);
    let keys = alerts.keys_with_prefix(&ids, DEVICE_ALERT_PREFIX);
    (ids, keys)
}

/// Deletes alerts; returns the ids removed and, of those, the device alert
/// keys to forward to the devices actor as acknowledged, so a deleted risk
/// alert is not raised again after a restart.
fn delete_alerts(alerts: &mut AlertStore, ids: &[u64], all: bool) -> (Vec<u64>, Vec<String>) {
    let keys = if all {
        alerts.keys_starting_with(DEVICE_ALERT_PREFIX)
    } else {
        alerts.keys_with_prefix(ids, DEVICE_ALERT_PREFIX)
    };
    (alerts.delete(ids, all), keys)
}

/// Key prefix of the devices actor's alerts.
pub const DEVICE_ALERT_PREFIX: &str = "device:";

#[derive(Clone)]
pub struct HubHandle {
    pub req: mpsc::Sender<HubReq>,
    pub events: broadcast::Sender<Event>,
    /// Reported by `get_tools`.
    pub scan_enabled: bool,
}

struct FlowEntry {
    flow: p::Flow,
    app_key: Option<String>,
    credited_in: u64,
    credited_out: u64,
    closed_at: Option<Instant>,
    /// Hash of what rules last saw (app, names, fingerprint).
    rule_sig: Option<u64>,
    /// Rules that already matched this flow.
    matched: Vec<u64>,
    /// `seq` of the resolver answer that led to this flow, until its app is known.
    dns_seq: Option<u64>,
}

struct AppAgg {
    app: p::AppRef,
    bytes_in: u64,
    bytes_out: u64,
    flows_active: u64,
    flows_total: u64,
    series: VecDeque<p::SeriesPoint>,
}

impl AppAgg {
    fn credit(&mut self, now_ms: i64, din: u64, dout: u64) {
        self.bytes_in += din;
        self.bytes_out += dout;
        let bucket = now_ms - now_ms.rem_euclid(SERIES_BUCKET_MS);
        match self.series.back_mut() {
            Some(last) if last.t_ms == bucket => {
                last.bytes_in += din;
                last.bytes_out += dout;
            }
            _ => {
                self.series.push_back(p::SeriesPoint {
                    t_ms: bucket,
                    bytes_in: din,
                    bytes_out: dout,
                });
                while self.series.len() > SERIES_LEN {
                    self.series.pop_front();
                }
            }
        }
    }

    fn stats(&self, key: &str, since_ms: i64) -> p::AppStats {
        p::AppStats {
            key: key.to_owned(),
            app: self.app.clone(),
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            flows_active: self.flows_active,
            flows_total: self.flows_total,
            series: self
                .series
                .iter()
                .filter(|s| s.t_ms >= since_ms)
                .cloned()
                .collect(),
        }
    }
}

pub struct Hub {
    names: Arc<IfaceNames>,
    registry: Arc<CaptureRegistry>,
    mode: p::CaptureMode,
    started: Instant,
    flows: HashMap<u64, FlowEntry>,
    apps: HashMap<String, AppAgg>,
    apps_dirty: HashSet<String>,
    dns: VecDeque<p::DnsEvent>,
    counters: PipelineCounters,
    /// Flows whose app changed since the last broadcast.
    reattributed: Vec<u64>,
    flows_seq: u64,
    apps_seq: u64,
    events: broadcast::Sender<Event>,
    attrib: std::sync::mpsc::Sender<AttribReq>,
    alerts: AlertStore,
    rules: RuleSet,
    enforce: EnforceHandle,
    /// The block set changed and must be sent to the enforcer.
    targets_dirty: bool,
    /// Rule counters changed and clients should get a `rules` push.
    rules_dirty: bool,
    /// Keys of acknowledged device alerts go to the devices actor.
    device_acks: mpsc::Sender<Vec<String>>,
    /// The resolver's rule decisions, replaced after rule or enforcement changes.
    dns_policy: watch::Sender<Arc<dyn Policy>>,
    dns_log_len: usize,
    /// Last `seq` given to a resolver event.
    dns_seq: u64,
    resolver_active: bool,
    resolver_upstreams: Vec<SocketAddr>,
    /// (query, qtype) the resolver answered recently → seq.
    resolver_queries: Recent<(String, String)>,
    /// Addresses in recent resolver answers → seq.
    resolver_answers: Recent<IpAddr>,
}

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

fn encode(msg: &ServerMessage) -> Bytes {
    Bytes::from(serde_json::to_vec(msg).expect("server messages always serialize"))
}

impl Hub {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        names: Arc<IfaceNames>,
        registry: Arc<CaptureRegistry>,
        mode: p::CaptureMode,
        attrib: std::sync::mpsc::Sender<AttribReq>,
        rules: RuleSet,
        alerts_max: usize,
        enforce: EnforceHandle,
        device_acks: mpsc::Sender<Vec<String>>,
        dns_policy: watch::Sender<Arc<dyn Policy>>,
        dns_log_len: usize,
    ) -> (Self, HubHandle, mpsc::Receiver<HubReq>) {
        let (events, _) = broadcast::channel(256);
        let (req_tx, req_rx) = mpsc::channel(64);
        let hub = Self {
            names,
            registry,
            mode,
            started: Instant::now(),
            flows: HashMap::new(),
            apps: HashMap::new(),
            apps_dirty: HashSet::new(),
            dns: VecDeque::new(),
            counters: PipelineCounters::default(),
            reattributed: Vec::new(),
            flows_seq: 0,
            apps_seq: 0,
            events: events.clone(),
            attrib,
            alerts: AlertStore::new(alerts_max),
            targets_dirty: !rules.targets().is_empty(),
            rules,
            enforce,
            rules_dirty: false,
            device_acks,
            dns_policy,
            dns_log_len: dns_log_len.max(1),
            dns_seq: 0,
            resolver_active: false,
            resolver_upstreams: Vec::new(),
            resolver_queries: Recent::new(),
            resolver_answers: Recent::new(),
        };
        hub.send_policy();
        (
            hub,
            HubHandle {
                req: req_tx,
                events,
                scan_enabled: false,
            },
            req_rx,
        )
    }

    fn publish(&self, topic: Topic, msg: &ServerMessage) {
        if self.events.receiver_count() > 0 {
            let _ = self.events.send(Event {
                topic,
                payload: encode(msg),
            });
        }
    }

    /// Credits byte growth since the last credit to the flow's app.
    fn credit(&mut self, id: u64) {
        let Some(e) = self.flows.get_mut(&id) else {
            return;
        };
        let Some(key) = e.app_key.clone() else { return };
        let (din, dout) = (
            e.flow.bytes_in - e.credited_in,
            e.flow.bytes_out - e.credited_out,
        );
        if din == 0 && dout == 0 {
            return;
        }
        e.credited_in = e.flow.bytes_in;
        e.credited_out = e.flow.bytes_out;
        if let Some(a) = self.apps.get_mut(&key) {
            a.credit(now_ms(), din, dout);
            self.apps_dirty.insert(key);
        }
    }

    fn assign_app(&mut self, id: u64, app: Option<p::AppRef>) {
        let known = app.is_some();
        let app = app.unwrap_or_else(convert::unknown_app);
        let key = convert::app_key(&app);
        let Some(e) = self.flows.get_mut(&id) else {
            return;
        };
        if e.app_key.is_some() {
            return;
        }
        e.app_key = Some(key.clone());
        e.flow.app = Some(app.clone());
        let dns_seq = e.dns_seq.take().filter(|_| known);
        let active = e.closed_at.is_none();
        let agg = self.apps.entry(key.clone()).or_insert_with(|| AppAgg {
            app: app.clone(),
            bytes_in: 0,
            bytes_out: 0,
            flows_active: 0,
            flows_total: 0,
            series: VecDeque::new(),
        });
        agg.app = app; // keep the most recent pid/name
        agg.flows_total += 1;
        if active {
            agg.flows_active += 1;
        }
        self.apps_dirty.insert(key);
        self.reattributed.push(id);
        self.credit(id);
        if let Some(seq) = dns_seq
            && let Some(app) = self.flows.get(&id).and_then(|e| e.flow.app.clone())
        {
            self.attribute_dns(seq, app);
        }
    }

    /// Sets the app of the resolver event `seq` (first flow wins) and
    /// publishes the event again.
    fn attribute_dns(&mut self, seq: u64, app: p::AppRef) {
        let Some(e) = self.dns.iter_mut().rev().find(|e| e.seq == Some(seq)) else {
            return;
        };
        if e.app.is_some() {
            return;
        }
        e.app = Some(app);
        let events = vec![e.clone()];
        self.publish(
            Topic::Dns,
            &ServerMessage::DnsEvents(p::DnsEvents { id: None, events }),
        );
    }

    fn apply_view(&mut self, v: &FlowView) {
        let id = v.id;
        let is_new = !self.flows.contains_key(&id);
        let existing_app = self.flows.get(&id).and_then(|e| e.flow.app.clone());
        let flow = convert::flow(v, &self.names, existing_app);
        if is_new {
            let dns_seq = self.resolver_answers.get(&v.remote.0, now_ms());
            self.flows.insert(
                id,
                FlowEntry {
                    flow,
                    app_key: None,
                    credited_in: 0,
                    credited_out: 0,
                    closed_at: None,
                    rule_sig: None,
                    matched: Vec::new(),
                    dns_seq,
                },
            );
            let proto = match v.kind {
                L4Kind::Tcp => Some(SockProto::Tcp),
                L4Kind::Udp => Some(SockProto::Udp),
                _ => None,
            };
            // pktap's "effective" process is the app a daemon acted for.
            let hint = v.proc.map(|h| (h.epid, h.ecomm.as_str().into_owned()));
            match (proto, hint) {
                (_, Some(h)) => {
                    let _ = self.attrib.send(AttribReq::Flow {
                        flow_id: id,
                        proto: proto.unwrap_or(SockProto::Tcp),
                        local: v.local,
                        remote: v.remote,
                        hint: Some(h),
                    });
                }
                (Some(proto), None) => {
                    let _ = self.attrib.send(AttribReq::Flow {
                        flow_id: id,
                        proto,
                        local: v.local,
                        remote: v.remote,
                        hint: None,
                    });
                }
                (None, None) => self.assign_app(id, None), // ICMP etc. without pktap
            }
        } else if let Some(e) = self.flows.get_mut(&id) {
            e.flow = flow;
        }
        if v.state == netsec_core::flow::FlowState::Closed {
            self.mark_closed(id);
        }
        self.credit(id);
    }

    fn mark_closed(&mut self, id: u64) {
        let Some(e) = self.flows.get_mut(&id) else {
            return;
        };
        if e.closed_at.is_some() {
            return;
        }
        e.closed_at = Some(Instant::now());
        e.flow.state = p::FlowState::Closed;
        if let Some(k) = &e.app_key
            && let Some(a) = self.apps.get_mut(k)
        {
            a.flows_active = a.flows_active.saturating_sub(1);
            self.apps_dirty.insert(k.clone());
        }
    }

    fn on_delta(&mut self, d: Delta) {
        self.counters = d.counters;
        let mut upserts: Vec<u64> = d.upserts.iter().map(|v| v.id).collect();
        for v in &d.upserts {
            self.apply_view(v);
        }
        let mut removed = Vec::new();
        for id in d.closed {
            self.mark_closed(id);
            let _ = self.attrib.send(AttribReq::Forget(id));
            upserts.push(id);
        }
        // Drop flows that have been closed for a while.
        let now = Instant::now();
        self.flows.retain(|id, e| {
            let keep = e
                .closed_at
                .is_none_or(|t| now.duration_since(t) < CLOSED_VISIBLE);
            if !keep {
                removed.push(*id);
            }
            keep
        });
        upserts.append(&mut std::mem::take(&mut self.reattributed));
        upserts.sort_unstable();
        upserts.dedup();
        let now = now_ms();
        for id in &upserts {
            self.evaluate(*id, now);
        }
        let flows: Vec<p::Flow> = upserts
            .iter()
            .filter_map(|id| self.flows.get(id))
            .map(|e| e.flow.clone())
            .collect();
        if !flows.is_empty() || !removed.is_empty() {
            // Split so each frame fits; parts get consecutive seq values.
            for (upserts, closed) in frames::split_flows_delta(flows, removed) {
                self.flows_seq += 1;
                self.publish(
                    Topic::Flows,
                    &ServerMessage::FlowsDelta(p::FlowsDelta {
                        seq: self.flows_seq,
                        upserts,
                        closed,
                    }),
                );
            }
        }
        for f in d.findings {
            self.raise(convert::finding(f));
        }
        if !d.dns.is_empty() {
            let events: Vec<p::DnsEvent> = d.dns.iter().map(convert::dns).collect();
            self.on_captured_dns(events, now_ms());
        }
    }

    /// Appends to the DNS log and publishes.
    fn push_dns(&mut self, events: Vec<p::DnsEvent>) {
        if events.is_empty() {
            return;
        }
        self.dns.extend(events.iter().cloned());
        while self.dns.len() > self.dns_log_len {
            self.dns.pop_front();
        }
        self.publish(
            Topic::Dns,
            &ServerMessage::DnsEvents(p::DnsEvents { id: None, events }),
        );
    }

    /// While the resolver runs, capture also sees its traffic: the stub's
    /// queries to the resolver (loopback) and the resolver's queries upstream.
    fn passive_duplicate(&self, e: &p::DnsEvent, now: i64) -> bool {
        if !self.resolver_active {
            return false;
        }
        let Ok(server) = e.server.ip.parse::<IpAddr>() else {
            return false;
        };
        if server.is_loopback() && e.server.port == 53 {
            return true;
        }
        self.resolver_upstreams.iter().any(|u| u.ip() == server)
            && self
                .resolver_queries
                .get(&(e.query.to_ascii_lowercase(), e.qtype.clone()), now)
                .is_some()
    }

    /// DNS answers seen by capture.
    fn on_captured_dns(&mut self, events: Vec<p::DnsEvent>, now: i64) {
        let events: Vec<p::DnsEvent> = events
            .into_iter()
            .filter(|e| !self.passive_duplicate(e, now))
            .collect();
        for e in &events {
            self.dns_preblock(e, None);
        }
        self.push_dns(events);
    }

    /// Queries answered by the local resolver.
    fn on_resolver_records(&mut self, records: Vec<QueryRecord>, now: i64) {
        let mut events = Vec::with_capacity(records.len());
        for r in records {
            self.dns_seq += 1;
            let seq = self.dns_seq;
            let ev = convert::resolver_dns(&r, seq);
            match r.decision {
                Decision::Block { rule_id } => self.resolver_hit(rule_id, &ev, true, now),
                Decision::WouldBlock { rule_id } => {
                    // Forwarded normally: learn the answer's addresses, so
                    // they are blocked once enforcement is back.
                    self.resolver_hit(rule_id, &ev, false, now);
                    self.dns_preblock(&ev, Some(rule_id));
                }
                Decision::Allow => self.dns_preblock(&ev, None),
            }
            self.resolver_queries
                .insert((ev.query.clone(), ev.qtype.clone()), seq, now);
            for ip in ev.answers.iter().filter_map(|a| a.parse::<IpAddr>().ok()) {
                self.resolver_answers.insert(ip, seq, now);
            }
            events.push(ev);
        }
        self.push_dns(events);
    }

    /// A resolver query matched a host block rule.
    fn resolver_hit(&mut self, rule_id: u64, e: &p::DnsEvent, enforced: bool, now: i64) {
        self.rules.note_hit(rule_id, now);
        self.rules_dirty = true;
        let Some(rule) = self.rules.get(rule_id).cloned() else {
            return; // deleted since the resolver decided
        };
        let detail = if enforced {
            format!(
                "Rule “{}” blocked {} at the local resolver (answered “no such domain”).",
                rule.name, e.query
            )
        } else {
            let enforcement = self.enforce.state();
            format!(
                "Rule “{}” matched {}. Not enforced: {}; the query was answered normally.",
                rule.name,
                e.query,
                enforcement.message.as_deref().unwrap_or("blocking is off")
            )
        };
        self.raise(NewAlert {
            key: Some(format!("rule:{rule_id}:dns:{}", e.query)),
            tool_id: "rules".into(),
            severity: rule.severity,
            title: format!("Blocked {}", e.query),
            detail,
            ts_ms: now,
            flow_id: None,
            app: None,
            rule_id: Some(rule_id),
            data: serde_json::json!({
                "rule_name": rule.name,
                "action": "block",
                "enforced": enforced,
                "host": e.query,
                "qtype": e.qtype,
                "source": "resolver",
            }),
        });
    }

    /// Gives the resolver the current host block rules and enforcement state.
    fn send_policy(&self) {
        let policy = rules::RulePolicy::new(self.rules.dns_host_rules(), self.enforce.enforcing());
        self.dns_policy.send_replace(Arc::new(policy));
    }

    fn on_enforce_changed(&mut self) {
        self.send_policy();
        let m = self.rules_msg(None);
        self.publish(Topic::Rules, &m);
        let s = self.status(None);
        self.publish(Topic::Status, &ServerMessage::Status(s));
    }

    fn publish_apps(&mut self) {
        if self.apps_dirty.is_empty() {
            return;
        }
        let since = now_ms() - 3_600_000;
        let apps: Vec<p::AppStats> = self
            .apps_dirty
            .drain()
            .filter_map(|k| self.apps.get(&k).map(|a| a.stats(&k, since)))
            .collect();
        self.apps_seq += 1;
        self.publish(
            Topic::Apps,
            &ServerMessage::AppsDelta(p::AppsDelta {
                seq: self.apps_seq,
                apps,
            }),
        );
    }

    pub fn status(&self, id: Option<u64>) -> p::Status {
        p::Status {
            id,
            uptime_ms: self.started.elapsed().as_millis() as u64,
            capture_mode: self.mode,
            interfaces: self
                .registry
                .interfaces
                .lock()
                .map(|i| i.clone())
                .unwrap_or_default(),
            counters: p::Counters {
                pkts: self.counters.pkts,
                bytes: self.counters.bytes,
                dropped_ring: self.counters.dropped_ring,
                dropped_kernel: self.registry.kernel_dropped(),
                parse_errors: self.counters.parse_errors,
                flows_evicted: self.counters.flows_evicted + self.counters.flows_rejected,
            },
            flows_active: self
                .flows
                .values()
                .filter(|e| e.closed_at.is_none())
                .count() as u64,
            enforcement: self.enforce.state(),
            findings_unacknowledged: self.alerts.unacknowledged(),
        }
    }

    // ------------------------------------------------------------ alerts & rules

    fn raise(&mut self, a: NewAlert) {
        let f = self.alerts.record(a);
        self.publish(Topic::Findings, &ServerMessage::Finding(f));
    }

    fn rules_msg(&self, id: Option<u64>) -> ServerMessage {
        ServerMessage::Rules(p::Rules {
            id,
            rules: self.rules.list(),
            enforcement: self.enforce.state(),
        })
    }

    /// Sends the block set to the enforcer and rule counters to clients when
    /// they changed. Called every second and right after rule edits.
    fn flush_rules(&mut self) {
        if self.targets_dirty {
            self.targets_dirty = false;
            self.enforce.sync(self.rules.targets());
        }
        if self.rules_dirty {
            self.rules_dirty = false;
            let m = self.rules_msg(None);
            self.publish(Topic::Rules, &m);
        }
    }

    /// Runs the rules on a flow once its app is known, and again whenever its
    /// name or fingerprint changes. Each rule matches a flow at most once.
    fn evaluate(&mut self, id: u64, now: i64) {
        let Some(e) = self.flows.get_mut(&id) else {
            return;
        };
        let Some(app_key) = e.app_key.clone() else {
            return; // wait for attribution
        };
        let f = &e.flow;
        let sni = f.tls.as_ref().and_then(|t| t.sni.clone());
        let ja4 = f.tls.as_ref().and_then(|t| t.ja4.clone());
        let name = f.remote_name.name.clone();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (&app_key, &sni, &name, &ja4).hash(&mut h);
        let sig = h.finish();
        if e.rule_sig == Some(sig) {
            return;
        }
        e.rule_sig = Some(sig);
        let Ok(ip) = f.remote.ip.parse::<IpAddr>() else {
            return;
        };
        let flow = f.clone();
        let matched = e.matched.clone();
        let mut hosts: Vec<&str> = Vec::with_capacity(2);
        hosts.extend(sni.as_deref());
        if name != sni {
            hosts.extend(name.as_deref());
        }
        let proto = rules::l4(Some(flow.proto)).unwrap_or(netsec_core::rules::Proto::Other);
        let subject = Subject {
            app_key: Some(&app_key),
            app_name: flow.app.as_ref().map(|a| a.name.as_str()),
            hosts: &hosts,
            remote_ip: ip,
            remote_port: flow.remote.port,
            proto,
            direction: rules::dir(flow.direction),
            ja4: ja4.as_deref(),
        };
        let hits = self.rules.evaluate(&subject, &matched, now);
        if hits.is_empty() {
            return;
        }
        if let Some(e) = self.flows.get_mut(&id) {
            e.matched.extend(hits.iter().map(|h| h.rule_id));
        }
        self.rules_dirty = true;
        let host = hosts
            .first()
            .map(|s| s.to_string())
            .unwrap_or_else(|| ip.to_string());
        let app_name = flow
            .app
            .as_ref()
            .map(|a| a.name.clone())
            .unwrap_or_else(|| "Unknown".into());
        let proto_s = serde_json::to_value(flow.proto)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        for hit in hits {
            let enforcement = self.enforce.state();
            let enforced = self.enforce.enforcing();
            let (title, detail, target) = match hit.action {
                p::RuleAction::Block => {
                    let t = rules::flow_target(&hit, ip, flow.remote.port, proto);
                    if self.rules.add_target(hit.rule_id, t) {
                        self.targets_dirty = true;
                    }
                    let mut detail = format!("Rule “{}” blocked {t} for {app_name}.", hit.name);
                    if !enforced {
                        detail.push_str(&format!(
                            " Not enforced: {}.",
                            enforcement.message.as_deref().unwrap_or("blocking is off")
                        ));
                    }
                    (format!("Blocked {host}"), detail, Some(t.to_string()))
                }
                p::RuleAction::Alert => (
                    format!("{}: {app_name} → {host}", hit.name),
                    format!(
                        "{app_name} connected to {host} ({ip} port {}, {proto_s}).",
                        flow.remote.port
                    ),
                    None,
                ),
            };
            self.raise(NewAlert {
                key: Some(format!("rule:{}:{app_key}:{host}", hit.rule_id)),
                tool_id: "rules".into(),
                severity: hit.severity,
                title,
                detail,
                ts_ms: now,
                flow_id: Some(flow.id),
                app: flow.app.clone(),
                rule_id: Some(hit.rule_id),
                data: serde_json::json!({
                    "rule_name": hit.name,
                    "action": hit.action,
                    "enforced": hit.action == p::RuleAction::Block && enforced,
                    "host": host,
                    "remote_ip": ip.to_string(),
                    "remote_port": flow.remote.port,
                    "proto": proto_s,
                    "target": target,
                }),
            });
        }
    }

    /// Host block rules act on DNS answers, so the addresses are blocked
    /// before the first connection. `counted`: a rule whose hit and alert
    /// the caller already recorded; its targets are still learned.
    fn dns_preblock(&mut self, e: &p::DnsEvent, counted: Option<u64>) {
        let addrs: Vec<IpAddr> = e.answers.iter().filter_map(|a| a.parse().ok()).collect();
        if addrs.is_empty() {
            return;
        }
        let mut names = vec![e.query.as_str()];
        names.extend(
            e.answers
                .iter()
                .filter(|a| a.parse::<IpAddr>().is_err())
                .map(String::as_str),
        );
        let mut seen = HashSet::new();
        let now = now_ms();
        for name in names {
            for (rule_id, proto, port) in self.rules.dns_block_rules(name) {
                if !seen.insert(rule_id) {
                    continue;
                }
                let mut added = Vec::new();
                for ip in &addrs {
                    let t = Target {
                        net: IpNet::host(*ip),
                        proto,
                        port,
                    };
                    if self.rules.add_target(rule_id, t) {
                        added.push(t.to_string());
                    }
                }
                if counted == Some(rule_id) {
                    self.targets_dirty |= !added.is_empty();
                    continue;
                }
                self.rules.note_hit(rule_id, now);
                self.rules_dirty = true;
                if added.is_empty() {
                    continue;
                }
                self.targets_dirty = true;
                let Some(rule) = self.rules.get(rule_id).cloned() else {
                    continue;
                };
                let enforced = self.enforce.enforcing();
                let mut detail = format!(
                    "Rule “{}” blocked {} from a DNS answer for {}.",
                    rule.name,
                    added.join(", "),
                    e.query
                );
                if !enforced {
                    detail.push_str(" Not enforced.");
                }
                self.raise(NewAlert {
                    key: Some(format!("rule:{rule_id}:dns:{}", e.query)),
                    tool_id: "rules".into(),
                    severity: rule.severity,
                    title: format!("Blocked {}", e.query),
                    detail,
                    ts_ms: now,
                    flow_id: None,
                    app: None,
                    rule_id: Some(rule_id),
                    data: serde_json::json!({
                        "rule_name": rule.name,
                        "action": "block",
                        "enforced": enforced,
                        "host": e.query,
                        "addresses": added,
                        "source": "dns",
                    }),
                });
            }
        }
    }

    /// After a rule was added, changed or removed: forget which rules matched
    /// which flows for that rule, run all flows again, persist.
    fn after_rules_change(&mut self, changed: u64) {
        if let Err(e) = self.rules.save() {
            tracing::error!(error = %e, "cannot save rules file");
        }
        let live = self.rules.ids();
        for e in self.flows.values_mut() {
            e.rule_sig = None;
            e.matched.retain(|r| *r != changed && live.contains(r));
        }
        let ids: Vec<u64> = self.flows.keys().copied().collect();
        let now = now_ms();
        for id in ids {
            self.evaluate(id, now);
        }
        self.targets_dirty = true;
        self.rules_dirty = true;
        self.flush_rules();
        self.send_policy();
    }

    fn call(&mut self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        let err = |code, message: String| ServerMessage::Error(p::ErrorMsg { id, code, message });
        match msg {
            ClientMessage::GetFindings(g) => ServerMessage::FindingsSnapshot(p::FindingsSnapshot {
                id,
                findings: self.alerts.list(g.limit as usize, g.since_ms),
            }),
            ClientMessage::AckFindings(s) => {
                let (ids, keys) = acknowledge_alerts(&mut self.alerts, &s.finding_ids, s.all);
                if !keys.is_empty() && self.device_acks.try_send(keys).is_err() {
                    tracing::warn!(
                        "devices actor busy; acknowledgement not recorded in the inventory"
                    );
                }
                if !ids.is_empty() {
                    self.publish(
                        Topic::Findings,
                        &ServerMessage::FindingsChanged(p::FindingsChanged {
                            acknowledged: ids,
                            removed: Vec::new(),
                        }),
                    );
                }
                ServerMessage::Ok(p::Simple { id })
            }
            ClientMessage::DeleteFindings(s) => {
                let (ids, keys) = delete_alerts(&mut self.alerts, &s.finding_ids, s.all);
                if !keys.is_empty() && self.device_acks.try_send(keys).is_err() {
                    tracing::warn!("devices actor busy; deletion not recorded in the inventory");
                }
                if !ids.is_empty() {
                    self.publish(
                        Topic::Findings,
                        &ServerMessage::FindingsChanged(p::FindingsChanged {
                            acknowledged: Vec::new(),
                            removed: ids,
                        }),
                    );
                }
                ServerMessage::Ok(p::Simple { id })
            }
            ClientMessage::GetRules(_) => self.rules_msg(id),
            ClientMessage::SaveRule(r) => match self.rules.upsert(r.rule, now_ms()) {
                Ok(rule) => {
                    tracing::info!(rule_id = rule.rule_id, name = %rule.name, enabled = rule.enabled, action = ?rule.action, "rule saved");
                    self.after_rules_change(rule.rule_id);
                    let rule = self.rules.get(rule.rule_id).cloned().unwrap_or(rule);
                    ServerMessage::RuleSaved(p::RuleSaved { id, rule })
                }
                Err((code, m)) => err(code, m),
            },
            ClientMessage::DeleteRule(d) => {
                if self.rules.delete(d.rule_id) {
                    tracing::info!(rule_id = d.rule_id, "rule deleted");
                    self.after_rules_change(d.rule_id);
                    ServerMessage::Ok(p::Simple { id })
                } else {
                    err(p::ErrorCode::NotFound, format!("no rule {}", d.rule_id))
                }
            }
            _ => err(p::ErrorCode::Internal, "not a hub request".into()),
        }
    }

    fn on_request(&mut self, r: HubReq) {
        match r {
            HubReq::Flows {
                filter,
                limit,
                reply,
            } => {
                let mut v: Vec<p::Flow> = self
                    .flows
                    .values()
                    .map(|e| &e.flow)
                    .filter(|f| matches(f, filter.as_ref()))
                    .cloned()
                    .collect();
                v.sort_unstable_by_key(|f| std::cmp::Reverse(f.last_seen_ms));
                v.truncate(limit);
                let _ = reply.send(v);
            }
            HubReq::Apps { window_secs, reply } => {
                let since = now_ms() - i64::from(window_secs) * 1000;
                let _ = reply.send(self.apps.iter().map(|(k, a)| a.stats(k, since)).collect());
            }
            HubReq::Dns {
                limit,
                since_ms,
                reply,
            } => {
                let v = self
                    .dns
                    .iter()
                    .rev()
                    .filter(|e| since_ms.is_none_or(|s| e.ts_ms >= s))
                    .take(limit)
                    .cloned()
                    .collect();
                let _ = reply.send(v);
            }
            HubReq::Status { reply } => {
                let _ = reply.send(self.status(None));
            }
            HubReq::Call { msg, reply } => {
                let _ = reply.send(self.call(msg));
            }
            HubReq::RaiseAlerts(alerts) => {
                for a in alerts {
                    self.raise(a);
                }
            }
            HubReq::RestoreAlerts(alerts) => {
                for a in alerts {
                    if !a.key.as_deref().is_some_and(|k| self.alerts.has_key(k)) {
                        self.raise(a);
                    }
                }
            }
            HubReq::RemoveAlerts(keys) => self.remove_alerts(&keys),
            HubReq::RemoveAlertPrefix(prefix) => {
                let keys = self.alerts.keys_starting_with(&prefix);
                self.remove_alerts(&keys);
            }
            HubReq::ResolverRecords(records) => self.on_resolver_records(records, now_ms()),
            HubReq::ResolverActive { active, upstreams } => {
                self.resolver_active = active;
                self.resolver_upstreams = upstreams;
            }
        }
    }

    fn remove_alerts(&mut self, keys: &[String]) {
        let removed = self.alerts.remove_keys(keys);
        if !removed.is_empty() {
            self.publish(
                Topic::Findings,
                &ServerMessage::FindingsChanged(p::FindingsChanged {
                    acknowledged: Vec::new(),
                    removed,
                }),
            );
        }
    }

    pub async fn run(
        mut self,
        mut deltas: mpsc::Receiver<Delta>,
        mut attrib: mpsc::Receiver<AttribRes>,
        mut reqs: mpsc::Receiver<HubReq>,
        mut enforce_changed: mpsc::Receiver<()>,
    ) {
        let mut apps_tick = tokio::time::interval(Duration::from_secs(1));
        let mut status_tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                d = deltas.recv() => match d {
                    Some(d) => self.on_delta(d),
                    None => break,
                },
                Some(r) = attrib.recv() => {
                    self.assign_app(r.flow_id, r.app);
                    self.evaluate(r.flow_id, now_ms());
                }
                Some(r) = reqs.recv() => self.on_request(r),
                Some(()) = enforce_changed.recv() => self.on_enforce_changed(),
                _ = apps_tick.tick() => {
                    self.publish_apps();
                    self.flush_rules();
                }
                _ = status_tick.tick() => {
                    let s = self.status(None);
                    self.publish(Topic::Status, &ServerMessage::Status(s));
                }
            }
        }
        tracing::info!("hub stopped");
    }
}

fn matches(f: &p::Flow, filter: Option<&p::FlowFilter>) -> bool {
    let Some(flt) = filter else { return true };
    if flt.active_only && f.state != p::FlowState::Active {
        return false;
    }
    if flt.proto.is_some_and(|pr| pr != f.proto) {
        return false;
    }
    if let Some(t) = flt.text.as_deref().filter(|t| !t.is_empty()) {
        let t = t.to_ascii_lowercase();
        let hit = |s: &str| s.to_ascii_lowercase().contains(&t);
        return f.remote.ip.contains(&t)
            || f.remote_name.name.as_deref().is_some_and(hit)
            || f.app.as_ref().is_some_and(|a| hit(&a.name));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(key: &str) -> NewAlert {
        NewAlert {
            key: Some(key.into()),
            tool_id: "devices.scan".into(),
            severity: p::Severity::High,
            title: "t".into(),
            detail: String::new(),
            ts_ms: 1,
            flow_id: None,
            app: None,
            rule_id: None,
            data: serde_json::Value::Null,
        }
    }

    #[test]
    fn deleting_device_alerts_forwards_them_as_acknowledged() {
        let mut store = AlertStore::new(10);
        let d1 = store.record(alert("device:n@en0:02:00:00:00:00:01:telnet.open:23"));
        let d2 = store.record(alert("device:n@en0:02:00:00:00:00:02:telnet.open:23"));
        let rule = store.record(alert("rule:1:app:host"));
        let (ids, keys) = delete_alerts(&mut store, &[d1.finding_id, rule.finding_id], false);
        assert_eq!(ids, vec![d1.finding_id, rule.finding_id]);
        // Only device alerts go to the inventory, so they do not come back on restart.
        assert_eq!(keys, vec!["device:n@en0:02:00:00:00:00:01:telnet.open:23"]);
        let (ids, keys) = delete_alerts(&mut store, &[], true);
        assert_eq!(ids, vec![d2.finding_id]);
        assert_eq!(keys, vec!["device:n@en0:02:00:00:00:00:02:telnet.open:23"]);
        let (ids, keys) = delete_alerts(&mut store, &[d1.finding_id], false);
        assert!(ids.is_empty() && keys.is_empty());
    }

    #[test]
    fn ack_selects_newly_acknowledged_device_keys() {
        let mut store = AlertStore::new(10);
        let d1 = store.record(alert("device:n@en0:02:00:00:00:00:01:telnet.open:23"));
        let d2 = store.record(alert("device:n@en0:02:00:00:00:00:02:telnet.open:23"));
        let rule = store.record(alert("rule:1:app:host"));
        // d1 was already acknowledged: it is not forwarded again.
        let (ids, keys) = acknowledge_alerts(&mut store, &[d1.finding_id], false);
        assert_eq!(ids, vec![d1.finding_id]);
        assert_eq!(keys, vec!["device:n@en0:02:00:00:00:00:01:telnet.open:23"]);
        let (ids, keys) = acknowledge_alerts(&mut store, &[], true);
        assert_eq!(ids, vec![d2.finding_id, rule.finding_id]);
        assert_eq!(keys, vec!["device:n@en0:02:00:00:00:00:02:telnet.open:23"]);
        let (ids, keys) = acknowledge_alerts(&mut store, &[], true);
        assert!(ids.is_empty() && keys.is_empty());
    }

    // ------------------------------------------------------------ DNS resolver

    use netsec_dns::{Decision, Policy, QueryRecord};
    use std::net::SocketAddr;
    use tokio::sync::watch;

    struct TestHub {
        hub: Hub,
        policy: watch::Receiver<Arc<dyn Policy>>,
        events: broadcast::Receiver<Event>,
        _attrib: std::sync::mpsc::Receiver<AttribReq>,
        _acks: mpsc::Receiver<Vec<String>>,
    }

    fn test_hub(state: p::EnforcementState, dns_log_len: usize) -> TestHub {
        let (attrib_tx, attrib_rx) = std::sync::mpsc::channel();
        let (ack_tx, ack_rx) = mpsc::channel(8);
        let enforce = EnforceHandle::for_test(state);
        let (policy_tx, policy_rx) =
            watch::channel::<Arc<dyn Policy>>(Arc::new(rules::RulePolicy::new(Vec::new(), false)));
        let (hub, handle, _reqs) = Hub::new(
            Arc::new(IfaceNames::default()),
            Arc::new(CaptureRegistry::default()),
            p::CaptureMode::Replay,
            attrib_tx,
            RuleSet::empty(None),
            100,
            enforce,
            ack_tx,
            policy_tx,
            dns_log_len,
        );
        TestHub {
            hub,
            policy: policy_rx,
            events: handle.events.subscribe(),
            _attrib: attrib_rx,
            _acks: ack_rx,
        }
    }

    fn host_rule(h: &str, port: Option<u16>) -> p::RuleSpec {
        p::RuleSpec {
            rule_id: None,
            name: format!("block {h}"),
            enabled: true,
            action: p::RuleAction::Block,
            severity: p::Severity::Medium,
            matcher: p::RuleMatch {
                host: Some(h.into()),
                port,
                ..Default::default()
            },
        }
    }

    fn save_rule(hub: &mut Hub, spec: p::RuleSpec) -> p::Rule {
        match hub.call(ClientMessage::SaveRule(p::SaveRule {
            id: None,
            rule: spec,
        })) {
            ServerMessage::RuleSaved(r) => r.rule,
            m => panic!("unexpected {m:?}"),
        }
    }

    fn record(qname: &str, answers: &[&str], decision: Decision) -> QueryRecord {
        QueryRecord {
            ts_ms: now_ms(),
            qname: qname.into(),
            qtype: "A".into(),
            rcode: if matches!(decision, Decision::Block { .. }) {
                "NXDomain".into()
            } else {
                "NoError".into()
            },
            answers: answers.iter().map(|a| a.to_string()).collect(),
            upstream: (!matches!(decision, Decision::Block { .. }))
                .then(|| "192.168.1.1:53".parse().unwrap()),
            decision,
            duration_ms: 7,
        }
    }

    fn captured(query: &str, server: &str) -> p::DnsEvent {
        let server: SocketAddr = server.parse().unwrap();
        p::DnsEvent {
            ts_ms: now_ms(),
            query: query.into(),
            qtype: "A".into(),
            rcode: "NoError".into(),
            answers: vec!["93.184.216.34".into()],
            server: convert::endpoint((server.ip(), server.port())),
            app: None,
            source: Some(p::DnsSource::Capture),
            seq: None,
            upstream: None,
            blocked_by: None,
            enforced: None,
            duration_ms: None,
        }
    }

    fn dns_pushes(rx: &mut broadcast::Receiver<Event>) -> Vec<p::DnsEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if ev.topic != Topic::Dns {
                continue;
            }
            match serde_json::from_slice::<ServerMessage>(&ev.payload).unwrap() {
                ServerMessage::DnsEvents(d) => out.extend(d.events),
                m => panic!("unexpected {m:?}"),
            }
        }
        out
    }

    fn get_dns(hub: &mut Hub, limit: usize) -> Vec<p::DnsEvent> {
        let (tx, mut rx) = oneshot::channel();
        hub.on_request(HubReq::Dns {
            limit,
            since_ms: None,
            reply: tx,
        });
        rx.try_recv().unwrap()
    }

    fn decide(t: &TestHub, name: &str) -> Decision {
        t.policy.borrow().decide(name)
    }

    #[test]
    fn policy_follows_rule_changes() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        assert_eq!(decide(&t, "x.ads.example"), Decision::Allow);
        let rule = save_rule(&mut t.hub, host_rule("ads.example", None));
        assert_eq!(
            decide(&t, "x.ads.example"),
            Decision::Block {
                rule_id: rule.rule_id
            }
        );
        let mut off = host_rule("ads.example", None);
        off.rule_id = Some(rule.rule_id);
        off.enabled = false;
        save_rule(&mut t.hub, off);
        assert_eq!(decide(&t, "x.ads.example"), Decision::Allow);
        let mut on = host_rule("ads.example", None);
        on.rule_id = Some(rule.rule_id);
        save_rule(&mut t.hub, on);
        assert!(matches!(
            decide(&t, "x.ads.example"),
            Decision::Block { .. }
        ));
        t.hub.call(ClientMessage::DeleteRule(p::DeleteRule {
            id: None,
            rule_id: rule.rule_id,
        }));
        assert_eq!(decide(&t, "x.ads.example"), Decision::Allow);
    }

    #[test]
    fn policy_sent_at_startup_and_on_enforcement_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let mut rs = RuleSet::load(&path);
        let r = rs.upsert(host_rule("ads.example", None), 1).unwrap();
        rs.save().unwrap();
        let (attrib_tx, _attrib_rx) = std::sync::mpsc::channel();
        let (ack_tx, _ack_rx) = mpsc::channel(8);
        let enforce = EnforceHandle::for_test(p::EnforcementState::Idle);
        let (policy_tx, policy_rx) =
            watch::channel::<Arc<dyn Policy>>(Arc::new(rules::RulePolicy::new(Vec::new(), false)));
        let (mut hub, _h, _r) = Hub::new(
            Arc::new(IfaceNames::default()),
            Arc::new(CaptureRegistry::default()),
            p::CaptureMode::Replay,
            attrib_tx,
            RuleSet::load(&path),
            100,
            enforce.clone(),
            ack_tx,
            policy_tx,
            100,
        );
        assert_eq!(
            policy_rx.borrow().decide("ads.example"),
            Decision::Block { rule_id: r.rule_id }
        );
        enforce.set_state_for_test(p::EnforcementState::Unavailable);
        hub.on_enforce_changed();
        assert_eq!(
            policy_rx.borrow().decide("ads.example"),
            Decision::WouldBlock { rule_id: r.rule_id }
        );
    }

    #[test]
    fn policy_is_would_block_when_not_enforcing() {
        let mut t = test_hub(p::EnforcementState::Disabled, 100);
        let rule = save_rule(&mut t.hub, host_rule("ads.example", None));
        assert_eq!(
            decide(&t, "ads.example"),
            Decision::WouldBlock {
                rule_id: rule.rule_id
            }
        );
    }

    #[test]
    fn resolver_block_counts_hit_and_alerts() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        let rule = save_rule(&mut t.hub, host_rule("ads.example", None));
        let id = rule.rule_id;
        dns_pushes(&mut t.events);
        let rec = record("ads.example", &[], Decision::Block { rule_id: id });
        t.hub.on_request(HubReq::ResolverRecords(vec![rec.clone()]));
        assert_eq!(t.hub.rules.get(id).unwrap().hits, 1);
        let key = format!("rule:{id}:dns:ads.example");
        assert!(t.hub.alerts.has_key(&key));
        let alerts = t.hub.alerts.list(10, None);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].title, "Blocked ads.example");
        assert_eq!(alerts[0].data["source"], "resolver");
        assert_eq!(alerts[0].data["enforced"], true);
        let ev = dns_pushes(&mut t.events);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].source, Some(p::DnsSource::Resolver));
        assert_eq!(ev[0].blocked_by, Some(id));
        assert_eq!(ev[0].enforced, Some(true));
        assert_eq!(ev[0].server.ip, "127.0.0.1");
        assert_eq!(ev[0].server.port, 53);
        assert_eq!(ev[0].duration_ms, Some(7));
        assert!(ev[0].seq.is_some());
        t.hub.on_request(HubReq::ResolverRecords(vec![rec]));
        assert_eq!(t.hub.rules.get(id).unwrap().hits, 2);
        let alerts = t.hub.alerts.list(10, None);
        assert_eq!(alerts.len(), 1, "same alert updated");
        assert_eq!(alerts[0].count, 2);
        let ev2 = dns_pushes(&mut t.events);
        assert_ne!(ev2[0].seq, ev[0].seq);
    }

    #[test]
    fn resolver_would_block_is_marked_not_enforced() {
        let mut t = test_hub(p::EnforcementState::Disabled, 100);
        let id = save_rule(&mut t.hub, host_rule("ads.example", None)).rule_id;
        dns_pushes(&mut t.events);
        t.hub.on_request(HubReq::ResolverRecords(vec![record(
            "ads.example",
            &["203.0.113.5"],
            Decision::WouldBlock { rule_id: id },
        )]));
        let ev = dns_pushes(&mut t.events);
        assert_eq!(ev[0].blocked_by, Some(id));
        assert_eq!(ev[0].enforced, Some(false));
        assert_eq!(ev[0].upstream.as_ref().unwrap().ip, "192.168.1.1");
        let alerts = t.hub.alerts.list(10, None);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].data["enforced"], false);
        assert_eq!(t.hub.rules.get(id).unwrap().hits, 1);
    }

    #[test]
    fn resolver_answers_still_learn_pf_targets() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        let rule = save_rule(&mut t.hub, host_rule("example.net", Some(443)));
        assert_eq!(decide(&t, "cdn.example.net"), Decision::Allow);
        t.hub.on_request(HubReq::ResolverRecords(vec![record(
            "cdn.example.net",
            &["203.0.113.9"],
            Decision::Allow,
        )]));
        let targets: Vec<String> = t
            .hub
            .rules
            .targets()
            .iter()
            .map(|t| t.to_string())
            .collect();
        assert_eq!(targets, vec!["203.0.113.9 port 443".to_string()]);
        assert_eq!(t.hub.rules.get(rule.rule_id).unwrap().blocked, 1);
        assert!(t.hub.targets_dirty);
    }

    #[test]
    fn passive_duplicates_dropped_when_active() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_request(HubReq::ResolverActive {
            active: true,
            upstreams: vec!["192.168.1.1:53".parse().unwrap()],
        });
        let now = now_ms();
        t.hub.on_resolver_records(
            vec![record("example.com", &["93.184.216.34"], Decision::Allow)],
            now,
        );
        dns_pushes(&mut t.events);
        t.hub.on_captured_dns(
            vec![
                captured("example.com", "127.0.0.1:53"),
                captured("example.com", "192.168.1.1:53"),
                captured("example.com", "8.8.8.8:53"),
                captured("example.com", "127.0.0.1:5300"),
            ],
            now + 1000,
        );
        let ev = dns_pushes(&mut t.events);
        let servers: Vec<String> = ev
            .iter()
            .map(|e| format!("{}:{}", e.server.ip, e.server.port))
            .collect();
        // A local DNS proxy on another port is not the resolver's traffic.
        assert_eq!(servers, vec!["8.8.8.8:53", "127.0.0.1:5300"]);
        assert!(ev.iter().all(|e| e.source == Some(p::DnsSource::Capture)));
        // A different name to the upstream is kept.
        t.hub.on_captured_dns(
            vec![captured("other.example", "192.168.1.1:53")],
            now + 1500,
        );
        assert_eq!(dns_pushes(&mut t.events).len(), 1);
        // After 2 s, a query to the upstream is no longer a duplicate.
        t.hub
            .on_captured_dns(vec![captured("example.com", "192.168.1.1:53")], now + 2500);
        assert_eq!(dns_pushes(&mut t.events).len(), 1);
        // Not active: nothing is dropped.
        t.hub.on_request(HubReq::ResolverActive {
            active: false,
            upstreams: Vec::new(),
        });
        t.hub
            .on_captured_dns(vec![captured("example.com", "127.0.0.1:53")], now + 3000);
        assert_eq!(dns_pushes(&mut t.events).len(), 1);
    }

    #[test]
    fn would_block_answers_still_learn_targets() {
        let mut t = test_hub(p::EnforcementState::Disabled, 100);
        let host_only = save_rule(&mut t.hub, host_rule("ads.example", None)).rule_id;
        let with_port = save_rule(&mut t.hub, host_rule("ads.example", Some(443))).rule_id;
        t.hub.on_request(HubReq::ResolverRecords(vec![record(
            "ads.example",
            &["203.0.113.5"],
            Decision::WouldBlock { rule_id: host_only },
        )]));
        let mut targets: Vec<String> = t
            .hub
            .rules
            .targets()
            .iter()
            .map(|t| t.to_string())
            .collect();
        targets.sort();
        assert_eq!(targets, vec!["203.0.113.5", "203.0.113.5 port 443"]);
        assert_eq!(t.hub.rules.get(host_only).unwrap().hits, 1);
        assert_eq!(t.hub.rules.get(host_only).unwrap().blocked, 1);
        assert_eq!(t.hub.rules.get(with_port).unwrap().hits, 1);
        assert_eq!(t.hub.rules.get(with_port).unwrap().blocked, 1);
        let alerts = t.hub.alerts.list(10, None);
        let resolver = alerts
            .iter()
            .filter(|a| a.rule_id == Some(host_only))
            .collect::<Vec<_>>();
        assert_eq!(resolver.len(), 1);
        assert_eq!(resolver[0].count, 1);
        assert_eq!(resolver[0].data["source"], "resolver");
    }

    #[test]
    fn convert_dns_marks_capture() {
        use netsec_core::analyzer::DnsRecord;
        use netsec_core::parse::dns::DnsResponse;
        let r = DnsRecord {
            ts: netsec_core::Timestamp(0),
            response: DnsResponse {
                query: "example.com".into(),
                qtype: "A".into(),
                rcode: "NoError".into(),
                answers: Vec::new(),
            },
            server: ("192.168.1.1".parse().unwrap(), 53),
            client: ("192.168.1.2".parse().unwrap(), 5353),
            proc: None,
        };
        assert_eq!(convert::dns(&r).source, Some(p::DnsSource::Capture));
    }

    fn flow_view(id: u64, remote: &str) -> FlowView {
        FlowView {
            id,
            kind: L4Kind::Tcp,
            local: ("192.168.1.2".parse().unwrap(), 50000 + id as u16),
            remote: (remote.parse().unwrap(), 443),
            direction: netsec_core::flow::Direction::Outbound,
            iface: Default::default(),
            first_seen: netsec_core::Timestamp(0),
            last_seen: netsec_core::Timestamp(0),
            bytes_out: 0,
            bytes_in: 0,
            pkts_out: 1,
            pkts_in: 0,
            state: netsec_core::flow::FlowState::Active,
            proc: None,
            sni: None,
            alpn: Default::default(),
            tls_version: None,
            ja4: None,
            dns_name: None,
        }
    }

    fn safari() -> p::AppRef {
        p::AppRef {
            name: "Safari".into(),
            pid: 42,
            ..convert::unknown_app()
        }
    }

    fn delta(views: Vec<FlowView>) -> Delta {
        Delta {
            upserts: views,
            closed: Vec::new(),
            dns: Vec::new(),
            findings: Vec::new(),
            counters: PipelineCounters::default(),
            flows_active: 0,
        }
    }

    #[test]
    fn flow_after_answer_sets_app() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        let now = now_ms();
        t.hub.on_resolver_records(
            vec![record("example.com", &["93.184.216.34"], Decision::Allow)],
            now - 1000,
        );
        let first = dns_pushes(&mut t.events);
        assert_eq!(first.len(), 1);
        t.hub.on_delta(delta(vec![flow_view(1, "93.184.216.34")]));
        t.hub.assign_app(1, Some(safari()));
        let upd = dns_pushes(&mut t.events);
        assert_eq!(upd.len(), 1);
        assert_eq!(upd[0].seq, first[0].seq);
        assert_eq!(upd[0].app.as_ref().unwrap().name, "Safari");
        assert_eq!(
            get_dns(&mut t.hub, 10)[0].app.as_ref().unwrap().name,
            "Safari"
        );

        // An answer 3 s old is not used.
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_resolver_records(
            vec![record("example.com", &["93.184.216.34"], Decision::Allow)],
            now - 3000,
        );
        dns_pushes(&mut t.events);
        t.hub.on_delta(delta(vec![flow_view(2, "93.184.216.34")]));
        t.hub.assign_app(2, Some(safari()));
        assert!(dns_pushes(&mut t.events).is_empty());
        assert!(get_dns(&mut t.hub, 10)[0].app.is_none());
    }

    #[test]
    fn log_len_is_configurable() {
        let mut t = test_hub(p::EnforcementState::Idle, 3);
        let recs: Vec<QueryRecord> = (0..5)
            .map(|i| record(&format!("n{i}.example"), &[], Decision::Allow))
            .collect();
        t.hub.on_request(HubReq::ResolverRecords(recs));
        let names: Vec<String> = get_dns(&mut t.hub, 100)
            .into_iter()
            .map(|e| e.query)
            .collect();
        assert_eq!(names, vec!["n4.example", "n3.example", "n2.example"]);
    }
}
