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
use netsec_procmap::SockProto;
use netsec_proto::v1::ClientMessage;
use netsec_proto::v1::{self as p, ServerMessage, Topic};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot};

const SERIES_BUCKET_MS: i64 = 10_000;
/// One hour of 10 s buckets per app.
const SERIES_LEN: usize = 360;
const DNS_LOG_LEN: usize = 5000;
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
        };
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
    }

    fn apply_view(&mut self, v: &FlowView) {
        let id = v.id;
        let is_new = !self.flows.contains_key(&id);
        let existing_app = self.flows.get(&id).and_then(|e| e.flow.app.clone());
        let flow = convert::flow(v, &self.names, existing_app);
        if is_new {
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
            for e in &events {
                self.dns_preblock(e);
            }
            for e in &events {
                self.dns.push_back(e.clone());
            }
            while self.dns.len() > DNS_LOG_LEN {
                self.dns.pop_front();
            }
            self.publish(
                Topic::Dns,
                &ServerMessage::DnsEvents(p::DnsEvents { id: None, events }),
            );
        }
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
    /// before the first connection.
    fn dns_preblock(&mut self, e: &p::DnsEvent) {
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
                Some(()) = enforce_changed.recv() => {
                    let m = self.rules_msg(None);
                    self.publish(Topic::Rules, &m);
                    let s = self.status(None);
                    self.publish(Topic::Status, &ServerMessage::Status(s));
                }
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
}
