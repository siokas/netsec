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
use netsec_core::analyzer::Observation;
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
/// A proxy link waits this long for its upstream flow to be captured, and a
/// netsecd-owned TCP flow waits this long for its link while the TLS
/// inspection proxy runs (the proxy reports a connection only after the
/// client's hello and, when intercepting, the upstream handshake).
const PROXY_LINK_TTL: Duration = Duration::from_secs(30);
/// After the proxy reports the client connection closed, a pending link is
/// kept only this much longer (capture may still be behind).
const PROXY_UNLINK_GRACE: Duration = Duration::from_secs(5);
/// Bounds on pending links and held flows.
const PROXY_PENDING_MAX: usize = 4096;
/// Loopback legs to a stopped proxy's port stay hidden this long.
const PROXY_PORT_LINGER: Duration = Duration::from_secs(30);
/// A linked upstream flow whose client leg has not been captured yet waits
/// this long for it (capture deltas come about once a second), and a leg
/// seen while a linked flow waits gets this long for its attribution.
const PROXY_LEG_WAIT: Duration = Duration::from_secs(3);
/// Client endpoints the proxy has linked are remembered this long after
/// their last activity, so a leg seen late (or again, on a long-lived
/// connection) counts as linked.
const PROXY_LINKED_TTL: Duration = Duration::from_secs(600);
const PROXY_LINKED_MAX: usize = 16_384;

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
    ResolverRecords(Vec<QueryRecord>),
    /// The resolver started or stopped, or its upstream servers changed.
    ResolverActive {
        active: bool,
        upstreams: Vec<SocketAddr>,
    },
    /// The TLS inspection proxy listens on this loopback port (`None`:
    /// stopped). Loopback legs to it are hidden; netsecd's own TCP flows
    /// wait briefly for a [`HubReq::ProxyLink`].
    ProxyActive {
        port: Option<u16>,
    },
    /// The proxy opened `upstream_local → upstream_remote` for the client at
    /// `client_local`: that flow is the client app's, and its TLS info comes
    /// from the client's own ClientHello (raw handshake message), never
    /// from netsecd's upstream handshake.
    ProxyLink {
        upstream_local: SocketAddr,
        upstream_remote: SocketAddr,
        client_local: SocketAddr,
        /// The client as the proxy resolved it; `None` when it could not.
        /// The hub prefers what capture attributes to the client's loopback
        /// leg (pktap's effective process), as without the proxy.
        app: Option<p::AppRef>,
        client_hello: Option<Vec<u8>>,
    },
    /// The proxied client connection closed.
    ProxyUnlink {
        client_local: SocketAddr,
    },
    /// New threat-intel lists (built by the intel actor): swapped in, then
    /// the open flows are checked against them.
    SetIntel(Arc<netsec_intel::Matcher>),
}

type Tuple = ((IpAddr, u16), (IpAddr, u16));

/// IPv4-mapped IPv6 addresses compare as IPv4; scope and flow info ignored.
fn canon(ip: IpAddr, port: u16) -> (IpAddr, u16) {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    (ip, port)
}

fn tuple(local: (IpAddr, u16), remote: (IpAddr, u16)) -> Tuple {
    (canon(local.0, local.1), canon(remote.0, remote.1))
}

/// TLS info of a proxied flow, taken from the client's own ClientHello.
#[derive(Clone)]
struct LinkTls {
    /// `None`: no parsable hello; the flow shows no TLS info rather than
    /// netsecd's.
    client: Option<p::TlsInfo>,
}

impl LinkTls {
    fn from_hello(hello: Option<&[u8]>) -> Self {
        use netsec_core::parse::tls::{parse_client_hello, version_str};
        let client = hello.and_then(parse_client_hello).map(|ch| p::TlsInfo {
            ja4: Some(netsec_core::parse::ja4::ja4(&ch, false)),
            sni: ch.sni.clone(),
            alpn: ch.alpn.to_vec(),
            version: version_str(ch.max_version).map(str::to_owned),
        });
        LinkTls { client }
    }

    /// SNI, JA4 and the SNI-derived name come from the client's hello. The
    /// negotiated version and selected ALPN seen by capture (the
    /// ServerHello) are kept where present, as on the non-proxy path; the
    /// client's offer fills them otherwise. `dns_name`: the capture's DNS
    /// name for the remote, used when the client sent no SNI.
    fn apply(&self, f: &mut p::Flow, dns_name: Option<&str>) {
        let captured = f.tls.take();
        f.tls = self.client.as_ref().map(|c| {
            let (version, alpn) = match captured {
                Some(cap) => (
                    cap.version.or_else(|| c.version.clone()),
                    if cap.alpn.is_empty() {
                        c.alpn.clone()
                    } else {
                        cap.alpn
                    },
                ),
                None => (c.version.clone(), c.alpn.clone()),
            };
            p::TlsInfo {
                sni: c.sni.clone(),
                ja4: c.ja4.clone(),
                version,
                alpn,
            }
        });
        match self.client.as_ref().and_then(|t| t.sni.clone()) {
            Some(sni) => {
                f.remote_name = p::RemoteName {
                    name: Some(sni),
                    source: p::NameSource::Sni,
                }
            }
            None if f.remote_name.source == p::NameSource::Sni => {
                f.remote_name = match dns_name {
                    Some(d) => p::RemoteName {
                        name: Some(d.to_owned()),
                        source: p::NameSource::Dns,
                    },
                    None => p::RemoteName {
                        name: None,
                        source: p::NameSource::None,
                    },
                }
            }
            None => {}
        }
    }
}

/// What the proxy said about one upstream connection.
struct Link {
    /// The resolver's app (fallback when the leg's app is unknown).
    app: Option<p::AppRef>,
    tls: LinkTls,
    /// The client's endpoint (its side of the loopback leg).
    client: (IpAddr, u16),
}

struct PendingLink {
    link: Link,
    expires: Instant,
}

/// A client endpoint the proxy linked.
struct LinkedClient {
    /// Forget it after this (long while the leg is open, a short grace
    /// once it closed, so a reused ephemeral port starts fresh).
    until: Instant,
    /// The leg's attribution; `Pending` until it is known.
    app: LegApp,
}

/// What attribution says about a loopback leg's client side.
#[derive(Clone)]
enum LegApp {
    Pending,
    /// `None`: no process, or only netsecd's own socket was found.
    Done(Option<Box<p::AppRef>>),
}

/// The client side of a client↔proxy loopback connection.
struct Leg {
    /// Capture time of the leg's first packet.
    first_seen_ms: i64,
    expires: Instant,
    app: LegApp,
    linked: bool,
    closed: bool,
    flow_id: u64,
}

/// A flow waiting for its proxy link and/or its leg's attribution.
struct Held {
    until: Instant,
    /// What attribution found for the flow itself (netsecd, or nothing),
    /// used if no link arrives.
    app: Option<p::AppRef>,
    link: Option<Link>,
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
    /// Passive fingerprinting feeds the device inventory (reported by `get_tools`).
    pub fingerprint_enabled: bool,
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
    tuple: Tuple,
    /// Set for an upstream leg of the TLS inspection proxy.
    link_tls: Option<LinkTls>,
    /// Threat-intel indicators this flow already alerted on.
    intel_seen: Vec<String>,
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
    /// Passive fingerprint observations go to the devices actor, when set.
    observations: Option<mpsc::Sender<Vec<Observation>>>,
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
    /// This process; its flows can be proxy upstream legs.
    own_pid: i32,
    proxy_port: Option<u16>,
    /// A stopped proxy's port, hidden until the instant.
    proxy_port_linger: Option<(u16, Instant)>,
    /// Links whose upstream flow has not been captured yet.
    pending_links: HashMap<Tuple, PendingLink>,
    held: HashMap<u64, Held>,
    /// Client↔proxy loopback legs by client endpoint, and leg flow id →
    /// client endpoint.
    legs: HashMap<(IpAddr, u16), Leg>,
    leg_ids: HashMap<u64, (IpAddr, u16)>,
    /// Client endpoints already linked by the proxy, with the leg's
    /// attribution once known (reused for the same leg seen again).
    linked_clients: HashMap<(IpAddr, u16), LinkedClient>,
    /// Flow ids by (local, remote).
    by_tuple: HashMap<Tuple, u64>,
    /// Threat-intel lists; empty until the intel actor sends some.
    intel: Arc<netsec_intel::Matcher>,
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
            observations: None,
            dns_policy,
            dns_log_len: dns_log_len.max(1),
            dns_seq: 0,
            resolver_active: false,
            resolver_upstreams: Vec::new(),
            resolver_queries: Recent::new(),
            resolver_answers: Recent::new(),
            own_pid: i32::try_from(std::process::id()).unwrap_or(-1),
            proxy_port: None,
            proxy_port_linger: None,
            pending_links: HashMap::new(),
            held: HashMap::new(),
            legs: HashMap::new(),
            leg_ids: HashMap::new(),
            linked_clients: HashMap::new(),
            by_tuple: HashMap::new(),
            intel: Arc::new(netsec_intel::Matcher::default()),
        };
        hub.send_policy();
        (
            hub,
            HubHandle {
                req: req_tx,
                events,
                scan_enabled: false,
                fingerprint_enabled: false,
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

    /// A loopback connection to the TLS inspection proxy's listener: the
    /// client's side of a proxied connection, never shown.
    /// Returns the client's endpoint (the side not on the proxy port).
    fn proxy_leg_client(&self, v: &FlowView) -> Option<(IpAddr, u16)> {
        if v.kind != L4Kind::Tcp || !v.local.0.is_loopback() || !v.remote.0.is_loopback() {
            return None;
        }
        let port = self.proxy_port.or_else(|| {
            self.proxy_port_linger
                .filter(|(_, until)| Instant::now() < *until)
                .map(|(p, _)| p)
        })?;
        if v.remote.1 == port {
            Some(canon(v.local.0, v.local.1))
        } else if v.local.1 == port {
            Some(canon(v.remote.0, v.remote.1))
        } else {
            None
        }
    }

    /// A hidden leg was seen: remember it and ask who its client is, the
    /// same way as for any flow (pktap's effective process when present).
    fn on_leg(&mut self, v: &FlowView, client: (IpAddr, u16)) {
        let closed = v.state == netsec_core::flow::FlowState::Closed;
        let now = Instant::now();
        if let Some(&c) = self.leg_ids.get(&v.id) {
            // Activity keeps an open leg (and its linked mark) alive; a
            // closed one keeps neither.
            if let Some(l) = self.legs.get_mut(&c) {
                l.closed |= closed;
                if l.closed {
                    self.unlink_client(c, now);
                } else {
                    l.expires = now + PROXY_LINK_TTL;
                    if l.linked {
                        self.mark_linked(c, now);
                    }
                }
            }
            return;
        }
        if self.legs.contains_key(&client) {
            return;
        }
        if self.legs.len() >= PROXY_PENDING_MAX {
            self.expire_legs(now);
            if self.legs.len() >= PROXY_PENDING_MAX
                && let Some(oldest) = self
                    .legs
                    .iter()
                    .min_by_key(|(_, l)| l.expires)
                    .map(|(k, _)| *k)
                && let Some(l) = self.legs.remove(&oldest)
            {
                self.leg_ids.remove(&l.flow_id);
            }
        }
        // The link usually arrives before capture shows the leg. A leg seen
        // again (after its entry expired) reuses its known attribution; a
        // brand-new leg is always attributed.
        let known = self.linked_clients.get(&client).filter(|e| e.until > now);
        let linked = known.is_some();
        let reuse = known
            .map(|e| e.app.clone())
            .filter(|a| matches!(a, LegApp::Done(_)));
        let attribute = reuse.is_none();
        self.legs.insert(
            client,
            Leg {
                first_seen_ms: v.first_seen.as_millis(),
                expires: now + PROXY_LINK_TTL,
                app: reuse.unwrap_or(LegApp::Pending),
                linked,
                closed,
                flow_id: v.id,
            },
        );
        self.leg_ids.insert(v.id, client);
        if closed {
            self.unlink_client(client, now);
        }
        if !attribute {
            self.finish_waiting_on(client);
            return;
        }
        let waiting: Vec<u64> = self
            .held
            .iter()
            .filter(|(_, h)| h.link.as_ref().is_some_and(|l| l.client == client))
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            if let Some(h) = self.held.get_mut(&id) {
                h.until = now + PROXY_LEG_WAIT;
            }
        }
        let hint = v.proc.map(|h| (h.epid, h.ecomm.as_str().into_owned()));
        let _ = self.attrib.send(AttribReq::Flow {
            flow_id: v.id,
            proto: SockProto::Tcp,
            local: v.local,
            remote: v.remote,
            hint,
        });
    }

    /// Remembers that the proxy linked `client` (bounded), with the leg's
    /// attribution if it is known.
    fn mark_linked(&mut self, client: (IpAddr, u16), now: Instant) {
        if self.linked_clients.len() >= PROXY_LINKED_MAX
            && !self.linked_clients.contains_key(&client)
        {
            self.linked_clients.retain(|_, e| e.until > now);
            if self.linked_clients.len() >= PROXY_LINKED_MAX
                && let Some(oldest) = self
                    .linked_clients
                    .iter()
                    .min_by_key(|(_, e)| e.until)
                    .map(|(k, _)| *k)
            {
                self.linked_clients.remove(&oldest);
            }
        }
        let leg_app = self.legs.get(&client).map(|l| l.app.clone());
        let e = self.linked_clients.entry(client).or_insert(LinkedClient {
            until: now,
            app: LegApp::Pending,
        });
        e.until = now + PROXY_LINKED_TTL;
        if let Some(app @ LegApp::Done(_)) = leg_app {
            e.app = app;
        }
    }

    /// The client's connection closed: forget it after a short grace, so a
    /// reused ephemeral port is not taken for the old, linked one.
    fn unlink_client(&mut self, client: (IpAddr, u16), now: Instant) {
        if let Some(e) = self.linked_clients.get_mut(&client) {
            e.until = e.until.min(now + PROXY_UNLINK_GRACE);
        }
    }

    fn expire_legs(&mut self, now: Instant) {
        let ids = &mut self.leg_ids;
        self.legs.retain(|_, l| {
            let keep = l.expires > now;
            if !keep {
                ids.remove(&l.flow_id);
            }
            keep
        });
    }

    fn apply_view(&mut self, v: &FlowView) {
        let id = v.id;
        let is_new = !self.flows.contains_key(&id);
        if is_new && let Some(client) = self.proxy_leg_client(v) {
            self.on_leg(v, client);
            return;
        }
        let existing_app = self.flows.get(&id).and_then(|e| e.flow.app.clone());
        let mut flow = convert::flow(v, &self.names, existing_app);
        if let Some(lt) = self.flows.get(&id).and_then(|e| e.link_tls.as_ref()) {
            lt.apply(&mut flow, v.dns_name.as_deref());
        }
        if is_new {
            let dns_seq = self.resolver_answers.get(&v.remote.0, now_ms());
            let t = tuple(v.local, v.remote);
            self.by_tuple.insert(t, id);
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
                    tuple: t,
                    link_tls: None,
                    intel_seen: Vec::new(),
                },
            );
            if let Some(pl) = self.pending_links.remove(&t) {
                // The proxy already said whose connection this is; no
                // attribution request for netsecd's own socket.
                self.link_flow(id, pl.link, None);
                if v.state == netsec_core::flow::FlowState::Closed {
                    self.mark_closed(id);
                }
                self.credit(id);
                return;
            }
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

    // ------------------------------------------------------------ TLS inspection proxy

    /// Attribution result, for a flow or for a hidden proxy leg.
    ///
    /// While a client↔proxy leg is waiting for its link, a TCP flow that
    /// attribution gives to netsecd itself (or to nothing) and that started
    /// after that leg may be the leg's upstream connection: it waits for its
    /// link (or [`PROXY_LINK_TTL`]) so rules never see it as netsecd's, or
    /// with netsecd's ClientHello.
    fn on_attrib(&mut self, r: AttribRes) {
        if let Some(&client) = self.leg_ids.get(&r.flow_id) {
            let own = self.own_pid;
            let app = r.app.filter(|a| a.pid != own && a.pid != 0);
            let done = LegApp::Done(app.map(Box::new));
            if let Some(e) = self.linked_clients.get_mut(&client) {
                e.app = done.clone();
            }
            if let Some(l) = self.legs.get_mut(&client) {
                l.app = done;
            }
            self.finish_waiting_on(client);
            return;
        }
        if let Some(h) = self.held.get_mut(&r.flow_id) {
            h.app = r.app;
            return;
        }
        if self.should_hold(r.flow_id, r.app.as_ref()) {
            self.held.insert(
                r.flow_id,
                Held {
                    until: Instant::now() + PROXY_LINK_TTL,
                    app: r.app,
                    link: None,
                },
            );
            return;
        }
        self.assign_app(r.flow_id, r.app);
        self.evaluate(r.flow_id, now_ms());
    }

    fn should_hold(&self, id: u64, app: Option<&p::AppRef>) -> bool {
        if self.held.len() >= PROXY_PENDING_MAX
            || !app.is_none_or(|a| a.pid == self.own_pid || a.pid == 0)
        {
            return false;
        }
        let Some(e) = self.flows.get(&id) else {
            return false;
        };
        if e.app_key.is_some() || e.flow.proto != p::L4Proto::Tcp || e.link_tls.is_some() {
            return false;
        }
        let now = Instant::now();
        let first = e.flow.first_seen_ms;
        self.legs
            .values()
            .any(|l| !l.linked && !l.closed && l.expires > now && l.first_seen_ms <= first)
    }

    fn on_proxy_active(&mut self, port: Option<u16>) {
        if port.is_none()
            && let Some(old) = self.proxy_port
        {
            self.proxy_port_linger = Some((old, Instant::now() + PROXY_PORT_LINGER));
        }
        self.proxy_port = port;
        if port.is_none() {
            self.release_held(true);
        }
    }

    fn on_proxy_link(
        &mut self,
        upstream_local: SocketAddr,
        upstream_remote: SocketAddr,
        client_local: SocketAddr,
        app: Option<p::AppRef>,
        client_hello: Option<Vec<u8>>,
    ) {
        let t = tuple(
            (upstream_local.ip(), upstream_local.port()),
            (upstream_remote.ip(), upstream_remote.port()),
        );
        let client = canon(client_local.ip(), client_local.port());
        if let Some(l) = self.legs.get_mut(&client) {
            l.linked = true;
        }
        self.mark_linked(client, Instant::now());
        let link = Link {
            app,
            tls: LinkTls::from_hello(client_hello.as_deref()),
            client,
        };
        if let Some(&id) = self.by_tuple.get(&t)
            && self.flows.contains_key(&id)
        {
            self.link_flow(id, link, None);
            return;
        }
        if self.pending_links.len() >= PROXY_PENDING_MAX {
            let now = Instant::now();
            self.pending_links.retain(|_, l| l.expires > now);
            if self.pending_links.len() >= PROXY_PENDING_MAX
                && let Some(oldest) = self
                    .pending_links
                    .iter()
                    .min_by_key(|(_, l)| l.expires)
                    .map(|(k, _)| *k)
            {
                self.pending_links.remove(&oldest);
            }
        }
        self.pending_links.insert(
            t,
            PendingLink {
                link,
                expires: Instant::now() + PROXY_LINK_TTL,
            },
        );
    }

    fn on_proxy_unlink(&mut self, client_local: SocketAddr) {
        let c = canon(client_local.ip(), client_local.port());
        let soon = Instant::now() + PROXY_UNLINK_GRACE;
        for l in self.pending_links.values_mut() {
            if l.link.client == c && l.expires > soon {
                l.expires = soon;
            }
        }
        if let Some(l) = self.legs.get_mut(&c) {
            l.closed = true;
        }
        self.unlink_client(c, Instant::now());
    }

    /// The link for flow `id` is known: apply it now if the leg's
    /// attribution is in (or there is no leg), else hold the flow until it is.
    fn link_flow(&mut self, id: u64, link: Link, held_app: Option<p::AppRef>) {
        // Wait for the leg's attribution, or briefly for the leg itself when
        // capture has not shown it yet (it may never: then the resolver's app).
        let wait = match self.legs.get(&link.client) {
            Some(l) if matches!(l.app, LegApp::Pending) => Some(PROXY_LINK_TTL),
            Some(_) => None,
            None if self.proxy_port.is_some() => Some(PROXY_LEG_WAIT),
            None => None,
        };
        let already = self.flows.get(&id).is_some_and(|e| e.app_key.is_some());
        if let Some(wait) = wait
            && !already
        {
            let h = self.held.entry(id).or_insert(Held {
                until: Instant::now() + wait,
                app: held_app,
                link: None,
            });
            h.until = h.until.min(Instant::now() + wait);
            h.link = Some(link);
            return;
        }
        let app = self.final_app(&link);
        self.apply_link(id, app, link.tls, None);
    }

    /// The leg's attributed app (pktap's effective process, as Live Flows
    /// would show without the proxy), else the proxy resolver's.
    fn final_app(&self, link: &Link) -> Option<p::AppRef> {
        match self.legs.get(&link.client).map(|l| &l.app) {
            Some(LegApp::Done(Some(a))) => Some((**a).clone()),
            _ => link.app.clone(),
        }
    }

    /// The leg at `client` was attributed: finish held flows linked to it.
    fn finish_waiting_on(&mut self, client: (IpAddr, u16)) {
        let ids: Vec<u64> = self
            .held
            .iter()
            .filter(|(_, h)| h.link.as_ref().is_some_and(|l| l.client == client))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.release_one(id);
        }
    }

    /// Ends the wait of held flow `id` with what is known now.
    fn release_one(&mut self, id: u64) {
        let Some(h) = self.held.remove(&id) else {
            return;
        };
        match h.link {
            Some(link) => {
                let app = self.final_app(&link);
                self.apply_link(id, app, link.tls, None);
            }
            None => {
                self.assign_app(id, h.app);
                self.evaluate(id, now_ms());
            }
        }
    }

    /// Makes flow `id` the client app's (`None`: unknown), with the client's
    /// TLS info, and runs the rules on it.
    fn apply_link(
        &mut self,
        id: u64,
        app: Option<p::AppRef>,
        tls: LinkTls,
        dns_name: Option<&str>,
    ) {
        self.held.remove(&id);
        let Some(e) = self.flows.get_mut(&id) else {
            return;
        };
        tls.apply(&mut e.flow, dns_name);
        e.link_tls = Some(tls);
        let new_key = convert::app_key(app.as_ref().unwrap_or(&convert::unknown_app()));
        match e.app_key.clone() {
            None => self.assign_app(id, app),
            Some(old) if old == new_key => {
                e.flow.app = Some(app.unwrap_or_else(convert::unknown_app));
                self.reattributed.push(id);
            }
            Some(old) => {
                self.unassign_app(id, &old);
                self.assign_app(id, app);
            }
        }
        self.evaluate(id, now_ms());
    }

    /// Takes flow `id` (attributed to `key`) back out of that app's totals.
    fn unassign_app(&mut self, id: u64, key: &str) {
        let Some(e) = self.flows.get_mut(&id) else {
            return;
        };
        let (cin, cout, active) = (e.credited_in, e.credited_out, e.closed_at.is_none());
        e.app_key = None;
        e.credited_in = 0;
        e.credited_out = 0;
        if let Some(a) = self.apps.get_mut(key) {
            a.bytes_in = a.bytes_in.saturating_sub(cin);
            a.bytes_out = a.bytes_out.saturating_sub(cout);
            a.flows_total = a.flows_total.saturating_sub(1);
            if active {
                a.flows_active = a.flows_active.saturating_sub(1);
            }
            self.apps_dirty.insert(key.to_owned());
        }
    }

    /// Ends the wait of held flows: all of them (`all`), or those whose wait
    /// is over.
    fn release_held(&mut self, all: bool) {
        let now = Instant::now();
        let due: Vec<u64> = self
            .held
            .iter()
            .filter(|(_, h)| all || h.until <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            self.release_one(id);
        }
    }

    /// Expires pending links, legs and held flows (called every second).
    fn expire_proxy(&mut self) {
        let now = Instant::now();
        self.pending_links.retain(|_, l| l.expires > now);
        self.release_held(false);
        self.expire_legs(now);
        self.linked_clients.retain(|_, e| e.until > now);
        if self
            .proxy_port_linger
            .is_some_and(|(_, until)| now >= until)
        {
            self.proxy_port_linger = None;
        }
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

    /// Sends every delta's fingerprint observations to `tx`. When the
    /// receiver is behind, a batch is dropped: the same evidence is heard
    /// and reported again.
    pub fn forward_observations(&mut self, tx: mpsc::Sender<Vec<Observation>>) {
        self.observations = Some(tx);
    }

    fn on_delta(&mut self, mut d: Delta) {
        self.counters = d.counters;
        if !d.observations.is_empty()
            && let Some(tx) = &self.observations
        {
            let _ = tx.try_send(std::mem::take(&mut d.observations));
        }
        let mut upserts: Vec<u64> = d.upserts.iter().map(|v| v.id).collect();
        for v in &d.upserts {
            self.apply_view(v);
        }
        let mut removed = Vec::new();
        for id in d.closed {
            if let Some(c) = self.leg_ids.get(&id)
                && let Some(l) = self.legs.get_mut(c)
            {
                l.closed = true;
            }
            self.mark_closed(id);
            let _ = self.attrib.send(AttribReq::Forget(id));
            upserts.push(id);
        }
        // Drop flows that have been closed for a while. A held flow is
        // attributed and evaluated first, so it never escapes the rules.
        let now = Instant::now();
        let purge_held: Vec<u64> = self
            .held
            .keys()
            .copied()
            .filter(|id| {
                self.flows.get(id).is_some_and(|e| {
                    e.closed_at
                        .is_some_and(|t| now.duration_since(t) >= CLOSED_VISIBLE)
                })
            })
            .collect();
        for id in purge_held {
            self.release_one(id);
        }
        let by_tuple = &mut self.by_tuple;
        let held = &mut self.held;
        self.flows.retain(|id, e| {
            let keep = e
                .closed_at
                .is_none_or(|t| now.duration_since(t) < CLOSED_VISIBLE);
            if !keep {
                removed.push(*id);
                if by_tuple.get(&e.tuple) == Some(id) {
                    by_tuple.remove(&e.tuple);
                }
                held.remove(id);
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
            self.intel_dns(e, now);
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
            self.intel_dns(&ev, now);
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

    /// Checks a flow (app known) against the threat-intel lists.
    fn intel_flow(&mut self, id: u64, now: i64) {
        if self.intel.is_empty() {
            return;
        }
        let Some(e) = self.flows.get_mut(&id) else {
            return;
        };
        let Some(app_key) = e.app_key.as_deref() else {
            return;
        };
        let alerts =
            crate::intel::flow_alerts(&self.intel, &e.flow, app_key, &mut e.intel_seen, now);
        for a in alerts {
            self.raise(a);
        }
    }

    /// Checks the names of a DNS event against the threat-intel lists.
    fn intel_dns(&mut self, e: &p::DnsEvent, now: i64) {
        for a in crate::intel::dns_alerts(&self.intel, e, now) {
            self.raise(a);
        }
    }

    /// New lists: a pointer swap, then every flow whose app is known is
    /// checked again (each flow alerts at most once per indicator).
    fn set_intel(&mut self, m: Arc<netsec_intel::Matcher>) {
        let old = std::mem::replace(&mut self.intel, m);
        // Freeing millions of entries takes a while: not on the hub's task.
        // (Outside a runtime, in unit tests, it is freed here.)
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn_blocking(move || drop(old));
        }
        let now = now_ms();
        let ids: Vec<u64> = self.flows.keys().copied().collect();
        for id in ids {
            self.intel_flow(id, now);
        }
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
        self.intel_flow(id, now);
        let Some(e) = self.flows.get(&id) else {
            return;
        };
        let f = &e.flow;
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
            HubReq::ProxyActive { port } => self.on_proxy_active(port),
            HubReq::ProxyLink {
                upstream_local,
                upstream_remote,
                client_local,
                app,
                client_hello,
            } => self.on_proxy_link(
                upstream_local,
                upstream_remote,
                client_local,
                app,
                client_hello,
            ),
            HubReq::ProxyUnlink { client_local } => self.on_proxy_unlink(client_local),
            HubReq::SetIntel(m) => self.set_intel(m),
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
                Some(r) = attrib.recv() => self.on_attrib(r),
                Some(r) = reqs.recv() => self.on_request(r),
                Some(()) = enforce_changed.recv() => self.on_enforce_changed(),
                _ = apps_tick.tick() => {
                    self.expire_proxy();
                    self.publish_apps();
                    self.flush_rules();
                }
                _ = status_tick.tick() => {
                    let s = self.status(None);
                    self.publish(Topic::Status, &ServerMessage::Status(s));
                }
            }
        }
        // Flows still waiting for a proxy link get their app and rules.
        self.release_held(true);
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
            observations: Vec::new(),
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

    // ------------------------------------------------------------ TLS inspection proxy

    /// A real ClientHello handshake message (no record header) from rustls.
    fn rustls_hello(sni: &str) -> Vec<u8> {
        use netsec_core::parse::tls::{Extract, extract_handshake};
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
        let mut rec = Vec::new();
        conn.write_tls(&mut rec).unwrap();
        match extract_handshake(&rec) {
            Extract::Done(m) => m.into_owned(),
            _ => panic!("no ClientHello"),
        }
    }

    fn client_app() -> p::AppRef {
        p::AppRef {
            name: "Client App".into(),
            pid: 4242,
            exe_path: Some("/Applications/Client.app/Contents/MacOS/Client".into()),
            ..convert::unknown_app()
        }
    }

    fn netsecd_app(pid: i32) -> p::AppRef {
        p::AppRef {
            name: "netsecd".into(),
            pid,
            exe_path: Some("/usr/local/sbin/netsecd".into()),
            ..convert::unknown_app()
        }
    }

    const UP_LOCAL: &str = "192.168.1.2:61000";
    const UP_REMOTE: &str = "93.184.216.34:443";
    const CLIENT_LOCAL: &str = "127.0.0.1:55000";

    /// netsecd's own upstream leg as capture sees it, with netsecd's hello.
    fn upstream_view(id: u64) -> FlowView {
        let l: SocketAddr = UP_LOCAL.parse().unwrap();
        let r: SocketAddr = UP_REMOTE.parse().unwrap();
        FlowView {
            local: (l.ip(), l.port()),
            remote: (r.ip(), r.port()),
            sni: Some("upstream.example".into()),
            ja4: Some("t13d_netsecd_own".into()),
            alpn: vec!["http/1.1".to_string()].into(),
            tls_version: Some(0x0304),
            ..flow_view(id, "93.184.216.34")
        }
    }

    fn link(hello: &[u8]) -> HubReq {
        link_with(hello, Some(client_app()))
    }

    fn link_with(hello: &[u8], app: Option<p::AppRef>) -> HubReq {
        HubReq::ProxyLink {
            upstream_local: UP_LOCAL.parse().unwrap(),
            upstream_remote: UP_REMOTE.parse().unwrap(),
            client_local: CLIENT_LOCAL.parse().unwrap(),
            app,
            client_hello: Some(hello.to_vec()),
        }
    }

    const LEG_ID: u64 = 100;

    /// The client's loopback leg to the proxy on 8443, as capture sees it.
    fn leg_view(hint: Option<(i32, &str)>) -> FlowView {
        let c: SocketAddr = CLIENT_LOCAL.parse().unwrap();
        FlowView {
            local: (c.ip(), c.port()),
            remote: (c.ip(), 8443),
            proc: hint.map(|(pid, name)| netsec_core::source::ProcHint {
                pid,
                comm: netsec_core::source::Comm::from_bytes(name.as_bytes()),
                epid: pid,
                ecomm: netsec_core::source::Comm::from_bytes(name.as_bytes()),
            }),
            ..flow_view(LEG_ID, "127.0.0.1")
        }
    }

    /// Attribution requests sent so far: (flow id, hint).
    fn attrib_reqs(t: &TestHub) -> Vec<(u64, Option<(i32, String)>)> {
        let mut out = Vec::new();
        while let Ok(r) = t._attrib.try_recv() {
            if let AttribReq::Flow { flow_id, hint, .. } = r {
                out.push((flow_id, hint));
            }
        }
        out
    }

    fn webkit_app() -> p::AppRef {
        p::AppRef {
            name: "com.apple.WebKit.Networking".into(),
            pid: 4243,
            exe_path: Some("/System/Library/WebKit.Networking".into()),
            ..convert::unknown_app()
        }
    }

    fn alert_rule(name: &str, m: p::RuleMatch) -> p::RuleSpec {
        p::RuleSpec {
            rule_id: None,
            name: name.into(),
            enabled: true,
            action: p::RuleAction::Alert,
            severity: p::Severity::Low,
            matcher: m,
        }
    }

    fn get_flows(hub: &mut Hub) -> Vec<p::Flow> {
        let (tx, mut rx) = oneshot::channel();
        hub.on_request(HubReq::Flows {
            filter: None,
            limit: 1000,
            reply: tx,
        });
        rx.try_recv().unwrap()
    }

    fn rule_alerts(hub: &Hub, rule_id: u64) -> usize {
        hub.alerts
            .list(100, None)
            .iter()
            .filter(|a| a.rule_id == Some(rule_id))
            .count()
    }

    #[test]
    fn proxy_link_relabels_flow_and_tls() {
        let hello = rustls_hello("client.example");
        let ch = netsec_core::parse::tls::parse_client_hello(&hello).unwrap();
        let client_ja4 = netsec_core::parse::ja4::ja4(&ch, false);
        assert_ne!(client_ja4, "t13d_netsecd_own");

        for link_first in [true, false] {
            let mut t = test_hub(p::EnforcementState::Idle, 100);
            t.hub.own_pid = 777;
            let by_ja4 = save_rule(
                &mut t.hub,
                alert_rule(
                    "client fingerprint",
                    p::RuleMatch {
                        app: Some("Client App".into()),
                        ja4: Some(client_ja4.clone()),
                        ..Default::default()
                    },
                ),
            )
            .rule_id;
            let as_netsecd = save_rule(
                &mut t.hub,
                alert_rule(
                    "netsecd",
                    p::RuleMatch {
                        app: Some("netsecd".into()),
                        ..Default::default()
                    },
                ),
            )
            .rule_id;
            let own_hello = save_rule(
                &mut t.hub,
                alert_rule(
                    "netsecd hello",
                    p::RuleMatch {
                        ja4: Some("t13d_netsecd_own".into()),
                        ..Default::default()
                    },
                ),
            )
            .rule_id;
            t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
            // The client's leg (no pktap hint; attribution finds nothing).
            t.hub.on_delta(delta(vec![leg_view(None)]));
            t.hub.on_attrib(AttribRes {
                flow_id: LEG_ID,
                app: None,
            });
            if link_first {
                t.hub.on_request(link(&hello));
                t.hub.on_delta(delta(vec![upstream_view(1)]));
            } else {
                t.hub.on_delta(delta(vec![upstream_view(1)]));
                // Attribution finds netsecd's own socket: held, not shown as netsecd.
                t.hub.on_attrib(AttribRes {
                    flow_id: 1,
                    app: Some(netsecd_app(777)),
                });
                let f = &get_flows(&mut t.hub)[0];
                assert!(f.app.is_none(), "held flow shown as {:?}", f.app);
                assert_eq!(rule_alerts(&t.hub, as_netsecd), 0);
                t.hub.on_request(link(&hello));
            }
            // A later capture update with netsecd's hello does not undo it.
            t.hub.on_delta(delta(vec![upstream_view(1)]));
            // Attribution arriving late does not undo it either.
            t.hub.on_attrib(AttribRes {
                flow_id: 1,
                app: Some(netsecd_app(777)),
            });
            let flows = get_flows(&mut t.hub);
            assert_eq!(flows.len(), 1);
            let f = &flows[0];
            assert_eq!(
                f.app.as_ref().unwrap().name,
                "Client App",
                "link_first={link_first}"
            );
            let tls = f.tls.as_ref().unwrap();
            assert_eq!(tls.ja4.as_deref(), Some(client_ja4.as_str()));
            assert_eq!(tls.sni.as_deref(), Some("client.example"));
            // Negotiated values seen by capture (the ServerHello) are kept.
            assert_eq!(tls.alpn, vec!["http/1.1".to_string()]);
            assert_eq!(tls.version.as_deref(), Some("1.3"));
            assert_eq!(f.remote_name.name.as_deref(), Some("client.example"));
            // Rules saw the client app and the client's JA4, never netsecd's.
            assert_eq!(rule_alerts(&t.hub, by_ja4), 1, "link_first={link_first}");
            assert_eq!(rule_alerts(&t.hub, as_netsecd), 0);
            assert_eq!(rule_alerts(&t.hub, own_hello), 0);
            let key = convert::app_key(&client_app());
            assert_eq!(t.hub.flows[&1].app_key.as_deref(), Some(key.as_str()));
            assert!(t.hub.apps.contains_key(&key));
            assert!(!t.hub.apps.contains_key("/usr/local/sbin/netsecd"));
        }
    }

    #[test]
    fn link_without_capture_values_uses_client_offer() {
        let hello = rustls_hello("client.example");
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_request(link(&hello));
        let mut v = upstream_view(1);
        (v.sni, v.ja4, v.tls_version, v.alpn) = (None, None, None, Default::default());
        t.hub.on_delta(delta(vec![v]));
        let tls = get_flows(&mut t.hub)[0].tls.clone().unwrap();
        assert_eq!(tls.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
        assert_eq!(tls.version.as_deref(), Some("1.3"));
    }

    /// Live Flows shows what pktap's effective process says for the client's
    /// connection (here Safari), as it would without the proxy, not the
    /// connecting helper the proxy resolved.
    #[test]
    fn proxied_flow_shows_pktap_effective_app() {
        let hello = rustls_hello("client.example");
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        let as_safari = save_rule(
            &mut t.hub,
            alert_rule(
                "safari",
                p::RuleMatch {
                    app: Some("Safari".into()),
                    ..Default::default()
                },
            ),
        )
        .rule_id;
        let as_webkit = save_rule(
            &mut t.hub,
            alert_rule(
                "webkit",
                p::RuleMatch {
                    app: Some("com.apple.WebKit.Networking".into()),
                    ..Default::default()
                },
            ),
        )
        .rule_id;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        attrib_reqs(&t);
        t.hub.on_delta(delta(vec![leg_view(Some((42, "Safari")))]));
        // The hidden leg is attributed like any flow, with its pktap hint.
        assert_eq!(
            attrib_reqs(&t),
            vec![(LEG_ID, Some((42, "Safari".to_string())))]
        );
        assert!(get_flows(&mut t.hub).is_empty());
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        // The link (helper app) arrives before the leg's attribution: still held.
        t.hub.on_request(link_with(&hello, Some(webkit_app())));
        assert!(get_flows(&mut t.hub)[0].app.is_none());
        t.hub.on_attrib(AttribRes {
            flow_id: LEG_ID,
            app: Some(safari()),
        });
        let f = &get_flows(&mut t.hub)[0];
        assert_eq!(f.app.as_ref().unwrap().name, "Safari");
        assert_eq!(rule_alerts(&t.hub, as_safari), 1);
        assert_eq!(rule_alerts(&t.hub, as_webkit), 0);

        // Link first, then the flow, then the leg's attribution.
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![leg_view(Some((42, "Safari")))]));
        t.hub.on_request(link_with(&hello, Some(webkit_app())));
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        assert!(get_flows(&mut t.hub)[0].app.is_none());
        t.hub.on_attrib(AttribRes {
            flow_id: LEG_ID,
            app: Some(safari()),
        });
        assert_eq!(
            get_flows(&mut t.hub)[0].app.as_ref().unwrap().name,
            "Safari"
        );
    }

    #[test]
    fn unresolved_client_still_linked() {
        let hello = rustls_hello("client.example");
        let ch = netsec_core::parse::tls::parse_client_hello(&hello).unwrap();
        let client_ja4 = netsec_core::parse::ja4::ja4(&ch, false);
        // The proxy could not resolve the client; the leg's attribution can.
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![leg_view(None)]));
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        t.hub.on_request(link_with(&hello, None));
        t.hub.on_attrib(AttribRes {
            flow_id: LEG_ID,
            app: Some(client_app()),
        });
        let f = &get_flows(&mut t.hub)[0];
        assert_eq!(f.app.as_ref().unwrap().name, "Client App");
        assert_eq!(
            f.tls.as_ref().unwrap().ja4.as_deref(),
            Some(client_ja4.as_str())
        );
        // Neither knows the client (no leg captured): Unknown, never netsecd,
        // and still the client's TLS info.
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_request(link_with(&hello, None));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        // Waits briefly for the leg, which never shows up.
        assert!(get_flows(&mut t.hub)[0].app.is_none());
        assert!(t.hub.held[&1].until <= Instant::now() + PROXY_LEG_WAIT);
        t.hub.held.get_mut(&1).unwrap().until = Instant::now();
        t.hub.expire_proxy();
        let f = &get_flows(&mut t.hub)[0];
        assert_eq!(f.app.as_ref().unwrap().name, "Unknown");
        assert_eq!(
            f.tls.as_ref().unwrap().ja4.as_deref(),
            Some(client_ja4.as_str())
        );
    }

    #[test]
    fn link_relabels_flow_already_attributed_to_netsecd() {
        let hello = rustls_hello("client.example");
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        // Proxy not active yet when attribution came back: assigned at once.
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        assert_eq!(
            get_flows(&mut t.hub)[0].app.as_ref().unwrap().name,
            "netsecd"
        );
        t.hub.on_request(link(&hello));
        let f = &get_flows(&mut t.hub)[0];
        assert_eq!(f.app.as_ref().unwrap().name, "Client App");
        let netsecd = &t.hub.apps["/usr/local/sbin/netsecd"];
        assert_eq!((netsecd.flows_total, netsecd.flows_active), (0, 0));
    }

    /// The usual order: the proxy's link arrives before capture shows the
    /// client's leg. The leg then counts as linked and holds nothing.
    #[test]
    fn link_before_leg_marks_linked() {
        let hello = rustls_hello("client.example");
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_request(link_with(&hello, Some(webkit_app())));
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        // The upstream flow waits briefly for the leg's pktap app.
        assert!(get_flows(&mut t.hub)[0].app.is_none());
        attrib_reqs(&t);
        t.hub.on_delta(delta(vec![leg_view(Some((42, "Safari")))]));
        assert!(t.hub.legs.values().all(|l| l.linked));
        // Attributed once, because the linked flow is waiting for it.
        assert_eq!(attrib_reqs(&t).len(), 1);
        t.hub.on_attrib(AttribRes {
            flow_id: LEG_ID,
            app: Some(safari()),
        });
        let flows = get_flows(&mut t.hub);
        assert_eq!(flows[0].app.as_ref().unwrap().name, "Safari");
        // A later netsecd-owned or unattributed flow is not held.
        let mut v = flow_view(2, "93.184.216.35");
        v.first_seen = netsec_core::Timestamp(10_000_000);
        t.hub.on_delta(delta(vec![v]));
        t.hub.on_attrib(AttribRes {
            flow_id: 2,
            app: None,
        });
        assert!(!t.hub.held.contains_key(&2));
        let flows = get_flows(&mut t.hub);
        let f2 = flows.iter().find(|f| f.id == 2).unwrap();
        assert_eq!(f2.app.as_ref().unwrap().name, "Unknown");
    }

    /// Whatever the order of the proxy's link, the captured leg and the
    /// captured upstream flow, the upstream flow shows the leg's pktap app
    /// (Safari), not the proxy resolver's (WebKit).
    #[test]
    fn link_leg_upstream_uses_pktap_app() {
        #[derive(Debug, Clone, Copy)]
        enum Step {
            Link,
            Leg,
            Up,
        }
        use Step::*;
        let hello = rustls_hello("client.example");
        for order in [[Link, Leg, Up], [Leg, Link, Up], [Link, Up, Leg]] {
            let mut t = test_hub(p::EnforcementState::Idle, 100);
            t.hub.own_pid = 777;
            t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
            for step in order {
                match step {
                    Link => t.hub.on_request(link_with(&hello, Some(webkit_app()))),
                    Leg => t.hub.on_delta(delta(vec![leg_view(Some((42, "Safari")))])),
                    Up => {
                        t.hub.on_delta(delta(vec![upstream_view(1)]));
                        t.hub.on_attrib(AttribRes {
                            flow_id: 1,
                            app: Some(netsecd_app(777)),
                        });
                    }
                }
            }
            let reqs = attrib_reqs(&t);
            assert!(
                reqs.iter().any(|r| r.0 == LEG_ID),
                "{order:?}: leg not attributed"
            );
            t.hub.on_attrib(AttribRes {
                flow_id: LEG_ID,
                app: Some(safari()),
            });
            let flows = get_flows(&mut t.hub);
            let up = flows.iter().find(|f| f.id == 1).unwrap();
            assert_eq!(up.app.as_ref().unwrap().name, "Safari", "{order:?}");
        }
    }

    /// A closed client connection is forgotten after a short grace, so a new
    /// connection that reuses the ephemeral port is not taken as linked.
    #[test]
    fn reused_client_port_after_close_not_linked() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![leg_view(None)]));
        t.hub
            .on_request(link_with(&rustls_hello("a.example"), Some(client_app())));
        let client = canon("127.0.0.1".parse().unwrap(), 55000);
        assert!(t.hub.linked_clients[&client].until > Instant::now() + PROXY_LINK_TTL);
        // The leg's closing delta does not refresh it; ProxyUnlink cuts it.
        let mut closed = leg_view(None);
        closed.state = netsec_core::flow::FlowState::Closed;
        t.hub.on_delta(delta(vec![closed]));
        assert!(t.hub.linked_clients[&client].until <= Instant::now() + PROXY_UNLINK_GRACE);
        t.hub.on_request(HubReq::ProxyUnlink {
            client_local: CLIENT_LOCAL.parse().unwrap(),
        });
        assert!(t.hub.linked_clients[&client].until <= Instant::now() + PROXY_UNLINK_GRACE);
        // After the grace, and the old leg gone, the port is reused.
        t.hub.linked_clients.get_mut(&client).unwrap().until = Instant::now();
        t.hub.legs.get_mut(&client).unwrap().expires = Instant::now();
        t.hub.expire_proxy();
        assert!(t.hub.linked_clients.is_empty());
        attrib_reqs(&t);
        let mut fresh = leg_view(None);
        fresh.id = LEG_ID + 1;
        t.hub.on_delta(delta(vec![fresh]));
        assert!(!t.hub.legs[&client].linked);
        assert_eq!(attrib_reqs(&t).len(), 1, "new connection not attributed");
        // Until the proxy links it, a later netsecd-owned flow waits.
        let mut v = upstream_view(2);
        v.first_seen = netsec_core::Timestamp(10_000_000);
        t.hub.on_delta(delta(vec![v]));
        t.hub.on_attrib(AttribRes {
            flow_id: 2,
            app: Some(netsecd_app(777)),
        });
        assert!(t.hub.held.contains_key(&2));
    }

    #[test]
    fn long_lived_leg_stays_linked() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![leg_view(None)]));
        t.hub.on_request(HubReq::ProxyLink {
            upstream_local: "192.168.1.2:61999".parse().unwrap(),
            upstream_remote: UP_REMOTE.parse().unwrap(),
            client_local: CLIENT_LOCAL.parse().unwrap(),
            app: Some(client_app()),
            client_hello: None,
        });
        t.hub.on_attrib(AttribRes {
            flow_id: LEG_ID,
            app: Some(safari()),
        });
        attrib_reqs(&t);
        let client = canon("127.0.0.1".parse().unwrap(), 55000);
        // 30 s pass with traffic: activity extends the leg.
        t.hub.legs.get_mut(&client).unwrap().expires = Instant::now();
        t.hub.on_delta(delta(vec![leg_view(None)]));
        t.hub.expire_proxy();
        assert!(t.hub.legs[&client].linked);
        // Even if the leg was dropped (idle), seeing it again keeps it linked
        // and does not attribute it again.
        t.hub.legs.get_mut(&client).unwrap().expires = Instant::now();
        t.hub.expire_proxy();
        assert!(t.hub.legs.is_empty());
        t.hub.on_delta(delta(vec![leg_view(None)]));
        assert!(t.hub.legs[&client].linked);
        assert!(attrib_reqs(&t).is_empty());
        // ... and keeps its pktap app for later links.
        assert!(matches!(&t.hub.legs[&client].app, LegApp::Done(Some(a)) if a.name == "Safari"));
        // Nothing is held because of it.
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        assert!(t.hub.held.is_empty());
        assert_eq!(
            get_flows(&mut t.hub)[0].app.as_ref().unwrap().name,
            "netsecd"
        );
    }

    #[test]
    fn own_flow_not_held_without_pending_legs() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        assert_eq!(
            get_flows(&mut t.hub)[0].app.as_ref().unwrap().name,
            "netsecd"
        );
        // A leg that was already linked does not hold later flows either.
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![leg_view(None)]));
        t.hub.on_request(HubReq::ProxyLink {
            upstream_local: "192.168.1.2:61999".parse().unwrap(),
            upstream_remote: UP_REMOTE.parse().unwrap(),
            client_local: CLIENT_LOCAL.parse().unwrap(),
            app: Some(client_app()),
            client_hello: None,
        });
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: None,
        });
        assert_eq!(
            get_flows(&mut t.hub)[0].app.as_ref().unwrap().name,
            "Unknown"
        );
        // A flow that started before the waiting leg is not held.
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        let mut leg = leg_view(None);
        leg.first_seen = netsec_core::Timestamp(5_000_000);
        t.hub.on_delta(delta(vec![leg]));
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        assert_eq!(
            get_flows(&mut t.hub)[0].app.as_ref().unwrap().name,
            "netsecd"
        );
    }

    #[test]
    fn held_flow_released_without_link() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![leg_view(None)]));
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        // Unknown results are held too (M1): rules never see netsecd's hello.
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: None,
        });
        assert!(get_flows(&mut t.hub)[0].app.is_none());
        t.hub.held.get_mut(&1).unwrap().until = Instant::now();
        t.hub.expire_proxy();
        assert_eq!(
            get_flows(&mut t.hub)[0].app.as_ref().unwrap().name,
            "Unknown"
        );
        // Other apps' flows are never held.
        t.hub.on_delta(delta(vec![flow_view(2, "93.184.216.35")]));
        t.hub.on_attrib(AttribRes {
            flow_id: 2,
            app: Some(safari()),
        });
        let flows = get_flows(&mut t.hub);
        let f2 = flows.iter().find(|f| f.id == 2).unwrap();
        assert_eq!(f2.app.as_ref().unwrap().name, "Safari");
    }

    #[test]
    fn held_flow_closed_still_evaluated() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.own_pid = 777;
        let rule = save_rule(
            &mut t.hub,
            alert_rule(
                "to example",
                p::RuleMatch {
                    ip: Some("93.184.216.34".into()),
                    ..Default::default()
                },
            ),
        )
        .rule_id;
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        t.hub.on_delta(delta(vec![leg_view(None)]));
        t.hub.on_delta(delta(vec![upstream_view(1)]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(netsecd_app(777)),
        });
        assert!(t.hub.held.contains_key(&1));
        let mut closing = delta(Vec::new());
        closing.closed = vec![1];
        t.hub.on_delta(closing);
        assert_eq!(rule_alerts(&t.hub, rule), 0);
        // Closed long enough to be purged: attributed and evaluated first.
        t.hub.flows.get_mut(&1).unwrap().closed_at =
            Some(Instant::now() - CLOSED_VISIBLE - Duration::from_secs(1));
        t.hub.on_delta(delta(Vec::new()));
        assert!(!t.hub.flows.contains_key(&1));
        assert!(t.hub.held.is_empty());
        assert_eq!(rule_alerts(&t.hub, rule), 1);
        assert_eq!(t.hub.apps["/usr/local/sbin/netsecd"].flows_total, 1);
        t.hub.on_delta(delta(Vec::new()));
        assert_eq!(rule_alerts(&t.hub, rule), 1);
    }

    #[test]
    fn pending_links_are_bounded_and_expire() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        for i in 0..(PROXY_PENDING_MAX + 10) {
            t.hub.on_request(HubReq::ProxyLink {
                upstream_local: SocketAddr::from(([192, 168, 1, 2], (i % 60000) as u16 + 1)),
                upstream_remote: SocketAddr::from(([10, 0, (i / 60000) as u8, 1], 443)),
                client_local: CLIENT_LOCAL.parse().unwrap(),
                app: Some(client_app()),
                client_hello: None,
            });
        }
        assert!(t.hub.pending_links.len() <= PROXY_PENDING_MAX);
        t.hub.on_request(HubReq::ProxyUnlink {
            client_local: CLIENT_LOCAL.parse().unwrap(),
        });
        assert!(
            t.hub
                .pending_links
                .values()
                .all(|l| l.expires <= Instant::now() + PROXY_UNLINK_GRACE)
        );
        for l in t.hub.pending_links.values_mut() {
            l.expires = Instant::now();
        }
        t.hub.expire_proxy();
        assert!(t.hub.pending_links.is_empty());
        // Legs are bounded and expire too.
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        for i in 0..(PROXY_PENDING_MAX + 10) {
            let mut v = leg_view(None);
            v.id = 10_000 + i as u64;
            v.local.1 = 1024 + i as u16;
            t.hub.on_delta(delta(vec![v]));
        }
        assert!(t.hub.legs.len() <= PROXY_PENDING_MAX);
        assert_eq!(t.hub.legs.len(), t.hub.leg_ids.len());
        for l in t.hub.legs.values_mut() {
            l.expires = Instant::now();
        }
        t.hub.expire_proxy();
        assert!(t.hub.legs.is_empty() && t.hub.leg_ids.is_empty());
    }

    #[test]
    fn loopback_proxy_leg_hidden() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_request(HubReq::ProxyActive { port: Some(8443) });
        let leg = |id: u64, local: &str, remote: &str| {
            let l: SocketAddr = local.parse().unwrap();
            let r: SocketAddr = remote.parse().unwrap();
            FlowView {
                local: (l.ip(), l.port()),
                remote: (r.ip(), r.port()),
                ..flow_view(id, "127.0.0.1")
            }
        };
        t.hub.on_delta(delta(vec![
            leg(1, "127.0.0.1:55000", "127.0.0.1:8443"),
            leg(2, "127.0.0.1:8443", "127.0.0.1:55001"),
            leg(3, "[::1]:55002", "[::1]:8443"),
            // Not the proxy: shown.
            leg(4, "127.0.0.1:55003", "127.0.0.1:53"),
        ]));
        let ids: Vec<u64> = get_flows(&mut t.hub).iter().map(|f| f.id).collect();
        assert_eq!(ids, vec![4]);
        let mut pushed = Vec::new();
        while let Ok(ev) = t.events.try_recv() {
            if ev.topic != Topic::Flows {
                continue;
            }
            if let ServerMessage::FlowsDelta(d) = serde_json::from_slice(&ev.payload).unwrap() {
                pushed.extend(d.upserts.iter().map(|f| f.id));
            }
        }
        assert_eq!(pushed, vec![4]);
        // After the proxy stops, closing legs stay hidden for a while.
        t.hub.on_request(HubReq::ProxyActive { port: None });
        t.hub
            .on_delta(delta(vec![leg(5, "127.0.0.1:55004", "127.0.0.1:8443")]));
        assert!(get_flows(&mut t.hub).iter().all(|f| f.id != 5));
    }

    // ------------------------------------------------------------ threat intel

    fn intel_matcher() -> Arc<netsec_intel::Matcher> {
        use netsec_intel::{Feed, Indicator, IndicatorKind, Store};
        let ind = |feed, kind, v: &str, threat: &str| Indicator {
            kind,
            value: v.into(),
            feed,
            threat: threat.into(),
            first_seen: None,
        };
        let mut s = Store::default();
        let r = s.record_mut(Feed::Feodo);
        r.updated_ms = Some(1_772_634_519_000);
        r.indicators = vec![ind(
            Feed::Feodo,
            IndicatorKind::Ip,
            "50.16.16.211",
            "QakBot (online, port 443)",
        )];
        let r = s.record_mut(Feed::Urlhaus);
        r.updated_ms = Some(1_772_634_519_000);
        r.indicators = vec![ind(
            Feed::Urlhaus,
            IndicatorKind::Host,
            "evil.example",
            "malware_download",
        )];
        Arc::new(netsec_intel::Matcher::new(&s))
    }

    fn intel_alerts(hub: &Hub) -> Vec<p::Finding> {
        hub.alerts
            .list(100, None)
            .into_iter()
            .filter(|a| a.tool_id == "intel.match")
            .collect()
    }

    #[test]
    fn intel_flow_to_listed_address_alerts_once_per_app() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_request(HubReq::SetIntel(intel_matcher()));
        t.hub.on_delta(delta(vec![
            flow_view(1, "50.16.16.211"),
            flow_view(2, "8.8.8.8"),
        ]));
        assert!(intel_alerts(&t.hub).is_empty(), "waits for the app");
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(safari()),
        });
        t.hub.on_attrib(AttribRes {
            flow_id: 2,
            app: Some(safari()),
        });
        let a = intel_alerts(&t.hub);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, p::Severity::High);
        assert_eq!(
            a[0].title,
            "Safari connected to an address on the Feodo Tracker list"
        );
        assert!(a[0].detail.contains("50.16.16.211"));
        assert!(a[0].detail.contains("QakBot (online, port 443)"));
        assert!(a[0].detail.contains("2026-03-04 14:28 UTC"));
        assert!(
            a[0].detail
                .contains("This is a match against a public list, not proof of infection.")
        );
        assert_eq!(a[0].data["feed"], "feodo");
        assert_eq!(a[0].data["indicator"], "50.16.16.211");
        assert_eq!(a[0].flow_id, Some(1));
        // The same flow seen again does not count twice; a new flow of the same app does.
        t.hub.on_delta(delta(vec![flow_view(1, "50.16.16.211")]));
        assert_eq!(intel_alerts(&t.hub)[0].count, 1);
        t.hub.on_delta(delta(vec![flow_view(3, "50.16.16.211")]));
        t.hub.on_attrib(AttribRes {
            flow_id: 3,
            app: Some(safari()),
        });
        let a = intel_alerts(&t.hub);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].count, 2);
        // Another app is another alert.
        t.hub.on_delta(delta(vec![flow_view(4, "50.16.16.211")]));
        t.hub.on_attrib(AttribRes {
            flow_id: 4,
            app: None,
        });
        let a = intel_alerts(&t.hub);
        assert_eq!(a.len(), 2);
        assert!(
            a.iter()
                .any(|f| f.title
                    == "An unknown app connected to an address on the Feodo Tracker list")
        );
    }

    #[test]
    fn intel_alert_title_follows_the_direction() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_request(HubReq::SetIntel(intel_matcher()));
        let mut inbound = flow_view(1, "50.16.16.211");
        inbound.direction = netsec_core::flow::Direction::Inbound;
        let mut unknown = flow_view(2, "50.16.16.211");
        unknown.direction = netsec_core::flow::Direction::Unknown;
        t.hub
            .on_delta(delta(vec![inbound, unknown, flow_view(3, "50.16.16.211")]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(safari()),
        });
        t.hub.on_attrib(AttribRes {
            flow_id: 2,
            app: None,
        });
        let a = intel_alerts(&t.hub);
        let inbound = a.iter().find(|f| f.flow_id == Some(1)).unwrap();
        assert_eq!(
            inbound.title,
            "Connection from an address on the Feodo Tracker list to Safari"
        );
        assert!(
            inbound
                .detail
                .starts_with("A connection came from 50.16.16.211 port 443 to Safari."),
            "{}",
            inbound.detail
        );
        let neutral = a.iter().find(|f| f.flow_id == Some(2)).unwrap();
        assert_eq!(
            neutral.title,
            "Connection between an unknown app and an address on the Feodo Tracker list"
        );
        // Outbound keeps the brief's wording (another app, so its own alert).
        t.hub.on_attrib(AttribRes {
            flow_id: 3,
            app: Some(p::AppRef {
                name: "Mail".into(),
                pid: 43,
                ..convert::unknown_app()
            }),
        });
        let a = intel_alerts(&t.hub);
        let out = a.iter().find(|f| f.flow_id == Some(3)).unwrap();
        assert_eq!(
            out.title,
            "Mail connected to an address on the Feodo Tracker list"
        );
        assert!(
            out.detail
                .starts_with("Mail connected to 50.16.16.211 port 443.")
        );
    }

    #[test]
    fn intel_host_from_tls_name_and_dns() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_request(HubReq::SetIntel(intel_matcher()));
        let mut v = flow_view(1, "93.184.216.34");
        v.sni = Some("www.evil.example".into());
        t.hub.on_delta(delta(vec![v.clone()]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(safari()),
        });
        assert!(intel_alerts(&t.hub).is_empty(), "no parent-domain matching");
        v.sni = Some("Evil.Example".into());
        t.hub.on_delta(delta(vec![v]));
        let a = intel_alerts(&t.hub);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, p::Severity::Medium);
        assert_eq!(a[0].title, "Safari connected to a host on the URLhaus list");
        assert!(a[0].detail.contains("compromised"));
        // A DNS query for the listed name, without an app yet.
        t.hub.on_resolver_records(
            vec![record("evil.example", &["93.184.216.34"], Decision::Allow)],
            now_ms(),
        );
        let a = intel_alerts(&t.hub);
        assert_eq!(a.len(), 2);
        assert!(a.iter().any(
            |f| f.title == "A DNS lookup matched a host on the URLhaus list"
                && f.data["source"] == "dns"
        ));
    }

    #[test]
    fn intel_swap_rechecks_open_flows_and_empty_matches_nothing() {
        let mut t = test_hub(p::EnforcementState::Idle, 100);
        t.hub.on_delta(delta(vec![flow_view(1, "50.16.16.211")]));
        t.hub.on_attrib(AttribRes {
            flow_id: 1,
            app: Some(safari()),
        });
        assert!(intel_alerts(&t.hub).is_empty());
        t.hub.on_request(HubReq::SetIntel(intel_matcher()));
        assert_eq!(intel_alerts(&t.hub).len(), 1);
        // Swapping the same lists in again does not count the flow twice.
        t.hub.on_request(HubReq::SetIntel(intel_matcher()));
        assert_eq!(intel_alerts(&t.hub)[0].count, 1);
        t.hub
            .on_request(HubReq::SetIntel(Arc::new(netsec_intel::Matcher::default())));
        t.hub.on_delta(delta(vec![flow_view(2, "50.16.16.211")]));
        t.hub.on_attrib(AttribRes {
            flow_id: 2,
            app: Some(safari()),
        });
        assert_eq!(intel_alerts(&t.hub)[0].count, 1);
    }
}
