//! The packet counter: takes parsed packets from a mirror port and counts, per in-scope device
//! and AI service, connections, DNS lookups and bytes. Pure: no I/O and no clock of its own, time
//! comes from the packets.
//!
//! Names and addresses that are not an AI service's are held in memory only as long as they are
//! needed to decide, and never leave this module.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use netsec_core::parse::dns::{AnswerData, parse_response};
use netsec_core::parse::tls::{Extract, MAX_HELLO_STREAM, extract_handshake, parse_client_hello};
use netsec_core::parse::{L4, Net, ParsedPacket, TcpFlags};
use netsec_scan::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::catalogue::Catalogue;

type Mac = [u8; 6];

const DNS: u16 = 53;
const HTTPS: u16 = 443;
const SECOND: i64 = 1_000_000;
/// An unmatched or closed connection is forgotten after this long without a packet. Also the
/// window in which the addresses of one MAC count as in use at once, and how long a MAC must be
/// silent before another one can take over its address.
const IDLE: i64 = 60 * SECOND;
/// A matched, open connection is kept longer, so a quiet one is not counted twice.
const MATCHED_IDLE: i64 = 600 * SECOND;
/// How long after the server's first data the ClientHello may still turn up.
const HELLO_GRACE: i64 = SECOND;
/// A DNS answer names a connection only if it came before the connection's first packet; this
/// much later still counts as before, because a mirror can swap packets.
const REORDER: i64 = SECOND;
/// A DNS response seen again within this time is a copy of the same packet.
const DNS_COPY: i64 = SECOND;
/// The most routers expected between two places one mirror covers. A larger TTL difference means
/// two systems with different defaults (64, 128, 255), not one packet seen twice.
const MAX_HOPS: u8 = 16;
/// So many packets in a row must come first from another MAC before the owner of an address turns
/// out to be a firewall that repeats them. More than one, because a mirror can swap a pair.
const LEADS: u8 = 2;
/// MACs watched per address besides its owner.
const MAX_RIVALS: usize = 4;
/// Segments of one ClientHello held ahead of a gap.
const MAX_AHEAD: usize = 32;
const SWEEP_EVERY: i64 = 10 * SECOND;
/// More in-scope addresses than this on one MAC at once make it a router.
const MAX_DEVICE_ADDRS: usize = 4;

/// Upper bounds on what the counter keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Open connections.
    pub connections: usize,
    /// Devices.
    pub devices: usize,
    /// Services per device.
    pub services_per_device: usize,
    /// Addresses remembered from DNS answers. Also bounds what is kept to withdraw connections
    /// named from DNS: this many server addresses, and this many (client, server address) pairs.
    pub dns_cache: usize,
    /// Bytes of unfinished ClientHellos, over all connections. A hello that needs more is missed.
    pub hello_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connections: 100_000,
            devices: 4_096,
            services_per_device: 200,
            dns_cache: 65_536,
            hello_bytes: 64 * 1024 * 1024,
        }
    }
}

/// What to count.
#[derive(Debug, Clone)]
pub struct SamplerConfig {
    /// The engagement's networks. Only devices inside them are counted.
    pub scope: Vec<Ipv4Net>,
    /// This Mac's own addresses, never counted as a device.
    pub own_macs: Vec<[u8; 6]>,
    /// Upper bounds.
    pub limits: Limits,
}

/// One device's use of one service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// Stable key: the MAC, or the IPv4 address behind a router or while the MAC is unknown.
    pub device: String,
    /// MAC address, when it identifies the device.
    #[serde(default)]
    pub mac: Option<String>,
    /// Latest IPv4 address.
    pub ip: String,
    /// Catalogue id.
    pub service_id: String,
    /// Connections.
    pub connections: u64,
    /// DNS lookups (A and AAAA).
    pub lookups: u64,
    /// Bytes of IP packets, client to server.
    pub bytes_up: u64,
    /// Bytes of IP packets, server to client.
    pub bytes_down: u64,
    /// First seen, Unix milliseconds.
    pub first_ms: i64,
    /// Last seen, Unix milliseconds.
    pub last_ms: i64,
}

/// Totals of the whole run: the only trace of traffic that is not an AI service's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Totals {
    /// Devices seen in scope.
    pub devices: u64,
    /// Connections of those devices to public addresses.
    pub connections_seen: u64,
    /// Connections counted for an AI service.
    pub connections_matched: u64,
    /// Connections and lookups not counted because a limit was reached.
    pub over_limit: u64,
    /// AI connections over IPv6 that could not be tied to a device.
    pub ipv6_unattributed: u64,
    /// Connections not counted because the address also answers for other names.
    pub shared_address: u64,
    /// Packets lost by the capture. Set by the caller.
    pub capture_dropped: u64,
}

/// Removes one or two 802.1Q/802.1ad tags from an Ethernet frame.
pub fn strip_vlan(frame: &[u8]) -> Cow<'_, [u8]> {
    const ADDRS: usize = 12;
    let tagged = |at: usize| {
        matches!(frame.get(at..at + 2), Some([0x81, 0x00] | [0x88, 0xa8])) && frame.len() >= at + 6
    };
    let mut at = ADDRS;
    while at < ADDRS + 8 && tagged(at) {
        at += 4;
    }
    if at == ADDRS {
        Cow::Borrowed(frame)
    } else {
        Cow::Owned([&frame[..ADDRS], &frame[at..]].concat())
    }
}

/// A device as the report sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Device {
    Mac(Mac),
    Ip(Ipv4Addr),
}

/// What counts are kept under. Finer than [`Device`], so the counts of a MAC that turns out to be
/// a router can still be split by address. The address is `None` for IPv6 traffic.
type Ident = (Option<Mac>, Option<Ipv4Addr>);

/// Every identity of one MAC.
fn all_of(mac: Mac) -> RangeInclusive<Ident> {
    (Some(mac), None)..=(Some(mac), Some(Ipv4Addr::BROADCAST))
}

struct MacState {
    latest: Ipv4Addr,
    /// Addresses in use, with the time of their last packet. Not kept up for a router.
    active: HashMap<Ipv4Addr, i64>,
    router: bool,
}

#[derive(Clone, Copy)]
struct Counts {
    connections: u64,
    lookups: u64,
    up: u64,
    down: u64,
    first: i64,
    last: i64,
}

impl Counts {
    fn add(&mut self, o: &Counts) {
        self.connections += o.connections;
        self.lookups += o.lookups;
        self.up += o.up;
        self.down += o.down;
        self.first = self.first.min(o.first);
        self.last = self.last.max(o.last);
    }
}

/// What a connection or lookup was counted as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Named {
    service: &'static str,
    /// The server address, for connections named only from DNS. Their counts are kept apart
    /// because they are withdrawn if the address turns out to be shared.
    by_dns: Option<IpAddr>,
}

type Services = HashMap<Named, Counts>;

fn connections(s: &Services) -> u64 {
    s.values().map(|c| c.connections).sum()
}

fn withdrawable(s: &Services) -> usize {
    s.keys().filter(|n| n.by_dns.is_some()).count()
}

/// The server's port is always 443.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ConnKey {
    client: IpAddr,
    port: u16,
    server: IpAddr,
    tcp: bool,
}

/// One TCP or UDP packet of a connection, seen from the client.
struct Segment<'a> {
    up: bool,
    len: u64,
    now: i64,
    flags: TcpFlags,
    seq: u32,
    payload: &'a [u8],
}

enum Phase {
    /// Waiting for the ClientHello.
    Hello(HelloBuf),
    /// No name of its own; waiting for a DNS answer that names the server address, and over UDP
    /// for the server's first packet.
    ByAddress,
    Matched(Named),
    /// Decided: not counted.
    Ignored,
}

struct Conn {
    phase: Phase,
    mac: Option<Mac>,
    /// Sequence number of the client's SYN.
    syn: Option<u32>,
    client_seen: bool,
    /// Time of the first data from the server.
    server_data: Option<i64>,
    /// Data went either way, so this is more than an attempt.
    data: bool,
    closed: bool,
    up: u64,
    down: u64,
    first: i64,
    last: i64,
}

impl Conn {
    fn new(tcp: bool, now: i64) -> Self {
        Conn {
            phase: if tcp {
                Phase::Hello(HelloBuf::default())
            } else {
                Phase::ByAddress
            },
            mac: None,
            syn: None,
            client_seen: false,
            server_data: None,
            data: false,
            closed: false,
            up: 0,
            down: 0,
            first: now,
            last: now,
        }
    }

    /// Bytes held of an undecided ClientHello.
    fn hello_held(&self) -> usize {
        match &self.phase {
            Phase::Hello(buf) => buf.held(),
            _ => 0,
        }
    }

    fn expired(&self, now: i64) -> bool {
        let keep = match self.phase {
            Phase::Matched(_) if !self.closed => MATCHED_IDLE,
            _ => IDLE,
        };
        now - self.last > keep
    }
}

/// The client's first bytes, put in order by sequence number.
#[derive(Default)]
struct HelloBuf {
    /// Sequence number of the first byte.
    base: Option<u32>,
    data: Vec<u8>,
    /// Segments that arrived ahead of a gap, by offset.
    ahead: BTreeMap<usize, Vec<u8>>,
}

impl HelloBuf {
    fn held(&self) -> usize {
        self.data.len() + self.ahead_bytes()
    }

    fn ahead_bytes(&self) -> usize {
        self.ahead.values().map(Vec::len).sum()
    }

    fn push(&mut self, seq: u32, mut payload: &[u8]) {
        let base = *self.base.get_or_insert(seq);
        let off = seq.wrapping_sub(base).cast_signed();
        let off = if off < 0 {
            // A retransmit from before the start.
            let skip = off.unsigned_abs() as usize;
            payload = payload.get(skip..).unwrap_or_default();
            0
        } else {
            off as usize
        };
        payload = &payload[..payload.len().min(MAX_HELLO_STREAM.saturating_sub(off))];
        if payload.is_empty() {
            return;
        }
        if off > self.data.len() {
            let room = self.ahead.len() < MAX_AHEAD || self.ahead.contains_key(&off);
            if room && self.ahead_bytes() + payload.len() <= MAX_HELLO_STREAM {
                let slot = self.ahead.entry(off).or_default();
                if slot.len() < payload.len() {
                    *slot = payload.to_vec();
                }
            }
            return;
        }
        self.join(off, payload);
        while let Some(e) = self.ahead.first_entry()
            && *e.key() <= self.data.len()
        {
            let (off, seg) = e.remove_entry();
            self.join(off, &seg);
        }
    }

    /// Appends what of `seg` is new; `off` is at most the current length.
    fn join(&mut self, off: usize, seg: &[u8]) {
        if let Some(new) = seg.get(self.data.len() - off..) {
            self.data.extend_from_slice(new);
        }
    }

    fn read(&self) -> Hello {
        match extract_handshake(&self.data) {
            Extract::Done(msg) => match parse_client_hello(&msg).and_then(|h| h.sni) {
                Some(sni) => Hello::Name(sni),
                None => Hello::Missed,
            },
            Extract::NeedMore if self.data.len() < MAX_HELLO_STREAM => Hello::NeedMore,
            Extract::NeedMore | Extract::NotTls => Hello::Missed,
        }
    }
}

enum Hello {
    NeedMore,
    Name(String),
    /// There will be no name: not a ClientHello, or one without SNI.
    Missed,
}

/// Which service a server address belongs to, from the names seen for it. Oldest entries leave
/// first.
struct AddrCache {
    cap: usize,
    tick: u64,
    entries: HashMap<IpAddr, AddrEntry>,
    by_age: BTreeMap<u64, IpAddr>,
}

#[derive(Clone, Copy)]
struct AddrEntry {
    service: Option<&'static str>,
    /// When a DNS answer first tied the address to an AI service. An SNI alone does not.
    since: Option<i64>,
    has_other_names: bool,
    tick: u64,
}

impl AddrCache {
    fn new(cap: usize) -> Self {
        AddrCache {
            cap,
            tick: 0,
            entries: HashMap::new(),
            by_age: BTreeMap::new(),
        }
    }

    /// Records that a name of `service`, or of none, stands for `addr`. `answered` is the time of
    /// the DNS answer that says so, `None` for an SNI.
    fn note(&mut self, addr: IpAddr, service: Option<&'static str>, answered: Option<i64>) {
        self.tick += 1;
        let e = self.entries.entry(addr).or_insert(AddrEntry {
            service,
            since: None,
            has_other_names: false,
            tick: self.tick,
        });
        self.by_age.remove(&e.tick);
        e.tick = self.tick;
        // A second service is another name as well.
        e.has_other_names |= service.is_none() || e.service.is_some_and(|s| Some(s) != service);
        e.service = e.service.or(service);
        if service.is_some() {
            e.since = e.since.or(answered);
        }
        self.by_age.insert(self.tick, addr);
        while self.entries.len() > self.cap
            && let Some((_, old)) = self.by_age.pop_first()
        {
            self.entries.remove(&old);
        }
    }
}

/// What the owner of an address is decided from, for one packet.
#[derive(Clone, Copy)]
struct Sight {
    now: i64,
    /// TTL or hop limit.
    ttl: u8,
    /// Hash of what a packet keeps when it is sent on. `None` when it has nothing distinctive.
    mark: Option<u64>,
}

/// The marks of the last few packets.
#[derive(Default)]
struct Recent {
    marks: [Option<u64>; 8],
    next: usize,
}

impl Recent {
    fn push(&mut self, mark: u64) {
        self.marks[self.next] = Some(mark);
        self.next = (self.next + 1) % self.marks.len();
    }

    /// Removes a mark, so a retransmit is matched with its own copy. False when it is not there.
    fn take(&mut self, mark: u64) -> bool {
        let found = self.marks.iter_mut().find(|m| **m == Some(mark));
        found.is_some_and(|m| m.take().is_some())
    }
}

/// Another MAC that sends from an owned address.
struct Rival {
    mac: Mac,
    recent: Recent,
    /// Packets in a row that came from it first and from the owner after.
    leads: u8,
}

struct Owner {
    mac: Mac,
    last: i64,
    /// Highest TTL its packets had.
    ttl: u8,
    recent: Recent,
    /// Senders with the owner's TTL, at most [`MAX_RIVALS`].
    rivals: Vec<Rival>,
}

impl Owner {
    fn new(mac: Mac, s: Sight) -> Self {
        let mut recent = Recent::default();
        if let Some(mark) = s.mark {
            recent.push(mark);
        }
        Owner {
            mac,
            last: s.now,
            ttl: s.ttl,
            recent,
            rivals: Vec::new(),
        }
    }

    /// Takes in a packet and decides whose the address is. A mirror that covers both sides of a
    /// router shows a packet twice, and either copy can be lost or come first, so one packet
    /// proves little. The higher TTL is nearer to the device. Where the TTL does not tell,
    /// because a firewall leaves it alone, the MAC that keeps being first with the same packets
    /// is the device.
    fn packet(&mut self, mac: Mac, s: Sight) -> Claim {
        if mac == self.mac {
            self.last = s.now;
            self.ttl = self.ttl.max(s.ttl);
            let Some(mark) = s.mark else {
                return Claim::Owner;
            };
            // Kept even when a rival was first: it may be a retransmit whose copies follow.
            self.recent.push(mark);
            if let Some(r) = self
                .rivals
                .iter_mut()
                .find_map(|r| r.recent.take(mark).then_some(r))
            {
                r.leads += 1;
                if r.leads >= LEADS {
                    return Claim::GoesTo(r.mac);
                }
            }
            return Claim::Owner;
        }
        // After a silence it may be another device that was given the address.
        if s.now - self.last > IDLE {
            return Claim::Free;
        }
        if s.ttl > self.ttl && s.ttl - self.ttl <= MAX_HOPS {
            return Claim::GoesTo(mac);
        }
        if s.ttl == self.ttl
            && let Some(mark) = s.mark
        {
            let at = self.rivals.iter().position(|r| r.mac == mac);
            let at = at.unwrap_or_else(|| {
                if self.rivals.len() >= MAX_RIVALS {
                    self.rivals.remove(0);
                }
                self.rivals.push(Rival {
                    mac,
                    recent: Recent::default(),
                    leads: 0,
                });
                self.rivals.len() - 1
            });
            if self.recent.take(mark) {
                self.rivals[at].leads = 0;
            } else {
                self.rivals[at].recent.push(mark);
            }
        }
        Claim::Copy
    }
}

/// What a packet says about who has its source address.
enum Claim {
    /// The sender has it already.
    Owner,
    /// The owner has been silent: the sender takes it over.
    Free,
    /// A routed copy: the owner keeps the address.
    Copy,
    /// The owner is a router that sent on this MAC's packets: the address goes to that MAC, with
    /// what was counted for it.
    GoesTo(Mac),
}

struct DnsNamed {
    service: &'static str,
    /// Its connections were withdrawn, and no more are counted.
    shared: bool,
}

/// The counter. Feed it packets with [`Sampler::packet`].
pub struct Sampler {
    cfg: SamplerConfig,
    cat: &'static Catalogue,
    totals: Totals,
    devices: HashSet<Device>,
    macs: HashMap<Mac, MacState>,
    /// The MAC an address belongs to.
    owner: HashMap<Ipv4Addr, Owner>,
    /// The same for IPv6, to tell whose a DNS response is.
    owner6: HashMap<Ipv6Addr, Owner>,
    /// This Mac's own addresses, with the last time it sent from them.
    own_ips: HashMap<IpAddr, i64>,
    counts: BTreeMap<Ident, Services>,
    /// How many entries of `counts` can still be withdrawn.
    withdrawable: usize,
    /// Server addresses that named a connection from DNS. Outlives the DNS cache.
    dns_named: HashMap<IpAddr, DnsNamed>,
    /// Lookups just counted, by client address, port and transaction id.
    recent_lookups: HashMap<(IpAddr, u16, u16), i64>,
    conns: HashMap<ConnKey, Conn>,
    /// [`Conn::hello_held`] summed over `conns`.
    hello_held: usize,
    /// Connections refused at the limit, with their last packet, so each is counted once.
    refused: HashMap<ConnKey, i64>,
    addrs: AddrCache,
    next_sweep: i64,
}

/// Counts only: no name or address may reach a log line.
impl fmt::Debug for Sampler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sampler")
            .field("totals", &self.totals())
            .field("open_connections", &self.conns.len())
            .field("dns_cache", &self.addrs.entries.len())
            .finish_non_exhaustive()
    }
}

impl Sampler {
    /// An empty counter.
    pub fn new(cfg: SamplerConfig, cat: &'static Catalogue) -> Self {
        Sampler {
            addrs: AddrCache::new(cfg.limits.dns_cache),
            cfg,
            cat,
            totals: Totals::default(),
            devices: HashSet::new(),
            macs: HashMap::new(),
            owner: HashMap::new(),
            owner6: HashMap::new(),
            own_ips: HashMap::new(),
            counts: BTreeMap::new(),
            withdrawable: 0,
            dns_named: HashMap::new(),
            recent_lookups: HashMap::new(),
            conns: HashMap::new(),
            hello_held: 0,
            refused: HashMap::new(),
            next_sweep: 0,
        }
    }

    /// Counts one packet.
    pub fn packet(&mut self, p: &ParsedPacket<'_>) {
        let Net::Ip { src, dst, len, .. } = p.net else {
            return;
        };
        let now = p.meta.ts.0;
        let (tcp, sport, dport, flags, seq, payload) = match p.l4 {
            L4::Tcp {
                sport,
                dport,
                flags,
                seq,
                payload,
            } => (true, sport, dport, flags, seq, payload),
            L4::Udp {
                sport,
                dport,
                payload,
            } => (false, sport, dport, TcpFlags::default(), 0, payload),
            _ => return,
        };
        if now >= self.next_sweep {
            self.sweep(now);
            self.next_sweep = now + SWEEP_EVERY;
        }
        if let Some(mac) = p.src_mac {
            // TTL or hop limit, straight from the IP header.
            let at = if src.is_ipv4() { 8 } else { 7 };
            let ttl = p.net_bytes.get(at).copied().unwrap_or(0);
            let syn = flags.has(TcpFlags::SYN);
            let mark = (syn || !payload.is_empty()).then(|| {
                // Not the sequence number or the options: firewalls rewrite them.
                let start = &payload[..payload.len().min(64)];
                let mut h = DefaultHasher::new();
                (dst, tcp, sport, dport, syn, payload.len(), start).hash(&mut h);
                h.finish()
            });
            self.sender(mac, src, dport, Sight { now, ttl, mark });
        }
        if sport == DNS {
            self.dns(src, dst, dport, tcp, payload, now);
            return;
        }
        // The client is the in-scope side of a connection to a public server.
        let known_client = |ip| match ip {
            IpAddr::V4(ip) => self.in_scope(ip),
            IpAddr::V6(_) => true,
        };
        let up = if dport == HTTPS && known_client(src) && is_public(dst) {
            true
        } else if sport == HTTPS && known_client(dst) && is_public(src) {
            false
        } else {
            return;
        };
        let (client, port, server) = if up {
            (src, sport, dst)
        } else {
            (dst, dport, src)
        };
        if self.own_ips.contains_key(&client) {
            return;
        }
        let key = ConnKey {
            client,
            port,
            server,
            tcp,
        };
        let seg = Segment {
            up,
            len: u64::from(len),
            now,
            flags,
            seq,
            payload,
        };
        // An IPv4 address has one owner, whichever MAC a copy of the packet came from.
        let mac = match client {
            IpAddr::V4(ip) => self.owner.get(&ip).map(|o| o.mac),
            IpAddr::V6(_) => p.src_mac.filter(|_| up),
        };
        self.connection(key, mac, &seg);
    }

    /// One row per device and service, ordered by device.
    pub fn rows(&self) -> Vec<Row> {
        let mut merged: BTreeMap<(Device, &'static str), Counts> = BTreeMap::new();
        for (&ident, services) in &self.counts {
            let Some(device) = self.device(ident) else {
                continue;
            };
            for (named, c) in services {
                merged
                    .entry((device, named.service))
                    .and_modify(|e| e.add(c))
                    .or_insert(*c);
            }
        }
        merged
            .into_iter()
            .map(|((device, id), c)| {
                let (mac, ip) = match device {
                    Device::Mac(m) => (Some(mac_text(&m)), self.macs.get(&m).map(|s| s.latest)),
                    Device::Ip(ip) => (None, Some(ip)),
                };
                let ip = ip.map(|ip| ip.to_string()).unwrap_or_default();
                Row {
                    device: mac.clone().unwrap_or_else(|| ip.clone()),
                    mac,
                    ip,
                    service_id: id.to_owned(),
                    connections: c.connections,
                    lookups: c.lookups,
                    bytes_up: c.up,
                    bytes_down: c.down,
                    first_ms: c.first / 1000,
                    last_ms: c.last / 1000,
                }
            })
            .collect()
    }

    /// The run's totals so far.
    pub fn totals(&self) -> Totals {
        Totals {
            devices: self.devices.len() as u64,
            ..self.totals
        }
    }

    /// True once a router was seen: some devices are identified by address only.
    pub fn by_address_only(&self) -> bool {
        self.macs.values().any(|m| m.router)
    }

    fn in_scope(&self, ip: Ipv4Addr) -> bool {
        self.cfg.scope.iter().any(|n| n.contains(ip))
    }

    /// The MAC of a known device, not of a router.
    fn is_device_mac(&self, mac: &Mac) -> bool {
        self.macs.get(mac).is_some_and(|s| !s.router)
    }

    /// The device counts belong to. `None` for a router's IPv6 traffic.
    fn device(&self, (mac, ip): Ident) -> Option<Device> {
        match mac {
            Some(m) if !self.macs.get(&m).is_some_and(|s| s.router) => Some(Device::Mac(m)),
            _ => ip.map(Device::Ip),
        }
    }

    /// Takes a place for a device. False when the limit is reached.
    fn admit(&mut self, d: Device) -> bool {
        self.devices.contains(&d)
            || (self.devices.len() < self.cfg.limits.devices && self.devices.insert(d))
    }

    /// Takes in who sent a packet from `src`.
    fn sender(&mut self, mac: Mac, src: IpAddr, dport: u16, s: Sight) {
        let now = s.now;
        if self.cfg.own_macs.contains(&mac) {
            // Only as a client: with internet sharing on, this Mac also passes on servers' packets.
            let client = match src {
                IpAddr::V4(ip) => self.in_scope(ip),
                IpAddr::V6(_) => dport == DNS || dport == HTTPS,
            };
            if client
                && self.own_ips.insert(src, now).is_none()
                && let IpAddr::V4(ip) = src
            {
                self.forget_own(ip, s);
            }
            return;
        }
        if let Some(last) = self.own_ips.get(&src) {
            if now - *last <= IDLE {
                return;
            }
            self.own_ips.remove(&src);
        }
        match src {
            IpAddr::V4(ip) if self.in_scope(ip) => {
                let Some(o) = self.owner.get_mut(&ip) else {
                    self.learn(mac, ip, s);
                    return;
                };
                let from = o.mac;
                match o.packet(mac, s) {
                    Claim::Owner | Claim::Free => self.learn(mac, ip, s),
                    Claim::Copy => {}
                    Claim::GoesTo(to) => self.reclaim(from, to, ip, s),
                }
            }
            IpAddr::V6(ip) if dport == DNS && self.is_device_mac(&mac) => {
                let to = match self.owner6.get_mut(&ip).map(|o| o.packet(mac, s)) {
                    Some(Claim::Owner | Claim::Copy) => return,
                    Some(Claim::GoesTo(to)) => to,
                    Some(Claim::Free) | None => mac,
                };
                // Every response follows a query, so a cleared map fills itself again.
                if self.owner6.len() >= self.cfg.limits.devices.saturating_mul(4) {
                    self.owner6.clear();
                }
                self.owner6.insert(ip, Owner::new(to, s));
            }
            _ => {}
        }
    }

    /// Moves `ip` from the router `from` to the device `to`, with its counts and connections.
    fn reclaim(&mut self, from: Mac, to: Mac, ip: Ipv4Addr, s: Sight) {
        let counts = self.detach(from, ip);
        self.learn(to, ip, s);
        // At the device limit `to` can be refused. The counts then stay where they were.
        let moved = self.owner.get(&ip).is_some_and(|o| o.mac == to);
        if moved {
            for (key, c) in &mut self.conns {
                if key.client == IpAddr::V4(ip) && c.mac == Some(from) {
                    c.mac = Some(to);
                }
            }
        }
        if let Some(counts) = counts {
            let mac = if moved { to } else { from };
            let mac = self.macs.contains_key(&mac).then_some(mac);
            self.give((mac, Some(ip)), counts);
        }
    }

    /// Takes `ip` away from `mac` and returns what was counted for it. A MAC left with nothing is
    /// no device.
    fn detach(&mut self, mac: Mac, ip: Ipv4Addr) -> Option<Services> {
        let counts = self.take((Some(mac), Some(ip)));
        self.owner.remove(&ip);
        let router = match self.macs.get_mut(&mac) {
            Some(s) => {
                s.active.remove(&ip);
                s.router
            }
            None => return counts,
        };
        if router {
            let elsewhere = self
                .counts
                .keys()
                .any(|&(m, i)| i == Some(ip) && self.device((m, i)) == Some(Device::Ip(ip)));
            if !elsewhere {
                self.devices.remove(&Device::Ip(ip));
            }
        }
        let owned = self.owner.iter().filter(|(_, o)| o.mac == mac);
        let latest = owned.max_by_key(|(_, o)| o.last).map(|(ip, _)| *ip);
        let mut counted = self.counts.range(all_of(mac)).map(|((_, ip), _)| *ip);
        let left = latest.or_else(|| counted.clone().find_map(|ip| ip));
        if left.is_none() && counted.next().is_none() {
            self.macs.remove(&mac);
            self.devices.remove(&Device::Mac(mac));
        } else if let (Some(ip), Some(s)) = (left, self.macs.get_mut(&mac)) {
            s.latest = ip;
        }
        counts
    }

    /// Adds counts to those of an identity.
    fn give(&mut self, ident: Ident, counts: Services) {
        let row = self.counts.entry(ident).or_default();
        let before = withdrawable(row);
        for (named, c) in counts {
            row.entry(named).and_modify(|e| e.add(&c)).or_insert(c);
        }
        self.withdrawable += withdrawable(row) - before;
    }

    /// Removes the counts of an identity.
    fn take(&mut self, ident: Ident) -> Option<Services> {
        let s = self.counts.remove(&ident)?;
        self.withdrawable -= withdrawable(&s);
        Some(s)
    }

    /// `ip` is this Mac's: what was counted for the address alone, or for a router that sent on
    /// this Mac's packets, was its own.
    fn forget_own(&mut self, ip: Ipv4Addr, s: Sight) {
        let counts = match self.owner.get(&ip) {
            None => {
                self.devices.remove(&Device::Ip(ip));
                self.take((None, Some(ip)))
            }
            // Two systems do not use one address at the same time, so a MAC that just did, with
            // this TTL or a few hops less, sent on this Mac's packets.
            Some(o) => {
                let mac = o.mac;
                let hops = s.ttl.checked_sub(o.ttl);
                let copied = s.now - o.last <= IDLE && hops.is_some_and(|n| n <= MAX_HOPS);
                if copied { self.detach(mac, ip) } else { None }
            }
        };
        if let Some(counts) = counts {
            self.totals.connections_matched -= connections(&counts);
        }
    }

    /// `mac` sent from the in-scope address `ip`, which is free or its own.
    fn learn(&mut self, mac: Mac, ip: Ipv4Addr, s: Sight) {
        // Counted by address only so far: that device now gets its MAC.
        if !self.owner.contains_key(&ip)
            && self.devices.remove(&Device::Ip(ip))
            && let Some(early) = self.take((None, Some(ip)))
        {
            self.give((Some(mac), Some(ip)), early);
        }
        if !self.macs.contains_key(&mac) {
            if !self.admit(Device::Mac(mac)) {
                // Not the previous device's address any more.
                self.owner.remove(&ip);
                return;
            }
            let state = MacState {
                latest: ip,
                active: HashMap::new(),
                router: false,
            };
            self.macs.insert(mac, state);
        }
        let Some(state) = self.macs.get_mut(&mac) else {
            return;
        };
        state.latest = ip;
        if !state.router {
            if state.active.insert(ip, s.now).is_none() {
                state.active.retain(|_, last| s.now - *last <= IDLE);
                if state.active.len() > MAX_DEVICE_ADDRS {
                    self.split_router(mac);
                }
            }
        } else if !self.admit(Device::Ip(ip)) {
            self.owner.remove(&ip);
            return;
        }
        // An owner keeps its history.
        if self.owner.get(&ip).is_none_or(|o| o.mac != mac) {
            self.owner.insert(ip, Owner::new(mac, s));
        }
    }

    /// `mac` is a router: each address it sent from becomes its own device. These devices were
    /// all seen already, so none is refused here, even at the device limit.
    fn split_router(&mut self, mac: Mac) {
        let Some(state) = self.macs.get_mut(&mac) else {
            return;
        };
        state.router = true;
        let active = std::mem::take(&mut state.active);
        self.devices.remove(&Device::Mac(mac));
        let counted = self
            .counts
            .range(all_of(mac))
            .filter_map(|((_, ip), _)| *ip);
        self.devices
            .extend(counted.chain(active.into_keys()).map(Device::Ip));
        // Behind a router IPv6 cannot be tied to a device.
        if let Some(v6) = self.take((Some(mac), None)) {
            let n = connections(&v6);
            self.totals.connections_matched -= n;
            self.totals.ipv6_unattributed += n;
        }
    }

    /// Adds to a row, creating it if the limits allow. False when they do not.
    fn credit(&mut self, ident: Ident, named: Named, c: Counts) -> bool {
        let Some(device) = self.device(ident) else {
            return false;
        };
        if !self.devices.contains(&device) {
            return false;
        }
        if let Some(row) = self.row_mut(ident, named) {
            row.add(&c);
            return true;
        }
        let siblings = match (device, ident.0) {
            (Device::Mac(_), Some(mac)) => all_of(mac),
            _ => ident..=ident,
        };
        let have: HashSet<&str> = self
            .counts
            .range(siblings)
            .flat_map(|(_, s)| s.keys().map(|n| n.service))
            .collect();
        if !have.contains(named.service) && have.len() >= self.cfg.limits.services_per_device {
            return false;
        }
        if let Some(addr) = named.by_dns {
            let cap = self.cfg.limits.dns_cache;
            let known = self.dns_named.contains_key(&addr);
            if self.withdrawable >= cap || (!known && self.dns_named.len() >= cap) {
                return false;
            }
            self.dns_named.entry(addr).or_insert(DnsNamed {
                service: named.service,
                shared: false,
            });
            self.withdrawable += 1;
        }
        self.counts.entry(ident).or_default().insert(named, c);
        true
    }

    fn row_mut(&mut self, ident: Ident, named: Named) -> Option<&mut Counts> {
        self.counts.get_mut(&ident)?.get_mut(&named)
    }

    /// Records a name seen for a server address. A name of anything but the service that its
    /// connections were counted for withdraws those that only DNS had named.
    fn note(&mut self, addr: IpAddr, service: Option<&'static str>, answered: Option<i64>) {
        self.addrs.note(addr, service, answered);
        let Some(d) = self.dns_named.get_mut(&addr) else {
            return;
        };
        if d.shared || service == Some(d.service) {
            return;
        }
        d.shared = true;
        // Goes through all counts, but at most once per address.
        let mut withdrawn = 0;
        self.counts.retain(|_, services| {
            services.retain(|named, c| {
                let keep = named.by_dns != Some(addr);
                if !keep {
                    withdrawn += c.connections;
                    self.withdrawable -= 1;
                }
                keep
            });
            !services.is_empty()
        });
        self.totals.connections_matched -= withdrawn;
        self.totals.shared_address += withdrawn;
    }

    fn dns(&mut self, src: IpAddr, dst: IpAddr, port: u16, tcp: bool, payload: &[u8], now: i64) {
        // An out-of-scope device's answers are not looked at. IPv6 has no scope to check.
        if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst)
            && !self.in_scope(s)
            && !self.in_scope(d)
        {
            return;
        }
        if !tcp {
            self.dns_message(payload, dst, port, now);
            return;
        }
        // Over TCP each message has a length in front. Only whole messages in one segment are
        // read.
        let mut rest = payload;
        while let Some((len, tail)) = rest.split_first_chunk::<2>() {
            let Some((msg, next)) = tail.split_at_checked(usize::from(u16::from_be_bytes(*len)))
            else {
                return;
            };
            self.dns_message(msg, dst, port, now);
            rest = next;
        }
    }

    fn dns_message(&mut self, msg: &[u8], dst: IpAddr, port: u16, now: i64) {
        let (Some(r), Some(id)) = (parse_response(msg), msg.first_chunk::<2>()) else {
            return;
        };
        // Any name in the CNAME chain ties the whole answer to the service.
        let cat = self.cat;
        let targets = r.answers.iter().filter_map(|a| match &a.data {
            AnswerData::Cname(c) => Some(c),
            AnswerData::Addr(_) => None,
        });
        let service = std::iter::once(&r.query)
            .chain(r.answers.iter().map(|a| &a.name))
            .chain(targets)
            .find_map(|n| cat.match_name(n))
            .map(|s| s.id.as_str());
        for a in &r.answers {
            if let AnswerData::Addr(addr) = a.data
                && is_public(addr)
            {
                self.note(addr, service, Some(now));
            }
        }
        // Clients ask for A and AAAA; each response is one lookup.
        let Some(service) = service.filter(|_| matches!(r.qtype.as_str(), "A" | "AAAA")) else {
            return;
        };
        let ident = match dst {
            IpAddr::V4(ip) if self.in_scope(ip) && !self.own_ips.contains_key(&dst) => {
                self.address_ident(ip, None)
            }
            IpAddr::V6(ip) => match self.owner6.get(&ip) {
                Some(o) if self.is_device_mac(&o.mac) => (Some(o.mac), None),
                _ => return,
            },
            IpAddr::V4(_) => return,
        };
        // The same response again, from the other side of a router.
        let copy = self
            .recent_lookups
            .get(&(dst, port, u16::from_be_bytes(*id)));
        if copy.is_some_and(|t| now - t <= DNS_COPY) {
            return;
        }
        if self.recent_lookups.len() >= self.cfg.limits.dns_cache {
            self.recent_lookups.clear();
        }
        self.recent_lookups
            .insert((dst, port, u16::from_be_bytes(*id)), now);
        let named = Named {
            service,
            by_dns: None,
        };
        let lookup = Counts {
            connections: 0,
            lookups: 1,
            up: 0,
            down: 0,
            first: now,
            last: now,
        };
        if !self.credit(ident, named, lookup) {
            self.totals.over_limit += 1;
        }
    }

    /// Who an in-scope address is, taking a place for it while its MAC is unknown.
    fn address_ident(&mut self, ip: Ipv4Addr, mac: Option<Mac>) -> Ident {
        let mac = mac.or_else(|| self.owner.get(&ip).map(|o| o.mac));
        if mac.is_none() {
            self.admit(Device::Ip(ip));
        }
        (mac, Some(ip))
    }

    /// Who a connection's client is. `None` for IPv6 from an unknown MAC.
    fn client_ident(&mut self, client: IpAddr, mac: Option<Mac>) -> Option<Ident> {
        match client {
            IpAddr::V4(ip) => Some(self.address_ident(ip, mac)),
            IpAddr::V6(_) => mac
                .filter(|m| self.is_device_mac(m))
                .map(|m| (Some(m), None)),
        }
    }

    fn connection(&mut self, key: ConnKey, mac: Option<Mac>, seg: &Segment<'_>) {
        let syn = seg.up && seg.flags.has(TcpFlags::SYN) && !seg.flags.has(TcpFlags::ACK);
        let mut conn = self.conns.remove(&key);
        if let Some(c) = &mut conn {
            self.hello_held -= c.hello_held();
            let reused = syn && c.client_seen && c.syn != Some(seg.seq);
            if reused || c.expired(seg.now) {
                self.finish(&key, c);
                conn = None;
            }
        }
        let mut c = match conn {
            Some(c) => c,
            None => match self.open(&key, mac, seg) {
                Some(c) => c,
                None => return,
            },
        };
        c.last = c.last.max(seg.now);
        if seg.up {
            c.client_seen = true;
            c.mac = c.mac.or(mac);
            c.up += seg.len;
        } else {
            c.down += seg.len;
            if !seg.payload.is_empty() {
                c.server_data.get_or_insert(seg.now);
            }
        }
        c.data |= !seg.payload.is_empty();
        c.closed |= seg.flags.has(TcpFlags::FIN) || seg.flags.has(TcpFlags::RST);
        if syn {
            c.syn = Some(seg.seq);
        }
        if let Phase::Matched(named) = c.phase {
            if let Some(ident) = self.client_ident(key.client, c.mac)
                && let Some(row) = self.row_mut(ident, named)
            {
                if seg.up {
                    row.up += seg.len;
                } else {
                    row.down += seg.len;
                }
                row.last = row.last.max(seg.now);
            }
        } else {
            self.name(&key, &mut c, syn, seg);
        }
        self.hello_held += c.hello_held();
        self.conns.insert(key, c);
    }

    /// A connection seen for the first time. `None` when it is not followed.
    fn open(&mut self, key: &ConnKey, mac: Option<Mac>, seg: &Segment<'_>) -> Option<Conn> {
        let known = self.client_ident(key.client, mac).is_some();
        // IPv6 from an unknown MAC: only its ClientHello matters, for one total. An inbound
        // packet says nothing about whose connection it is.
        if !known && !(seg.up && key.tcp) {
            return None;
        }
        if let Some(last) = self.refused.get_mut(key) {
            *last = seg.now;
            return None;
        }
        if known {
            self.totals.connections_seen += 1;
        }
        if self.conns.len() >= self.cfg.limits.connections {
            self.totals.over_limit += 1;
            if self.refused.len() < self.cfg.limits.connections {
                self.refused.insert(*key, seg.now);
            }
            return None;
        }
        Some(Conn::new(key.tcp, seg.now))
    }

    /// Tries to name an undecided connection after a packet.
    fn name(&mut self, key: &ConnKey, c: &mut Conn, syn: bool, seg: &Segment<'_>) {
        if let Phase::Hello(buf) = &mut c.phase {
            // A SYN takes one sequence number.
            let start = seg.seq.wrapping_add(u32::from(syn));
            if syn {
                buf.base = Some(start);
            }
            let mut hello = Hello::NeedMore;
            if seg.up && !seg.payload.is_empty() {
                buf.push(start, seg.payload);
                hello = buf.read();
                if matches!(hello, Hello::NeedMore)
                    && self.hello_held + buf.held() > self.cfg.limits.hello_bytes
                {
                    hello = Hello::Missed;
                }
            }
            match hello {
                Hello::Name(sni) => {
                    let cat = self.cat;
                    let service = cat.match_name(&sni).map(|s| s.id.as_str());
                    // One more name for this address, as good as a DNS answer to tell whether it
                    // is shared.
                    self.note(key.server, service, None);
                    match service {
                        Some(service) => self.matched(
                            key,
                            c,
                            Named {
                                service,
                                by_dns: None,
                            },
                        ),
                        None => c.phase = Phase::Ignored,
                    }
                }
                Hello::Missed => c.phase = Phase::ByAddress,
                // The server only sends data after a whole ClientHello.
                Hello::NeedMore => {
                    if c.server_data.is_some_and(|t| seg.now - t > HELLO_GRACE) {
                        c.phase = Phase::ByAddress;
                    }
                }
            }
        }
        if matches!(c.phase, Phase::ByAddress) {
            self.by_address(key, c);
        }
    }

    /// Names a connection from the DNS answers seen before it started, when they are clear.
    fn by_address(&mut self, key: &ConnKey, c: &mut Conn) {
        if self.client_ident(key.client, c.mac).is_none() {
            c.phase = Phase::Ignored;
            return;
        }
        // Without an answer a UDP packet is only an attempt, for example one that the client's
        // firewall blocks. It is forgotten uncounted if none comes.
        if !key.tcp && c.down == 0 {
            return;
        }
        let start = c.first + REORDER;
        let entry = self.addrs.entries.get(&key.server);
        let before = entry.and_then(|e| {
            let service = e.service.filter(|_| e.since.is_some_and(|t| t <= start))?;
            Some((service, e.has_other_names))
        });
        // Withdrawn before: shared, even if the cache has forgotten why.
        let before = match self.dns_named.get(&key.server) {
            Some(d) if d.shared => Some((d.service, true)),
            _ => before,
        };
        match before {
            Some((_, true)) => {
                self.totals.shared_address += 1;
                c.phase = Phase::Ignored;
            }
            Some((service, false)) => self.matched(
                key,
                c,
                Named {
                    service,
                    by_dns: Some(key.server),
                },
            ),
            // An answer from now on is too late.
            None if c.last > start => c.phase = Phase::Ignored,
            None => {}
        }
    }

    fn matched(&mut self, key: &ConnKey, c: &mut Conn, named: Named) {
        c.phase = Phase::Ignored;
        let Some(ident) = self.client_ident(key.client, c.mac) else {
            self.totals.ipv6_unattributed += 1;
            return;
        };
        let counts = Counts {
            connections: 1,
            lookups: 0,
            up: c.up,
            down: c.down,
            first: c.first,
            last: c.last,
        };
        if self.credit(ident, named, counts) {
            self.totals.connections_matched += 1;
            c.mac = ident.0;
            c.phase = Phase::Matched(named);
        } else {
            self.totals.over_limit += 1;
        }
    }

    /// Last chance to name a connection that is about to be forgotten: its ClientHello was missed
    /// and too few packets followed to notice.
    fn finish(&mut self, key: &ConnKey, c: &mut Conn) {
        let own = self.own_ips.contains_key(&key.client);
        if matches!(c.phase, Phase::Hello(_)) && c.data && !own {
            self.by_address(key, c);
        }
    }

    fn sweep(&mut self, now: i64) {
        let expired: Vec<(ConnKey, Conn)> = self.conns.extract_if(|_, c| c.expired(now)).collect();
        for (key, mut c) in expired {
            self.hello_held -= c.hello_held();
            self.finish(&key, &mut c);
        }
        self.refused.retain(|_, last| now - *last <= IDLE);
        self.recent_lookups.retain(|_, t| now - *t <= DNS_COPY);
    }
}

/// Not private, loopback, link-local, multicast or unspecified.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_unspecified())
        }
        IpAddr::V6(a) => {
            !(a.is_unique_local()
                || a.is_loopback()
                || a.is_unicast_link_local()
                || a.is_multicast()
                || a.is_unspecified())
        }
    }
}

fn mac_text(m: &Mac) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::{Kind, Service};
    use netsec_core::Timestamp;
    use netsec_core::parse::parse_packet;
    use netsec_core::source::{IfaceId, LinkType, PacketMeta};
    use std::net::Ipv6Addr;

    const DEV: Mac = [2, 0, 0, 0, 0, 1];
    const DEV2: Mac = [2, 0, 0, 0, 0, 2];
    const GW: Mac = [2, 0, 0, 0, 0, 0xfe];
    const IP: [u8; 4] = [192, 168, 1, 10];
    const RESOLVER: [u8; 4] = [192, 168, 1, 1];
    const SRV: [u8; 4] = [93, 184, 215, 14];
    const V6_DEV: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    const V6_SRV: [u8; 16] = [0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const RST: u8 = 0x04;

    fn cat() -> &'static Catalogue {
        let svc = |id: &str, domain: &str| Service {
            id: id.into(),
            name: id.into(),
            vendor: "v".into(),
            kind: Kind::Chat,
            domains: vec![domain.into()],
            source: "https://example.ai".into(),
        };
        Box::leak(Box::new(Catalogue {
            version: "t".into(),
            status: "t".into(),
            services: vec![svc("a.chat", "chat.test"), svc("b.api", "api.test")],
        }))
    }

    fn eth(src: Mac, ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut f = vec![2, 9, 9, 9, 9, 9];
        f.extend(src);
        f.extend(ethertype.to_be_bytes());
        f.extend(body);
        f
    }

    fn v4(mac: Mac, src: [u8; 4], dst: [u8; 4], (proto, l4): (u8, Vec<u8>)) -> Vec<u8> {
        let mut h = vec![0x45, 0];
        h.extend((20 + l4.len() as u16).to_be_bytes());
        h.extend([0, 0, 0, 0, 64, proto, 0, 0]);
        h.extend(src);
        h.extend(dst);
        h.extend(l4);
        eth(mac, 0x0800, &h)
    }

    fn v6(mac: Mac, src: [u8; 16], dst: [u8; 16], (proto, l4): (u8, Vec<u8>)) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0];
        h.extend((l4.len() as u16).to_be_bytes());
        h.extend([proto, 64]);
        h.extend(src);
        h.extend(dst);
        h.extend(l4);
        eth(mac, 0x86dd, &h)
    }

    fn tcp(sport: u16, dport: u16, seq: u32, flags: u8, payload: &[u8]) -> (u8, Vec<u8>) {
        let mut t = Vec::new();
        t.extend(sport.to_be_bytes());
        t.extend(dport.to_be_bytes());
        t.extend(seq.to_be_bytes());
        t.extend([0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend(payload);
        (6, t)
    }

    fn udp(sport: u16, dport: u16, payload: &[u8]) -> (u8, Vec<u8>) {
        let mut u = Vec::new();
        u.extend(sport.to_be_bytes());
        u.extend(dport.to_be_bytes());
        u.extend((8 + payload.len() as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(payload);
        (17, u)
    }

    /// A TLS record holding a ClientHello, with SNI when `sni` is not empty.
    fn hello(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        if !sni.is_empty() {
            let n = sni.len() as u16;
            ext.extend([0, 0]);
            ext.extend((n + 5).to_be_bytes());
            ext.extend((n + 3).to_be_bytes());
            ext.push(0);
            ext.extend(n.to_be_bytes());
            ext.extend(sni.as_bytes());
        }
        ext.extend([0, 43, 0, 3, 2, 3, 4]); // supported_versions: 1.3
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![1];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    fn dns_name(n: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in n.split('.') {
            out.push(l.len() as u8);
            out.extend(l.as_bytes());
        }
        out.push(0);
        out
    }

    /// A DNS response: `names[0]` is the query, each next name its CNAME, the last one has `addr`.
    fn dns(names: &[&str], addr: IpAddr) -> Vec<u8> {
        let (qtype, rdata) = match addr {
            IpAddr::V4(a) => (1u16, a.octets().to_vec()),
            IpAddr::V6(a) => (28, a.octets().to_vec()),
        };
        let mut m = vec![0, 1, 0x81, 0x80, 0, 1];
        m.extend((names.len() as u16).to_be_bytes());
        m.extend([0, 0, 0, 0]);
        m.extend(dns_name(names[0]));
        m.extend(qtype.to_be_bytes());
        m.extend([0, 1]);
        let mut rr = |name: &str, ty: u16, rdata: &[u8]| {
            m.extend(dns_name(name));
            m.extend(ty.to_be_bytes());
            m.extend([0, 1, 0, 0, 0, 60]);
            m.extend((rdata.len() as u16).to_be_bytes());
            m.extend(rdata);
        };
        for w in names.windows(2) {
            rr(w[0], 5, &dns_name(w[1]));
        }
        rr(names[names.len() - 1], qtype, &rdata);
        m
    }

    struct Rig {
        s: Sampler,
        us: i64,
    }

    impl Rig {
        fn new() -> Self {
            Self::with(Limits::default(), vec![])
        }

        fn with(limits: Limits, own_macs: Vec<Mac>) -> Self {
            let cfg = SamplerConfig {
                scope: vec!["192.168.1.0/24".parse().unwrap()],
                own_macs,
                limits,
            };
            Rig {
                s: Sampler::new(cfg, cat()),
                us: 1_000_000_000,
            }
        }

        /// Feeds one frame, 1 ms after the previous one.
        fn feed(&mut self, frame: Vec<u8>) {
            self.us += 1_000;
            let meta = PacketMeta {
                ts: Timestamp(self.us as _),
                iface: IfaceId(0),
                caplen: frame.len() as u32,
                origlen: frame.len() as u32,
                link: LinkType::Ethernet,
            };
            let frame = strip_vlan(&frame);
            self.s.packet(&parse_packet(&meta, &frame).unwrap());
        }

        fn wait_s(&mut self, s: i64) {
            self.us += s * 1_000_000;
        }

        /// Handshake, ClientHello and one server reply.
        fn tls(&mut self, mac: Mac, ip: [u8; 4], port: u16, srv: [u8; 4], sni: &str) {
            self.feed(v4(mac, ip, srv, tcp(port, 443, 99, SYN, b"")));
            self.feed(v4(GW, srv, ip, tcp(443, port, 499, SYN | ACK, b"")));
            self.feed(v4(mac, ip, srv, tcp(port, 443, 100, ACK, &hello(sni))));
            self.feed(v4(GW, srv, ip, tcp(443, port, 500, ACK, b"\x16\x03\x03xx")));
        }

        /// Query and response through the internal resolver.
        fn lookup(&mut self, mac: Mac, ip: [u8; 4], names: &[&str], addr: impl Into<IpAddr>) {
            self.feed(v4(mac, ip, RESOLVER, udp(5000, 53, b"query")));
            let r = dns(names, addr.into());
            self.feed(v4(GW, RESOLVER, ip, udp(53, 5000, &r)));
        }

        fn quic(&mut self, mac: Mac, ip: [u8; 4], port: u16, srv: [u8; 4]) {
            self.feed(v4(mac, ip, srv, udp(port, 443, &[0xc0; 100])));
            self.feed(v4(GW, srv, ip, udp(443, port, &[0xc0; 200])));
        }

        fn row(&self) -> Row {
            let rows = self.s.rows();
            assert_eq!(rows.len(), 1, "{rows:?}");
            rows.into_iter().next().unwrap()
        }
    }

    #[test]
    fn sni_match_counts_connection_and_bytes() {
        let mut r = Rig::new();
        r.tls(DEV, IP, 50000, SRV, "www.chat.test");
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert_eq!(row.mac.as_deref(), Some("02:00:00:00:00:01"));
        assert_eq!(
            (row.ip.as_str(), row.service_id.as_str()),
            ("192.168.1.10", "a.chat")
        );
        assert_eq!((row.connections, row.lookups), (1, 0));
        // Whole IP packets, the handshake before the match included.
        assert_eq!(row.bytes_up, 40 + 40 + hello("www.chat.test").len() as u64);
        assert_eq!(row.bytes_down, 40 + 45);
        assert_eq!((row.first_ms, row.last_ms), (1_000_001, 1_000_004));
        let t = r.s.totals();
        assert_eq!(
            (t.devices, t.connections_seen, t.connections_matched),
            (1, 1, 1)
        );
        assert!(!r.s.by_address_only());
    }

    #[test]
    fn dns_only_quic_connection_is_counted() {
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.quic(DEV, IP, 50000, SRV);
        let row = r.row();
        assert_eq!((row.connections, row.lookups), (1, 1));
        assert_eq!((row.bytes_up, row.bytes_down), (128, 228));
    }

    #[test]
    fn unanswered_quic_is_not_use() {
        // The client's firewall blocks QUIC: the browser tries, tries again, and gives up.
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        for port in 50000..50003 {
            for _ in 0..3 {
                r.feed(v4(DEV, IP, SRV, udp(port, 443, &[0xc0; 1200])));
            }
        }
        assert_eq!((r.row().connections, r.row().bytes_up), (0, 0));
        r.wait_s(75);
        r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
        assert_eq!(r.s.conns.len(), 0);
        assert_eq!((r.row().connections, r.row().bytes_up), (0, 0));
        let t = r.s.totals();
        assert_eq!((t.connections_seen, t.connections_matched), (3, 0));
    }

    #[test]
    fn answered_quic_counts_with_the_bytes_held_until_then() {
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.feed(v4(DEV, IP, SRV, udp(50000, 443, &[0xc0; 100])));
        r.wait_s(5);
        r.feed(v4(DEV, IP, SRV, udp(50000, 443, &[0xc0; 100])));
        assert_eq!(r.row().connections, 0);
        r.feed(v4(GW, SRV, IP, udp(443, 50000, &[0xc0; 200])));
        let row = r.row();
        assert_eq!(row.connections, 1);
        assert_eq!((row.bytes_up, row.bytes_down), (256, 228));
        assert_eq!(r.s.totals().connections_matched, 1);
    }

    #[test]
    fn cname_chain_ties_address_to_service() {
        // The CDN's name in the chain is not another name for the address.
        let mut r = Rig::new();
        r.lookup(
            DEV,
            IP,
            &["chat.test", "x.cdn.example", "y.cdn.example"],
            SRV,
        );
        r.quic(DEV, IP, 50000, SRV);
        assert_eq!((r.row().connections, r.row().lookups), (1, 1));
        assert_eq!(r.s.totals().shared_address, 0);

        let mut r = Rig::new();
        r.lookup(DEV, IP, &["alias.example", "chat.test"], SRV);
        r.quic(DEV, IP, 50000, SRV);
        assert_eq!(r.row().connections, 1);
    }

    #[test]
    fn dns_over_tcp_single_segment_is_read() {
        let mut r = Rig::new();
        let m = dns(&["chat.test"], SRV.into());
        let mut framed = (m.len() as u16).to_be_bytes().to_vec();
        framed.extend(m);
        r.feed(v4(DEV, IP, RESOLVER, tcp(5000, 53, 1, ACK, b"q")));
        r.feed(v4(GW, RESOLVER, IP, tcp(53, 5000, 1, ACK, &framed)));
        r.feed(v4(GW, RESOLVER, IP, tcp(53, 5000, 1, ACK, &framed[..20])));
        assert_eq!(r.row().lookups, 1);
    }

    #[test]
    fn lookup_only_device_appears_with_lookups() {
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        let row = r.row();
        assert_eq!((row.lookups, row.connections), (1, 0));
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert!(row.first_ms > 0 && row.first_ms == row.last_ms);
    }

    #[test]
    fn device_is_keyed_by_address_until_its_mac_is_seen() {
        let mut r = Rig::new();
        let m = dns(&["chat.test"], SRV.into());
        r.feed(v4(GW, [9, 9, 9, 9], IP, udp(53, 5000, &m)));
        assert_eq!(
            (r.row().device.as_str(), r.row().mac),
            ("192.168.1.10", None)
        );
        assert_eq!(r.s.totals().devices, 1);
        r.quic(DEV, IP, 50000, SRV);
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert_eq!((row.lookups, row.connections), (1, 1));
        assert_eq!(r.s.totals().devices, 1);
    }

    #[test]
    fn out_of_scope_client_is_dropped() {
        let mut r = Rig::new();
        r.tls(DEV, [10, 0, 0, 5], 50000, SRV, "chat.test");
        let m = dns(&["chat.test"], SRV.into());
        r.feed(v4(GW, [9, 9, 9, 9], [10, 0, 0, 5], udp(53, 5000, &m)));
        assert!(r.s.rows().is_empty());
        assert_eq!(r.s.totals(), Totals::default());
    }

    #[test]
    fn private_servers_and_inbound_connections_are_not_counted() {
        let mut r = Rig::new();
        r.tls(DEV, IP, 50000, [10, 0, 0, 5], "chat.test");
        // A public client connecting to an in-scope web server.
        r.feed(v4(
            GW,
            SRV,
            IP,
            tcp(40000, 443, 1, ACK, &hello("chat.test")),
        ));
        r.feed(v4(DEV, IP, SRV, tcp(443, 40000, 1, ACK, b"x")));
        assert!(r.s.rows().is_empty());
        assert_eq!(r.s.totals().connections_seen, 0);
    }

    #[test]
    fn non_ai_traffic_leaves_only_totals() {
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["example.org"], SRV);
        r.tls(DEV, IP, 50000, SRV, "example.org");
        assert!(r.s.rows().is_empty());
        let t = r.s.totals();
        assert_eq!((t.connections_seen, t.connections_matched), (1, 0));
        let dbg = format!("{:?}", r.s);
        assert!(!dbg.contains("example.org"), "{dbg}");
        assert!(!dbg.contains("93.184") && !dbg.contains("192.168"), "{dbg}");
        // After 60 s idle nothing of the connection is left.
        assert_eq!(r.s.conns.len(), 1);
        r.wait_s(75);
        r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
        assert_eq!(r.s.conns.len(), 0);
    }

    #[test]
    fn shared_address_dns_only_is_not_counted() {
        for names in [["chat.test", "example.org"], ["example.org", "chat.test"]] {
            let mut r = Rig::new();
            for n in names {
                r.lookup(DEV2, [192, 168, 1, 11], &[n], SRV);
            }
            r.quic(DEV, IP, 50000, SRV);
            r.quic(DEV, IP, 50000, SRV);
            assert_eq!(r.s.totals().shared_address, 1);
            // Only the other device's lookup is there.
            assert_eq!(r.row().device, "02:00:00:00:00:02");
            assert_eq!(r.row().connections, 0);
        }
    }

    #[test]
    fn address_of_two_services_is_shared() {
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.lookup(DEV, IP, &["api.test"], SRV);
        r.quic(DEV, IP, 50000, SRV);
        assert_eq!(r.s.totals().shared_address, 1);
        assert_eq!(r.s.totals().connections_matched, 0);
    }

    #[test]
    fn shared_address_with_sni_is_counted() {
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.lookup(DEV, IP, &["example.org"], SRV);
        r.tls(DEV, IP, 50000, SRV, "chat.test");
        assert_eq!(r.row().connections, 1);
        assert_eq!(r.s.totals().shared_address, 0);
    }

    #[test]
    fn split_and_retransmitted_client_hello_counts_once() {
        let h = hello("chat.test");
        let (a, b) = h.split_at(30);
        let orders: [&[(u32, &[u8])]; 3] = [
            &[(100, a), (100, a), (130, b), (130, b)],
            &[(130, b), (100, a), (100, a)],        // out of order
            &[(100, a), (110, &h[10..]), (100, a)], // overlapping retransmit
        ];
        // The second start makes the sequence numbers wrap inside the hello.
        for base in [0u32, u32::MAX - 110] {
            for segs in orders {
                let mut r = Rig::new();
                let seq = |s: u32| base.wrapping_add(s);
                r.feed(v4(DEV, IP, SRV, tcp(50000, 443, seq(99), SYN, b"")));
                r.feed(v4(DEV, IP, SRV, tcp(50000, 443, seq(99), SYN, b"")));
                for (s, data) in segs {
                    r.feed(v4(DEV, IP, SRV, tcp(50000, 443, seq(*s), ACK, data)));
                }
                r.feed(v4(GW, SRV, IP, tcp(443, 50000, 1, ACK, b"x")));
                assert_eq!(r.row().connections, 1);
                assert_eq!(r.s.totals().connections_seen, 1);
            }
        }
    }

    #[test]
    fn missed_hello_is_named_from_dns() {
        // The sample saw the lookup, then only the middle of the connection.
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.feed(v4(
            DEV,
            IP,
            SRV,
            tcp(50000, 443, 9, ACK, b"\x17\x03\x03\x00\x01x"),
        ));
        assert_eq!(r.row().connections, 1);

        // The hello was dropped by the capture: the server's data shows it was sent.
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.feed(v4(DEV, IP, SRV, tcp(50000, 443, 99, SYN, b"")));
        r.feed(v4(GW, SRV, IP, tcp(443, 50000, 1, ACK, b"x")));
        assert_eq!(r.row().connections, 0);
        r.wait_s(2);
        r.feed(v4(GW, SRV, IP, tcp(443, 50000, 2, ACK, b"x")));
        assert_eq!(r.row().connections, 1);

        // A refused connection attempt carried no data and is not use.
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.feed(v4(DEV, IP, SRV, tcp(50000, 443, 99, SYN, b"")));
        r.feed(v4(GW, SRV, IP, tcp(443, 50000, 0, RST | ACK, b"")));
        assert_eq!(r.row().connections, 0);
    }

    #[test]
    fn hello_without_sni_is_named_from_dns() {
        let mut r = Rig::new();
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.tls(DEV, IP, 50000, SRV, "");
        assert_eq!(r.row().connections, 1);
    }

    #[test]
    fn reused_port_is_a_new_connection() {
        let mut r = Rig::new();
        r.tls(DEV, IP, 50000, SRV, "chat.test");
        r.feed(v4(DEV, IP, SRV, tcp(50000, 443, 7000, SYN, b"")));
        let h = hello("chat.test");
        r.feed(v4(DEV, IP, SRV, tcp(50000, 443, 7001, ACK, &h)));
        assert_eq!(r.row().connections, 2);
        assert_eq!(r.s.totals().connections_seen, 2);
    }

    #[test]
    fn vlan_tagged_frame_is_counted() {
        let tag = |f: Vec<u8>, tags: &[u8]| [&f[..12], tags, &f[12..]].concat();
        let run = |tags: &[u8]| {
            let mut r = Rig::new();
            r.feed(tag(v4(DEV, IP, SRV, tcp(50000, 443, 99, SYN, b"")), tags));
            let h = tcp(50000, 443, 100, ACK, &hello("chat.test"));
            r.feed(tag(v4(DEV, IP, SRV, h), tags));
            r.row()
        };
        let plain = run(&[]);
        assert_eq!(plain.connections, 1);
        assert_eq!(run(&[0x81, 0, 0, 5]), plain);
        assert_eq!(run(&[0x88, 0xa8, 0, 9, 0x81, 0, 0, 5]), plain);
    }

    #[test]
    fn strip_vlan_borrows_untagged_and_short_frames() {
        let f = v4(DEV, IP, SRV, udp(1, 443, b"x"));
        assert!(matches!(strip_vlan(&f), Cow::Borrowed(b) if b == f));
        for short in [&f[..0], &f[..12], &f[..13]] {
            assert!(matches!(strip_vlan(short), Cow::Borrowed(b) if b == short));
        }
        let cut = [&f[..12], &[0x81, 0, 0][..]].concat();
        assert_eq!(strip_vlan(&cut), &cut[..]);
        let tagged = [&f[..12], &[0x81, 0, 0, 5][..], &f[12..]].concat();
        assert_eq!(strip_vlan(&tagged), &f[..]);
    }

    #[test]
    fn mac_that_changes_ip_stays_one_device() {
        let mut r = Rig::new();
        r.tls(DEV, IP, 50000, SRV, "chat.test");
        r.tls(DEV, [192, 168, 1, 77], 50000, SRV, "chat.test");
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert_eq!(row.ip, "192.168.1.77");
        assert_eq!(row.connections, 2);
        assert_eq!(r.s.totals().devices, 1);
    }

    #[test]
    fn router_mac_falls_back_to_per_address_devices() {
        let mut r = Rig::new();
        for i in 1..=5u8 {
            r.tls(DEV, [192, 168, 1, 100 + i], 50000, SRV, "chat.test");
            assert_eq!(r.s.by_address_only(), i == 5);
        }
        let rows = r.s.rows();
        let devices: Vec<_> = rows.iter().map(|r| r.device.as_str()).collect();
        assert_eq!(
            devices,
            [
                "192.168.1.101",
                "192.168.1.102",
                "192.168.1.103",
                "192.168.1.104",
                "192.168.1.105"
            ]
        );
        for row in &rows {
            assert_eq!((row.mac.as_deref(), row.connections), (None, 1));
            assert_eq!(row.ip, row.device);
        }
        assert_eq!(r.s.totals().devices, 5);
    }

    #[test]
    fn addresses_used_one_after_another_are_not_a_router() {
        let mut r = Rig::new();
        for i in 1..=8u8 {
            r.tls(DEV, [192, 168, 1, 100 + i], 50000, SRV, "chat.test");
            r.wait_s(30);
        }
        assert!(!r.s.by_address_only());
        assert_eq!(r.row().connections, 8);
    }

    #[test]
    fn ipv6_from_known_mac_is_counted_unknown_goes_to_total() {
        let up = |mac, port| {
            v6(
                mac,
                V6_DEV,
                V6_SRV,
                tcp(port, 443, 1, ACK, &hello("chat.test")),
            )
        };
        let mut r = Rig::new();
        r.feed(up(DEV, 50000));
        assert!(r.s.rows().is_empty());
        assert_eq!(r.s.totals().ipv6_unattributed, 1);

        // The gateway is a known device too, and its MAC is on every inbound packet.
        r.feed(v4(GW, RESOLVER, IP, udp(53, 5000, b"")));
        r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
        r.feed(up(DEV, 50001));
        r.feed(v6(GW, V6_SRV, V6_DEV, tcp(443, 50001, 1, ACK, b"reply")));
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert_eq!((row.ip.as_str(), row.connections), ("192.168.1.10", 1));
        assert_eq!(row.bytes_down, 65);
        assert_eq!(r.s.totals().ipv6_unattributed, 1);
        assert_eq!(r.s.totals().connections_matched, 1);
    }

    #[test]
    fn ipv6_lookup_and_quic_from_known_mac_are_counted() {
        let resolver = [0xfd; 16];
        let mut r = Rig::new();
        r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
        r.feed(v6(DEV, V6_DEV, resolver, udp(5000, 53, b"q")));
        let m = dns(&["chat.test"], Ipv6Addr::from(V6_SRV).into());
        r.feed(v6(GW, resolver, V6_DEV, udp(53, 5000, &m)));
        r.feed(v6(DEV, V6_DEV, V6_SRV, udp(50000, 443, b"x")));
        r.feed(v6(GW, V6_SRV, V6_DEV, udp(443, 50000, b"x")));
        assert_eq!((r.row().lookups, r.row().connections), (1, 1));
    }

    #[test]
    fn ipv6_of_a_mac_that_turns_out_a_router_is_unattributed() {
        let mut r = Rig::new();
        r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
        let h = tcp(50000, 443, 1, ACK, &hello("chat.test"));
        r.feed(v6(DEV, V6_DEV, V6_SRV, h));
        assert_eq!(r.row().connections, 1);
        for i in 1..=4u8 {
            r.feed(v4(
                DEV,
                [192, 168, 1, 100 + i],
                RESOLVER,
                udp(5000, 53, b"q"),
            ));
        }
        r.feed(v6(DEV, V6_DEV, V6_SRV, tcp(50000, 443, 900, ACK, b"more")));
        assert!(r.s.rows().is_empty());
        let t = r.s.totals();
        assert_eq!((t.ipv6_unattributed, t.connections_matched), (1, 0));
    }

    #[test]
    fn own_mac_is_ignored() {
        let mut r = Rig::with(Limits::default(), vec![DEV]);
        // A reply seen before this Mac sent anything does not leave a device behind.
        let m = dns(&["chat.test"], SRV.into());
        r.feed(v4(GW, [9, 9, 9, 9], IP, udp(53, 5000, &m)));
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.quic(DEV, IP, 50000, SRV);
        r.tls(DEV, IP, 50001, SRV, "chat.test");
        r.feed(v6(
            DEV,
            V6_DEV,
            V6_SRV,
            tcp(50000, 443, 1, ACK, &hello("chat.test")),
        ));
        assert!(r.s.rows().is_empty());
        let t = r.s.totals();
        assert_eq!((t.connections_seen, t.ipv6_unattributed), (0, 0));
        // Only the resolver.
        assert_eq!(t.devices, 1);
    }

    #[test]
    fn limits_are_counted_not_silent() {
        let small = |f: fn(&mut Limits)| {
            let mut l = Limits::default();
            f(&mut l);
            Rig::with(l, vec![])
        };
        let mut r = small(|l| l.connections = 2);
        for port in 1..=3 {
            r.tls(DEV, IP, 50000 + port, SRV, "chat.test");
        }
        assert_eq!(r.s.totals().over_limit, 1);
        assert_eq!(r.s.totals().connections_seen, 3);
        assert_eq!(r.row().connections, 2);

        // The gateway's own packets come from public addresses, so it takes no place here.
        let mut r = small(|l| l.devices = 1);
        r.tls(DEV, IP, 50000, SRV, "chat.test");
        r.tls(DEV2, [192, 168, 1, 11], 50000, SRV, "chat.test");
        assert_eq!(r.s.totals().over_limit, 1);
        assert_eq!(r.s.totals().devices, 1);
        assert_eq!(r.row().device, "02:00:00:00:00:01");

        let mut r = small(|l| l.services_per_device = 1);
        r.tls(DEV, IP, 50000, SRV, "chat.test");
        r.tls(DEV, IP, 50001, SRV, "api.test");
        r.tls(DEV, IP, 50002, SRV, "chat.test");
        assert_eq!(r.s.totals().over_limit, 1);
        assert_eq!(r.row().connections, 2);
    }

    #[test]
    fn held_client_hello_bytes_are_bounded() {
        let limits = Limits {
            hello_bytes: 100,
            ..Limits::default()
        };
        let mut r = Rig::with(limits, vec![]);
        let h = hello("chat.test");
        let (a, b) = h.split_at(60);
        assert!(b.len() < 60);
        let part = |r: &mut Rig, port, seq, data: &[u8]| {
            r.feed(v4(DEV, IP, SRV, tcp(port, 443, seq, ACK, data)));
        };
        part(&mut r, 50001, 100, a);
        assert_eq!(r.s.hello_held, 60);
        // No room for a second one, so its name is missed.
        part(&mut r, 50002, 100, a);
        assert_eq!(r.s.hello_held, 60);
        part(&mut r, 50002, 160, b);
        assert!(r.s.rows().is_empty());
        // A hello in one packet is decided at once and needs no room.
        part(&mut r, 50003, 100, &h);
        assert_eq!(r.row().connections, 1);
        part(&mut r, 50001, 160, b);
        assert_eq!(r.row().connections, 2);
        // Decided: there is room again.
        assert_eq!(r.s.hello_held, 0);
        part(&mut r, 50004, 100, a);
        part(&mut r, 50004, 160, b);
        assert_eq!(r.row().connections, 3);
        assert_eq!(r.s.hello_held, 0);
    }

    #[test]
    fn held_client_hello_bytes_are_released_with_the_connection() {
        let h = hello("chat.test");
        let part = |r: &mut Rig, port, seq| {
            r.feed(v4(DEV, IP, SRV, tcp(port, 443, seq, ACK, &h[..60])));
        };
        let mut r = Rig::new();
        part(&mut r, 50001, 100);
        // Ahead of a gap.
        r.feed(v4(DEV, IP, SRV, tcp(50002, 443, 99, SYN, b"")));
        part(&mut r, 50002, 200);
        assert_eq!(r.s.hello_held, 120);
        // The port is used again.
        r.feed(v4(DEV, IP, SRV, tcp(50001, 443, 7000, SYN, b"")));
        assert_eq!(r.s.hello_held, 60);
        // Forgotten after a silence, by the next packet of the connection or by the sweep.
        part(&mut r, 50001, 7001);
        r.wait_s(75);
        r.s.next_sweep = i64::MAX;
        part(&mut r, 50001, 7061);
        assert_eq!(r.s.hello_held, 120);
        r.s.next_sweep = 0;
        r.wait_s(75);
        r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
        assert_eq!((r.s.conns.len(), r.s.hello_held), (0, 0));
    }

    #[test]
    fn segments_ahead_of_a_gap_are_capped() {
        let mut buf = HelloBuf::default();
        buf.push(0, b"x");
        for n in 0..100 {
            buf.push(10 + 2 * n, b"y");
        }
        assert_eq!(buf.ahead.len(), 32);
        assert_eq!(buf.held(), 33);
        // A longer copy of one that is held still replaces it.
        buf.push(10, b"yy");
        assert_eq!((buf.ahead.len(), buf.held()), (32, 34));
    }

    #[test]
    fn address_taken_over_by_a_refused_device_is_not_the_old_devices() {
        let limits = Limits {
            devices: 2,
            ..Limits::default()
        };
        let mut r = Rig::with(limits, vec![]);
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.wait_s(61);
        r.lookup(DEV2, IP, &["chat.test"], SRV);
        assert_eq!(r.row().lookups, 1);
        assert_eq!(r.s.totals().over_limit, 1);
    }

    #[test]
    fn dns_answer_after_the_start_does_not_name_a_connection() {
        let mut r = Rig::new();
        r.quic(DEV, IP, 50000, SRV);
        // A TCP connection whose hello was missed, decided only when it is forgotten.
        r.feed(v4(DEV, IP, SRV, tcp(50001, 443, 99, SYN, b"")));
        r.feed(v4(GW, SRV, IP, tcp(443, 50001, 1, ACK, b"x")));
        r.wait_s(20);
        r.lookup(DEV2, [192, 168, 1, 11], &["chat.test"], SRV);
        r.quic(DEV, IP, 50000, SRV);
        r.wait_s(75);
        r.quic(DEV2, [192, 168, 1, 11], 50000, SRV);
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:02");
        assert_eq!(row.connections, 1);
        assert_eq!(r.s.totals().connections_matched, 1);
        assert_eq!(r.s.totals().shared_address, 0);
    }

    #[test]
    fn dns_answer_just_behind_the_first_packet_names_it() {
        let mut r = Rig::new();
        r.quic(DEV, IP, 50000, SRV);
        r.lookup(DEV, IP, &["chat.test"], SRV);
        r.quic(DEV, IP, 50000, SRV);
        assert_eq!(r.row().connections, 1);
        assert_eq!(r.row().bytes_up, 256);
    }

    #[test]
    fn dns_named_connections_are_withdrawn_when_the_address_proves_shared() {
        for evict in [false, true] {
            let limits = Limits {
                dns_cache: 2,
                ..Limits::default()
            };
            let mut r = Rig::with(limits, vec![]);
            r.lookup(DEV, IP, &["chat.test"], SRV);
            r.quic(DEV, IP, 50000, SRV);
            r.tls(DEV, IP, 50001, SRV, "chat.test");
            assert_eq!(r.row().connections, 2);
            if evict {
                for n in 1..=2 {
                    r.lookup(DEV2, [192, 168, 1, 11], &["example.org"], [8, 8, 8, n]);
                }
                assert!(!r.s.addrs.entries.contains_key(&SRV.into()));
            }
            r.lookup(DEV2, [192, 168, 1, 11], &["example.org"], SRV);
            // More of the withdrawn connection, and a new one, change nothing.
            r.quic(DEV, IP, 50000, SRV);
            let row = r.row();
            assert_eq!((row.connections, row.lookups), (1, 1));
            assert_eq!(row.bytes_up, 80 + hello("chat.test").len() as u64);
            let t = r.s.totals();
            assert_eq!((t.connections_matched, t.shared_address), (1, 1));
            // The address stays shared even if the cache only knows the AI name again.
            if evict {
                for n in 1..=2 {
                    r.lookup(DEV2, [192, 168, 1, 11], &["example.org"], [8, 8, 8, n]);
                }
                r.lookup(DEV2, [192, 168, 1, 11], &["chat.test"], SRV);
            }
            r.quic(DEV, IP, 50002, SRV);
            assert_eq!(r.s.totals().shared_address, 2);
            assert_eq!(r.s.totals().connections_matched, 1);
        }
    }

    #[test]
    fn withdrawable_records_are_bounded() {
        let limits = Limits {
            dns_cache: 1,
            ..Limits::default()
        };
        let mut r = Rig::with(limits, vec![]);
        for n in 1..=2 {
            r.lookup(DEV, IP, &["chat.test"], [93, 184, 215, n]);
            r.quic(DEV, IP, 50000, [93, 184, 215, n]);
        }
        assert_eq!(r.row().connections, 1);
        assert_eq!(r.s.totals().over_limit, 1);
    }

    #[test]
    fn sni_of_another_service_marks_the_address_shared() {
        for sni_first in [false, true] {
            let mut r = Rig::new();
            if sni_first {
                r.tls(DEV2, [192, 168, 1, 11], 50000, SRV, "api.test");
            }
            r.lookup(DEV, IP, &["chat.test"], SRV);
            if !sni_first {
                r.tls(DEV2, [192, 168, 1, 11], 50000, SRV, "api.test");
            }
            r.quic(DEV, IP, 50000, SRV);
            assert_eq!(r.s.totals().shared_address, 1);
            let rows = r.s.rows();
            assert_eq!(rows.len(), 2, "{rows:?}");
            assert_eq!((rows[0].lookups, rows[0].connections), (1, 0));
            assert_eq!(rows[1].service_id, "b.api");
            assert_eq!(rows[1].connections, 1);
        }
    }

    /// The same IP packet as the router sends it on.
    fn routed(mut frame: Vec<u8>) -> Vec<u8> {
        let ttl = if frame[12] == 0x86 { 14 + 7 } else { 14 + 8 };
        frame[ttl] -= 1;
        same_ttl(frame)
    }

    /// As sent on by a firewall that leaves the TTL alone.
    fn same_ttl(mut frame: Vec<u8>) -> Vec<u8> {
        frame[6..12].copy_from_slice(&GW);
        frame
    }

    /// The client's packets of a TLS connection.
    fn tls_up(mac: Mac, ip: [u8; 4], port: u16) -> [Vec<u8>; 2] {
        [
            v4(mac, ip, SRV, tcp(port, 443, 99, SYN, b"")),
            v4(mac, ip, SRV, tcp(port, 443, 100, ACK, &hello("chat.test"))),
        ]
    }

    /// A copy whose original was lost, or arrived after it, must not leave the address with the
    /// router: neither at first sight nor when the device was silent before.
    fn check_early_copy(copy: fn(Vec<u8>) -> Vec<u8>, gateway: bool) {
        for (known, swapped) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut r = Rig::new();
            let own = |r: &mut Rig| {
                if gateway {
                    let q = udp(5000, 53, b"q");
                    r.feed(v4(GW, [192, 168, 1, 254], RESOLVER, q));
                }
            };
            let mut expect = 0;
            own(&mut r);
            if known {
                for f in tls_up(DEV, IP, 40000) {
                    r.feed(f);
                }
                expect += 1;
                r.wait_s(61);
                own(&mut r);
            }
            // A whole connection seen only, or first, through the router.
            for f in tls_up(DEV, IP, 40001) {
                r.feed(copy(f.clone()));
                if swapped {
                    r.feed(f);
                }
            }
            expect += 1;
            // The connection credited to the router goes on on the device's row.
            r.feed(v4(DEV, IP, SRV, tcp(40001, 443, 900, ACK, b"more")));
            for port in 1..=20 {
                r.wait_s(30);
                own(&mut r);
                for f in tls_up(DEV, IP, 50000 + port) {
                    r.feed(f.clone());
                    r.feed(copy(f));
                }
                expect += 1;
            }
            let row = r.row();
            assert_eq!(row.device, "02:00:00:00:00:01", "{known} {swapped}");
            assert_eq!(row.ip, "192.168.1.10");
            assert_eq!(row.connections, expect, "{known} {swapped}");
            let t = r.s.totals();
            assert_eq!(t.connections_matched, expect);
            assert_eq!(t.connections_seen, expect);
            assert_eq!(t.devices, 1 + u64::from(gateway));
            let per_conn: u64 = tls_up(DEV, IP, 1).iter().map(|f| f.len() as u64 - 14).sum();
            let twice = 20 + u64::from(swapped);
            assert_eq!(row.bytes_up, per_conn * (expect + twice) + 44);
        }
    }

    #[test]
    fn early_or_lone_routed_copy_does_not_keep_the_address() {
        check_early_copy(routed, false);
        check_early_copy(routed, true);
    }

    #[test]
    fn early_copy_with_the_same_ttl_does_not_keep_the_address() {
        check_early_copy(same_ttl, true);
        check_early_copy(same_ttl, false);
    }

    /// A TLS connection with each packet seen first from the device, then from a firewall that
    /// leaves the TTL alone.
    fn tls_through_firewall(r: &mut Rig, mac: Mac, ip: [u8; 4], port: u16) {
        for f in tls_up(mac, ip, port) {
            r.feed(f.clone());
            r.feed(same_ttl(f));
        }
    }

    #[test]
    fn lost_original_behind_a_firewall_for_many_devices() {
        let mut r = Rig::new();
        let others = |r: &mut Rig, port| {
            for i in 1..=6 {
                tls_through_firewall(r, [2, 0, 0, 0, 1, i], [192, 168, 1, 100 + i], port);
            }
        };
        others(&mut r, 40000);
        // Only the copy of the first SYN is seen.
        let [syn, hello] = tls_up(DEV, IP, 50000);
        r.feed(same_ttl(syn));
        r.feed(hello.clone());
        r.feed(same_ttl(hello));
        for port in 1..=19 {
            r.wait_s(10);
            others(&mut r, 40000 + port);
            tls_through_firewall(&mut r, DEV, IP, 50000 + port);
        }
        let rows = r.s.rows();
        assert_eq!(rows.len(), 7, "{rows:?}");
        assert!(rows.iter().all(|r| r.mac.is_some() && r.connections == 20));
        assert!(rows.iter().all(|r| r.device != "02:00:00:00:00:fe"));
        assert_eq!(r.s.totals().devices, 7);
        assert!(!r.s.by_address_only());
    }

    #[test]
    fn device_with_two_addresses_keeps_them_behind_a_firewall() {
        for local_only in [false, true] {
            let mut r = Rig::new();
            let ip2 = [192, 168, 1, 11];
            for port in 1..=20 {
                if local_only {
                    // The firewall never sees what goes to the resolver next door.
                    r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
                } else {
                    tls_through_firewall(&mut r, DEV, IP, 50000 + port);
                }
                tls_through_firewall(&mut r, DEV, ip2, 50000 + port);
                r.wait_s(5);
            }
            let row = r.row();
            assert_eq!(row.device, "02:00:00:00:00:01");
            assert_eq!(row.connections, if local_only { 20 } else { 40 });
            assert_eq!(r.s.totals().devices, 1);
        }
    }

    #[test]
    fn lost_original_of_a_device_with_two_addresses() {
        let mut r = Rig::new();
        let ip2 = [192, 168, 1, 11];
        r.feed(same_ttl(tls_up(DEV, ip2, 50000)[0].clone()));
        for port in 1..=20 {
            tls_through_firewall(&mut r, DEV, IP, 50000 + port);
            tls_through_firewall(&mut r, DEV, ip2, 50000 + port);
            r.wait_s(5);
        }
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert_eq!(row.connections, 40);
    }

    #[test]
    fn device_that_changes_address_keeps_it_behind_a_firewall() {
        let mut r = Rig::new();
        tls_through_firewall(&mut r, DEV, IP, 50000);
        for port in 1..=20 {
            r.wait_s(10);
            tls_through_firewall(&mut r, DEV, [192, 168, 1, 11], 50000 + port);
        }
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert_eq!((row.ip.as_str(), row.connections), ("192.168.1.11", 21));
    }

    #[test]
    fn dual_stack_device_keeps_its_ipv6_lookups_behind_a_firewall() {
        let resolver = [0xfd; 16];
        let mut r = Rig::new();
        r.feed(v4(GW, [192, 168, 1, 254], RESOLVER, udp(5000, 53, b"q")));
        r.wait_s(61);
        for n in 1..=10u16 {
            r.feed(v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")));
            let q = v6(DEV, V6_DEV, resolver, udp(5000 + n, 53, &n.to_be_bytes()));
            let a = dns(&["chat.test"], SRV.into());
            let a = v6(DEV2, resolver, V6_DEV, udp(53, 5000 + n, &a));
            for f in [q, a] {
                r.feed(f.clone());
                r.feed(same_ttl(f));
            }
            r.wait_s(5);
        }
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        assert_eq!(row.lookups, 10);
    }

    #[test]
    fn repeated_copies_of_a_retransmit_do_not_move_an_address() {
        let mut r = Rig::new();
        tls_through_firewall(&mut r, DEV, IP, 50000);
        for _ in 0..5 {
            let [_, hello] = tls_up(DEV, IP, 50000);
            r.feed(hello.clone());
            r.feed(same_ttl(hello.clone()));
            r.feed(same_ttl(hello));
        }
        assert_eq!(r.row().device, "02:00:00:00:00:01");
    }

    #[test]
    fn one_swapped_pair_does_not_move_an_address() {
        let mut r = Rig::new();
        tls_through_firewall(&mut r, DEV, IP, 50000);
        let [syn, hello] = tls_up(DEV, IP, 50001);
        r.feed(same_ttl(syn.clone()));
        r.feed(syn);
        assert_eq!(r.row().device, "02:00:00:00:00:01");
        r.feed(hello.clone());
        r.feed(same_ttl(hello));
        assert_eq!(r.row().connections, 2);
        assert_eq!(r.s.totals().devices, 1);
    }

    #[test]
    fn early_copies_of_many_devices_do_not_leave_address_only_devices() {
        let mut r = Rig::new();
        let devs: Vec<(Mac, [u8; 4])> = (1..=6)
            .map(|i| ([2, 0, 0, 0, 1, i], [192, 168, 1, 100 + i]))
            .collect();
        for &(mac, ip) in &devs {
            for f in tls_up(mac, ip, 50000) {
                r.feed(routed(f));
            }
        }
        assert!(r.s.by_address_only());
        for &(mac, ip) in &devs {
            for f in tls_up(mac, ip, 50001) {
                r.feed(f.clone());
                r.feed(routed(f));
            }
        }
        let rows = r.s.rows();
        assert_eq!(rows.len(), 6, "{rows:?}");
        assert!(rows.iter().all(|r| r.mac.is_some() && r.connections == 2));
        assert_eq!(r.s.totals().devices, 6);
        assert!(!r.s.by_address_only());
    }

    #[test]
    fn early_copy_of_own_traffic_leaves_nothing() {
        for silent in [false, true] {
            let mut r = Rig::with(Limits::default(), vec![DEV]);
            if silent {
                r.lookup(DEV, IP, &["chat.test"], SRV);
                r.wait_s(61);
            }
            for f in tls_up(DEV, IP, 50000) {
                r.feed(routed(f));
            }
            assert_eq!(r.row().connections, 1);
            for f in tls_up(DEV, IP, 50001) {
                r.feed(f.clone());
                r.feed(routed(f));
            }
            assert!(r.s.rows().is_empty(), "{:?}", r.s.rows());
            assert_eq!(r.s.totals().connections_matched, 0);
        }
    }

    #[test]
    fn address_given_to_another_kind_of_device_does_not_take_its_counts() {
        // A TTL of 128 against 64 is another system, not the same packet before a router.
        let mut r = Rig::new();
        for f in tls_up(DEV, IP, 50000) {
            r.feed(f);
        }
        r.wait_s(61);
        for mut f in tls_up(DEV2, IP, 50001) {
            f[14 + 8] = 128;
            r.feed(f);
        }
        let rows = r.s.rows();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().all(|r| r.connections == 1));
    }

    #[test]
    fn address_reused_after_a_silence_keeps_the_history_of_the_first_device() {
        // DEV was last seen a hop further away than DEV2, which gets its address later.
        let far = |mut f: Vec<u8>| {
            f[14 + 8] = 63;
            f
        };
        let mut r = Rig::new();
        for f in tls_up(DEV, IP, 50000) {
            r.feed(far(f));
        }
        r.wait_s(3_600);
        for f in tls_up(DEV2, IP, 50001) {
            r.feed(f);
        }
        let rows = r.s.rows();
        let devices: Vec<_> = rows.iter().map(|r| r.device.as_str()).collect();
        assert_eq!(devices, ["02:00:00:00:00:01", "02:00:00:00:00:02"]);
        assert!(rows.iter().all(|r| r.connections == 1));

        // The same when this Mac gets the address.
        let mut r = Rig::with(Limits::default(), vec![DEV2]);
        for f in tls_up(DEV, IP, 50000) {
            r.feed(far(f));
        }
        r.wait_s(3_600);
        for f in tls_up(DEV2, IP, 50001) {
            r.feed(f);
        }
        assert_eq!(r.row().device, "02:00:00:00:00:01");
        assert_eq!(r.s.totals().connections_matched, 1);
    }

    /// A lookup, a TLS and a QUIC connection, each packet seen on both sides of a router.
    fn use_seen_twice(r: &mut Rig) {
        let answer = dns(&["chat.test"], SRV.into());
        let h = hello("chat.test");
        // The router has an in-scope address of its own, so its MAC is a known device.
        r.feed(v4(GW, [192, 168, 1, 254], IP, udp(5000, 53, b"q")));
        for f in [
            v4(DEV, IP, RESOLVER, udp(5000, 53, b"q")),
            v4(DEV2, RESOLVER, IP, udp(53, 5000, &answer)),
            v4(DEV, IP, SRV, tcp(50000, 443, 99, SYN, b"")),
            v4(DEV, IP, SRV, tcp(50000, 443, 100, ACK, &h)),
            v4(DEV, IP, SRV, udp(50000, 443, b"x")),
            v4(DEV2, SRV, IP, udp(443, 50000, b"x")),
            v6(DEV, V6_DEV, [0xfd; 16], udp(5000, 53, b"q")),
            v6(DEV2, [0xfd; 16], V6_DEV, udp(53, 5000, &answer)),
            v6(DEV, V6_DEV, V6_SRV, tcp(50000, 443, 100, ACK, &h)),
        ] {
            r.feed(f.clone());
            r.feed(routed(f));
        }
    }

    #[test]
    fn routed_copies_do_not_make_a_second_device() {
        let mut r = Rig::new();
        use_seen_twice(&mut r);
        let row = r.row();
        assert_eq!(row.device, "02:00:00:00:00:01");
        // One lookup and one TLS connection per IP version, and QUIC.
        assert_eq!((row.lookups, row.connections), (2, 3));
        let t = r.s.totals();
        assert_eq!((t.devices, t.connections_seen), (3, 3));
        assert_eq!(t.ipv6_unattributed, 0);
    }

    #[test]
    fn routed_copies_of_own_traffic_are_ignored() {
        let mut r = Rig::with(Limits::default(), vec![DEV]);
        use_seen_twice(&mut r);
        assert!(r.s.rows().is_empty(), "{:?}", r.s.rows());
        let t = r.s.totals();
        assert_eq!((t.connections_seen, t.ipv6_unattributed), (0, 0));
        assert_eq!(t.devices, 2);

        // The address is free for another device once this Mac has been silent.
        r.wait_s(61);
        r.tls(DEV2, IP, 50009, SRV, "chat.test");
        assert_eq!(r.row().device, "02:00:00:00:00:02");
    }

    #[test]
    fn oldest_dns_entry_is_evicted() {
        let mut r = Rig::with(
            Limits {
                dns_cache: 2,
                ..Limits::default()
            },
            vec![],
        );
        let srv = |n| [93, 184, 215, n];
        for n in 1..=3 {
            r.lookup(DEV, IP, &["chat.test"], srv(n));
        }
        r.quic(DEV, IP, 50001, srv(1));
        assert_eq!(r.row().connections, 0);
        r.quic(DEV, IP, 50002, srv(2));
        r.quic(DEV, IP, 50003, srv(3));
        assert_eq!(r.row().connections, 2);
    }
}
