use super::FlowKey;
use crate::Timestamp;
use crate::parse::{L4, Net, ParsedPacket, TcpFlags};
use crate::source::{IfaceId, PacketDir, ProcHint};
use smallvec::SmallVec;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outbound,
    Inbound,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    Active,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Kind {
    Tcp,
    Udp,
    Icmp,
    Other,
}

impl L4Kind {
    fn from_proto(p: u8) -> Self {
        match p {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 | 58 => Self::Icmp,
            _ => Self::Other,
        }
    }
}

/// Per-direction TLS hello reassembly state. Buffers exist only while a
/// handshake is being collected and are freed when it is done.
#[derive(Debug, Default)]
pub struct TlsTrack {
    pub done: bool,
    pub client: Vec<u8>,
    pub client_next: Option<u32>,
    pub client_done: bool,
    pub server: Vec<u8>,
    pub server_next: Option<u32>,
    pub server_done: bool,
}

#[derive(Debug)]
pub struct Flow {
    pub id: u64,
    pub kind: L4Kind,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    /// Whether the local endpoint is `key.a`.
    pub local_is_a: bool,
    pub direction: Direction,
    pub iface: IfaceId,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub pkts_out: u64,
    pub pkts_in: u64,
    pub state: FlowState,
    closed_at: Option<Timestamp>,
    fin_local: bool,
    fin_remote: bool,
    pub proc: Option<ProcHint>,
    pub sni: Option<String>,
    pub alpn: SmallVec<[String; 2]>,
    pub tls_version: Option<u16>,
    /// JA4 fingerprint of the ClientHello.
    pub ja4: Option<String>,
    pub tls: TlsTrack,
    dirty: bool,
}

/// Owned copy of a flow for export (deltas to the daemon).
#[derive(Debug, Clone, PartialEq)]
pub struct FlowView {
    pub id: u64,
    pub kind: L4Kind,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub direction: Direction,
    pub iface: IfaceId,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub pkts_out: u64,
    pub pkts_in: u64,
    pub state: FlowState,
    pub proc: Option<ProcHint>,
    pub sni: Option<String>,
    pub alpn: SmallVec<[String; 2]>,
    pub tls_version: Option<u16>,
    pub ja4: Option<String>,
    /// Name from DNS for the remote address (filled by the pipeline).
    pub dns_name: Option<std::sync::Arc<str>>,
}

impl Flow {
    pub fn view(&self) -> FlowView {
        FlowView {
            id: self.id,
            kind: self.kind,
            local: self.local,
            remote: self.remote,
            direction: self.direction,
            iface: self.iface,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            bytes_out: self.bytes_out,
            bytes_in: self.bytes_in,
            pkts_out: self.pkts_out,
            pkts_in: self.pkts_in,
            state: self.state,
            proc: self.proc,
            sni: self.sni.clone(),
            alpn: self.alpn.clone(),
            tls_version: self.tls_version,
            ja4: self.ja4.clone(),
            dns_name: None,
        }
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }
}

/// Decides which endpoint is this host and who initiated the conversation.
///
/// Locality comes from PKTAP's direction flag, else from the host's own
/// addresses. Initiator: a bare SYN means the sender started it; a SYN-ACK
/// means the receiver did; without either (UDP, or TCP already open when
/// capture started) the side with the ephemeral port is assumed to be the
/// client.
#[allow(clippy::too_many_arguments)]
fn orient(
    dir: Option<PacketDir>,
    local_addrs: &HashSet<IpAddr>,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    flags: TcpFlags,
    proto: u8,
) -> (bool, Direction) {
    let src_local = match dir {
        Some(PacketDir::Out) => Some(true),
        Some(PacketDir::In) => Some(false),
        None if local_addrs.contains(&src) => Some(true),
        None if local_addrs.contains(&dst) => Some(false),
        None => None,
    };
    let syn = flags.has(TcpFlags::SYN);
    let ack = flags.has(TcpFlags::ACK);
    let src_initiated = if proto == 6 && syn {
        Some(!ack)
    } else {
        // Ephemeral-port heuristic (macOS uses 49152-65535; many stacks >= 32768).
        let eph = |p: u16| p >= 32768;
        match (eph(sport), eph(dport)) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        }
    };
    match (src_local, src_initiated) {
        (Some(l), Some(i)) => (
            l,
            if l == i {
                Direction::Outbound
            } else {
                Direction::Inbound
            },
        ),
        (Some(l), None) => (l, Direction::Unknown),
        // Locality unknown: treat the initiator as "local" so the view is stable.
        (None, Some(i)) => (i, Direction::Unknown),
        (None, None) => (true, Direction::Unknown),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FlowTableConfig {
    pub max_flows: usize,
    pub tcp_idle_secs: i64,
    pub udp_idle_secs: i64,
    pub other_idle_secs: i64,
    /// How long a closed TCP flow stays in the table to absorb late packets.
    pub closed_linger_secs: i64,
}

impl Default for FlowTableConfig {
    fn default() -> Self {
        Self {
            max_flows: 65_536,
            tcp_idle_secs: 300,
            udp_idle_secs: 60,
            other_idle_secs: 30,
            closed_linger_secs: 5,
        }
    }
}

pub struct FlowTable {
    cfg: FlowTableConfig,
    flows: HashMap<FlowKey, Flow, ahash::RandomState>,
    dirty: Vec<FlowKey>,
    closed: Vec<u64>,
    next_id: u64,
    pub evicted: u64,
    pub rejected_full: u64,
}

/// Result of feeding one packet to the table.
pub struct Touched<'t> {
    pub flow: &'t mut Flow,
    /// Packet travelled local → remote.
    pub outbound: bool,
    pub is_new: bool,
}

impl FlowTable {
    pub fn new(cfg: FlowTableConfig) -> Self {
        Self {
            cfg,
            flows: HashMap::with_capacity_and_hasher(
                cfg.max_flows.min(16_384),
                ahash::RandomState::new(),
            ),
            dirty: Vec::with_capacity(4096),
            closed: Vec::new(),
            next_id: 1,
            evicted: 0,
            rejected_full: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Flow> {
        self.flows.values()
    }

    /// Accounts an IP packet. Returns `None` for ARP or when the table is full.
    pub fn update(
        &mut self,
        pkt: &ParsedPacket<'_>,
        local_addrs: &HashSet<IpAddr>,
    ) -> Option<Touched<'_>> {
        let Net::Ip {
            src,
            dst,
            proto,
            len,
        } = pkt.net
        else {
            return None;
        };
        let (sport, dport, flags) = match pkt.l4 {
            L4::Tcp {
                sport,
                dport,
                flags,
                ..
            } => (sport, dport, flags),
            L4::Udp { sport, dport, .. } => (sport, dport, TcpFlags::default()),
            _ => (0, 0, TcpFlags::default()),
        };
        let (key, src_is_a) = FlowKey::new(proto, (src, sport), (dst, dport));
        let now = pkt.meta.ts;
        let is_new = !self.flows.contains_key(&key);
        if is_new && self.flows.len() >= self.cfg.max_flows {
            self.expire(now);
            if self.flows.len() >= self.cfg.max_flows {
                self.rejected_full += 1;
                return None;
            }
        }
        let flow = self.flows.entry(key).or_insert_with(|| {
            let (src_local, direction) =
                orient(pkt.dir, local_addrs, src, sport, dst, dport, flags, proto);
            let (local, remote) = if src_local {
                ((src, sport), (dst, dport))
            } else {
                ((dst, dport), (src, sport))
            };
            let id = self.next_id;
            self.next_id += 1;
            Flow {
                id,
                kind: L4Kind::from_proto(proto),
                local,
                remote,
                local_is_a: src_local == src_is_a,
                direction,
                iface: pkt.meta.iface,
                first_seen: now,
                last_seen: now,
                bytes_out: 0,
                bytes_in: 0,
                pkts_out: 0,
                pkts_in: 0,
                state: FlowState::Active,
                closed_at: None,
                fin_local: false,
                fin_remote: false,
                proc: None,
                sni: None,
                ja4: None,
                alpn: SmallVec::new(),
                tls_version: None,
                tls: TlsTrack::default(),
                dirty: false,
            }
        });
        let outbound = src_is_a == flow.local_is_a;
        let bytes = u64::from(if len > 0 { len } else { pkt.meta.origlen });
        if outbound {
            flow.bytes_out += bytes;
            flow.pkts_out += 1;
        } else {
            flow.bytes_in += bytes;
            flow.pkts_in += 1;
        }
        if now > flow.last_seen {
            flow.last_seen = now;
        }
        if flow.proc.is_none()
            && let Some(p) = pkt.proc
        {
            flow.proc = Some(p);
        }
        if flow.kind == L4Kind::Tcp {
            if flags.has(TcpFlags::FIN) {
                if outbound {
                    flow.fin_local = true
                } else {
                    flow.fin_remote = true
                }
            }
            let finished = flags.has(TcpFlags::RST) || (flow.fin_local && flow.fin_remote);
            if finished && flow.state == FlowState::Active {
                flow.state = FlowState::Closed;
                flow.closed_at = Some(now);
                flow.tls = TlsTrack {
                    done: true,
                    ..Default::default()
                };
            }
        }
        if !flow.dirty {
            flow.dirty = true;
            self.dirty.push(key);
        }
        Some(Touched {
            flow,
            outbound,
            is_new,
        })
    }

    /// Closes idle flows and removes closed ones past their linger time.
    pub fn expire(&mut self, now: Timestamp) {
        let cfg = self.cfg;
        let closed = &mut self.closed;
        let mut evicted = 0;
        self.flows.retain(|_, f| {
            if let Some(at) = f.closed_at {
                if now.micros_since(at) > cfg.closed_linger_secs * 1_000_000 {
                    closed.push(f.id);
                    return false;
                }
                return true;
            }
            let idle = match f.kind {
                L4Kind::Tcp => cfg.tcp_idle_secs,
                L4Kind::Udp => cfg.udp_idle_secs,
                _ => cfg.other_idle_secs,
            };
            if now.micros_since(f.last_seen) > idle * 1_000_000 {
                closed.push(f.id);
                evicted += 1;
                return false;
            }
            true
        });
        self.evicted += evicted;
    }

    /// Flows changed since the last call, and ids removed since the last call.
    pub fn take_delta(&mut self) -> (Vec<FlowView>, Vec<u64>) {
        let mut up = Vec::with_capacity(self.dirty.len());
        for k in self.dirty.drain(..) {
            if let Some(f) = self.flows.get_mut(&k)
                && f.dirty
            {
                f.dirty = false;
                up.push(f.view());
            }
        }
        (up, std::mem::take(&mut self.closed))
    }

    pub fn snapshot(&self) -> Vec<FlowView> {
        self.flows.values().map(Flow::view).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{LinkType, PacketMeta};

    fn pkt<'a>(
        src: &str,
        sport: u16,
        dst: &str,
        dport: u16,
        flags: u8,
        ts: i64,
        dir: Option<PacketDir>,
    ) -> ParsedPacket<'a> {
        ParsedPacket {
            meta: PacketMeta {
                ts: Timestamp(ts),
                iface: IfaceId(0),
                caplen: 60,
                origlen: 60,
                link: LinkType::Raw,
            },
            dir,
            proc: None,
            ifname: None,
            src_mac: None,
            net_bytes: &[],
            net: Net::Ip {
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                proto: 6,
                len: 60,
            },
            l4: L4::Tcp {
                sport,
                dport,
                flags: TcpFlags(flags),
                seq: 0,
                payload: &[],
            },
        }
    }

    #[test]
    fn tracks_bidirectional_counters_and_direction() {
        let mut t = FlowTable::new(FlowTableConfig::default());
        let local: HashSet<IpAddr> = ["10.0.0.5".parse().unwrap()].into();
        let a = t
            .update(
                &pkt("10.0.0.5", 50000, "1.1.1.1", 443, TcpFlags::SYN, 1, None),
                &local,
            )
            .unwrap();
        assert!(a.is_new && a.outbound);
        let id = a.flow.id;
        let b = t
            .update(
                &pkt(
                    "1.1.1.1",
                    443,
                    "10.0.0.5",
                    50000,
                    TcpFlags::SYN | TcpFlags::ACK,
                    2,
                    None,
                ),
                &local,
            )
            .unwrap();
        assert!(!b.is_new && !b.outbound);
        assert_eq!(b.flow.id, id);
        assert_eq!(b.flow.direction, Direction::Outbound);
        assert_eq!(
            (b.flow.pkts_out, b.flow.pkts_in, b.flow.bytes_in),
            (1, 1, 60)
        );
        assert_eq!(b.flow.remote.1, 443);
        let (up, closed) = t.take_delta();
        assert_eq!(up.len(), 1);
        assert!(closed.is_empty());
        assert!(t.take_delta().0.is_empty(), "no changes, no upserts");
    }

    #[test]
    fn inbound_connection_from_pktap_dir() {
        let mut t = FlowTable::new(FlowTableConfig::default());
        let f = t
            .update(
                &pkt(
                    "192.168.1.66",
                    40000,
                    "192.168.1.5",
                    22,
                    TcpFlags::SYN,
                    1,
                    Some(PacketDir::In),
                ),
                &HashSet::new(),
            )
            .unwrap();
        assert_eq!(f.flow.direction, Direction::Inbound);
        assert_eq!(f.flow.local.1, 22);
    }

    #[test]
    fn rst_closes_then_lingers_then_removed() {
        let mut t = FlowTable::new(FlowTableConfig::default());
        let s = HashSet::new();
        let id = t
            .update(
                &pkt(
                    "10.0.0.5",
                    1,
                    "2.2.2.2",
                    80,
                    TcpFlags::SYN,
                    0,
                    Some(PacketDir::Out),
                ),
                &s,
            )
            .unwrap()
            .flow
            .id;
        let f = t
            .update(
                &pkt(
                    "2.2.2.2",
                    80,
                    "10.0.0.5",
                    1,
                    TcpFlags::RST,
                    1_000_000,
                    Some(PacketDir::In),
                ),
                &s,
            )
            .unwrap();
        assert_eq!(f.flow.state, FlowState::Closed);
        t.expire(Timestamp(2_000_000));
        assert_eq!(t.len(), 1);
        t.expire(Timestamp(10_000_000));
        assert_eq!(t.len(), 0);
        assert_eq!(t.take_delta().1, vec![id]);
    }

    #[test]
    fn idle_timeout_and_capacity() {
        let cfg = FlowTableConfig {
            max_flows: 2,
            ..Default::default()
        };
        let mut t = FlowTable::new(cfg);
        let s = HashSet::new();
        assert!(
            t.update(&pkt("10.0.0.5", 1, "2.2.2.2", 80, 0, 0, None), &s)
                .is_some()
        );
        assert!(
            t.update(&pkt("10.0.0.5", 2, "2.2.2.2", 80, 0, 0, None), &s)
                .is_some()
        );
        assert!(
            t.update(&pkt("10.0.0.5", 3, "2.2.2.2", 80, 0, 1, None), &s)
                .is_none()
        );
        assert_eq!(t.rejected_full, 1);
        // Long after the idle timeout, a new flow evicts the stale ones.
        assert!(
            t.update(&pkt("10.0.0.5", 4, "2.2.2.2", 80, 0, 400_000_000, None), &s)
                .is_some()
        );
        assert_eq!(t.evicted, 2);
    }
}
