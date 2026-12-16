//! ARP discovery over pcap: build requests, parse replies, collect results.
//!
//! Everything testable is a pure function ([`arp_request`], [`parse_arp_reply`],
//! [`Collector`]). [`discover`] only wires them to a pcap handle on a blocking thread.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::error::ScanError;
use crate::route::iface_mac;
use crate::target::Attached;

/// At most this many requests per second.
const MAX_RATE: u32 = 200;
/// Each target is asked this many times.
const ROUNDS: usize = 2;
/// Keep listening this long after the last request.
const TAIL: Duration = Duration::from_secs(2);
/// pcap read timeout; also bounds how fast cancellation is noticed.
const READ_TIMEOUT_MS: i32 = 20;
/// Longest idle sleep while waiting for the next send slot or the deadline.
const IDLE_STEP: Duration = Duration::from_millis(2);
/// Pause before retrying a send that failed with a transient error.
const SEND_RETRY_PAUSE: Duration = Duration::from_millis(20);
const FRAME_LEN: usize = 42;
const BPF: &str = "arp and arp[6:2] = 2";

/// A host that answered (or this Mac itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub rtt_ms: u32,
}

/// Broadcast ARP request "who has `target`, tell `src_ip`".
pub fn arp_request(src_mac: [u8; 6], src_ip: Ipv4Addr, target: Ipv4Addr) -> [u8; FRAME_LEN] {
    let mut f = [0u8; FRAME_LEN];
    f[0..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&[0x08, 0x06]); // ARP
    f[14..20].copy_from_slice(&[0, 1, 8, 0, 6, 4]); // Ethernet, IPv4, hlen 6, plen 4
    f[20..22].copy_from_slice(&[0, 1]); // request
    f[22..28].copy_from_slice(&src_mac);
    f[28..32].copy_from_slice(&src_ip.octets());
    // target hardware address stays zero
    f[38..42].copy_from_slice(&target.octets());
    f
}

/// Sender (ip, mac) of an Ethernet/IPv4 ARP reply. Requests, gratuitous replies (sender ip
/// equals target ip), a 0.0.0.0 sender and malformed frames give `None`.
pub fn parse_arp_reply(frame: &[u8]) -> Option<(Ipv4Addr, [u8; 6])> {
    parse_reply_full(frame).map(|(ip, mac, _)| (ip, mac))
}

/// Like [`parse_arp_reply`], also returning the target ip. The Ethernet source must equal
/// the ARP sender MAC, and that MAC must be unicast and non-zero.
fn parse_reply_full(frame: &[u8]) -> Option<(Ipv4Addr, [u8; 6], Ipv4Addr)> {
    let f = frame.get(..FRAME_LEN)?;
    if f[12..14] != [0x08, 0x06] || f[14..20] != [0, 1, 8, 0, 6, 4] || f[20..22] != [0, 2] {
        return None;
    }
    let mac: [u8; 6] = f[22..28].try_into().ok()?;
    if f[6..12] != mac || mac == [0; 6] || mac[0] & 1 == 1 {
        return None;
    }
    let sip = Ipv4Addr::new(f[28], f[29], f[30], f[31]);
    let tip = Ipv4Addr::new(f[38], f[39], f[40], f[41]);
    if sip == tip || sip.is_unspecified() {
        return None;
    }
    Some((sip, mac, tip))
}

/// Matches replies to requests: first reply per requested host wins, and its round trip is
/// measured from the first request sent to that host.
pub(crate) struct Collector {
    own_ip: Ipv4Addr,
    wanted: HashSet<Ipv4Addr>,
    first_sent: HashMap<Ipv4Addr, Instant>,
    found: HashMap<Ipv4Addr, Found>,
}

impl Collector {
    pub fn new(own_ip: Ipv4Addr, wanted: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        Self {
            own_ip,
            wanted: wanted.into_iter().collect(),
            first_sent: HashMap::new(),
            found: HashMap::new(),
        }
    }

    pub fn record_sent(&mut self, ip: Ipv4Addr, now: Instant) {
        self.first_sent.entry(ip).or_insert(now);
    }

    pub fn on_frame(&mut self, frame: &[u8], now: Instant) {
        let Some((ip, mac, tip)) = parse_reply_full(frame) else {
            return;
        };
        // Only replies addressed to us.
        if tip != self.own_ip || !self.wanted.contains(&ip) || self.found.contains_key(&ip) {
            return;
        }
        let Some(sent) = self.first_sent.get(&ip) else {
            return;
        };
        let ms = now.saturating_duration_since(*sent).as_millis();
        let rtt_ms = u32::try_from(ms).unwrap_or(u32::MAX);
        self.found.insert(ip, Found { ip, mac, rtt_ms });
    }

    /// Results in ascending address order.
    pub fn into_found(self) -> Vec<Found> {
        let mut v: Vec<Found> = self.found.into_values().collect();
        v.sort_by_key(|f| f.ip);
        v
    }
}

/// What to do next while waiting for a deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// The deadline has passed.
    Proceed,
    /// Keep reading; if idle, sleep at most this long.
    Wait(Duration),
}

fn next_action(now: Instant, deadline: Instant) -> Action {
    match deadline.checked_duration_since(now) {
        Some(left) if !left.is_zero() => Action::Wait(left.min(IDLE_STEP)),
        _ => Action::Proceed,
    }
}

/// What to do after a failed send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendStep {
    Retry,
    Skip,
    Abort,
}

/// Transient send errors (full buffers, momentary resource shortage) retry once, then skip
/// that request; anything else (device gone, network down) aborts discovery.
fn send_step(err: &pcap::Error, attempt: u32) -> SendStep {
    let transient = match err {
        pcap::Error::PcapError(m) => {
            let m = m.to_ascii_lowercase();
            m.contains("no buffer space")
                || m.contains("resource temporarily unavailable")
                || m.contains("cannot allocate memory")
        }
        pcap::Error::ErrnoError(e) => matches!(e.0, libc::ENOBUFS | libc::EAGAIN | libc::ENOMEM),
        pcap::Error::IoError(k) => *k == std::io::ErrorKind::WouldBlock,
        _ => false,
    };
    match (transient, attempt) {
        (true, 0) => SendStep::Retry,
        (true, _) => SendStep::Skip,
        (false, _) => SendStep::Abort,
    }
}

/// Our own address as a result, only when it is one of the targets.
fn own_found(targets: &[Ipv4Addr], own_ip: Ipv4Addr, own_mac: [u8; 6]) -> Option<Found> {
    targets.contains(&own_ip).then_some(Found {
        ip: own_ip,
        mac: own_mac,
        rtt_ms: 0,
    })
}

/// Find hosts among `targets` with ARP on `att.iface`. Needs root (BPF access).
///
/// `progress(sent, total)` counts requests. This Mac's own address is reported without
/// sending anything.
pub async fn discover(
    att: &Attached,
    targets: Vec<Ipv4Addr>,
    cancel: &CancellationToken,
    progress: impl Fn(usize, usize),
) -> Result<Vec<Found>, ScanError> {
    let iface = att.iface.clone();
    let own_ip = att.addr;
    let cancel_owned = cancel.clone();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(usize, usize)>();
    let mut handle = tokio::task::spawn_blocking(move || {
        run_capture(&iface, own_ip, &targets, &cancel_owned, &tx)
    });
    let result = loop {
        tokio::select! {
            Some((sent, total)) = rx.recv() => progress(sent, total),
            res = &mut handle => break res,
        }
    };
    while let Ok((sent, total)) = rx.try_recv() {
        progress(sent, total);
    }
    result.map_err(|e| ScanError::Io(format!("arp task failed: {e}")))?
}

fn io_err(e: pcap::Error) -> ScanError {
    ScanError::Io(format!("arp: {e}"))
}

/// Blocking capture loop: send paced requests, read replies, stop 2 s after the last send.
fn run_capture(
    iface: &str,
    own_ip: Ipv4Addr,
    targets: &[Ipv4Addr],
    cancel: &CancellationToken,
    progress: &tokio::sync::mpsc::UnboundedSender<(usize, usize)>,
) -> Result<Vec<Found>, ScanError> {
    let own_mac = iface_mac(iface)
        .ok_or_else(|| ScanError::Io(format!("cannot read the MAC address of {iface}")))?;
    let mut cap = pcap::Capture::from_device(iface)
        .map_err(io_err)?
        .promisc(false)
        .immediate_mode(true)
        .timeout(READ_TIMEOUT_MS)
        .open()
        .map_err(io_err)?;
    cap.filter(BPF, true).map_err(io_err)?;
    // Non-blocking, so reads never delay a send slot.
    let mut cap = cap.setnonblock().map_err(io_err)?;

    let to_ask: Vec<Ipv4Addr> = targets.iter().copied().filter(|t| *t != own_ip).collect();
    let total = to_ask.len() * ROUNDS;
    let mut collector = Collector::new(own_ip, to_ask.iter().copied());
    let interval = Duration::from_secs(1) / MAX_RATE;
    let mut sent = 0usize;
    let mut next_send = Instant::now();

    for _ in 0..ROUNDS {
        for ip in &to_ask {
            // Read replies until it is time for the next request.
            drain(&mut cap, &mut collector, next_send, cancel)?;
            let frame = arp_request(own_mac, own_ip, *ip);
            let now = Instant::now();
            let mut attempt = 0;
            let delivered = loop {
                match cap.sendpacket(&frame[..]) {
                    Ok(()) => break true,
                    Err(e) => match send_step(&e, attempt) {
                        SendStep::Retry => {
                            attempt += 1;
                            std::thread::sleep(SEND_RETRY_PAUSE);
                        }
                        SendStep::Skip => break false,
                        SendStep::Abort => return Err(io_err(e)),
                    },
                }
            };
            if delivered {
                collector.record_sent(*ip, now);
            }
            sent += 1;
            let _ = progress.send((sent, total));
            next_send = now + interval;
        }
    }
    drain(&mut cap, &mut collector, Instant::now() + TAIL, cancel)?;

    let mut found = collector.into_found();
    if let Some(own) = own_found(targets, own_ip, own_mac) {
        found.push(own);
        found.sort_by_key(|f| f.ip);
    }
    Ok(found)
}

/// Read frames into `collector` until `deadline`, failing fast on cancel.
fn drain(
    cap: &mut pcap::Capture<pcap::Active>,
    collector: &mut Collector,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), ScanError> {
    loop {
        if cancel.is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        let Action::Wait(idle) = next_action(Instant::now(), deadline) else {
            return Ok(());
        };
        match cap.next_packet() {
            Ok(p) => collector.on_frame(p.data, Instant::now()),
            Err(pcap::Error::TimeoutExpired | pcap::Error::NoMorePackets) => {
                std::thread::sleep(idle);
            }
            Err(e) => return Err(io_err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    const OWN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const PEER: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn reply(op: u16, sip: [u8; 4], tip: [u8; 4]) -> Vec<u8> {
        let mut f = vec![];
        f.extend_from_slice(&MAC);
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4]);
        f.extend_from_slice(&op.to_be_bytes());
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&sip);
        f.extend_from_slice(&MAC);
        f.extend_from_slice(&tip);
        f
    }

    #[test]
    fn request_layout() {
        let f = arp_request(
            MAC,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 77),
        );
        assert_eq!(&f[0..6], &[0xff; 6]);
        assert_eq!(&f[6..12], &MAC);
        assert_eq!(&f[12..14], &[0x08, 0x06]);
        assert_eq!(&f[14..20], &[0, 1, 8, 0, 6, 4]);
        assert_eq!(&f[20..22], &[0, 1]);
        assert_eq!(&f[22..28], &MAC);
        assert_eq!(&f[28..32], &[192, 168, 1, 10]);
        assert_eq!(&f[32..38], &[0; 6]);
        assert_eq!(&f[38..42], &[192, 168, 1, 77]);
    }

    #[test]
    fn parses_reply() {
        let f = reply(2, [192, 168, 1, 20], [192, 168, 1, 10]);
        assert_eq!(
            parse_arp_reply(&f),
            Some((Ipv4Addr::new(192, 168, 1, 20), PEER))
        );
        // Ethernet padding after the ARP body is fine.
        let mut padded = f.clone();
        padded.extend_from_slice(&[0; 18]);
        assert!(parse_arp_reply(&padded).is_some());
    }

    #[test]
    fn ignores_request_and_gratuitous() {
        assert_eq!(
            parse_arp_reply(&reply(1, [192, 168, 1, 20], [192, 168, 1, 10])),
            None
        );
        assert_eq!(
            parse_arp_reply(&reply(2, [192, 168, 1, 20], [192, 168, 1, 20])),
            None
        );
        assert_eq!(
            parse_arp_reply(&reply(2, [0, 0, 0, 0], [192, 168, 1, 10])),
            None
        );
    }

    #[test]
    fn rejects_wrong_headers() {
        let mut f = reply(2, [192, 168, 1, 20], [192, 168, 1, 10]);
        f[12] = 0x86; // not ARP
        assert_eq!(parse_arp_reply(&f), None);
        let mut f = reply(2, [192, 168, 1, 20], [192, 168, 1, 10]);
        f[19] = 16; // plen
        assert_eq!(parse_arp_reply(&f), None);
    }

    #[test]
    fn short_frame_is_none() {
        let f = reply(2, [192, 168, 1, 20], [192, 168, 1, 10]);
        for n in 0..f.len() {
            assert_eq!(parse_arp_reply(&f[..n]), None, "len {n}");
        }
        assert_eq!(parse_arp_reply(&[]), None);
    }

    #[test]
    fn collector_measures_rtt_from_first_request() {
        let t0 = Instant::now();
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let mut c = Collector::new(OWN, [ip, Ipv4Addr::new(192, 168, 1, 21)]);
        c.record_sent(ip, t0);
        c.record_sent(ip, t0 + Duration::from_millis(900)); // second round: ignored
        let f = reply(2, [192, 168, 1, 20], [192, 168, 1, 10]);
        c.on_frame(&f, t0 + Duration::from_millis(1000));
        c.on_frame(&f, t0 + Duration::from_millis(1500)); // duplicate reply: ignored
        let found = c.into_found();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0],
            Found {
                ip,
                mac: PEER,
                rtt_ms: 1000
            }
        );
    }

    #[test]
    fn collector_ignores_unrequested_hosts() {
        let t0 = Instant::now();
        let mut c = Collector::new(OWN, [Ipv4Addr::new(192, 168, 1, 21)]);
        c.on_frame(&reply(2, [192, 168, 1, 99], [192, 168, 1, 10]), t0);
        assert!(c.into_found().is_empty());
    }

    #[test]
    fn rejects_spoofed_or_odd_sender_mac() {
        let ok = reply(2, [192, 168, 1, 20], [192, 168, 1, 10]);
        // Ethernet source differs from the ARP sender MAC.
        let mut f = ok.clone();
        f[6] ^= 0x10;
        assert_eq!(parse_arp_reply(&f), None);
        // Multicast / broadcast sender MAC.
        let mut f = ok.clone();
        f[6] = 0x03;
        f[22] = 0x03;
        assert_eq!(parse_arp_reply(&f), None);
        // All-zero sender MAC.
        let mut f = ok.clone();
        f[6..12].fill(0);
        f[22..28].fill(0);
        assert_eq!(parse_arp_reply(&f), None);
    }

    #[test]
    fn collector_ignores_replies_for_other_targets() {
        let t0 = Instant::now();
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let mut c = Collector::new(OWN, [ip]);
        c.record_sent(ip, t0);
        // Reply addressed to a different host (.11), not us.
        c.on_frame(&reply(2, [192, 168, 1, 20], [192, 168, 1, 11]), t0);
        assert!(c.into_found().is_empty());
    }

    #[test]
    fn next_action_paces_by_deadline() {
        let t = Instant::now();
        assert_eq!(next_action(t, t), Action::Proceed);
        assert_eq!(
            next_action(t + Duration::from_millis(5), t),
            Action::Proceed
        );
        // 5 ms left: wait at most the idle step, never the 20 ms read timeout.
        assert_eq!(
            next_action(t, t + Duration::from_millis(5)),
            Action::Wait(IDLE_STEP)
        );
        // 1 ms left: wait exactly that.
        assert_eq!(
            next_action(t, t + Duration::from_millis(1)),
            Action::Wait(Duration::from_millis(1))
        );
    }

    #[test]
    fn send_errors_retry_once_then_skip_or_abort() {
        let full = pcap::Error::PcapError("send: No buffer space available".into());
        assert_eq!(send_step(&full, 0), SendStep::Retry);
        assert_eq!(send_step(&full, 1), SendStep::Skip);
        let gone = pcap::Error::PcapError("send: Device not configured".into());
        assert_eq!(send_step(&gone, 0), SendStep::Abort);
        assert_eq!(send_step(&gone, 1), SendStep::Abort);
        assert_eq!(send_step(&pcap::Error::InvalidLinktype, 0), SendStep::Abort);
    }

    #[test]
    fn own_address_only_when_targeted() {
        let t = [Ipv4Addr::new(192, 168, 1, 9), OWN];
        assert_eq!(
            own_found(&t, OWN, MAC),
            Some(Found {
                ip: OWN,
                mac: MAC,
                rtt_ms: 0
            })
        );
        assert_eq!(own_found(&t[..1], OWN, MAC), None);
    }
}
