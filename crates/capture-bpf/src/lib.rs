//! [`PacketSource`] implementations over libpcap.
//!
//! * [`PktapSource`] opens Apple's `pktap` pseudo-interface. One handle sees
//!   every interface (including `lo0`, `utun*` and interfaces that appear
//!   later) and each packet carries the owning PID and process name.
//! * [`BpfSource`] captures one ordinary interface; the daemon runs one per
//!   active interface when pktap is unavailable.
//!
//! Both run on a dedicated OS thread, poll with a 100 ms timeout so they can
//! notice `stop`, and never block on the analysis side: full pools drop and
//! count.
//!
//! Both pass on this Mac's own frames only (see [`own`]).

mod own;

pub use own::{Mac, MacLookup};

use netsec_core::Timestamp;
use netsec_core::parse::link::parse_pktap;
use netsec_core::pool::PacketWriter;
use netsec_core::source::{IfaceId, IfaceNames, LinkType, PacketMeta, PacketSource, SourceError};
use own::OwnFrames;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Bytes kept per packet. Enough for all headers, DNS over UDP and a full
/// MTU-sized TLS segment; larger (TSO/GSO) segments are truncated.
pub const DEFAULT_SNAPLEN: i32 = 4096;
/// Kernel BPF buffer per handle.
pub const DEFAULT_BUFFER: i32 = 8 * 1024 * 1024;
const READ_TIMEOUT_MS: i32 = 100;

/// Counters a source reports, readable from any thread.
#[derive(Debug, Default)]
pub struct CaptureStats {
    pub received: AtomicU64,
    pub kernel_dropped: AtomicU64,
    /// Other devices' frames, not passed on.
    pub foreign_dropped: AtomicU64,
}

fn backend(e: impl std::fmt::Display) -> SourceError {
    SourceError::Backend(e.to_string())
}

fn timestamp(tv: &pcap::PacketHeader) -> Timestamp {
    Timestamp::from_secs_micros(tv.ts.tv_sec, i64::from(tv.ts.tv_usec))
}

/// Linktype → our [`LinkType`]. PKTAP is DLT_PKTAP (258) or, in Apple's
/// headers, DLT_USER2 (149).
pub fn link_type(dlt: i32) -> Option<LinkType> {
    Some(match dlt {
        1 => LinkType::Ethernet,
        0 | 108 => LinkType::Null,
        12 | 14 | 101 => LinkType::Raw,
        149 | 258 => LinkType::Pktap,
        _ => return None,
    })
}

// ---------------------------------------------------------------- pktap

pub struct PktapSource {
    names: Arc<IfaceNames>,
    stats: Arc<CaptureStats>,
    snaplen: i32,
    buffer: i32,
    own_macs: MacLookup,
}

impl PktapSource {
    pub fn new(names: Arc<IfaceNames>, own_macs: MacLookup) -> Self {
        Self {
            own_macs,
            names,
            stats: Arc::default(),
            snaplen: DEFAULT_SNAPLEN,
            buffer: DEFAULT_BUFFER,
        }
    }

    pub fn stats(&self) -> Arc<CaptureStats> {
        self.stats.clone()
    }

    /// Opens the pktap handle. Fails without root or when pktap is unsupported.
    pub fn open(&self) -> Result<pcap::Capture<pcap::Active>, SourceError> {
        let cap = pcap::Capture::from_device("pktap,all")
            .map_err(backend)?
            .want_pktap(true)
            .immediate_mode(true)
            .snaplen(self.snaplen)
            .buffer_size(self.buffer)
            .timeout(READ_TIMEOUT_MS)
            .open()
            .map_err(backend)?;
        let dlt = cap.get_datalink().0;
        if link_type(dlt) != Some(LinkType::Pktap) {
            return Err(SourceError::Backend(format!(
                "pktap handle has link type {dlt}, expected PKTAP"
            )));
        }
        Ok(cap)
    }
}

/// Snaplen must also cover the PKTAP header itself.
const PKTAP_HEADER_ROOM: i32 = 256;

impl PacketSource for PktapSource {
    fn name(&self) -> &str {
        "pktap"
    }

    fn run(&mut self, out: &mut PacketWriter, stop: &AtomicBool) -> Result<(), SourceError> {
        self.snaplen += PKTAP_HEADER_ROOM;
        let mut cap = self.open()?;
        tracing::info!(snaplen = self.snaplen, "pktap capture started");
        let mut ifaces: HashMap<Vec<u8>, IfaceId> = HashMap::new();
        let mut own = OwnFrames::new(self.own_macs.clone(), self.stats.clone());
        let mut last_stats = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            match cap.next_packet() {
                Ok(p) => {
                    self.stats.received.fetch_add(1, Ordering::Relaxed);
                    // Resolve the interface id here so the analysis thread
                    // never touches the shared name table.
                    let iface = match parse_pktap(p.data) {
                        Some((h, _)) => {
                            let n = h.ifname_trimmed();
                            match ifaces.get(n) {
                                Some(id) => *id,
                                None => {
                                    let id = self.names.intern(&String::from_utf8_lossy(n));
                                    if ifaces.len() < 1024 {
                                        ifaces.insert(n.to_vec(), id);
                                    }
                                    id
                                }
                            }
                        }
                        None => IfaceId(0),
                    };
                    let meta = PacketMeta {
                        ts: timestamp(p.header),
                        iface,
                        caplen: p.header.caplen,
                        origlen: p.header.len,
                        link: LinkType::Pktap,
                    };
                    own.write(out, meta, "pktap", p.data);
                }
                Err(pcap::Error::TimeoutExpired) => {}
                Err(e) => return Err(backend(e)),
            }
            if last_stats.elapsed() > Duration::from_secs(2) {
                last_stats = Instant::now();
                own.log_foreign();
                if let Ok(s) = cap.stats() {
                    self.stats
                        .kernel_dropped
                        .store(u64::from(s.dropped), Ordering::Relaxed);
                }
            }
        }
        tracing::info!(
            foreign_dropped = self.stats.foreign_dropped.load(Ordering::Relaxed),
            "pktap capture stopped"
        );
        Ok(())
    }
}

// ---------------------------------------------------------------- per-interface BPF

pub struct BpfSource {
    device: String,
    iface: IfaceId,
    stats: Arc<CaptureStats>,
    own_macs: MacLookup,
}

impl BpfSource {
    pub fn new(device: &str, names: &IfaceNames, own_macs: MacLookup) -> Self {
        Self {
            own_macs,
            device: device.to_owned(),
            iface: names.intern(device),
            stats: Arc::default(),
        }
    }

    pub fn stats(&self) -> Arc<CaptureStats> {
        self.stats.clone()
    }
}

impl PacketSource for BpfSource {
    fn name(&self) -> &str {
        &self.device
    }

    fn run(&mut self, out: &mut PacketWriter, stop: &AtomicBool) -> Result<(), SourceError> {
        let mut cap = pcap::Capture::from_device(self.device.as_str())
            .map_err(backend)?
            .promisc(false)
            .immediate_mode(true)
            .snaplen(DEFAULT_SNAPLEN)
            .buffer_size(DEFAULT_BUFFER)
            .timeout(READ_TIMEOUT_MS)
            .open()
            .map_err(backend)?;
        let dlt = cap.get_datalink().0;
        let link = link_type(dlt).ok_or_else(|| {
            SourceError::Backend(format!("{}: unsupported link type {dlt}", self.device))
        })?;
        tracing::info!(device = %self.device, dlt, "bpf capture started");
        // No kernel filter on the MAC address: a private Wi-Fi address changes while the capture
        // runs, and the kernel would then drop this Mac's own traffic unnoticed.
        let mut own = OwnFrames::new(self.own_macs.clone(), self.stats.clone());
        let mut last_stats = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            match cap.next_packet() {
                Ok(p) => {
                    self.stats.received.fetch_add(1, Ordering::Relaxed);
                    let meta = PacketMeta {
                        ts: timestamp(p.header),
                        iface: self.iface,
                        caplen: p.header.caplen,
                        origlen: p.header.len,
                        link,
                    };
                    own.write(out, meta, &self.device, p.data);
                }
                Err(pcap::Error::TimeoutExpired) => {}
                // The interface went away (VPN disconnected, adapter removed).
                Err(e) => {
                    tracing::info!(device = %self.device, error = %e, "bpf capture ended");
                    return Ok(());
                }
            }
            if last_stats.elapsed() > Duration::from_secs(2) {
                last_stats = Instant::now();
                own.log_foreign();
                if let Ok(s) = cap.stats() {
                    self.stats
                        .kernel_dropped
                        .store(u64::from(s.dropped), Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- interfaces

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub up: bool,
    pub addrs: Vec<IpAddr>,
}

/// Interfaces worth capturing on: up, running and with at least one address.
pub fn interfaces() -> Result<Vec<InterfaceInfo>, SourceError> {
    Ok(pcap::Device::list()
        .map_err(backend)?
        .into_iter()
        .filter(|d| !d.name.starts_with("pktap") && !d.name.starts_with("ap"))
        .map(|d| InterfaceInfo {
            up: d.flags.is_up() && d.flags.is_running() && !d.addresses.is_empty(),
            addrs: d.addresses.iter().map(|a| a.addr).collect(),
            name: d.name,
        })
        .collect())
}

/// Every address of this host (for local/remote orientation).
pub fn local_addresses() -> Vec<IpAddr> {
    interfaces()
        .unwrap_or_default()
        .into_iter()
        .flat_map(|i| i.addrs)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_types() {
        assert_eq!(link_type(1), Some(LinkType::Ethernet));
        assert_eq!(link_type(258), Some(LinkType::Pktap));
        assert_eq!(link_type(149), Some(LinkType::Pktap));
        assert_eq!(link_type(105), None);
    }

    #[test]
    fn lists_interfaces_without_root() {
        // Listing does not need root; lo0 always exists.
        let ifs = interfaces().unwrap();
        assert!(ifs.iter().any(|i| i.name == "lo0"), "{ifs:?}");
        assert!(local_addresses().iter().any(|a| a.is_loopback()));
    }
}
