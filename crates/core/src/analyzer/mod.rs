//! Pluggable analysis. Every inspection or detection feature is an
//! [`Analyzer`] registered with the pipeline; future security tools (scan
//! detection, JA4, beaconing, ...) are added the same way.

mod dns;
mod fingerprint;
mod scan;
mod tls;

pub use dns::DnsAnalyzer;
pub use fingerprint::FingerprintAnalyzer;
pub use netsec_fingerprint::{Observation, Slot};
pub use scan::{ScanConfig, ScanDetector};
pub use tls::TlsAnalyzer;

use crate::Timestamp;
use crate::flow::Flow;
use crate::names::NameCache;
use crate::parse::ParsedPacket;
use crate::parse::dns::DnsResponse;
use crate::source::ProcHint;
use std::collections::HashSet;
use std::net::IpAddr;

bitflags::bitflags! {
    /// Which events an analyzer wants, so the pipeline can skip it cheaply.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Interests: u32 {
        /// TCP segments carrying payload.
        const TCP_PAYLOAD = 1 << 0;
        /// UDP datagrams.
        const UDP = 1 << 1;
        /// TCP segments with SYN/FIN/RST (scan detection).
        const TCP_CONTROL = 1 << 2;
        const ICMP = 1 << 3;
        const ARP = 1 << 4;
        /// Every IP packet.
        const ALL_IP = 1 << 5;
        /// LLDP and CDP frames.
        const L2_DISCOVERY = 1 << 6;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Something an analyzer wants to tell the user (becomes an alert).
#[derive(Debug, Clone)]
pub struct Finding {
    pub tool_id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub ts: Timestamp,
    pub flow_id: Option<u64>,
    /// Findings with the same key are one alert that gets updated (count,
    /// latest data) instead of repeated.
    pub key: Option<String>,
    pub data: serde_json::Value,
}

/// A DNS answer seen on the wire, with the querying process when known.
#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub ts: Timestamp,
    pub response: DnsResponse,
    pub server: (IpAddr, u16),
    pub client: (IpAddr, u16),
    pub proc: Option<ProcHint>,
}

/// Shared state and outputs available to analyzers.
pub struct Ctx<'a> {
    pub now: Timestamp,
    pub names: &'a mut NameCache,
    pub dns: &'a mut Vec<DnsRecord>,
    pub findings: &'a mut Vec<Finding>,
    /// Passive fingerprint evidence about other devices on the link.
    pub observations: &'a mut Vec<Observation>,
    /// Addresses of this host.
    pub local_addrs: &'a HashSet<IpAddr>,
}

pub trait Analyzer: Send {
    /// Stable identifier, e.g. `"tls.hello"`, `"scan.detect"`.
    fn id(&self) -> &'static str;
    fn interests(&self) -> Interests;
    /// Called for each packet matching `interests`. `flow` is the flow the
    /// packet belongs to (absent for ARP and discovery frames, or when the
    /// flow table is full);
    /// `outbound` says whether it travelled local → remote.
    fn on_packet(
        &mut self,
        ctx: &mut Ctx<'_>,
        pkt: &ParsedPacket<'_>,
        flow: Option<&mut Flow>,
        outbound: bool,
    );
    /// Called about once per second.
    fn on_tick(&mut self, _ctx: &mut Ctx<'_>) {}
}
