//! The capture side of the core: what a backend hands to the analysis thread.

use crate::{Timestamp, pool::PacketWriter};
use std::sync::atomic::AtomicBool;

/// Link-layer framing of a captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet II (DLT_EN10MB).
    Ethernet,
    /// BSD loopback: 4-byte address family in host byte order (DLT_NULL).
    Null,
    /// Raw IPv4/IPv6, version taken from the first nibble (DLT_RAW).
    Raw,
    /// Apple PKTAP: per-packet metadata header followed by an inner frame.
    Pktap,
}

/// Packet direction relative to this host, when the backend knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketDir {
    In,
    Out,
}

/// Small, fixed-size identifier of a capture interface (index into an
/// [`crate::source::IfaceNames`] table owned by the backend/daemon).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct IfaceId(pub u16);

/// Fixed-capacity process name (`MAXCOMLEN` is 16 on macOS) so metadata
/// stays allocation-free.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Comm {
    len: u8,
    bytes: [u8; 16],
}

impl Comm {
    pub const EMPTY: Comm = Comm {
        len: 0,
        bytes: [0; 16],
    };

    /// Builds from a NUL-terminated or plain byte string, truncating at 16 bytes.
    pub fn from_bytes(b: &[u8]) -> Self {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len()).min(16);
        let mut bytes = [0u8; 16];
        bytes[..end].copy_from_slice(&b[..end]);
        Comm {
            len: end as u8,
            bytes,
        }
    }
    pub fn as_str(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes[..self.len as usize])
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::fmt::Debug for Comm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// Process that owns the socket a packet belongs to (from PKTAP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcHint {
    pub pid: i32,
    pub comm: Comm,
    /// "Effective" process: the app on whose behalf a daemon (e.g.
    /// `nsurlsessiond`) opened the socket. Equals `pid` when not delegated.
    pub epid: i32,
    pub ecomm: Comm,
}

/// Metadata the backend attaches to each packet.
#[derive(Debug, Clone, Copy)]
pub struct PacketMeta {
    pub ts: Timestamp,
    pub iface: IfaceId,
    /// Bytes stored in the slot (may be less than `origlen` when truncated).
    pub caplen: u32,
    /// Length of the packet on the wire.
    pub origlen: u32,
    pub link: LinkType,
}

/// A capture backend (BPF/pktap today, a Network Extension later).
///
/// `run` is called on a dedicated OS thread and must return when `stop` is
/// set. It must never block on a full [`PacketWriter`]: `PacketWriter::write`
/// already drops and counts instead of blocking.
pub trait PacketSource: Send {
    fn name(&self) -> &str;
    fn run(&mut self, out: &mut PacketWriter, stop: &AtomicBool) -> Result<(), SourceError>;
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("capture backend failed: {0}")]
    Backend(String),
}

/// Interface name table shared by capture threads (writers) and the daemon
/// (reader). Capture threads keep their own small cache, so the lock is only
/// taken when an interface is seen for the first time.
#[derive(Debug, Default)]
pub struct IfaceNames(std::sync::RwLock<Vec<String>>);

impl IfaceNames {
    pub fn intern(&self, name: &str) -> IfaceId {
        if let Some(i) = self
            .0
            .read()
            .ok()
            .and_then(|v| v.iter().position(|n| n == name))
        {
            return IfaceId(i as u16);
        }
        let Ok(mut v) = self.0.write() else {
            return IfaceId(0);
        };
        if let Some(i) = v.iter().position(|n| n == name) {
            return IfaceId(i as u16);
        }
        if v.len() >= usize::from(u16::MAX) {
            return IfaceId(0);
        }
        v.push(name.to_owned());
        IfaceId((v.len() - 1) as u16)
    }

    pub fn name(&self, id: IfaceId) -> String {
        self.0
            .read()
            .ok()
            .and_then(|v| v.get(usize::from(id.0)).cloned())
            .unwrap_or_else(|| "?".into())
    }
}
