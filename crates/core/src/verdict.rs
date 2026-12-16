//! Enforcement side of the core. Backends (pf today, a Network Extension
//! later) implement [`VerdictSink`]. The daemon computes the complete set of
//! [`Target`]s to block from the rules and hands it to the sink, which makes
//! the backend match it exactly (idempotent, all or nothing).

use crate::net::IpNet;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum L4 {
    Tcp,
    Udp,
    /// Any protocol. With a port this means TCP and UDP.
    Any,
}

/// Traffic to or from `net` (optionally only `proto` / `port` on the remote
/// side) is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    pub net: IpNet,
    pub proto: L4,
    pub port: Option<u16>,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.net)?;
        match (self.proto, self.port) {
            (L4::Any, None) => Ok(()),
            (L4::Any, Some(p)) => write!(f, " port {p}"),
            (L4::Tcp, p) => write!(
                f,
                " tcp{}",
                p.map(|p| format!(" port {p}")).unwrap_or_default()
            ),
            (L4::Udp, p) => write!(
                f,
                " udp{}",
                p.map(|p| format!(" port {p}")).unwrap_or_default()
            ),
        }
    }
}

/// What a sink is able to enforce, so the daemon can refuse rules a backend
/// cannot honour instead of silently ignoring them.
#[derive(Debug, Clone, Copy, Default)]
pub struct SinkCaps {
    pub by_ip: bool,
    pub by_port: bool,
    pub by_app: bool,
}

pub trait VerdictSink: Send {
    fn name(&self) -> &str;
    fn capabilities(&self) -> SinkCaps;
    /// Makes the backend block exactly `targets` (sorted, deduplicated).
    /// An empty set removes everything this sink installed.
    fn sync(&mut self, targets: &[Target]) -> Result<(), SinkError>;
    /// Removes everything this sink installed and releases the backend.
    /// Called on shutdown.
    fn clear(&mut self) -> Result<(), SinkError>;
}

#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("enforcement is not available: {0}")]
    Unavailable(String),
    #[error("enforcement backend failed: {0}")]
    Backend(String),
}

/// Sink that enforces nothing. Used when blocking is disabled.
#[derive(Debug, Default)]
pub struct NoopSink;

impl VerdictSink for NoopSink {
    fn name(&self) -> &str {
        "none"
    }
    fn capabilities(&self) -> SinkCaps {
        SinkCaps::default()
    }
    fn sync(&mut self, _: &[Target]) -> Result<(), SinkError> {
        Ok(())
    }
    fn clear(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}
