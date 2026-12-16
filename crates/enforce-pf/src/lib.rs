//! pf-based [`VerdictSink`].
//!
//! * Rules live only in the anchor [`ANCHOR`], nested under the stock
//!   `anchor "com.apple/*"` that `/etc/pf.conf` already evaluates. The main
//!   ruleset and `/etc/pf.conf` are never modified.
//! * Every [`VerdictSink::sync`] replaces the anchor's whole filter ruleset in
//!   one pf transaction, so the anchor always matches the daemon's block set.
//! * pf is enabled with a reference-counted token (`DIOCSTARTREF`, what
//!   `pfctl -E` does) only while at least one block is installed, and the
//!   token is released when the set becomes empty or the daemon stops, so pf
//!   returns to whatever state it was in before. The token is written to a
//!   file so that a crashed daemon's token can be released at the next start
//!   or by `make uninstall` (`pfctl -X <token>`).

mod token;

use netsec_core::verdict::{L4, SinkCaps, SinkError, Target, VerdictSink};
use pfctl::{
    AnchorChange, DropAction, Endpoint, FilterRule, FilterRuleAction, FilterRuleBuilder, Ip, PfCtl,
    Port, Proto, RulesetKind, ipnetwork::IpNetwork,
};
use std::path::PathBuf;

/// pf anchor owned by netsec.
pub const ANCHOR: &str = "com.apple/netsec";
/// Upper bound on targets; each becomes two pf rules.
pub const MAX_TARGETS: usize = 8192;
/// Label on every rule (visible in `pfctl -a com.apple/netsec -s rules`).
const LABEL: &str = "netsec";

pub struct PfSink {
    token_file: PathBuf,
    token: Option<u64>,
    installed: usize,
}

fn backend(e: impl std::fmt::Display) -> SinkError {
    SinkError::Backend(e.to_string())
}

fn pf() -> Result<PfCtl, SinkError> {
    PfCtl::new().map_err(|e| {
        SinkError::Unavailable(format!(
            "cannot open /dev/pf (the daemon must run as root): {e}"
        ))
    })
}

fn protos(t: &Target) -> &'static [Proto] {
    match (t.proto, t.port) {
        (L4::Tcp, _) => &[Proto::Tcp],
        (L4::Udp, _) => &[Proto::Udp],
        // pf needs a protocol to match ports.
        (L4::Any, Some(_)) => &[Proto::Tcp, Proto::Udp],
        (L4::Any, None) => &[Proto::Any],
    }
}

/// pf rules for one target: drop traffic to it and from it, replying with a
/// reset/unreachable so local apps fail fast instead of hanging.
pub fn rules_for(t: &Target) -> Result<Vec<FilterRule>, SinkError> {
    let net = IpNetwork::new(t.net.addr(), t.net.prefix()).map_err(backend)?;
    let port = t.port.map(Port::from).unwrap_or_default();
    let mut out = Vec::new();
    for proto in protos(t) {
        for to_target in [true, false] {
            let ep = Endpoint::new(Ip::from(net), port);
            let mut b = FilterRuleBuilder::default();
            b.action(FilterRuleAction::Drop(DropAction::Return))
                .quick(true)
                .proto(*proto)
                .label(LABEL);
            if to_target {
                b.to(ep);
            } else {
                b.from(ep);
            }
            out.push(b.build().map_err(backend)?);
        }
    }
    Ok(out)
}

impl PfSink {
    pub fn new(token_file: PathBuf) -> Self {
        Self {
            token_file,
            token: None,
            installed: 0,
        }
    }

    /// Cleans up after a daemon that did not stop cleanly: releases its pf
    /// token and empties the anchor. Safe to call when there is nothing to do.
    pub fn recover(&mut self) -> Result<(), SinkError> {
        let mut pf = pf()?;
        if let Some(old) = token::read_file(&self.token_file) {
            match token::release(old) {
                Ok(left) => {
                    tracing::info!(token = old, remaining = left, "released stale pf token")
                }
                Err(e) => tracing::info!(token = old, error = %e, "stale pf token already gone"),
            }
            let _ = std::fs::remove_file(&self.token_file);
        }
        pf.flush_rules(ANCHOR, RulesetKind::Filter)
            .map_err(backend)?;
        Ok(())
    }

    /// Number of targets currently installed.
    pub fn installed(&self) -> usize {
        self.installed
    }

    fn acquire(&mut self) -> Result<(), SinkError> {
        if self.token.is_none() {
            let t = token::acquire().map_err(backend)?;
            token::write_file(&self.token_file, t).map_err(backend)?;
            tracing::info!(token = t, "pf enabled (reference token acquired)");
            self.token = Some(t);
        }
        Ok(())
    }

    fn release(&mut self) -> Result<(), SinkError> {
        if let Some(t) = self.token.take() {
            let left = token::release(t).map_err(backend)?;
            let _ = std::fs::remove_file(&self.token_file);
            tracing::info!(
                remaining = left,
                "pf reference released{}",
                if left == 0 { "; pf disabled" } else { "" }
            );
        }
        Ok(())
    }
}

impl VerdictSink for PfSink {
    fn name(&self) -> &str {
        "pf"
    }

    fn capabilities(&self) -> SinkCaps {
        SinkCaps {
            by_ip: true,
            by_port: true,
            by_app: false,
        }
    }

    fn sync(&mut self, targets: &[Target]) -> Result<(), SinkError> {
        if targets.len() > MAX_TARGETS {
            return Err(SinkError::Backend(format!(
                "{} targets exceed the limit of {MAX_TARGETS}",
                targets.len()
            )));
        }
        let mut pf = pf()?;
        if targets.is_empty() {
            pf.flush_rules(ANCHOR, RulesetKind::Filter)
                .map_err(backend)?;
            self.installed = 0;
            return self.release();
        }
        let mut rules = Vec::with_capacity(targets.len() * 2);
        for t in targets {
            rules.extend(rules_for(t)?);
        }
        let mut change = AnchorChange::new();
        change.set_filter_rules(rules);
        pf.set_rules(ANCHOR, change).map_err(backend)?;
        self.installed = targets.len();
        // Enable pf after the rules are in place, so there is no moment with
        // pf on and our anchor half-loaded.
        self.acquire()
    }

    fn clear(&mut self) -> Result<(), SinkError> {
        let flushed = match pf() {
            Ok(mut pf) => pf.flush_rules(ANCHOR, RulesetKind::Filter).map_err(backend),
            // Never opened: nothing was installed.
            Err(_) if self.token.is_none() && self.installed == 0 => Ok(()),
            Err(e) => Err(e),
        };
        self.installed = 0;
        let released = self.release();
        flushed.and(released)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(s: &str, proto: L4, port: Option<u16>) -> Target {
        Target {
            net: s.parse().unwrap(),
            proto,
            port,
        }
    }

    #[test]
    fn builds_both_directions_and_both_protocols() {
        assert_eq!(
            rules_for(&target("203.0.113.7", L4::Any, None))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            rules_for(&target("2001:db8::/48", L4::Tcp, Some(443)))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            rules_for(&target("198.51.100.0/24", L4::Any, Some(53)))
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn without_root_sync_reports_unavailable() {
        if unsafe { libc::geteuid() } == 0 {
            return; // would touch the real pf
        }
        let dir = tempfile::tempdir().unwrap();
        let mut s = PfSink::new(dir.path().join("token"));
        let err = s.sync(&[target("203.0.113.7", L4::Any, None)]).unwrap_err();
        assert!(matches!(err, SinkError::Unavailable(_)), "{err}");
        assert!(!dir.path().join("token").exists());
    }
}
