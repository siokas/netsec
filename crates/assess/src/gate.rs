//! The authorisation gate: decides whether a check may run against a target.

use std::net::Ipv4Addr;

use netsec_scan::Ipv4Net;

use crate::engagement::{Engagement, EngagementState};

/// The network this Mac is currently attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkContext {
    pub cidr: Ipv4Net,
    pub gateway_mac: String,
    pub our_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    NotActive,
    OutOfScope,
    OutOfWindow,
    NotOptedIn,
    NoAttachment,
    NetworkMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    Allow,
    Deny(DenyReason),
}

/// Decides whether a check may run. Fails closed: every rule must pass.
///
/// A passive check (`sends_traffic == false`) still needs an active
/// engagement and an in-scope target, but skips the time window and the
/// attachment / network-match rules. `inv_key` is `"<cidr>@<gateway-mac>"`.
#[allow(clippy::too_many_arguments)]
pub fn gate(
    eng: &Engagement,
    target: Ipv4Addr,
    now_ms: i64,
    intrusive: bool,
    sends_traffic: bool,
    opted_in: bool,
    attached: Option<&NetworkContext>,
    inv_key: &str,
) -> GateDecision {
    use DenyReason::*;
    if eng.state != EngagementState::Active {
        return GateDecision::Deny(NotActive);
    }
    if !eng.scope.iter().any(|n| n.contains(target)) {
        return GateDecision::Deny(OutOfScope);
    }
    if intrusive && !opted_in {
        return GateDecision::Deny(NotOptedIn);
    }
    if sends_traffic {
        if now_ms < eng.starts_ms || now_ms > eng.ends_ms {
            return GateDecision::Deny(OutOfWindow);
        }
        let Some(net) = attached else {
            return GateDecision::Deny(NoAttachment);
        };
        if format!("{}@{}", net.cidr, net.gateway_mac) != inv_key {
            return GateDecision::Deny(NetworkMismatch);
        }
    }
    GateDecision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;
    const KEY: &str = "192.168.1.0/24@aa:bb:cc:dd:ee:ff";

    fn eng() -> Engagement {
        Engagement {
            id: "e1".into(),
            client: "Acme Ltd".into(),
            scope: vec!["192.168.1.0/24".parse().unwrap()],
            authorised_by: "J. Doe, IT Manager".into(),
            authorisation_note: None,
            starts_ms: NOW - 1000,
            ends_ms: NOW + 1000,
            intrusive: vec![],
            created_ms: NOW - 2000,
            state: EngagementState::Active,
        }
    }

    fn net() -> NetworkContext {
        NetworkContext {
            cidr: "192.168.1.0/24".parse().unwrap(),
            gateway_mac: "aa:bb:cc:dd:ee:ff".into(),
            our_ip: Ipv4Addr::new(192, 168, 1, 5),
        }
    }

    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);

    #[test]
    fn passive_in_scope_without_attachment_allowed() {
        // Window is also expired: passive checks skip it.
        let mut e = eng();
        e.ends_ms = NOW - 500;
        assert_eq!(
            gate(&e, IP, NOW, false, false, false, None, KEY),
            GateDecision::Allow
        );
    }

    #[test]
    fn traffic_check_all_good_allowed() {
        let n = net();
        assert_eq!(
            gate(&eng(), IP, NOW, true, true, true, Some(&n), KEY),
            GateDecision::Allow
        );
    }

    #[test]
    fn out_of_scope_denied_even_passive() {
        let ip = Ipv4Addr::new(192, 168, 2, 20);
        assert_eq!(
            gate(&eng(), ip, NOW, false, false, false, None, KEY),
            GateDecision::Deny(DenyReason::OutOfScope)
        );
    }

    #[test]
    fn traffic_outside_window_denied() {
        let n = net();
        assert_eq!(
            gate(&eng(), IP, NOW + 2000, false, true, false, Some(&n), KEY),
            GateDecision::Deny(DenyReason::OutOfWindow)
        );
        assert_eq!(
            gate(&eng(), IP, NOW - 2000, false, true, false, Some(&n), KEY),
            GateDecision::Deny(DenyReason::OutOfWindow)
        );
    }

    #[test]
    fn intrusive_not_opted_in_denied() {
        let n = net();
        assert_eq!(
            gate(&eng(), IP, NOW, true, true, false, Some(&n), KEY),
            GateDecision::Deny(DenyReason::NotOptedIn)
        );
    }

    #[test]
    fn traffic_without_attachment_denied() {
        assert_eq!(
            gate(&eng(), IP, NOW, false, true, false, None, KEY),
            GateDecision::Deny(DenyReason::NoAttachment)
        );
    }

    #[test]
    fn gateway_mac_mismatch_denied() {
        let mut n = net();
        n.gateway_mac = "11:22:33:44:55:66".into();
        assert_eq!(
            gate(&eng(), IP, NOW, false, true, false, Some(&n), KEY),
            GateDecision::Deny(DenyReason::NetworkMismatch)
        );
    }

    #[test]
    fn closed_engagement_denied() {
        let mut e = eng();
        e.state = EngagementState::Closed;
        let n = net();
        assert_eq!(
            gate(&e, IP, NOW, false, true, false, Some(&n), KEY),
            GateDecision::Deny(DenyReason::NotActive)
        );
        assert_eq!(
            gate(&e, IP, NOW, false, false, false, None, KEY),
            GateDecision::Deny(DenyReason::NotActive)
        );
    }
}
