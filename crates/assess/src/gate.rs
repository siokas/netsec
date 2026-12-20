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

/// What an external check looks up: an engagement domain or public address.
#[derive(Debug, Clone, Copy)]
pub enum ExternalTarget<'a> {
    Domain(&'a str),
    Address(Ipv4Addr),
}

/// Whether an imported host belongs to the engagement: a private range of its
/// scope contains the address, or it is one of the listed public addresses.
/// The engagement's state and window are not looked at.
pub fn import_in_scope(eng: &Engagement, ip: Ipv4Addr) -> bool {
    eng.scope.iter().any(|n| n.contains(ip)) || eng.public_addresses.contains(&ip)
}

/// Decides whether an external lookup may run. Needs an active engagement,
/// `started_ms` inside its window (bounds inclusive) and the target on its
/// `domains` or `public_addresses` list, exactly (a subdomain is not on it).
/// No attachment, inventory or private range is needed.
pub fn external_gate(
    eng: &Engagement,
    target: ExternalTarget<'_>,
    started_ms: i64,
) -> GateDecision {
    use DenyReason::*;
    if eng.state != EngagementState::Active {
        return GateDecision::Deny(NotActive);
    }
    if started_ms < eng.starts_ms || started_ms > eng.ends_ms {
        return GateDecision::Deny(OutOfWindow);
    }
    let listed = match target {
        ExternalTarget::Domain(d) => eng.domains.iter().any(|x| x == d),
        ExternalTarget::Address(a) => eng.public_addresses.contains(&a),
    };
    if !listed {
        return GateDecision::Deny(OutOfScope);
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
            domains: vec![],
            public_addresses: vec![],
        }
    }

    #[test]
    fn import_in_scope_private_range_and_listed_public_address() {
        let mut e = eng();
        e.scope = vec!["10.0.0.0/24".parse().unwrap()];
        e.public_addresses = vec![Ipv4Addr::new(203, 0, 113, 7)];
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert!(import_in_scope(&e, ip("10.0.0.9")));
        assert!(import_in_scope(&e, ip("203.0.113.7")));
        assert!(!import_in_scope(&e, ip("10.0.1.9")));
        assert!(!import_in_scope(&e, ip("203.0.113.8")));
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

    #[test]
    fn window_boundaries_inclusive() {
        let n = net();
        let e = eng();
        let g = |now| gate(&e, IP, now, false, true, false, Some(&n), KEY);
        assert_eq!(g(e.starts_ms), GateDecision::Allow);
        assert_eq!(g(e.ends_ms), GateDecision::Allow);
        assert_eq!(
            g(e.starts_ms - 1),
            GateDecision::Deny(DenyReason::OutOfWindow)
        );
        assert_eq!(
            g(e.ends_ms + 1),
            GateDecision::Deny(DenyReason::OutOfWindow)
        );
    }

    #[test]
    fn scope_edges() {
        let e = eng();
        let g = |ip| gate(&e, ip, NOW, false, false, false, None, KEY);
        assert_eq!(g(Ipv4Addr::new(192, 168, 1, 0)), GateDecision::Allow);
        assert_eq!(g(Ipv4Addr::new(192, 168, 1, 255)), GateDecision::Allow);
        assert_eq!(
            g(Ipv4Addr::new(192, 168, 2, 0)),
            GateDecision::Deny(DenyReason::OutOfScope)
        );
        assert_eq!(
            g(Ipv4Addr::new(192, 168, 0, 255)),
            GateDecision::Deny(DenyReason::OutOfScope)
        );
    }

    #[test]
    fn cidr_half_of_key_checked() {
        let mut n = net();
        n.cidr = "192.168.2.0/24".parse().unwrap();
        assert_eq!(
            gate(&eng(), IP, NOW, false, true, false, Some(&n), KEY),
            GateDecision::Deny(DenyReason::NetworkMismatch)
        );
    }

    #[test]
    fn rule_precedence() {
        let far = Ipv4Addr::new(10, 0, 0, 1);
        let mut e = eng();
        e.state = EngagementState::Closed;
        assert_eq!(
            gate(&e, far, NOW, false, false, false, None, KEY),
            GateDecision::Deny(DenyReason::NotActive)
        );
        assert_eq!(
            gate(&eng(), far, NOW, true, false, false, None, KEY),
            GateDecision::Deny(DenyReason::OutOfScope)
        );
    }

    #[test]
    fn opt_in_independent_of_traffic() {
        let e = eng();
        assert_eq!(
            gate(&e, IP, NOW, true, false, false, None, KEY),
            GateDecision::Deny(DenyReason::NotOptedIn)
        );
        assert_eq!(
            gate(&e, IP, NOW, true, false, true, None, KEY),
            GateDecision::Allow
        );
    }

    #[test]
    fn empty_scope_denied() {
        let mut e = eng();
        e.scope.clear();
        assert_eq!(
            gate(&e, IP, NOW, false, false, false, None, KEY),
            GateDecision::Deny(DenyReason::OutOfScope)
        );
    }

    fn ext_eng() -> Engagement {
        let mut e = eng();
        e.domains = vec!["example.com".into()];
        e.public_addresses = vec![Ipv4Addr::new(1, 1, 1, 1)];
        e
    }

    #[test]
    fn external_gate_allows_listed_targets() {
        let e = ext_eng();
        for t in [
            ExternalTarget::Domain("example.com"),
            ExternalTarget::Address(Ipv4Addr::new(1, 1, 1, 1)),
        ] {
            assert_eq!(external_gate(&e, t, NOW), GateDecision::Allow);
            // Window bounds are inclusive.
            assert_eq!(external_gate(&e, t, e.starts_ms), GateDecision::Allow);
            assert_eq!(external_gate(&e, t, e.ends_ms), GateDecision::Allow);
        }
        // No attachment or private range is needed.
        let mut e = ext_eng();
        e.scope.clear();
        assert_eq!(
            external_gate(&e, ExternalTarget::Domain("example.com"), NOW),
            GateDecision::Allow
        );
    }

    #[test]
    fn external_gate_denies_off_list_targets() {
        let e = ext_eng();
        for t in [
            ExternalTarget::Domain("other.com"),
            ExternalTarget::Domain("www.example.com"),
            ExternalTarget::Domain("com"),
            ExternalTarget::Address(Ipv4Addr::new(8, 8, 8, 8)),
            ExternalTarget::Address(Ipv4Addr::new(192, 168, 1, 20)),
        ] {
            assert_eq!(
                external_gate(&e, t, NOW),
                GateDecision::Deny(DenyReason::OutOfScope),
                "{t:?}"
            );
        }
    }

    #[test]
    fn external_gate_precedence() {
        let mut e = ext_eng();
        e.state = EngagementState::Closed;
        assert_eq!(
            external_gate(&e, ExternalTarget::Domain("other.com"), NOW + 5000),
            GateDecision::Deny(DenyReason::NotActive)
        );
        let e = ext_eng();
        assert_eq!(
            external_gate(&e, ExternalTarget::Domain("other.com"), e.ends_ms + 1),
            GateDecision::Deny(DenyReason::OutOfWindow)
        );
        assert_eq!(
            external_gate(&e, ExternalTarget::Domain("example.com"), e.starts_ms - 1),
            GateDecision::Deny(DenyReason::OutOfWindow)
        );
    }
}
