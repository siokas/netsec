//! Rule matching. A rule is a set of conditions that must all hold for a
//! flow; the daemon evaluates enabled rules against each flow when its app,
//! name or fingerprint becomes known, and acts on matches (alert or block).

use crate::net::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Outbound,
    Inbound,
    Unknown,
}

/// Conditions of one rule (all optional, all must match). Text is stored
/// lower-cased.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Matcher {
    /// App grouping key (signing identifier or executable path) or app name.
    pub app: Option<String>,
    /// Domain: matches the name itself and every subdomain.
    pub host: Option<String>,
    pub net: Option<IpNet>,
    pub port: Option<u16>,
    pub proto: Option<Proto>,
    pub direction: Option<Dir>,
    pub ja4: Option<String>,
}

/// What is known about a flow when rules run.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    pub app_key: Option<&'a str>,
    pub app_name: Option<&'a str>,
    /// Names for the remote side (SNI, DNS), lower-case.
    pub hosts: &'a [&'a str],
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub proto: Proto,
    pub direction: Dir,
    pub ja4: Option<&'a str>,
}

/// True when `name` is `domain` or a subdomain of it.
pub fn host_matches(domain: &str, name: &str) -> bool {
    name.len() >= domain.len()
        && name.ends_with(domain)
        && (name.len() == domain.len() || name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

impl Matcher {
    pub fn new(
        app: Option<&str>,
        host: Option<&str>,
        net: Option<IpNet>,
        port: Option<u16>,
        proto: Option<Proto>,
        direction: Option<Dir>,
        ja4: Option<&str>,
    ) -> Self {
        let norm = |s: &str| s.trim().trim_end_matches('.').to_ascii_lowercase();
        Self {
            app: app.map(|a| a.trim().to_ascii_lowercase()),
            host: host.map(|h| norm(h.trim_start_matches("*."))),
            net,
            port,
            proto,
            direction,
            ja4: ja4.map(norm),
        }
    }

    /// True when the rule names nothing that identifies traffic (would match
    /// everything).
    pub fn is_empty(&self) -> bool {
        self.app.is_none()
            && self.host.is_none()
            && self.net.is_none()
            && self.port.is_none()
            && self.ja4.is_none()
    }

    pub fn matches(&self, s: &Subject<'_>) -> bool {
        if let Some(a) = &self.app {
            let eq = |v: Option<&str>| v.is_some_and(|v| v.eq_ignore_ascii_case(a));
            if !(eq(s.app_key) || eq(s.app_name)) {
                return false;
            }
        }
        if let Some(h) = &self.host
            && !s.hosts.iter().any(|n| host_matches(h, n))
        {
            return false;
        }
        if self.net.is_some_and(|n| !n.contains(s.remote_ip)) {
            return false;
        }
        if self.port.is_some_and(|p| p != s.remote_port) {
            return false;
        }
        if self.proto.is_some_and(|p| p != s.proto) {
            return false;
        }
        if self.direction.is_some_and(|d| d != s.direction) {
            return false;
        }
        if let Some(j) = &self.ja4
            && s.ja4 != Some(j.as_str())
        {
            return false;
        }
        true
    }

    /// For rules that only name addresses (no app, host or fingerprint), the
    /// network can be blocked up front, before any traffic is seen.
    pub fn static_net(&self) -> Option<IpNet> {
        if self.app.is_none()
            && self.host.is_none()
            && self.ja4.is_none()
            && self.direction.is_none()
        {
            self.net
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject<'a>(hosts: &'a [&'a str]) -> Subject<'a> {
        Subject {
            app_key: Some("com.tinyspeck.slackmacgap"),
            app_name: Some("Slack"),
            hosts,
            remote_ip: "203.0.113.7".parse().unwrap(),
            remote_port: 443,
            proto: Proto::Tcp,
            direction: Dir::Outbound,
            ja4: Some("t13d1516h2_8daaf6152771_b186095e22b6"),
        }
    }

    #[test]
    fn domain_suffix_on_label_boundary() {
        assert!(host_matches("example.com", "example.com"));
        assert!(host_matches("example.com", "a.b.example.com"));
        assert!(!host_matches("example.com", "badexample.com"));
        assert!(!host_matches("example.com", "com"));
    }

    #[test]
    fn all_conditions_must_hold() {
        let hosts = ["edge.slack.com"];
        let s = subject(&hosts);
        let m = Matcher::new(
            Some("SLACK"),
            Some("*.Slack.com."),
            None,
            Some(443),
            None,
            None,
            None,
        );
        assert!(m.matches(&s));
        let m = Matcher::new(
            Some("com.tinyspeck.slackmacgap"),
            None,
            None,
            Some(80),
            None,
            None,
            None,
        );
        assert!(!m.matches(&s), "port differs");
        let m = Matcher::new(
            None,
            None,
            "203.0.113.0/24".parse().ok(),
            None,
            Some(Proto::Udp),
            None,
            None,
        );
        assert!(!m.matches(&s), "proto differs");
        let m = Matcher::new(
            None,
            None,
            None,
            None,
            None,
            Some(Dir::Inbound),
            Some("T13D1516H2_8daaf6152771_b186095e22b6"),
        );
        assert!(!m.matches(&s), "direction differs");
        let m = Matcher::new(None, Some("slack.com"), None, None, None, None, None);
        assert!(!m.matches(&subject(&[])), "no name known yet");
    }

    #[test]
    fn static_nets_and_emptiness() {
        let m = Matcher::new(
            None,
            None,
            "198.51.100.0/24".parse().ok(),
            Some(22),
            None,
            None,
            None,
        );
        assert_eq!(m.static_net().unwrap().to_string(), "198.51.100.0/24");
        let m = Matcher::new(
            Some("curl"),
            None,
            "198.51.100.0/24".parse().ok(),
            None,
            None,
            None,
            None,
        );
        assert!(m.static_net().is_none());
        assert!(Matcher::default().is_empty());
        assert!(!Matcher::new(None, None, None, Some(22), None, None, None).is_empty());
    }
}
