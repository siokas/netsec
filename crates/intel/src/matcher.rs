//! Lookups against the stored lists. Built once per update (off the hub's
//! task) and shared as an `Arc`, so swapping in a new one is a pointer store.

use crate::store::Store;
use crate::{Feed, Indicator, IndicatorKind};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// A listed indicator and when its list was last downloaded.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub indicator: Indicator,
    pub list_updated_ms: Option<i64>,
}

#[derive(Default)]
pub struct Matcher {
    ips: HashMap<IpAddr, Hit>,
    ip_ports: HashMap<SocketAddr, Hit>,
    hosts: HashMap<String, Hit>,
}

impl std::fmt::Debug for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Matcher")
            .field("ips", &self.ips.len())
            .field("ip_ports", &self.ip_ports.len())
            .field("hosts", &self.hosts.len())
            .finish()
    }
}

fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl Matcher {
    /// Every feed's indicators. When two feeds list the same value the one
    /// first in [`Feed::ALL`] wins (Feodo Tracker, then ThreatFox, then URLhaus).
    pub fn new(store: &Store) -> Matcher {
        let mut m = Matcher::default();
        for feed in Feed::ALL {
            let Some(rec) = store.get(feed) else { continue };
            for i in &rec.indicators {
                let hit = || Hit {
                    indicator: i.clone(),
                    list_updated_ms: rec.updated_ms,
                };
                match i.kind {
                    IndicatorKind::Ip => {
                        if let Ok(ip) = i.value.parse::<IpAddr>() {
                            m.ips.entry(canon(ip)).or_insert_with(hit);
                        }
                    }
                    IndicatorKind::IpPort => {
                        if let Ok(sa) = i.value.parse::<SocketAddr>() {
                            let sa = SocketAddr::new(canon(sa.ip()), sa.port());
                            m.ip_ports.entry(sa).or_insert_with(hit);
                        }
                    }
                    IndicatorKind::Host => {
                        m.hosts
                            .entry(i.value.to_ascii_lowercase())
                            .or_insert_with(hit);
                    }
                }
            }
        }
        m
    }

    pub fn len(&self) -> usize {
        self.ips.len() + self.ip_ports.len() + self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// An address and port: an `IpPort` entry first, then an `Ip` entry.
    pub fn lookup_addr(&self, ip: IpAddr, port: u16) -> Option<&Hit> {
        let ip = canon(ip);
        self.ip_ports
            .get(&SocketAddr::new(ip, port))
            .or_else(|| self.ips.get(&ip))
    }

    /// Exact hostname match, case-insensitive, trailing dot ignored. A
    /// listed `evil.example` does not match `www.evil.example`.
    pub fn lookup_host(&self, name: &str) -> Option<&Hit> {
        if self.hosts.is_empty() {
            return None;
        }
        let name = name.trim().trim_end_matches('.');
        if name.is_empty() {
            return None;
        }
        self.hosts.get(&name.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FeedState;

    fn ind(feed: Feed, kind: IndicatorKind, v: &str, threat: &str) -> Indicator {
        Indicator {
            kind,
            value: v.into(),
            feed,
            threat: threat.into(),
            first_seen: None,
        }
    }

    fn store() -> Store {
        let mut s = Store::default();
        let r = s.record_mut(Feed::Feodo);
        r.state = FeedState::Ok;
        r.updated_ms = Some(100);
        r.indicators = vec![ind(
            Feed::Feodo,
            IndicatorKind::Ip,
            "50.16.16.211",
            "QakBot",
        )];
        let r = s.record_mut(Feed::Threatfox);
        r.updated_ms = Some(200);
        r.indicators = vec![
            ind(
                Feed::Threatfox,
                IndicatorKind::IpPort,
                "198.51.100.7:4444",
                "botnet_cc: CS",
            ),
            ind(
                Feed::Threatfox,
                IndicatorKind::Ip,
                "198.51.100.7",
                "should lose to ip:port",
            ),
            ind(
                Feed::Threatfox,
                IndicatorKind::Host,
                "bad.example",
                "payload_delivery: X",
            ),
            ind(
                Feed::Threatfox,
                IndicatorKind::Ip,
                "50.16.16.211",
                "loses to Feodo",
            ),
            ind(
                Feed::Threatfox,
                IndicatorKind::IpPort,
                "[2001:db8::7]:443",
                "botnet_cc: Y",
            ),
        ];
        let r = s.record_mut(Feed::Urlhaus);
        r.updated_ms = Some(300);
        r.indicators = vec![ind(
            Feed::Urlhaus,
            IndicatorKind::Host,
            "bad.example",
            "loses",
        )];
        s
    }

    #[test]
    fn address_lookup_prefers_ip_port() {
        let m = Matcher::new(&store());
        let h = m
            .lookup_addr("198.51.100.7".parse().unwrap(), 4444)
            .unwrap();
        assert_eq!(h.indicator.kind, IndicatorKind::IpPort);
        assert_eq!(h.list_updated_ms, Some(200));
        let h = m.lookup_addr("198.51.100.7".parse().unwrap(), 80).unwrap();
        assert_eq!(h.indicator.kind, IndicatorKind::Ip);
        let h = m
            .lookup_addr("::ffff:50.16.16.211".parse().unwrap(), 1)
            .unwrap();
        assert_eq!(
            h.indicator.feed,
            Feed::Feodo,
            "Feodo wins, mapped v6 matches v4"
        );
        assert!(m.lookup_addr("2001:db8::7".parse().unwrap(), 443).is_some());
        assert!(m.lookup_addr("2001:db8::7".parse().unwrap(), 80).is_none());
        assert!(m.lookup_addr("8.8.8.8".parse().unwrap(), 443).is_none());
    }

    #[test]
    fn host_lookup_is_exact() {
        let m = Matcher::new(&store());
        let h = m.lookup_host("BAD.example.").unwrap();
        assert_eq!(
            h.indicator.feed,
            Feed::Threatfox,
            "ThreatFox before URLhaus"
        );
        assert!(m.lookup_host("www.bad.example").is_none());
        assert!(m.lookup_host("example").is_none());
        assert!(m.lookup_host("").is_none());
    }

    #[test]
    fn empty_and_counts() {
        assert!(Matcher::default().is_empty());
        let m = Matcher::new(&store());
        // 1 Feodo ip + 1 ThreatFox ip + 2 ip:port + 1 host.
        assert_eq!(m.len(), 5);
        assert_eq!(
            format!("{m:?}"),
            "Matcher { ips: 2, ip_ports: 2, hosts: 1 }"
        );
    }
}
