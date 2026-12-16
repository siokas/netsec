//! Scan target validation: only private IPv4 networks attached to a real `en*` interface.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// An IPv4 network. The address is always masked to the network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Ipv4NetError {
    #[error("not an IPv4 address or network")]
    Syntax,
    #[error("prefix length out of range")]
    Prefix,
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, Ipv4NetError> {
        if prefix > 32 {
            return Err(Ipv4NetError::Prefix);
        }
        Ok(Self {
            addr: Ipv4Addr::from(u32::from(addr) & mask(prefix)),
            prefix,
        })
    }

    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    fn first(&self) -> u32 {
        u32::from(self.addr)
    }

    fn last(&self) -> u32 {
        self.first() | !mask(self.prefix)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == self.first()
    }

    /// True when `other` lies entirely inside this network.
    pub fn contains_net(&self, other: &Ipv4Net) -> bool {
        other.prefix >= self.prefix && self.contains(other.addr)
    }

    /// Number of scannable host addresses (network and broadcast excluded for prefix <= 30).
    pub fn len(&self) -> usize {
        let total = 1u64 << (32 - u32::from(self.prefix));
        if self.prefix <= 30 {
            (total - 2) as usize
        } else {
            total as usize
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Scannable host addresses in ascending order.
    pub fn hosts(&self) -> impl Iterator<Item = Ipv4Addr> {
        let (lo, hi) = if self.prefix <= 30 {
            (self.first() + 1, self.last() - 1)
        } else {
            (self.first(), self.last())
        };
        (lo..=hi).map(Ipv4Addr::from)
    }
}

impl FromStr for Ipv4Net {
    type Err = Ipv4NetError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: Ipv4Addr = a.parse().map_err(|_| Ipv4NetError::Syntax)?;
        let prefix = match p {
            Some(p) => p.parse::<u8>().map_err(|_| Ipv4NetError::Prefix)?,
            None => 32,
        };
        Self::new(addr, prefix)
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfaceKind {
    WiFi,
    Ethernet,
}

/// A network this Mac is attached to through an allowed interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    pub iface: String,
    pub kind: IfaceKind,
    pub addr: Ipv4Addr,
    pub net: Ipv4Net,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("only private networks (10.x, 172.16-31.x, 192.168.x) can be scanned")]
    NotPrivate,
    #[error("this Mac is not connected to that network")]
    NotAttached,
    #[error("scanning is only allowed on Wi-Fi or Ethernet interfaces")]
    InterfaceNotAllowed,
    #[error("the network is too large ({hosts} addresses, at most {max})")]
    TooLarge { hosts: usize, max: usize },
    #[error("the network has no addresses to scan")]
    Empty,
}

/// RFC 1918 ranges only. Link-local, loopback and public addresses are all false.
pub fn is_private(a: Ipv4Addr) -> bool {
    let o = a.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// Only `en*` interfaces. VPN, tunnel, bridge, virtual, AWDL and loopback names are refused.
pub fn iface_allowed(name: &str) -> bool {
    const DENIED: [&str; 9] = [
        "utun", "ipsec", "ppp", "bridge", "vmnet", "awdl", "llw", "anpi", "ap",
    ];
    if DENIED.iter().any(|p| name.starts_with(p)) {
        return false;
    }
    name.strip_prefix("en")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Check that `target` may be scanned through `iface`, returning the attached network it lies in.
pub fn validate_target(
    target: Ipv4Net,
    iface: &str,
    attached: &[Attached],
    max_hosts: usize,
) -> Result<Attached, TargetError> {
    if !is_private(target.addr()) || !is_private(Ipv4Addr::from(target.last())) {
        return Err(TargetError::NotPrivate);
    }
    if !iface_allowed(iface) {
        return Err(TargetError::InterfaceNotAllowed);
    }
    validate_attached(target, iface, attached, max_hosts)
}

/// The checks of [`validate_target`] after the private-address and interface-name checks:
/// attached network and size. Only job tests call it directly (loopback targets).
pub(crate) fn validate_attached(
    target: Ipv4Net,
    iface: &str,
    attached: &[Attached],
    max_hosts: usize,
) -> Result<Attached, TargetError> {
    let found = attached
        .iter()
        .find(|a| a.iface == iface && iface_allowed(&a.iface) && a.net.contains_net(&target))
        .ok_or(TargetError::NotAttached)?;
    let hosts = target.len();
    if hosts > max_hosts {
        return Err(TargetError::TooLarge {
            hosts,
            max: max_hosts,
        });
    }
    if hosts == 0 {
        return Err(TargetError::Empty);
    }
    Ok(found.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att(cidr: &str) -> Attached {
        let net: Ipv4Net = cidr.parse().unwrap();
        Attached {
            iface: "en0".into(),
            kind: IfaceKind::WiFi,
            addr: net.hosts().next().unwrap(),
            net,
        }
    }
    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn rejects_public() {
        let r = validate_target(net("8.8.8.0/24"), "en0", &[att("192.168.1.0/24")], 4096);
        assert_eq!(r.unwrap_err(), TargetError::NotPrivate);
    }

    #[test]
    fn rejects_link_local() {
        let r = validate_target(net("169.254.1.0/24"), "en0", &[att("169.254.1.0/24")], 4096);
        assert_eq!(r.unwrap_err(), TargetError::NotPrivate);
    }

    #[test]
    fn rejects_unattached() {
        let r = validate_target(net("10.9.0.0/24"), "en0", &[att("192.168.1.0/24")], 4096);
        assert_eq!(r.unwrap_err(), TargetError::NotAttached);
    }

    #[test]
    fn rejects_wider_than_attached() {
        let r = validate_target(net("192.168.0.0/16"), "en0", &[att("192.168.1.0/24")], 4096);
        assert_eq!(r.unwrap_err(), TargetError::NotAttached);
    }

    #[test]
    fn rejects_vpn_iface() {
        let a = [att("192.168.1.0/24")];
        let r = validate_target(net("192.168.1.0/24"), "utun3", &a, 4096);
        assert_eq!(r.unwrap_err(), TargetError::InterfaceNotAllowed);
        for n in [
            "utun3",
            "ipsec0",
            "ppp0",
            "bridge100",
            "vmnet8",
            "awdl0",
            "llw0",
            "anpi0",
            "ap1",
            "lo0",
        ] {
            assert!(!iface_allowed(n), "{n}");
        }
        assert!(iface_allowed("en0"));
        assert!(iface_allowed("en12"));
    }

    #[test]
    fn rejects_too_large() {
        let r = validate_target(net("10.1.32.0/19"), "en0", &[att("10.1.0.0/16")], 4096);
        assert_eq!(
            r.unwrap_err(),
            TargetError::TooLarge {
                hosts: 8190,
                max: 4096
            }
        );
    }

    #[test]
    fn accepts_subrange() {
        let r = validate_target(
            net("192.168.1.64/26"),
            "en0",
            &[att("192.168.1.0/24")],
            4096,
        );
        assert_eq!(r.unwrap().iface, "en0");
    }

    #[test]
    fn hosts_skip_network_and_broadcast() {
        let h: Vec<_> = net("192.168.1.0/24").hosts().collect();
        assert_eq!(h.len(), 254);
        assert_eq!(h[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(h[253], Ipv4Addr::new(192, 168, 1, 254));
        assert_eq!(net("192.168.1.5/32").hosts().count(), 1);
        assert_eq!(net("192.168.1.5/32").len(), 1);
    }

    #[test]
    fn top100_is_sorted_unique_and_has_core_ports() {
        let t = crate::ports::TOP_100;
        assert!(t.windows(2).all(|w| w[0] < w[1]));
        for p in [
            21u16, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389,
            5432, 5900, 6379, 8080, 8443, 9200, 27017,
        ] {
            assert!(t.contains(&p), "{p}");
        }
    }

    #[test]
    fn len_and_hosts_at_edges() {
        assert_eq!(net("0.0.0.0/0").len(), (1usize << 32) - 2);
        assert_eq!(
            net("0.0.0.0/0").hosts().next(),
            Some(Ipv4Addr::new(0, 0, 0, 1))
        );
        assert_eq!(net("10.0.0.0/30").len(), 2);
        assert_eq!(net("10.0.0.0/30").hosts().count(), 2);
        assert_eq!(net("10.0.0.0/31").len(), 2);
        let h: Vec<_> = net("10.0.0.0/31").hosts().collect();
        assert_eq!(h, [Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 1)]);
        assert_eq!(net("10.0.0.7/32").len(), 1);
    }

    #[test]
    fn parse_failures() {
        assert_eq!("10.0.0.0/33".parse::<Ipv4Net>(), Err(Ipv4NetError::Prefix));
        assert_eq!("10.0.0.0/".parse::<Ipv4Net>(), Err(Ipv4NetError::Prefix));
        assert_eq!("10.0.0.0/x".parse::<Ipv4Net>(), Err(Ipv4NetError::Prefix));
        assert_eq!("300.0.0.0/8".parse::<Ipv4Net>(), Err(Ipv4NetError::Syntax));
    }

    #[test]
    fn parse_normalises_and_display_round_trips() {
        let n = net("192.168.1.77/24");
        assert_eq!(n.to_string(), "192.168.1.0/24");
        assert_eq!(n.to_string().parse::<Ipv4Net>().unwrap(), n);
    }
}
