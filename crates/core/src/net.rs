//! Small IP network type shared by rules and enforcement.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// An address with a prefix length (`10.0.0.0/8`, `2001:db8::/32`, or a
/// single host with the full prefix). Host bits are cleared on parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IpNetError {
    #[error("not an IP address or network")]
    Syntax,
    #[error("prefix length out of range")]
    Prefix,
}

fn max_prefix(a: IpAddr) -> u8 {
    if a.is_ipv4() { 32 } else { 128 }
}

fn mask(a: IpAddr, prefix: u8) -> IpAddr {
    match a {
        IpAddr::V4(v) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::from((u32::from(v) & m).to_be_bytes())
        }
        IpAddr::V6(v) => {
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::from((u128::from(v) & m).to_be_bytes())
        }
    }
}

impl IpNet {
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, IpNetError> {
        if prefix > max_prefix(addr) {
            return Err(IpNetError::Prefix);
        }
        Ok(Self {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    pub fn host(addr: IpAddr) -> Self {
        Self {
            addr,
            prefix: max_prefix(addr),
        }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_host(&self) -> bool {
        self.prefix == max_prefix(self.addr)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // Treat v4-mapped v6 addresses as v4.
        let ip = match ip {
            IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.prefix) == self.addr
    }

    /// True for networks that would cut this host off from everything or
    /// target itself: default routes, very short prefixes, loopback and
    /// unspecified addresses.
    pub fn is_dangerous(&self) -> bool {
        let too_wide = match self.addr {
            IpAddr::V4(_) => self.prefix < 8,
            IpAddr::V6(_) => self.prefix < 16,
        };
        too_wide || self.addr.is_loopback() || self.addr.is_unspecified()
    }
}

impl FromStr for IpNet {
    type Err = IpNetError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().map_err(|_| IpNetError::Syntax)?;
        let prefix = match p {
            Some(p) => p.trim().parse::<u8>().map_err(|_| IpNetError::Prefix)?,
            None => max_prefix(addr),
        };
        Self::new(addr, prefix)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_host() {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_contains() {
        let n: IpNet = "10.1.2.3/8".parse().unwrap();
        assert_eq!(n.to_string(), "10.0.0.0/8");
        assert!(n.contains("10.200.0.1".parse().unwrap()));
        assert!(n.contains("::ffff:10.0.0.9".parse().unwrap()));
        assert!(!n.contains("11.0.0.1".parse().unwrap()));
        let h: IpNet = "2001:db8::1".parse().unwrap();
        assert!(h.is_host() && h.contains("2001:db8::1".parse().unwrap()));
        assert_eq!("1.2.3.4/33".parse::<IpNet>(), Err(IpNetError::Prefix));
        assert_eq!("nope".parse::<IpNet>(), Err(IpNetError::Syntax));
    }

    #[test]
    fn dangerous_networks() {
        for s in [
            "0.0.0.0/0",
            "10.0.0.0/7",
            "127.0.0.1",
            "::/0",
            "::1",
            "0.0.0.0",
        ] {
            assert!(s.parse::<IpNet>().unwrap().is_dangerous(), "{s}");
        }
        assert!(!"192.0.2.0/24".parse::<IpNet>().unwrap().is_dangerous());
    }
}
