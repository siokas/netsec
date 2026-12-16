//! Networks this Mac is attached to through an allowed interface.

use std::net::{IpAddr, Ipv4Addr};

use pcap::IfFlags;

use crate::target::{Attached, IfaceKind, Ipv4Net, iface_allowed, is_private};

/// Allowed attached networks, from the live pcap device list. Empty when listing fails.
pub fn attached_networks() -> Vec<Attached> {
    try_attached_networks().unwrap_or_default()
}

/// Like [`attached_networks`], but `None` when the list could not be read at all (for
/// example, the process is briefly out of file descriptors during a scan). That says nothing
/// about the network, unlike an empty list.
pub fn try_attached_networks() -> Option<Vec<Attached>> {
    match pcap::Device::list() {
        Ok(devs) => Some(from_devices(&devs)),
        Err(e) => {
            tracing::warn!("listing network devices failed: {e}");
            None
        }
    }
}

/// The pure part of [`attached_networks`].
pub fn from_devices(devs: &[pcap::Device]) -> Vec<Attached> {
    let mut out = Vec::new();
    for d in devs {
        if !iface_allowed(&d.name)
            || !d.flags.contains(IfFlags::UP | IfFlags::RUNNING)
            || d.flags.is_loopback()
        {
            continue;
        }
        let kind = if d.flags.is_wireless() {
            IfaceKind::WiFi
        } else {
            IfaceKind::Ethernet
        };
        for a in &d.addresses {
            let (IpAddr::V4(addr), Some(IpAddr::V4(mask))) = (a.addr, a.netmask) else {
                continue;
            };
            if !is_private(addr) {
                continue;
            }
            let Some(prefix) = prefix_len(mask) else {
                continue;
            };
            let Ok(net) = Ipv4Net::new(addr, prefix) else {
                continue;
            };
            // A strange mask must not widen the network beyond private space.
            let last = Ipv4Addr::from(u32::from(net.addr()) | !u32::from(mask));
            if !is_private(net.addr()) || !is_private(last) {
                continue;
            }
            out.push(Attached {
                iface: d.name.clone(),
                kind,
                addr,
                net,
            });
        }
    }
    out
}

/// Prefix length of a contiguous netmask, `None` for a non-contiguous one.
fn prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let m = u32::from(mask);
    let ones = m.leading_ones();
    (m.checked_shl(ones).unwrap_or(0) == 0).then_some(ones as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap::{Address, ConnectionStatus, Device, DeviceFlags};

    fn dev(name: &str, flags: IfFlags, ip: [u8; 4], mask: [u8; 4]) -> Device {
        Device {
            name: name.into(),
            desc: None,
            addresses: vec![Address {
                addr: IpAddr::V4(Ipv4Addr::from(ip)),
                netmask: Some(IpAddr::V4(Ipv4Addr::from(mask))),
                broadcast_addr: None,
                dst_addr: None,
            }],
            flags: DeviceFlags {
                if_flags: flags,
                connection_status: ConnectionStatus::Connected,
            },
        }
    }

    const UPR: IfFlags = IfFlags::UP.union(IfFlags::RUNNING);

    #[test]
    fn from_devices_filters() {
        let devs = [
            dev(
                "en0",
                UPR | IfFlags::WIRELESS,
                [192, 168, 1, 20],
                [255, 255, 255, 0],
            ),
            dev("en5", UPR, [10, 0, 0, 5], [255, 255, 0, 0]),
            dev("utun2", UPR, [10, 8, 0, 2], [255, 255, 255, 0]),
            dev(
                "lo0",
                UPR | IfFlags::LOOPBACK,
                [127, 0, 0, 1],
                [255, 0, 0, 0],
            ),
            dev(
                "en1",
                IfFlags::empty(),
                [192, 168, 5, 2],
                [255, 255, 255, 0],
            ),
        ];
        let got = from_devices(&devs);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].iface, "en0");
        assert_eq!(got[0].kind, IfaceKind::WiFi);
        assert_eq!(got[0].net.to_string(), "192.168.1.0/24");
        assert_eq!(got[0].addr, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(got[1].iface, "en5");
        assert_eq!(got[1].kind, IfaceKind::Ethernet);
        assert_eq!(got[1].net.to_string(), "10.0.0.0/16");
    }

    #[test]
    fn public_address_iface_is_dropped() {
        let devs = [dev(
            "en0",
            UPR | IfFlags::WIRELESS,
            [203, 0, 113, 5],
            [255, 255, 255, 0],
        )];
        assert!(from_devices(&devs).is_empty());
    }

    #[test]
    fn widening_mask_is_dropped() {
        let devs = [
            dev("en0", UPR, [10, 0, 0, 5], [0, 0, 0, 0]),
            dev("en1", UPR, [172, 16, 0, 5], [255, 0, 0, 0]),
        ];
        assert!(from_devices(&devs).is_empty());
    }

    #[test]
    fn non_contiguous_mask_is_dropped() {
        let devs = [dev("en0", UPR, [192, 168, 1, 20], [255, 0, 255, 0])];
        assert!(from_devices(&devs).is_empty());
    }

    #[test]
    #[ignore = "prints this Mac's live network state"]
    fn live_attached() {
        let a = attached_networks();
        println!("attached: {a:#?}");
        println!("gateway en0: {:?}", crate::route::default_gateway("en0"));
    }
}
