//! The configd side of the resolver: the override key and the network's own DNS servers.
//!
//! [`SysDns`] owns one SystemConfiguration dynamic store session on its own
//! thread. It adds the override key (a temporary value, so it disappears with
//! the session if the process dies), polls the network's own per-service DNS
//! keys (and the `Setup:` keys of servers set by hand, read only) and
//! publishes the upstream servers. The only key written is [`OVERRIDE_KEY`].

#[allow(unsafe_code)]
mod ffi;
mod proxy;

pub use proxy::{
    PROXY_KEY, ProxyOverride, ProxySettings, ProxyTarget, computer_name, existing_proxy,
    proxy_settings,
};

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Our own service id in the dynamic store.
pub const OWN_SERVICE_ID: &str = "netsec";
/// The override key: a supplemental resolver for every name, pointing at us.
pub const OVERRIDE_KEY: &str = "State:/Network/Service/netsec/DNS";

const SERVICE_PREFIX: &str = "State:/Network/Service/";
const DNS_KEYS: &str = "State:/Network/Service/[^/]+/DNS";
/// Saved settings: DNS servers set by hand. Read only, never written.
const SETUP_PREFIX: &str = "Setup:/Network/Service/";
const SETUP_DNS_KEYS: &str = "Setup:/Network/Service/[^/]+/DNS";
const GLOBAL_V4: &str = "State:/Network/Global/IPv4";
const GLOBAL_V6: &str = "State:/Network/Global/IPv6";

/// A plain copy of the dynamic store keys the upstream selection needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreView {
    pub primary_v4_iface: Option<String>,
    pub primary_v6_iface: Option<String>,
    /// `PrimaryService` of `State:/Network/Global/IPv4`: its servers come
    /// first among the IPv4 services.
    pub primary_v4_service: Option<String>,
    /// `PrimaryService` of `State:/Network/Global/IPv6`.
    pub primary_v6_service: Option<String>,
    pub services: Vec<ServiceDns>,
}

/// One `State:/Network/Service/<id>/DNS` key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDns {
    pub service_id: String,
    pub iface: Option<String>,
    /// The service has IPv6 state and no IPv4 state.
    pub is_v6: bool,
    /// `ServerAddresses` as written by configd (`fe80::1%en0` keeps its scope).
    pub servers: Vec<String>,
    /// `ServerAddresses` of `Setup:/Network/Service/<id>/DNS`: servers set
    /// by hand in System Settings. When not empty they replace `servers`, as
    /// configd's IPMonitor does.
    pub manual_servers: Vec<String>,
}

/// The network's own DNS servers on the primary interface(s), port 53.
///
/// IPv4 services first, then IPv6 ones; within each family the primary
/// service (`PrimaryService`) first, then the others in service id order.
/// A service's servers set by hand (`manual_servers`) replace its DHCP
/// ones. Our own service, loopback (also IPv4-mapped),
/// unspecified and unparsable addresses are dropped, as are link-local
/// addresses whose interface `scope` does not know. Duplicates are removed,
/// first occurrence kept.
pub fn select_upstreams(view: &StoreView, scope: impl Fn(&str) -> Option<u32>) -> Vec<SocketAddr> {
    let primaries = [&view.primary_v4_iface, &view.primary_v6_iface];
    let on_primary = |s: &&ServiceDns| {
        s.service_id != OWN_SERVICE_ID
            && s.iface
                .as_ref()
                .is_some_and(|i| primaries.iter().any(|p| p.as_ref() == Some(i)))
    };
    let mut ordered: Vec<&ServiceDns> = Vec::new();
    for (v6, primary) in [
        (false, &view.primary_v4_service),
        (true, &view.primary_v6_service),
    ] {
        let family = view.services.iter().filter(|s| s.is_v6 == v6);
        let is_primary = |s: &&ServiceDns| primary.as_deref() == Some(s.service_id.as_str());
        ordered.extend(family.clone().filter(is_primary));
        ordered.extend(family.filter(|s| !is_primary(s)));
    }
    ordered.retain(|s| on_primary(s));

    let mut out = Vec::new();
    for svc in ordered {
        let servers = if svc.manual_servers.is_empty() {
            &svc.servers
        } else {
            &svc.manual_servers
        };
        for server in servers {
            if let Some(addr) = parse_server(server, svc.iface.as_deref(), &scope)
                && !out.contains(&addr)
            {
                out.push(addr);
            }
        }
    }
    out
}

fn parse_server(
    text: &str,
    iface: Option<&str>,
    scope: &impl Fn(&str) -> Option<u32>,
) -> Option<SocketAddr> {
    let (addr, zone) = match text.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (text, None),
    };
    // `::ffff:127.0.0.1` is loopback too: judge (and use) the IPv4 form.
    let ip: IpAddr = addr.trim().parse::<IpAddr>().ok()?.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    match ip {
        IpAddr::V4(_) if zone.is_some() => None,
        IpAddr::V4(_) => Some(SocketAddr::new(ip, 53)),
        IpAddr::V6(v6) if is_link_local(v6) => {
            let zone = zone.or(iface)?;
            let id = zone.parse::<u32>().ok().or_else(|| scope(zone))?;
            Some(SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, id)))
        }
        IpAddr::V6(v6) => Some(SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, 0))),
    }
}

fn is_link_local(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// The override value from the spike, exactly.
fn override_dict() -> CFDictionary<CFString, CFType> {
    let strings = |v: &[&str]| {
        let items: Vec<CFString> = v.iter().map(|s| CFString::new(s)).collect();
        CFArray::from_CFTypes(&items).as_CFType()
    };
    let pairs = [
        (CFString::new("ServerAddresses"), strings(&["127.0.0.1"])),
        (CFString::new("SupplementalMatchDomains"), strings(&[""])),
        (
            CFString::new("SupplementalMatchOrders"),
            CFArray::from_CFTypes(&[CFNumber::from(0)]).as_CFType(),
        ),
        (CFString::new("SearchOrder"), CFNumber::from(1).as_CFType()),
    ];
    CFDictionary::from_CFType_pairs(&pairs)
}

/// Reads the primary interfaces and every service DNS key, `State:` and
/// (read only) `Setup:`.
fn read_view(store: &ffi::Store) -> StoreView {
    let iface_of = |key: &str| {
        store.value(key).and_then(|v| {
            v.get("InterfaceName")
                .and_then(|n| n.as_str().map(str::to_owned))
        })
    };
    let global_v4 = store.value(GLOBAL_V4);
    let global_v6 = store.value(GLOBAL_V6);
    let field = |v: &Option<ffi::Plist>, name: &str| {
        v.as_ref()
            .and_then(|v| v.get(name).and_then(|n| n.as_str().map(str::to_owned)))
    };
    let ids_of = |pattern: &str, prefix: &str| -> Vec<String> {
        store
            .keys(pattern)
            .iter()
            .filter_map(|k| Some(k.strip_prefix(prefix)?.strip_suffix("/DNS")?.to_owned()))
            .collect()
    };
    let mut ids = ids_of(DNS_KEYS, SERVICE_PREFIX);
    ids.extend(ids_of(SETUP_DNS_KEYS, SETUP_PREFIX));
    ids.sort();
    ids.dedup();
    let services = ids
        .iter()
        .filter_map(|id| {
            let dns = store.value(&format!("{SERVICE_PREFIX}{id}/DNS"));
            // Read only: no `Setup:` key is ever written.
            let manual = store.value(&format!("{SETUP_PREFIX}{id}/DNS"));
            if dns.is_none() && manual.is_none() {
                return None;
            }
            let v4 = iface_of(&format!("{SERVICE_PREFIX}{id}/IPv4"));
            let v6 = iface_of(&format!("{SERVICE_PREFIX}{id}/IPv6"));
            let is_v6 = v4.is_none() && v6.is_some();
            let iface = v4.or(v6).or_else(|| {
                dns.as_ref().and_then(|d| {
                    d.get("InterfaceName")
                        .and_then(|n| n.as_str().map(str::to_owned))
                })
            });
            let addresses = |v: &Option<ffi::Plist>| {
                v.as_ref()
                    .and_then(|v| v.get("ServerAddresses").map(ffi::Plist::strings))
                    .unwrap_or_default()
            };
            Some(ServiceDns {
                service_id: id.clone(),
                iface,
                is_v6,
                servers: addresses(&dns),
                manual_servers: addresses(&manual),
            })
        })
        .collect();
    StoreView {
        primary_v4_iface: field(&global_v4, "PrimaryInterface"),
        primary_v6_iface: field(&global_v6, "PrimaryInterface"),
        primary_v4_service: field(&global_v4, "PrimaryService"),
        primary_v6_service: field(&global_v6, "PrimaryService"),
        services,
    }
}

/// Raises the soft open-file limit toward `want` (never above the hard
/// limit) and returns the soft limit in force afterwards (the old one if
/// raising is refused). Errs only when the limit cannot be read.
pub fn raise_open_files(want: u64) -> std::io::Result<u64> {
    ffi::raise_nofile(want)
}

/// Reads `ServerAddresses` of a DNS key through a fresh, read-only store
/// session: `None` if the key does not exist. For checks and diagnostics.
pub fn read_server_addresses(key: &str) -> std::io::Result<Option<Vec<String>>> {
    let store = ffi::Store::new("netsec.dns.read").map_err(std::io::Error::other)?;
    Ok(store.value(key).map(|v| {
        v.get("ServerAddresses")
            .map(|a| a.strings())
            .unwrap_or_default()
    }))
}

/// The network's own servers, read once through a fresh read-only store
/// session (same selection as the forwarder: netsec's service and loopback
/// dropped, so with the forwarder on these are the real upstreams).
pub fn read_upstreams() -> std::io::Result<Vec<SocketAddr>> {
    let store = ffi::Store::new("netsec.dns.read").map_err(std::io::Error::other)?;
    Ok(select_upstreams(&read_view(&store), ffi::if_index))
}

enum Cmd {
    SetOverride(bool, mpsc::Sender<Result<(), String>>),
    Stop(mpsc::Sender<()>),
}

/// The configd session: override key and upstream polling, on thread `sysdns`.
pub struct SysDns {
    cmds: mpsc::Sender<Cmd>,
    thread: Option<JoinHandle<()>>,
}

impl SysDns {
    /// Opens the store session on a new thread and publishes the upstreams
    /// at once, then every `poll` when they change.
    pub fn start(
        poll: Duration,
        upstreams: watch::Sender<Vec<SocketAddr>>,
    ) -> std::io::Result<SysDns> {
        let (cmds, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("sysdns".into())
            .spawn(move || {
                let store = match ffi::Store::new("netsec.dns") {
                    Ok(s) => {
                        let _ = ready_tx.send(Ok(()));
                        s
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                run(&store, poll, &upstreams, &rx);
            })?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(SysDns {
                cmds,
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(std::io::Error::other(format!("SCDynamicStoreCreate: {e}")))
            }
            Err(_) => {
                let _ = thread.join();
                Err(std::io::Error::other("sysdns thread ended during start"))
            }
        }
    }

    /// Adds (`true`) or removes (`false`) the override key. Idempotent.
    /// The error is SystemConfiguration's text.
    pub fn set_override(&self, on: bool) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        self.cmds
            .send(Cmd::SetOverride(on, tx))
            .map_err(|_| "sysdns thread is not running".to_owned())?;
        rx.recv()
            .map_err(|_| "sysdns thread is not running".to_owned())?
    }

    /// Removes the override key, then ends the thread.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        if self.cmds.send(Cmd::Stop(tx)).is_ok() {
            let _ = rx.recv();
        }
        let _ = thread.join();
    }
}

impl Drop for SysDns {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run(
    store: &ffi::Store,
    poll: Duration,
    upstreams: &watch::Sender<Vec<SocketAddr>>,
    cmds: &mpsc::Receiver<Cmd>,
) {
    let value = override_dict().as_CFType();
    let mut on = false;
    let mut first = true;
    let mut next_poll = Instant::now();
    loop {
        let now = Instant::now();
        if now >= next_poll {
            let fresh = select_upstreams(&read_view(store), ffi::if_index);
            if first {
                // Always announce the first list, even an empty one, so a
                // waiter knows the network has been read.
                upstreams.send_replace(fresh);
                first = false;
            } else {
                upstreams.send_if_modified(|cur| {
                    let changed = *cur != fresh;
                    if changed {
                        *cur = fresh;
                    }
                    changed
                });
            }
            // configd may have restarted and lost our temporary key.
            if on && store.value(OVERRIDE_KEY).is_none() {
                match store.add_temporary(OVERRIDE_KEY, &value) {
                    Ok(()) => tracing::warn!(
                        "DNS override key was missing (configd restart?); added it again"
                    ),
                    Err(e) => {
                        tracing::warn!(error = %e, "DNS override key was missing and could not be added again")
                    }
                }
            }
            next_poll = now + poll;
            continue;
        }
        match cmds.recv_timeout(next_poll - now) {
            Ok(Cmd::SetOverride(want, reply)) => {
                let res = match (want, on) {
                    (true, true) | (false, false) => Ok(()),
                    (true, false) => store.add_temporary(OVERRIDE_KEY, &value),
                    (false, true) => store.remove(OVERRIDE_KEY),
                };
                if res.is_ok() {
                    on = want;
                }
                let _ = reply.send(res);
            }
            Ok(Cmd::Stop(reply)) => {
                remove_override(store, on);
                let _ = reply.send(());
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                remove_override(store, on);
                return;
            }
        }
    }
}

fn remove_override(store: &ffi::Store, on: bool) {
    if on && let Err(e) = store.remove(OVERRIDE_KEY) {
        tracing::warn!(error = %e, "removing DNS override failed; it ends with the session");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    fn svc(id: &str, iface: &str, is_v6: bool, servers: &[&str]) -> ServiceDns {
        ServiceDns {
            service_id: id.into(),
            iface: Some(iface.into()),
            is_v6,
            servers: servers.iter().map(|s| s.to_string()).collect(),
            manual_servers: Vec::new(),
        }
    }

    fn en0_scope(name: &str) -> Option<u32> {
        (name == "en0").then_some(11)
    }

    fn v4(a: [u8; 4]) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::from(a), 53))
    }

    fn two_ifaces(primary: &str) -> StoreView {
        StoreView {
            primary_v4_iface: Some(primary.into()),
            primary_v6_iface: Some(primary.into()),
            primary_v4_service: None,
            primary_v6_service: None,
            services: vec![
                svc("D5099EFE", "en0", true, &["fe80::1%en0"]),
                svc("DHCP-en0", "en0", false, &["192.168.1.1"]),
                svc("DHCP-en7", "en7", false, &["10.0.0.1"]),
            ],
        }
    }

    #[test]
    fn upstreams_follow_primary_interface() {
        let ll = SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse::<Ipv6Addr>().unwrap(),
            53,
            0,
            11,
        ));
        assert_eq!(
            select_upstreams(&two_ifaces("en0"), en0_scope),
            vec![v4([192, 168, 1, 1]), ll]
        );
        assert_eq!(
            select_upstreams(&two_ifaces("en7"), en0_scope),
            vec![v4([10, 0, 0, 1])]
        );
    }

    #[test]
    fn primary_service_comes_first() {
        // Two IPv4 services on en0: service id order would put "A-vpn" first.
        let mut view = StoreView {
            primary_v4_iface: Some("en0".into()),
            primary_v6_iface: Some("en0".into()),
            primary_v4_service: Some("B-wifi".into()),
            primary_v6_service: Some("D-v6".into()),
            services: vec![
                svc("A-vpn", "en0", false, &["10.8.0.1"]),
                svc("B-wifi", "en0", false, &["192.168.1.1"]),
                svc("C-v6", "en0", true, &["2001:db8::1"]),
                svc("D-v6", "en0", true, &["2001:db8::2"]),
            ],
        };
        let want: Vec<SocketAddr> = vec![
            v4([192, 168, 1, 1]),
            v4([10, 8, 0, 1]),
            "[2001:db8::2]:53".parse().unwrap(),
            "[2001:db8::1]:53".parse().unwrap(),
        ];
        assert_eq!(select_upstreams(&view, en0_scope), want);
        // Without a primary service, service id order stays.
        view.primary_v4_service = None;
        view.primary_v6_service = None;
        let want: Vec<SocketAddr> = vec![
            v4([10, 8, 0, 1]),
            v4([192, 168, 1, 1]),
            "[2001:db8::1]:53".parse().unwrap(),
            "[2001:db8::2]:53".parse().unwrap(),
        ];
        assert_eq!(select_upstreams(&view, en0_scope), want);
    }

    #[test]
    fn own_and_loopback_are_never_upstreams() {
        let view = StoreView {
            primary_v4_iface: Some("en0".into()),
            primary_v6_iface: None,
            primary_v4_service: None,
            primary_v6_service: None,
            services: vec![
                svc(OWN_SERVICE_ID, "en0", false, &["127.0.0.1"]),
                svc(
                    "DHCP-en0",
                    "en0",
                    false,
                    &["127.0.0.1", "::1", "0.0.0.0", "192.168.1.1"],
                ),
            ],
        };
        assert_eq!(
            select_upstreams(&view, en0_scope),
            vec![v4([192, 168, 1, 1])]
        );
    }

    #[test]
    fn no_primary_means_no_upstreams() {
        let mut view = two_ifaces("en0");
        view.primary_v4_iface = None;
        view.primary_v6_iface = None;
        assert!(select_upstreams(&view, en0_scope).is_empty());
    }

    #[test]
    fn unscoped_link_local_takes_service_interface() {
        // As read on the real store: configd lists `fe80::1` without `%en0`.
        let mut view = two_ifaces("en0");
        view.services[0].servers = vec!["fe80::1".into()];
        let ll: SocketAddr = "[fe80::1%11]:53".parse().unwrap();
        assert_eq!(
            select_upstreams(&view, en0_scope),
            vec![v4([192, 168, 1, 1]), ll]
        );
    }

    #[test]
    fn unknown_scope_drops_link_local() {
        assert_eq!(
            select_upstreams(&two_ifaces("en0"), |_| None),
            vec![v4([192, 168, 1, 1])]
        );
    }

    #[test]
    fn duplicates_and_garbage_are_dropped_in_order() {
        let view = StoreView {
            primary_v4_iface: Some("en0".into()),
            primary_v6_iface: Some("en0".into()),
            primary_v4_service: None,
            primary_v6_service: None,
            services: vec![
                svc("v6", "en0", true, &["2001:db8::53", "192.168.1.1"]),
                svc(
                    "v4",
                    "en0",
                    false,
                    &["192.168.1.1", "not-an-ip", "192.168.1.1", "1.1.1.1"],
                ),
            ],
        };
        let want: Vec<SocketAddr> = vec![
            v4([192, 168, 1, 1]),
            v4([1, 1, 1, 1]),
            "[2001:db8::53]:53".parse().unwrap(),
        ];
        assert_eq!(select_upstreams(&view, en0_scope), want);
    }

    #[test]
    fn manual_dns_overrides_dhcp_dns() {
        let mut view = two_ifaces("en0");
        // DNS set by hand in System Settings for the Wi-Fi service.
        view.services[1].manual_servers = vec!["1.1.1.1".into(), "9.9.9.9".into()];
        let ll: SocketAddr = "[fe80::1%11]:53".parse().unwrap();
        assert_eq!(
            select_upstreams(&view, en0_scope),
            vec![v4([1, 1, 1, 1]), v4([9, 9, 9, 9]), ll]
        );
    }

    #[test]
    fn static_ip_with_manual_dns_only() {
        // Static address, DNS only in Setup: (no State: DNS servers).
        let mut manual = svc("Manual-en0", "en0", false, &[]);
        manual.manual_servers = vec!["192.168.1.53".into()];
        let view = StoreView {
            primary_v4_iface: Some("en0".into()),
            primary_v6_iface: None,
            primary_v4_service: Some("Manual-en0".into()),
            primary_v6_service: None,
            services: vec![manual],
        };
        assert_eq!(
            select_upstreams(&view, en0_scope),
            vec![v4([192, 168, 1, 53])]
        );
    }

    #[test]
    fn v4_mapped_loopback_is_dropped() {
        let view = StoreView {
            primary_v4_iface: Some("en0".into()),
            primary_v6_iface: Some("en0".into()),
            primary_v4_service: None,
            primary_v6_service: None,
            services: vec![svc(
                "v6",
                "en0",
                true,
                &["::ffff:127.0.0.1", "::ffff:0.0.0.0", "2001:db8::53"],
            )],
        };
        assert_eq!(
            select_upstreams(&view, en0_scope),
            vec!["[2001:db8::53]:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn override_value_matches_spike() {
        use ffi::Plist::{Arr, Dict, Num, Str};
        assert_eq!(OVERRIDE_KEY, "State:/Network/Service/netsec/DNS");
        let got = ffi::plist_of(&override_dict().as_CFType());
        let want = Dict(vec![
            ("SearchOrder".into(), Num(1)),
            ("ServerAddresses".into(), Arr(vec![Str("127.0.0.1".into())])),
            (
                "SupplementalMatchDomains".into(),
                Arr(vec![Str(String::new())]),
            ),
            ("SupplementalMatchOrders".into(), Arr(vec![Num(0)])),
        ]);
        assert_eq!(got, want);
    }
}
