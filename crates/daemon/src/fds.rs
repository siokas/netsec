//! Open-file budget. launchd's default soft limit (256) is far below what
//! the resolver, device scans, assessment probes and the TLS inspection
//! proxy can hold open at once: the daemon raises its limit at start, then lowers whichever limits
//! do not fit so that a burst on one of them cannot starve the others
//! (capture, the IPC socket, state files) with `EMFILE`.

/// Descriptors kept for the daemon's own files, not budgeted below:
/// captures, the IPC listener and clients, logs, state files, the CVE database.
pub const FD_RESERVE: u64 = 64;
/// Soft open-file limit asked for at start. The defaults need
/// 64 + 2*512 (DNS) + 256 (devices) + 64 (assess) + 2*512 + 2*1024 (tlsi) = 4480.
pub const WANT_NOFILE: u64 = 8192;
/// The open-file limit assumed when it cannot be read: launchd's default.
pub const FALLBACK_NOFILE: u64 = 256;
/// Lowest `tlsi.max_tunnels` the budget lowers to (or the configured value if lower).
pub const TUNNELS_FLOOR: usize = 64;
/// Lowest `tlsi.max_conns` the budget lowers to.
pub const CONNS_FLOOR: usize = 16;
/// Lowest `assess.max_in_flight` the budget lowers to.
pub const ASSESS_FLOOR: usize = 8;
/// Lowest `devices.max_in_flight` the budget lowers to.
pub const DEVICES_FLOOR: usize = 16;
/// Lowest `dns.max_in_flight` the budget lowers to.
pub const DNS_FLOOR: usize = 1;

/// The smallest limit at which every part enabled keeps its floor.
pub const FLOORS_NOFILE: u64 = FD_RESERVE
    + 2 * TUNNELS_FLOOR as u64
    + 2 * CONNS_FLOOR as u64
    + ASSESS_FLOOR as u64
    + DEVICES_FLOOR as u64
    + 2 * DNS_FLOOR as u64;

/// The proxy's limits: each connection is two descriptors (client and upstream).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsiShare {
    pub max_conns: usize,
    pub max_tunnels: usize,
}

/// The descriptor-hungry limits; `None` for a part that cannot run
/// (disabled, replay, `--no-…`), which then reserves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shares {
    /// `dns.max_in_flight`: a UDP socket and a TCP connection per query.
    pub dns: Option<usize>,
    /// `devices.max_in_flight`: one TCP connect each.
    pub devices: Option<usize>,
    /// `assess.max_in_flight`: one probe connection each. (Checks run one
    /// probe at a time today; the configured limit is budgeted all the same.)
    pub assess: Option<usize>,
    pub tlsi: Option<TlsiShare>,
}

impl Shares {
    /// Descriptors these limits can hold open at once (not counting the reserve).
    pub fn fds(&self) -> u64 {
        let n = |v: usize| v as u64;
        self.dns.map_or(0, |d| 2 * n(d))
            + self.devices.map_or(0, n)
            + self.assess.map_or(0, n)
            + self
                .tlsi
                .map_or(0, |t| 2 * n(t.max_conns) + 2 * n(t.max_tunnels))
    }
}

/// Lowers `v` (down to `min(floor, v)`) by as many units of `per`
/// descriptors as `over` needs, and takes what it freed off `over`.
fn cut(v: &mut usize, floor: usize, per: u64, over: &mut u64) {
    if *over == 0 {
        return;
    }
    let spare = (*v - floor.min(*v)) as u64;
    let units = spare.min(over.div_ceil(per));
    *v -= units as usize;
    *over = over.saturating_sub(units * per);
}

/// Fits `want` into `nofile` descriptors minus [`FD_RESERVE`]. When it does
/// not fit, limits are lowered in this order, each to its floor before the
/// next: `tlsi.max_tunnels`, `tlsi.max_conns`, `assess.max_in_flight`,
/// `devices.max_in_flight`, `dns.max_in_flight` (the resolver serves the
/// whole Mac, so it goes last). The result's [`Shares::fds`] plus the
/// reserve never exceeds `nofile` unless even the floors do not fit: with
/// every part enabled that needs 64 + 2*64 + 2*16 + 8 + 16 + 2*1 = 250
/// ([`FLOORS_NOFILE`]), less when a part is off or configured below its floor.
pub fn fit(want: Shares, nofile: u64) -> Shares {
    let room = nofile.saturating_sub(FD_RESERVE);
    let mut out = want;
    let mut over = want.fds().saturating_sub(room);
    if let Some(t) = &mut out.tlsi {
        cut(&mut t.max_tunnels, TUNNELS_FLOOR, 2, &mut over);
        cut(&mut t.max_conns, CONNS_FLOOR, 2, &mut over);
    }
    if let Some(a) = &mut out.assess {
        cut(a, ASSESS_FLOOR, 1, &mut over);
    }
    if let Some(d) = &mut out.devices {
        cut(d, DEVICES_FLOOR, 1, &mut over);
    }
    if let Some(d) = &mut out.dns {
        cut(d, DNS_FLOOR, 2, &mut over);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn defaults() -> Shares {
        let c = Config::default();
        Shares {
            dns: Some(c.dns.max_in_flight),
            devices: Some(c.devices.max_in_flight),
            assess: Some(c.assess.max_in_flight),
            tlsi: Some(TlsiShare {
                max_conns: c.tlsi.max_conns,
                max_tunnels: c.tlsi.max_tunnels,
            }),
        }
    }

    fn none() -> Shares {
        Shares {
            dns: None,
            devices: None,
            assess: None,
            tlsi: None,
        }
    }

    #[test]
    fn defaults_fit_the_wanted_limit_unchanged() {
        let d = defaults();
        assert_eq!(d.assess, Some(64));
        assert_eq!(d.fds() + FD_RESERVE, 4480);
        assert_eq!(fit(d, WANT_NOFILE), d);
    }

    #[test]
    fn defaults_fit_within_4096_by_lowering_tunnels_only() {
        let f = fit(defaults(), 4096);
        assert!(f.fds() + FD_RESERVE <= 4096);
        // 4480 - 4096 = 384 descriptors = 192 tunnels.
        let t = f.tlsi.unwrap();
        assert_eq!(t.max_tunnels, 1024 - 192);
        assert_eq!(t.max_conns, 512);
        assert_eq!(f.assess, Some(64));
        assert_eq!(f.devices, Some(256));
        assert_eq!(f.dns, Some(512));
    }

    #[test]
    fn huge_config_is_clamped() {
        let want = Shares {
            dns: Some(4096),
            devices: Some(1024),
            assess: Some(256),
            tlsi: Some(TlsiShare {
                max_conns: 4096,
                max_tunnels: 65_536,
            }),
        };
        let f = fit(want, WANT_NOFILE);
        assert!(f.fds() + FD_RESERVE <= WANT_NOFILE);
        let t = f.tlsi.unwrap();
        // DNS alone wants 8192: everything else goes to its floor and
        // DNS takes the rest.
        assert_eq!(t.max_tunnels, TUNNELS_FLOOR);
        assert_eq!(t.max_conns, CONNS_FLOOR);
        assert_eq!(f.assess, Some(ASSESS_FLOOR));
        assert_eq!(f.devices, Some(DEVICES_FLOOR));
        assert_eq!(f.dns, Some((8192 - 64 - 128 - 32 - 8 - 16) / 2));
        assert_eq!(f.fds() + FD_RESERVE, WANT_NOFILE);
    }

    #[test]
    fn conns_lowered_once_tunnels_are_at_their_floor() {
        let want = Shares {
            tlsi: Some(TlsiShare {
                max_conns: 4096,
                max_tunnels: 8192,
            }),
            ..defaults()
        };
        let f = fit(want, 4096);
        let t = f.tlsi.unwrap();
        assert_eq!(t.max_tunnels, TUNNELS_FLOOR);
        // 4096 - 64 - 1024 - 256 - 64 - 128 = 2560 → 1280 intercepted connections.
        assert_eq!(t.max_conns, 1280);
        assert_eq!(f.assess, Some(64));
        assert_eq!(f.dns, Some(512));
        assert_eq!(f.fds() + FD_RESERVE, 4096);
    }

    #[test]
    fn assess_lowered_after_tlsi_before_devices() {
        let want = Shares {
            assess: Some(256),
            tlsi: Some(TlsiShare {
                max_conns: CONNS_FLOOR,
                max_tunnels: TUNNELS_FLOOR,
            }),
            ..defaults()
        };
        // 64 + 1024 + 256 + 256 + 32 + 128 = 1760.
        assert_eq!(want.fds() + FD_RESERVE, 1760);
        assert_eq!(fit(want, 1760), want);
        let f = fit(want, 1700);
        assert_eq!(f.assess, Some(196));
        assert_eq!(f.devices, Some(256));
        let f = fit(want, 1500);
        assert_eq!(f.assess, Some(ASSESS_FLOOR));
        assert_eq!(f.devices, Some(256 - 12));
        assert_eq!(f.dns, Some(512));
        assert_eq!(f.fds() + FD_RESERVE, 1500);
    }

    #[test]
    fn tlsi_disabled_reserves_nothing() {
        let want = Shares {
            tlsi: None,
            ..defaults()
        };
        assert_eq!(want.fds(), 2 * 512 + 256 + 64);
        // 64 + 1024 + 256 + 64 = 1408 fits exactly; one less lowers assess
        // (before devices and DNS) by one probe.
        assert_eq!(fit(want, 1408), want);
        let f = fit(want, 1407);
        assert_eq!(f.assess, Some(63));
        assert_eq!(f.devices, Some(256));
        assert_eq!(f.dns, Some(512));
    }

    #[test]
    fn assess_disabled_reserves_nothing() {
        let want = Shares {
            assess: None,
            ..defaults()
        };
        assert_eq!(want.fds(), defaults().fds() - 64);
    }

    #[test]
    fn nothing_enabled_needs_nothing() {
        assert_eq!(none().fds(), 0);
        assert_eq!(fit(none(), 10), none());
    }

    #[test]
    fn floors_fit_from_250() {
        assert_eq!(FLOORS_NOFILE, 250);
        let f = fit(defaults(), FLOORS_NOFILE);
        assert_eq!(f.dns, Some(DNS_FLOOR));
        assert_eq!(f.fds() + FD_RESERVE, FLOORS_NOFILE);
        // Below it the floors overrun the limit (documented).
        let f = fit(defaults(), FLOORS_NOFILE - 1);
        assert_eq!(f.fds() + FD_RESERVE, FLOORS_NOFILE);
    }

    #[test]
    fn launchd_default_limit_keeps_every_part_running() {
        assert_eq!(FALLBACK_NOFILE, 256);
        let f = fit(defaults(), FALLBACK_NOFILE);
        assert!(f.fds() + FD_RESERVE <= FALLBACK_NOFILE);
        let t = f.tlsi.unwrap();
        assert_eq!(t.max_tunnels, TUNNELS_FLOOR);
        assert_eq!(t.max_conns, CONNS_FLOOR);
        assert_eq!(f.assess, Some(ASSESS_FLOOR));
        assert_eq!(f.devices, Some(DEVICES_FLOOR));
        // 256 - 64 - 128 - 32 - 8 - 16 = 8 → 4 queries.
        assert_eq!(f.dns, Some(4));
        // Without tlsi the resolver gets (256 - 64 - 8 - 16) / 2 = 84.
        let f = fit(
            Shares {
                tlsi: None,
                ..defaults()
            },
            FALLBACK_NOFILE,
        );
        assert_eq!(f.dns, Some(84));
    }

    #[test]
    fn dns_never_below_one_and_small_configs_untouched() {
        let want = Shares {
            dns: Some(512),
            ..none()
        };
        assert_eq!(fit(want, 10).dns, Some(1));
        // A configured value at or below its floor is never changed.
        let small = Shares {
            dns: Some(1),
            devices: Some(2),
            assess: Some(3),
            tlsi: Some(TlsiShare {
                max_conns: 1,
                max_tunnels: 3,
            }),
        };
        assert_eq!(fit(small, 10), small);
    }
}
