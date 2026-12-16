//! Rate-limited TCP connect scanner.
//!
//! Pure decisions ([`classify`]) are separate from the thin async I/O in [`scan_ports`].
//! Results are delivered to `on_result` from the driving task, never from probe tasks.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpSocket;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::error::ScanError;

/// Pause before retrying a probe that ran out of file descriptors.
const FD_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Debug, Clone)]
pub struct Limits {
    pub rate_per_sec: u32,
    pub max_in_flight: usize,
    pub per_host: usize,
    pub connect_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            rate_per_sec: 500,
            max_in_flight: 256,
            per_host: 16,
            connect_timeout: Duration::from_millis(1500),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

/// What to do with a failed connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Report this state.
    State(PortState),
    /// Out of file descriptors: our own limit, not the target's answer. Back off and retry.
    Retry,
}

/// Map a connect error to a verdict. Refused is Closed; every other error is Filtered
/// (the scan never aborts), except fd exhaustion, which is retried and never reported.
pub(crate) fn classify(err: &std::io::Error) -> Verdict {
    match err.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE) => return Verdict::Retry,
        Some(libc::ECONNREFUSED) => return Verdict::State(PortState::Closed),
        // EHOSTUNREACH / ENETUNREACH / anything else
        _ => {}
    }
    match err.kind() {
        ErrorKind::ConnectionRefused => Verdict::State(PortState::Closed),
        _ => Verdict::State(PortState::Filtered),
    }
}

/// Connect-scan `hosts` x `ports`. Calls `on_result` for every probe, from this task.
///
/// Every connection is made from `bind`, this Mac's address on the scanned network. If that
/// address is gone (the Mac left the network) binding fails and the scan stops with
/// [`ScanError::NetworkChanged`]: no probe ever leaves from another address or interface.
pub async fn scan_ports(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    limits: &Limits,
    bind: Ipv4Addr,
    cancel: &CancellationToken,
    mut on_result: impl FnMut(Ipv4Addr, u16, PortState),
) -> Result<(), ScanError> {
    let ips: Vec<IpAddr> = hosts.iter().map(|h| IpAddr::V4(*h)).collect();
    scan_ports_ip(&ips, ports, limits, IpAddr::V4(bind), cancel, |h, p, s| {
        if let IpAddr::V4(h) = h {
            on_result(h, p, s);
        }
    })
    .await
}

type Outcome = (PortState, bool);

/// One connect from `bind` (port 0). `None` when the socket cannot be bound to `bind`: the
/// source address is gone, and the scan must stop rather than probe from another one.
async fn probe(addr: SocketAddr, bind: IpAddr, connect_timeout: Duration) -> Option<Outcome> {
    loop {
        let sock = match bind {
            IpAddr::V4(_) => TcpSocket::new_v4(),
            IpAddr::V6(_) => TcpSocket::new_v6(),
        };
        let sock = match sock {
            Ok(s) => s,
            Err(e) if classify(&e) == Verdict::Retry => {
                sleep(FD_BACKOFF).await;
                continue;
            }
            Err(_) => return None,
        };
        if sock.bind(SocketAddr::new(bind, 0)).is_err() {
            return None;
        }
        let outcome = match timeout(connect_timeout, sock.connect(addr)).await {
            Ok(Ok(mut stream)) => {
                // Close at once, no data sent.
                let _ = stream.shutdown().await;
                (PortState::Open, false)
            }
            Ok(Err(e)) => match classify(&e) {
                Verdict::Retry => {
                    sleep(FD_BACKOFF).await;
                    continue;
                }
                Verdict::State(s) => {
                    let odd = s == PortState::Filtered
                        && !matches!(
                            e.raw_os_error(),
                            Some(libc::EHOSTUNREACH | libc::ENETUNREACH)
                        );
                    (s, odd)
                }
            },
            Err(_) => (PortState::Filtered, false),
        };
        return Some(outcome);
    }
}

pub(crate) async fn scan_ports_ip(
    hosts: &[IpAddr],
    ports: &[u16],
    limits: &Limits,
    bind: IpAddr,
    cancel: &CancellationToken,
    on_result: impl FnMut(IpAddr, u16, PortState),
) -> Result<(), ScanError> {
    let t = limits.connect_timeout;
    // A failed bind stops the whole scan through this child token.
    let stop = cancel.child_token();
    let gone = Arc::new(AtomicBool::new(false));
    let (stop2, gone2) = (stop.clone(), Arc::clone(&gone));
    let r = scan_with(
        hosts,
        ports,
        limits,
        &stop,
        move |ip, port| {
            let (stop, gone) = (stop2.clone(), Arc::clone(&gone2));
            async move {
                match probe(SocketAddr::new(ip, port), bind, t).await {
                    Some(o) => o,
                    None => {
                        gone.store(true, Ordering::SeqCst);
                        stop.cancel();
                        (PortState::Filtered, false)
                    }
                }
            }
        },
        on_result,
    )
    .await;
    if gone.load(Ordering::SeqCst) {
        tracing::warn!(%bind, "connect scan: source address is gone; scan stopped");
        return Err(ScanError::NetworkChanged);
    }
    r
}

/// Scheduler. Work is interleaved round-robin across hosts; a host whose per-host slots are
/// full is skipped, so the global limit is reachable. Concurrency is counted by this task
/// (incremented on spawn, decremented when the result is collected), so it never exceeds
/// either limit.
pub(crate) async fn scan_with<F, Fut>(
    hosts: &[IpAddr],
    ports: &[u16],
    limits: &Limits,
    cancel: &CancellationToken,
    probe_fn: F,
    mut on_result: impl FnMut(IpAddr, u16, PortState),
) -> Result<(), ScanError>
where
    F: Fn(IpAddr, u16) -> Fut,
    Fut: std::future::Future<Output = Outcome> + Send + 'static,
{
    let max_in_flight = limits.max_in_flight.max(1);
    let per_host = limits.per_host.max(1);
    let period = Duration::from_secs_f64(1.0 / f64::from(limits.rate_per_sec.max(1)));
    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    // Dropping `set` on any early return aborts every in-flight probe.
    let mut set: JoinSet<Outcome> = JoinSet::new();
    let mut meta: HashMap<tokio::task::Id, (usize, u16)> = HashMap::new();
    let mut next_port = vec![0usize; hosts.len()];
    let mut in_flight = vec![0usize; hosts.len()];
    let mut global = 0usize;
    let mut remaining = hosts.len() * ports.len();
    let mut cursor = 0usize;
    let mut odd_errors = 0usize;
    let mut panics = 0usize;

    let mut collect = |r: Result<(tokio::task::Id, Outcome), tokio::task::JoinError>,
                       meta: &mut HashMap<tokio::task::Id, (usize, u16)>,
                       in_flight: &mut Vec<usize>,
                       global: &mut usize| {
        let (id, res) = match r {
            Ok((id, o)) => (id, Some(o)),
            Err(e) => {
                panics += 1;
                tracing::warn!(error = %e, "connect scan: probe task failed");
                (e.id(), None)
            }
        };
        if let Some((hi, port)) = meta.remove(&id) {
            in_flight[hi] -= 1;
            *global -= 1;
            // A failed probe is reported as filtered so every probe yields a result.
            let (state, odd) = res.unwrap_or((PortState::Filtered, false));
            odd_errors += usize::from(odd);
            on_result(hosts[hi], port, state);
        }
    };

    while remaining > 0 || !set.is_empty() {
        let pick = if remaining > 0 && global < max_in_flight {
            (0..hosts.len())
                .map(|k| (cursor + k) % hosts.len())
                .find(|&i| next_port[i] < ports.len() && in_flight[i] < per_host)
        } else {
            None
        };
        let Some(i) = pick else {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ScanError::Cancelled),
                Some(r) = set.join_next_with_id() => collect(r, &mut meta, &mut in_flight, &mut global),
            }
            continue;
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ScanError::Cancelled),
            Some(r) = set.join_next_with_id(), if !set.is_empty() => {
                collect(r, &mut meta, &mut in_flight, &mut global);
                continue; // re-pick: a host may have freed up
            }
            _ = ticker.tick() => {}
        }
        let port = ports[next_port[i]];
        next_port[i] += 1;
        in_flight[i] += 1;
        global += 1;
        remaining -= 1;
        cursor = (i + 1) % hosts.len();
        let fut = probe_fn(hosts[i], port);
        let handle = set.spawn(fut);
        meta.insert(handle.id(), (i, port));
    }
    if odd_errors + panics > 0 {
        tracing::debug!(
            odd_errors,
            panics,
            "connect scan: unexpected probe failures treated as filtered"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Error, ErrorKind};
    use std::time::Instant;
    use tokio::net::TcpListener;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn default_limits() {
        let l = Limits::default();
        assert_eq!(
            (
                l.rate_per_sec,
                l.max_in_flight,
                l.per_host,
                l.connect_timeout
            ),
            (500, 256, 16, Duration::from_millis(1500))
        );
    }

    #[test]
    fn classify_errors() {
        use PortState::*;
        let c = |e: Error| classify(&e);
        assert_eq!(
            c(ErrorKind::ConnectionRefused.into()),
            Verdict::State(Closed)
        );
        assert_eq!(c(ErrorKind::TimedOut.into()), Verdict::State(Filtered));
        assert_eq!(
            c(Error::from_raw_os_error(libc::EHOSTUNREACH)),
            Verdict::State(Filtered)
        );
        assert_eq!(
            c(Error::from_raw_os_error(libc::ENETUNREACH)),
            Verdict::State(Filtered)
        );
        assert_eq!(
            c(ErrorKind::PermissionDenied.into()),
            Verdict::State(Filtered)
        );
        assert_eq!(c(Error::from_raw_os_error(libc::EMFILE)), Verdict::Retry);
        assert_eq!(c(Error::from_raw_os_error(libc::ENFILE)), Verdict::Retry);
    }

    async fn closed_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn finds_open_and_closed() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (pa, pb) = (
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        );
        let pc = closed_port().await;
        let mut got = Vec::new();
        scan_ports_ip(
            &[LO],
            &[pa, pb, pc],
            &Limits::default(),
            LO,
            &CancellationToken::new(),
            |_, p, s| got.push((p, s)),
        )
        .await
        .unwrap();
        got.sort_by_key(|x| x.0);
        let mut want = vec![
            (pa, PortState::Open),
            (pb, PortState::Open),
            (pc, PortState::Closed),
        ];
        want.sort_by_key(|x| x.0);
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn public_api_takes_ipv4() {
        let pc = closed_port().await;
        let mut got = Vec::new();
        scan_ports(
            &[Ipv4Addr::LOCALHOST],
            &[pc],
            &Limits::default(),
            Ipv4Addr::LOCALHOST,
            &CancellationToken::new(),
            |h, p, s| got.push((h, p, s)),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![(Ipv4Addr::LOCALHOST, pc, PortState::Closed)]);
    }

    #[tokio::test]
    async fn vanished_source_address_fails_closed() {
        let open = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = open.local_addr().unwrap().port();
        let mut got = Vec::new();
        // 192.0.2.1 (TEST-NET-1) is on no interface of this Mac: binding to it fails, so no
        // probe may go out from another address.
        let r = scan_ports_ip(
            &[LO],
            &[port, port, port],
            &Limits::default(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            &CancellationToken::new(),
            |_, p, s| got.push((p, s)),
        )
        .await;
        assert_eq!(r, Err(ScanError::NetworkChanged));
        assert!(!got.contains(&(port, PortState::Open)), "{got:?}");
    }

    #[tokio::test]
    async fn probes_come_from_the_bound_address() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let peer = tokio::spawn(async move { l.accept().await.unwrap().1 });
        scan_ports_ip(
            &[LO],
            &[port],
            &Limits::default(),
            LO,
            &CancellationToken::new(),
            |_, _, _| {},
        )
        .await
        .unwrap();
        assert_eq!(peer.await.unwrap().ip(), LO);
    }

    #[tokio::test]
    async fn respects_rate() {
        let pc = closed_port().await;
        let ports = vec![pc; 300];
        let limits = Limits {
            rate_per_sec: 1000,
            ..Limits::default()
        };
        let mut n = 0;
        let t = Instant::now();
        scan_ports_ip(
            &[LO],
            &ports,
            &limits,
            LO,
            &CancellationToken::new(),
            |_, _, _| n += 1,
        )
        .await
        .unwrap();
        assert_eq!(n, 300);
        assert!(
            t.elapsed() >= Duration::from_millis(250),
            "{:?}",
            t.elapsed()
        );
    }

    #[tokio::test]
    async fn cancel_stops_quickly() {
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(100)).await;
            c2.cancel();
        });
        let ports: Vec<u16> = (1..=50).collect();
        let t = Instant::now();
        let r = scan_with(
            &[LO],
            &ports,
            &Limits::default(),
            &cancel,
            |_, _| async {
                sleep(Duration::from_secs(10)).await;
                (PortState::Filtered, false)
            },
            |_, _, _| {},
        )
        .await;
        assert_eq!(r, Err(ScanError::Cancelled));
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn cancel_while_rate_limited_on_loopback() {
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(100)).await;
            c2.cancel();
        });
        let pc = closed_port().await;
        let limits = Limits {
            rate_per_sec: 10,
            ..Limits::default()
        };
        let t = Instant::now();
        let r = scan_ports_ip(&[LO], &[pc; 50], &limits, LO, &cancel, |_, _, _| {}).await;
        assert_eq!(r, Err(ScanError::Cancelled));
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }

    #[derive(Default)]
    struct Gauge {
        cur: usize,
        max: usize,
        per: HashMap<IpAddr, (usize, usize)>,
    }

    async fn run_gauge(nhosts: u8, nports: u16, limits: Limits) -> (Gauge, usize) {
        let gauge = std::sync::Arc::new(std::sync::Mutex::new(Gauge::default()));
        let hosts: Vec<IpAddr> = (1..=nhosts)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)))
            .collect();
        let ports: Vec<u16> = (1..=nports).collect();
        let g = gauge.clone();
        let mut n = 0;
        scan_with(
            &hosts,
            &ports,
            &limits,
            &CancellationToken::new(),
            move |ip, _| {
                let g = g.clone();
                async move {
                    {
                        let mut g = g.lock().unwrap();
                        g.cur += 1;
                        g.max = g.max.max(g.cur);
                        let e = g.per.entry(ip).or_default();
                        e.0 += 1;
                        e.1 = e.1.max(e.0);
                    }
                    sleep(Duration::from_millis(50)).await;
                    let mut g = g.lock().unwrap();
                    g.cur -= 1;
                    g.per.get_mut(&ip).unwrap().0 -= 1;
                    (PortState::Filtered, false)
                }
            },
            |_, _, _| n += 1,
        )
        .await
        .unwrap();
        let g = std::sync::Arc::try_unwrap(gauge)
            .ok()
            .unwrap()
            .into_inner()
            .unwrap();
        (g, n)
    }

    #[tokio::test]
    async fn global_limit_is_reached_and_respected() {
        let limits = Limits {
            rate_per_sec: 1_000_000,
            max_in_flight: 32,
            per_host: 2,
            connect_timeout: Duration::from_secs(1),
        };
        let (g, n) = run_gauge(40, 4, limits).await;
        assert_eq!(n, 160);
        assert_eq!(g.max, 32);
        assert!(g.per.values().all(|v| v.1 <= 2));
    }

    #[tokio::test]
    async fn per_host_limit_binds_for_single_host() {
        let limits = Limits {
            rate_per_sec: 1_000_000,
            max_in_flight: 32,
            per_host: 3,
            connect_timeout: Duration::from_secs(1),
        };
        let (g, n) = run_gauge(1, 20, limits).await;
        assert_eq!(n, 20);
        assert_eq!(g.max, 3);
        assert_eq!(g.per.values().next().unwrap().1, 3);
    }

    #[tokio::test]
    async fn slow_host_does_not_block_others() {
        // per_host = 1: with host-by-host iteration 8 hosts x 5 ports would take 40 x 50 ms.
        let limits = Limits {
            rate_per_sec: 1_000_000,
            max_in_flight: 64,
            per_host: 1,
            connect_timeout: Duration::from_secs(1),
        };
        let t = Instant::now();
        let (g, n) = run_gauge(8, 5, limits).await;
        assert_eq!((n, g.max), (40, 8));
        assert!(
            t.elapsed() < Duration::from_millis(1000),
            "{:?}",
            t.elapsed()
        );
    }
}
