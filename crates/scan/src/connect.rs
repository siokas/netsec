//! Rate-limited TCP connect scanner.
//!
//! Pure decisions ([`classify`]) are separate from the thin async I/O in [`scan_ports`].
//! Results are delivered to `on_result` from the driving task, never from probe tasks.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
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
pub enum Verdict {
    /// Report this state.
    State(PortState),
    /// Out of file descriptors: our own limit, not the target's answer. Back off and retry.
    Retry,
}

/// Map a connect error to a verdict. Refused is Closed; every other error is Filtered
/// (the scan never aborts), except fd exhaustion, which is retried and never reported.
pub fn classify(err: &std::io::Error) -> Verdict {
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
pub async fn scan_ports(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    limits: &Limits,
    cancel: &CancellationToken,
    mut on_result: impl FnMut(Ipv4Addr, u16, PortState),
) -> Result<(), ScanError> {
    let ips: Vec<IpAddr> = hosts.iter().map(|h| IpAddr::V4(*h)).collect();
    scan_ports_ip(&ips, ports, limits, cancel, |h, p, s| {
        if let IpAddr::V4(h) = h {
            on_result(h, p, s);
        }
    })
    .await
}

type Done = (IpAddr, u16, PortState, bool);

async fn probe(addr: SocketAddr, connect_timeout: Duration) -> Done {
    let (ip, port) = (addr.ip(), addr.port());
    loop {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(mut stream)) => {
                // Close at once, no data sent.
                let _ = stream.shutdown().await;
                return (ip, port, PortState::Open, false);
            }
            Ok(Err(e)) => match classify(&e) {
                Verdict::Retry => sleep(FD_BACKOFF).await,
                Verdict::State(s) => {
                    let odd = s == PortState::Filtered
                        && !matches!(
                            e.raw_os_error(),
                            Some(libc::EHOSTUNREACH | libc::ENETUNREACH)
                        );
                    return (ip, port, s, odd);
                }
            },
            Err(_) => return (ip, port, PortState::Filtered, false),
        }
    }
}

pub(crate) async fn scan_ports_ip(
    hosts: &[IpAddr],
    ports: &[u16],
    limits: &Limits,
    cancel: &CancellationToken,
    mut on_result: impl FnMut(IpAddr, u16, PortState),
) -> Result<(), ScanError> {
    let global = Arc::new(Semaphore::new(limits.max_in_flight.max(1)));
    let host_sems: HashMap<IpAddr, Arc<Semaphore>> = hosts
        .iter()
        .map(|h| (*h, Arc::new(Semaphore::new(limits.per_host.max(1)))))
        .collect();
    let period = Duration::from_secs_f64(1.0 / f64::from(limits.rate_per_sec.max(1)));
    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut set: JoinSet<Done> = JoinSet::new();
    let mut odd_errors = 0usize;
    let mut deliver = |r: Result<Done, tokio::task::JoinError>| {
        if let Ok((h, p, s, odd)) = r {
            odd_errors += usize::from(odd);
            on_result(h, p, s);
        }
    };

    // Dropping `set` on any early return aborts every in-flight probe.
    for host in hosts {
        let host_sem = &host_sems[host];
        for &port in ports {
            let host_permit = loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(ScanError::Cancelled),
                    Some(r) = set.join_next(), if !set.is_empty() => deliver(r),
                    p = host_sem.clone().acquire_owned() => break p,
                }
            };
            let global_permit = loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(ScanError::Cancelled),
                    Some(r) = set.join_next(), if !set.is_empty() => deliver(r),
                    p = global.clone().acquire_owned() => break p,
                }
            };
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(ScanError::Cancelled),
                    Some(r) = set.join_next(), if !set.is_empty() => deliver(r),
                    _ = ticker.tick() => break,
                }
            }
            let (Ok(host_permit), Ok(global_permit)) = (host_permit, global_permit) else {
                return Err(ScanError::Io("semaphore closed".into()));
            };
            let addr = SocketAddr::new(*host, port);
            let t = limits.connect_timeout;
            set.spawn(async move {
                let done = probe(addr, t).await;
                drop((host_permit, global_permit));
                done
            });
        }
    }
    while !set.is_empty() {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ScanError::Cancelled),
            Some(r) = set.join_next() => deliver(r),
        }
    }
    if odd_errors > 0 {
        tracing::debug!(
            odd_errors,
            "connect scan: unexpected connect errors treated as filtered"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
            &CancellationToken::new(),
            |h, p, s| got.push((h, p, s)),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![(Ipv4Addr::LOCALHOST, pc, PortState::Closed)]);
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
            tokio::time::sleep(Duration::from_millis(100)).await;
            c2.cancel();
        });
        let ports: Vec<u16> = (1..=50).collect();
        let t = Instant::now();
        let r = scan_ports_ip(
            &["10.255.255.1".parse().unwrap()],
            &ports,
            &Limits::default(),
            &cancel,
            |_, _, _| {},
        )
        .await;
        assert_eq!(r, Err(ScanError::Cancelled));
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn per_host_limit_is_enforced_via_completion() {
        // per_host = 1 still completes every probe.
        let pc = closed_port().await;
        let limits = Limits {
            per_host: 1,
            max_in_flight: 2,
            ..Limits::default()
        };
        let mut n = 0;
        scan_ports_ip(
            &[LO],
            &[pc; 20],
            &limits,
            &CancellationToken::new(),
            |_, _, _| n += 1,
        )
        .await
        .unwrap();
        assert_eq!(n, 20);
    }
}
