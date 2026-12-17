//! Maps network sockets to processes, executable paths and code signatures.
//!
//! * [`sockets::scan`] walks every process's file descriptors with libproc
//!   and returns a table of TCP/UDP sockets → pid. It costs a few
//!   milliseconds, so [`ProcMap`] rate-limits it and only rescans when a
//!   lookup misses.
//! * [`ProcMap::app_info`] resolves pid → executable, enclosing `.app` bundle
//!   and code signature, cached by pid (and invalidated when the pid's
//!   executable or start time changes, i.e. pid reuse) and by path + mtime
//!   for signatures.
//!
//! Short-lived connections: a socket may close before we scan. Misses are
//! retried for a short window, then remembered as unattributable so we do not
//! rescan for the same flow again.

pub mod codesign;
pub mod details;
pub mod responsible;
pub mod sockets;

use lru::LruCache;
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

pub use codesign::{SignInfo, SignStatus};
pub use details::{ProcDetails, uid_of};
pub use responsible::{SHARED_DAEMONS, app_keys_for, responsible_pid};
pub use sockets::{SockProto, SocketTable};

/// Everything the UI needs to show for a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInfo {
    pub pid: i32,
    pub name: String,
    pub exe_path: Option<String>,
    pub bundle_path: Option<String>,
    pub signing: SignInfo,
    /// Parent, user, start time and redacted command line; `None` if unreadable.
    pub details: Option<ProcDetails>,
}

/// Result of a socket lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Found(i32),
    /// Not found yet; worth retrying shortly.
    Pending,
    /// Gave up (the socket is gone or belongs to the kernel).
    Unknown,
}

pub struct ProcMapConfig {
    /// Minimum time between full socket scans.
    pub min_scan_interval: Duration,
    /// How long a flow keeps being retried after its first miss.
    pub retry_window: Duration,
    pub pid_cache: usize,
    pub sign_cache: usize,
}

impl Default for ProcMapConfig {
    fn default() -> Self {
        Self {
            min_scan_interval: Duration::from_millis(250),
            retry_window: Duration::from_secs(2),
            pid_cache: 4096,
            sign_cache: 2048,
        }
    }
}

struct PidEntry {
    info: AppInfo,
    /// Process start time (seconds, microseconds) when the entry was built.
    start: Option<(u64, u64)>,
    checked: Instant,
}

/// A cached pid entry still describes the running process: same executable
/// and same start time. A reused pid running the same executable has a new
/// start time; a start time that can no longer be read (while it was known)
/// also means the entry is rebuilt.
fn same_process(
    cached_exe: &Option<String>,
    cached_start: Option<(u64, u64)>,
    exe: &Option<String>,
    start: Option<(u64, u64)>,
) -> bool {
    cached_exe == exe && cached_start == start
}

pub struct ProcMap {
    cfg: ProcMapConfig,
    table: SocketTable,
    last_scan: Option<Instant>,
    first_miss: HashMap<u64, Instant>,
    pids: LruCache<i32, PidEntry>,
    signs: LruCache<PathBuf, (SystemTime, SignInfo)>,
}

/// How long pid → app info is trusted before re-checking the executable path.
const PID_RECHECK: Duration = Duration::from_secs(30);

impl ProcMap {
    pub fn new(cfg: ProcMapConfig) -> Self {
        let nz = |n: usize| NonZeroUsize::new(n.max(1)).expect("nonzero");
        Self {
            pids: LruCache::new(nz(cfg.pid_cache)),
            signs: LruCache::new(nz(cfg.sign_cache)),
            cfg,
            table: SocketTable::default(),
            last_scan: None,
            first_miss: HashMap::new(),
        }
    }

    fn rescan_if_allowed(&mut self) -> bool {
        let due = self
            .last_scan
            .is_none_or(|t| t.elapsed() >= self.cfg.min_scan_interval);
        if due {
            match sockets::scan() {
                Ok(t) => self.table = t,
                Err(e) => tracing::warn!(error = %e, "socket scan failed"),
            }
            self.last_scan = Some(Instant::now());
        }
        due
    }

    /// Finds the process owning a connection. `flow_id` identifies the
    /// caller's flow for retry bookkeeping.
    pub fn lookup(
        &mut self,
        flow_id: u64,
        proto: SockProto,
        local: (IpAddr, u16),
        remote: (IpAddr, u16),
    ) -> Lookup {
        if let Some(pid) = self.table.find(proto, local, remote) {
            self.first_miss.remove(&flow_id);
            return Lookup::Found(pid);
        }
        self.rescan_if_allowed();
        if let Some(pid) = self.table.find(proto, local, remote) {
            self.first_miss.remove(&flow_id);
            return Lookup::Found(pid);
        }
        let first = *self.first_miss.entry(flow_id).or_insert_with(Instant::now);
        if first.elapsed() > self.cfg.retry_window {
            self.first_miss.remove(&flow_id);
            Lookup::Unknown
        } else {
            Lookup::Pending
        }
    }

    /// Drops retry state for flows that no longer exist.
    pub fn forget(&mut self, flow_id: u64) {
        self.first_miss.remove(&flow_id);
    }

    /// Resolves pid → executable, bundle and signature (cached).
    pub fn app_info(&mut self, pid: i32, fallback_name: &str) -> AppInfo {
        if let Some(e) = self.pids.get(&pid)
            && e.checked.elapsed() < PID_RECHECK
        {
            return e.info.clone();
        }
        let exe = libproc::proc_pid::pidpath(pid)
            .ok()
            .filter(|p| !p.is_empty());
        let start = details::start_time(pid);
        // Same process as before: refresh the timestamp and keep the entry.
        if let Some(e) = self.pids.get_mut(&pid)
            && same_process(&e.info.exe_path, e.start, &exe, start)
        {
            e.checked = Instant::now();
            return e.info.clone();
        }
        let name = exe
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| libproc::proc_pid::name(pid).ok())
            .unwrap_or_else(|| fallback_name.to_owned());
        let signing = match &exe {
            Some(p) => self.signature(Path::new(p)),
            None => SignInfo::unknown(),
        };
        let info = AppInfo {
            pid,
            bundle_path: exe.as_deref().and_then(outermost_bundle),
            exe_path: exe,
            name,
            signing,
            details: details::details(pid),
        };
        self.pids.put(
            pid,
            PidEntry {
                info: info.clone(),
                start,
                checked: Instant::now(),
            },
        );
        info
    }

    fn signature(&mut self, path: &Path) -> SignInfo {
        self.signature_with_mtime(path, path)
    }

    /// Signature of `path`, cached by the mtime of `stamp` (for a bundle
    /// directory the mtime of `Contents/Info.plist`, which changes on update).
    fn signature_with_mtime(&mut self, path: &Path, stamp: &Path) -> SignInfo {
        let mtime = std::fs::metadata(stamp).and_then(|m| m.modified()).ok();
        if let (Some(mt), Some((cached_mt, info))) = (mtime, self.signs.get(path))
            && *cached_mt == mt
        {
            return info.clone();
        }
        let info = codesign::inspect(path);
        if let Some(mt) = mtime {
            self.signs.put(path.to_path_buf(), (mt, info.clone()));
        }
        info
    }
}

/// Grouping key the rules engine uses for an app: a validly signed signing
/// identifier, else the executable path, else the name. Mirrors the daemon's
/// `convert::app_key`.
pub fn app_key(a: &AppInfo) -> String {
    match (&a.signing.signing_id, a.signing.status) {
        (Some(id), SignStatus::Valid) => id.clone(),
        _ => a.exe_path.clone().unwrap_or_else(|| a.name.clone()),
    }
}

/// `/Applications/Foo.app/Contents/Frameworks/Helper.app/...` → `/Applications/Foo.app`.
/// The outermost bundle is what the user recognises (and has the right icon).
pub fn outermost_bundle(exe: &str) -> Option<String> {
    let idx = exe.find(".app/")?;
    Some(exe[..idx + 4].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_entry_kept_only_for_same_exe_and_start() {
        let exe = Some("/usr/bin/curl".to_owned());
        let other = Some("/usr/bin/ssh".to_owned());
        let t = Some((100, 5));
        assert!(same_process(&exe, t, &exe, t));
        // Same pid and executable, but a new process (pid reuse).
        assert!(!same_process(&exe, t, &exe, Some((101, 0))));
        assert!(!same_process(&exe, t, &exe, Some((100, 6))));
        assert!(!same_process(&exe, t, &other, t));
        // Start time no longer readable while the cached one was known.
        assert!(!same_process(&exe, t, &exe, None));
        // Never readable: the executable decides.
        assert!(same_process(&exe, None, &exe, None));
    }

    #[test]
    fn bundle_paths() {
        assert_eq!(
            outermost_bundle("/Applications/Google Chrome.app/Contents/Frameworks/X.framework/Helpers/Chrome Helper.app/Contents/MacOS/Chrome Helper").as_deref(),
            Some("/Applications/Google Chrome.app")
        );
        assert_eq!(outermost_bundle("/usr/bin/curl"), None);
    }

    #[test]
    fn own_process_info() {
        let mut pm = ProcMap::new(ProcMapConfig::default());
        let me = std::process::id() as i32;
        let info = pm.app_info(me, "test");
        assert_eq!(info.pid, me);
        assert!(info.exe_path.is_some(), "can read own executable path");
        // Test binaries are ad-hoc signed by the linker on Apple silicon.
        assert!(
            matches!(
                info.signing.status,
                SignStatus::Adhoc | SignStatus::Valid | SignStatus::Unsigned
            ),
            "{info:?}"
        );
        // Second call is served from cache.
        assert_eq!(pm.app_info(me, "test"), info);
    }

    #[test]
    fn finds_own_tcp_socket() {
        use std::net::{TcpListener, TcpStream};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let c = TcpStream::connect(addr).unwrap();
        let local = c.local_addr().unwrap();
        let mut pm = ProcMap::new(ProcMapConfig::default());
        let r = pm.lookup(
            1,
            SockProto::Tcp,
            (local.ip(), local.port()),
            (addr.ip(), addr.port()),
        );
        assert_eq!(r, Lookup::Found(std::process::id() as i32));
    }
}
