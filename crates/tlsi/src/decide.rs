//! Per-connection tunnel-or-intercept decision. Pure functions plus the
//! session-wide set of (app, host) pairs whose client rejected our leaf.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use lru::LruCache;

/// Who is on the other end of an accepted proxy connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    pub pid: i32,
    /// uid of the connecting process.
    pub uid: u32,
    /// The connecting process's own app key (first of `app_keys`).
    pub app_key: String,
    /// Every key that may select this client (its own and its responsible app's).
    pub app_keys: Vec<String>,
    /// The connecting process's own display name.
    pub app_name: String,
    /// Display names parallel to `app_keys` (may be shorter: missing entries
    /// fall back to `app_name`).
    pub app_names: Vec<String>,
}

impl ClientInfo {
    /// The selected app this client is inspected for: the first of its keys
    /// that `policy` selects, with that key's display name. Exchanges, pins
    /// and upstream failures are recorded under this key, so they match the
    /// app the user selected (and the app the flow is shown under), not the
    /// helper process that opened the socket.
    pub fn matched_app(&self, policy: &Policy) -> Option<(&str, &str)> {
        let i = self
            .app_keys
            .iter()
            .position(|k| policy.selected.contains(k))?;
        let name = self
            .app_names
            .get(i)
            .filter(|n| !n.is_empty())
            .unwrap_or(&self.app_name);
        Some((self.app_keys[i].as_str(), name.as_str()))
    }
}

/// Maps an accepted loopback connection to the process that opened it.
pub trait ClientResolver: Send + Sync {
    fn resolve(&self, peer: SocketAddr, local: SocketAddr) -> Option<ClientInfo>;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub allowed_uid: u32,
    pub selected: HashSet<String>,
    /// Suffix match: `*.apple.com`, `.apple.com` and `apple.com` all match
    /// `apple.com` and every name under it.
    pub bypass: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelReason {
    UnknownClient,
    OtherUser,
    NotSelected,
    Bypassed,
    Pinned,
    NoHttp1Alpn,
    PlainHttp,
    /// The ClientHello SNI names a different host than the CONNECT line.
    SniMismatch,
    /// No parsable ClientHello arrived (not TLS, too large, or too slow).
    NoClientHello,
    /// The intercepted-connection limit (`max_conns`) is reached: tunnelled
    /// instead of dropped.
    Busy,
    /// Our upstream TLS handshake to this host failed for a reason other
    /// than certificate verification (e.g. no `http/1.1` at the origin).
    UpstreamTlsFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Tunnel(TunnelReason),
    Intercept,
}

const PIN_CAP: usize = 4096;

/// Bounded set of `(app_key, host)` pairs, least recently marked evicted
/// first. Used for pinned pairs (client rejected our leaf) and for pairs
/// whose upstream TLS handshake failed.
pub struct PinSet {
    set: Mutex<LruCache<(String, String), ()>>,
}

impl std::fmt::Debug for PinSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinSet")
            .field("len", &self.list().len())
            .finish()
    }
}

impl Default for PinSet {
    fn default() -> Self {
        Self::with_capacity(PIN_CAP)
    }
}

impl PinSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(cap: usize) -> Self {
        let cap = NonZeroUsize::new(cap).unwrap_or(NonZeroUsize::MIN);
        PinSet {
            set: Mutex::new(LruCache::new(cap)),
        }
    }

    /// Returns true when the pair was newly added. When full, the least
    /// recently marked pair is evicted.
    pub fn mark(&self, app_key: &str, host: &str) -> bool {
        let mut s = self.set.lock().unwrap_or_else(|p| p.into_inner());
        s.put((app_key.to_string(), norm_host(host)), ()).is_none()
    }

    pub fn contains(&self, app_key: &str, host: &str) -> bool {
        let s = self.set.lock().unwrap_or_else(|p| p.into_inner());
        s.contains(&(app_key.to_string(), norm_host(host)))
    }

    pub fn list(&self) -> Vec<(String, String)> {
        let s = self.set.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<_> = s.iter().map(|(k, _)| k.clone()).collect();
        v.sort();
        v
    }

    pub fn clear(&self) {
        self.set.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
}

/// Lower-case, without `[]` around IPv6 literals and without a trailing dot.
pub(crate) fn norm_host(host: &str) -> String {
    let h = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase()
}

fn bypassed(host: &str, bypass: &[String]) -> bool {
    let host = norm_host(host);
    bypass.iter().any(|b| {
        let b = b.trim();
        let b = b
            .strip_prefix("*.")
            .or_else(|| b.strip_prefix('.'))
            .unwrap_or(b);
        let b = norm_host(b);
        !b.is_empty()
            && (host == b
                || (host.len() > b.len()
                    && host.ends_with(&b)
                    && host.as_bytes()[host.len() - b.len() - 1] == b'.'))
    })
}

/// Every rule except ALPN; `None` means "intercept unless ALPN says otherwise".
pub(crate) fn decide_pre(
    client: Option<&ClientInfo>,
    host: &str,
    policy: &Policy,
    pinned: &PinSet,
    tls_failed: &PinSet,
) -> Option<TunnelReason> {
    let Some(c) = client else {
        return Some(TunnelReason::UnknownClient);
    };
    if c.uid != policy.allowed_uid {
        return Some(TunnelReason::OtherUser);
    }
    let Some((key, _)) = c.matched_app(policy) else {
        return Some(TunnelReason::NotSelected);
    };
    if bypassed(host, &policy.bypass) {
        return Some(TunnelReason::Bypassed);
    }
    if pinned.contains(key, host) {
        return Some(TunnelReason::Pinned);
    }
    if tls_failed.contains(key, host) {
        return Some(TunnelReason::UpstreamTlsFailed);
    }
    None
}

/// The policy rules an open intercepted connection must keep passing: same
/// uid, the app it is inspected for (`key`, from [`ClientInfo::matched_app`])
/// still selected, host not bypassed. Pins and upstream failures are only
/// consulted for new connections.
pub(crate) fn still_intercepts(c: &ClientInfo, key: &str, host: &str, policy: &Policy) -> bool {
    c.uid == policy.allowed_uid && policy.selected.contains(key) && !bypassed(host, &policy.bypass)
}

/// Order: unknown client → other uid → not selected → bypassed → pinned →
/// upstream TLS failed before → no `http/1.1` in ALPN → intercept.
pub fn decide(
    client: Option<&ClientInfo>,
    host: &str,
    alpn: &[Vec<u8>],
    policy: &Policy,
    pinned: &PinSet,
    tls_failed: &PinSet,
) -> Decision {
    if let Some(r) = decide_pre(client, host, policy, pinned, tls_failed) {
        return Decision::Tunnel(r);
    }
    if !alpn.iter().any(|p| p == b"http/1.1") {
        return Decision::Tunnel(TunnelReason::NoHttp1Alpn);
    }
    Decision::Intercept
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: u32 = 501;

    fn client() -> ClientInfo {
        ClientInfo {
            pid: 42,
            uid: UID,
            app_key: "com.example.helper".into(),
            app_keys: vec!["com.example.helper".into(), "com.example.app".into()],
            app_name: "Example Helper".into(),
            app_names: vec!["Example Helper".into(), "Example".into()],
        }
    }

    fn policy() -> Policy {
        Policy {
            allowed_uid: UID,
            selected: ["com.example.app".to_string()].into_iter().collect(),
            bypass: vec!["*.apple.com".into(), "icloud.com".into()],
        }
    }

    fn h1() -> Vec<Vec<u8>> {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    }

    #[test]
    fn decide_order_unknown_client() {
        let d = decide(
            None,
            "example.com",
            &h1(),
            &policy(),
            &PinSet::new(),
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Tunnel(TunnelReason::UnknownClient));
    }

    #[test]
    fn decide_order_other_user() {
        let mut c = client();
        c.uid = 0;
        let d = decide(
            Some(&c),
            "example.com",
            &h1(),
            &policy(),
            &PinSet::new(),
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Tunnel(TunnelReason::OtherUser));
    }

    #[test]
    fn decide_order_other_user_beats_selected() {
        // Selected app, bypassed and pinned host, but another uid: OtherUser wins.
        let mut c = client();
        c.uid = 502;
        let pins = PinSet::new();
        pins.mark(&c.app_key, "www.apple.com");
        let d = decide(
            Some(&c),
            "www.apple.com",
            &[],
            &policy(),
            &pins,
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Tunnel(TunnelReason::OtherUser));
    }

    #[test]
    fn decide_order_not_selected() {
        let mut c = client();
        c.app_keys = vec!["com.other".into()];
        let d = decide(
            Some(&c),
            "www.apple.com",
            &h1(),
            &policy(),
            &PinSet::new(),
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Tunnel(TunnelReason::NotSelected));
    }

    #[test]
    fn decide_order_selected_via_any_key() {
        // Primary key is not selected; the responsible app's key is.
        let d = decide(
            Some(&client()),
            "example.com",
            &h1(),
            &policy(),
            &PinSet::new(),
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Intercept);
    }

    #[test]
    fn decide_order_bypassed() {
        let pins = PinSet::new();
        pins.mark("com.example.helper", "www.apple.com");
        for host in [
            "www.apple.com",
            "apple.com",
            "WWW.Apple.COM.",
            "a.b.icloud.com",
        ] {
            let d = decide(Some(&client()), host, &[], &policy(), &pins, &PinSet::new());
            assert_eq!(d, Decision::Tunnel(TunnelReason::Bypassed), "{host}");
        }
        for host in ["notapple.com", "apple.com.evil.net"] {
            let d = decide(
                Some(&client()),
                host,
                &h1(),
                &policy(),
                &pins,
                &PinSet::new(),
            );
            assert_eq!(d, Decision::Intercept, "{host}");
        }
    }

    #[test]
    fn decide_order_pinned() {
        let pins = PinSet::new();
        // Pins are kept under the selected (matched) key, not the helper's.
        pins.mark("com.example.app", "Example.com");
        let d = decide(
            Some(&client()),
            "example.com",
            &[],
            &policy(),
            &pins,
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Tunnel(TunnelReason::Pinned));
        // Pins are per app: a pin under the helper's own key does not apply,
        // nor does one for another selected app.
        let pins = PinSet::new();
        pins.mark("com.example.helper", "example.com");
        pins.mark("com.other", "example.com");
        let c = client();
        let d = decide(
            Some(&c),
            "example.com",
            &h1(),
            &policy(),
            &pins,
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Intercept);
    }

    #[test]
    fn decide_order_no_http1_alpn() {
        for alpn in [vec![], vec![b"h2".to_vec()]] {
            let d = decide(
                Some(&client()),
                "example.com",
                &alpn,
                &policy(),
                &PinSet::new(),
                &PinSet::new(),
            );
            assert_eq!(d, Decision::Tunnel(TunnelReason::NoHttp1Alpn));
        }
    }

    #[test]
    fn decide_order_intercept() {
        let d = decide(
            Some(&client()),
            "example.com",
            &h1(),
            &policy(),
            &PinSet::new(),
            &PinSet::new(),
        );
        assert_eq!(d, Decision::Intercept);
    }

    #[test]
    fn decide_order_upstream_tls_failed() {
        let failed = PinSet::new();
        failed.mark("com.example.app", "example.com");
        let d = decide(
            Some(&client()),
            "example.com",
            &h1(),
            &policy(),
            &PinSet::new(),
            &failed,
        );
        assert_eq!(d, Decision::Tunnel(TunnelReason::UpstreamTlsFailed));
        // Pinned comes first.
        let pins = PinSet::new();
        pins.mark("com.example.app", "example.com");
        let d = decide(
            Some(&client()),
            "example.com",
            &h1(),
            &policy(),
            &pins,
            &failed,
        );
        assert_eq!(d, Decision::Tunnel(TunnelReason::Pinned));
    }

    #[test]
    fn matched_app_is_first_selected_key_with_its_name() {
        let c = client();
        assert_eq!(
            c.matched_app(&policy()),
            Some(("com.example.app", "Example"))
        );
        // Own key selected too: it comes first.
        let mut p = policy();
        p.selected.insert("com.example.helper".into());
        assert_eq!(
            c.matched_app(&p),
            Some(("com.example.helper", "Example Helper"))
        );
        // Missing names fall back to the client's own name.
        let mut c2 = c.clone();
        c2.app_names.clear();
        assert_eq!(
            c2.matched_app(&policy()),
            Some(("com.example.app", "Example Helper"))
        );
        p.selected.clear();
        assert_eq!(c.matched_app(&p), None);
    }

    #[test]
    fn still_intercepts_follows_selection_uid_and_bypass() {
        let c = client();
        let k = "com.example.app";
        assert!(still_intercepts(&c, k, "example.com", &policy()));
        assert!(!still_intercepts(&c, k, "www.apple.com", &policy()));
        let mut p = policy();
        p.selected.clear();
        assert!(!still_intercepts(&c, k, "example.com", &p));
        // Another of its keys selected instead: the matched app is gone.
        p.selected.insert("com.example.helper".into());
        assert!(!still_intercepts(&c, k, "example.com", &p));
        let mut p = policy();
        p.allowed_uid = 0;
        assert!(!still_intercepts(&c, k, "example.com", &p));
    }

    #[test]
    fn pinset_list_and_lru_eviction() {
        let p = PinSet::new();
        assert!(p.mark("a", "X.com"));
        assert!(!p.mark("a", "x.com"));
        assert_eq!(p.list(), vec![("a".to_string(), "x.com".to_string())]);
        for i in 0..PIN_CAP + 10 {
            p.mark("b", &format!("h{i}.com"));
        }
        assert_eq!(p.list().len(), PIN_CAP);
        // Full: new pairs still go in, the oldest ones are evicted.
        assert!(p.contains("b", &format!("h{}.com", PIN_CAP + 9)));
        assert!(!p.contains("a", "x.com"));
        assert!(!p.contains("b", "h0.com"));
    }
}
