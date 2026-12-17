//! Per-connection tunnel-or-intercept decision. Pure functions plus the
//! session-wide set of (app, host) pairs whose client rejected our leaf.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Mutex;

/// Who is on the other end of an accepted proxy connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    pub pid: i32,
    /// uid of the connecting process.
    pub uid: u32,
    /// Primary app key: shown in the UI and used for the pin set.
    pub app_key: String,
    /// Every key that may select this client (its own and its responsible app's).
    pub app_keys: Vec<String>,
    pub app_name: String,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Tunnel(TunnelReason),
    Intercept,
}

const PIN_CAP: usize = 4096;

/// `(app_key, host)` pairs whose client aborted our handshake this session.
#[derive(Debug, Default)]
pub struct PinSet {
    set: Mutex<HashSet<(String, String)>>,
}

impl PinSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true when the pair was newly added. Bounded: beyond the cap new
    /// pairs are not recorded (they keep being intercepted and failing).
    pub fn mark(&self, app_key: &str, host: &str) -> bool {
        let mut s = self.set.lock().unwrap_or_else(|p| p.into_inner());
        if s.len() >= PIN_CAP {
            return false;
        }
        s.insert((app_key.to_string(), norm_host(host)))
    }

    pub fn contains(&self, app_key: &str, host: &str) -> bool {
        let s = self.set.lock().unwrap_or_else(|p| p.into_inner());
        s.contains(&(app_key.to_string(), norm_host(host)))
    }

    pub fn list(&self) -> Vec<(String, String)> {
        let s = self.set.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<_> = s.iter().cloned().collect();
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
) -> Option<TunnelReason> {
    let Some(c) = client else {
        return Some(TunnelReason::UnknownClient);
    };
    if c.uid != policy.allowed_uid {
        return Some(TunnelReason::OtherUser);
    }
    if !c.app_keys.iter().any(|k| policy.selected.contains(k)) {
        return Some(TunnelReason::NotSelected);
    }
    if bypassed(host, &policy.bypass) {
        return Some(TunnelReason::Bypassed);
    }
    if pinned.contains(&c.app_key, host) {
        return Some(TunnelReason::Pinned);
    }
    None
}

/// Order: unknown client → other uid → not selected → bypassed → pinned →
/// no `http/1.1` in ALPN → intercept.
pub fn decide(
    client: Option<&ClientInfo>,
    host: &str,
    alpn: &[Vec<u8>],
    policy: &Policy,
    pinned: &PinSet,
) -> Decision {
    if let Some(r) = decide_pre(client, host, policy, pinned) {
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
            app_name: "Example".into(),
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
        let d = decide(None, "example.com", &h1(), &policy(), &PinSet::new());
        assert_eq!(d, Decision::Tunnel(TunnelReason::UnknownClient));
    }

    #[test]
    fn decide_order_other_user() {
        let mut c = client();
        c.uid = 0;
        let d = decide(Some(&c), "example.com", &h1(), &policy(), &PinSet::new());
        assert_eq!(d, Decision::Tunnel(TunnelReason::OtherUser));
    }

    #[test]
    fn decide_order_other_user_beats_selected() {
        // Selected app, bypassed and pinned host, but another uid: OtherUser wins.
        let mut c = client();
        c.uid = 502;
        let pins = PinSet::new();
        pins.mark(&c.app_key, "www.apple.com");
        let d = decide(Some(&c), "www.apple.com", &[], &policy(), &pins);
        assert_eq!(d, Decision::Tunnel(TunnelReason::OtherUser));
    }

    #[test]
    fn decide_order_not_selected() {
        let mut c = client();
        c.app_keys = vec!["com.other".into()];
        let d = decide(Some(&c), "www.apple.com", &h1(), &policy(), &PinSet::new());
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
            let d = decide(Some(&client()), host, &[], &policy(), &pins);
            assert_eq!(d, Decision::Tunnel(TunnelReason::Bypassed), "{host}");
        }
        for host in ["notapple.com", "apple.com.evil.net"] {
            let d = decide(Some(&client()), host, &h1(), &policy(), &pins);
            assert_eq!(d, Decision::Intercept, "{host}");
        }
    }

    #[test]
    fn decide_order_pinned() {
        let pins = PinSet::new();
        pins.mark("com.example.helper", "Example.com");
        let d = decide(Some(&client()), "example.com", &[], &policy(), &pins);
        assert_eq!(d, Decision::Tunnel(TunnelReason::Pinned));
        // Pins are per app.
        let mut c = client();
        c.app_key = "com.example.app".into();
        let d = decide(Some(&c), "example.com", &h1(), &policy(), &pins);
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
        );
        assert_eq!(d, Decision::Intercept);
    }

    #[test]
    fn pinset_list_and_cap() {
        let p = PinSet::new();
        assert!(p.mark("a", "X.com"));
        assert!(!p.mark("a", "x.com"));
        assert_eq!(p.list(), vec![("a".to_string(), "x.com".to_string())]);
        for i in 0..PIN_CAP + 10 {
            p.mark("b", &format!("h{i}.com"));
        }
        assert_eq!(p.list().len(), PIN_CAP);
    }
}
