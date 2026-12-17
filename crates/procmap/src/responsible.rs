//! App identity for proxy clients: which app keys a connecting process maps to.
//!
//! A helper process (a browser's network service, an XPC helper) often owns the
//! socket while the app the user recognises is its "responsible" process or the
//! enclosing bundle. [`app_keys_for`] returns every key worth matching, own key
//! first.

use crate::{AppInfo, ProcMap, SignStatus, app_key, outermost_bundle};
use std::path::Path;
use std::sync::OnceLock;

/// Signing ids and executable basenames of system daemons that serve many apps:
/// never matched through another app.
pub const SHARED_DAEMONS: &[&str] = &[
    "com.apple.nsurlsessiond",
    "com.apple.trustd",
    "com.apple.cloudd",
    "com.apple.apsd",
    "com.apple.akd",
    "com.apple.mDNSResponder",
    "nsurlsessiond",
    "trustd",
    "cloudd",
    "apsd",
    "akd",
    "mDNSResponder",
];

type ResponsibleFn = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;

fn responsible_fn() -> Option<ResponsibleFn> {
    static F: OnceLock<Option<ResponsibleFn>> = OnceLock::new();
    *F.get_or_init(|| {
        // SAFETY: dlsym with RTLD_DEFAULT and a NUL-terminated name only looks up a symbol.
        let sym = unsafe {
            libc::dlsym(
                libc::RTLD_DEFAULT,
                c"responsibility_get_pid_responsible_for_pid".as_ptr(),
            )
        };
        if sym.is_null() {
            None
        } else {
            // SAFETY: this assumes the private libsystem symbol has the signature
            // (pid_t -> pid_t); it may be absent on other macOS versions, hence the Option.
            Some(unsafe { std::mem::transmute::<*mut libc::c_void, ResponsibleFn>(sym) })
        }
    })
}

/// The process macOS holds responsible for `pid` (the app that launched a helper).
/// `None` when the private API is unavailable or reports no process. May return
/// `pid` itself.
pub fn responsible_pid(pid: i32) -> Option<i32> {
    let f = responsible_fn()?;
    // SAFETY: `f` is the resolved function; it takes a pid by value and has no other preconditions.
    let r = unsafe { f(pid) };
    (r > 0).then_some(r)
}

/// What the key rule needs to know about one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub key: String,
    pub exe_path: Option<String>,
}

impl Ident {
    fn of(info: &AppInfo) -> Self {
        Self {
            key: app_key(info),
            exe_path: info.exe_path.clone(),
        }
    }

    fn is_shared_daemon(&self) -> bool {
        let base = self
            .exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str());
        SHARED_DAEMONS.contains(&self.key.as_str())
            || base.is_some_and(|b| SHARED_DAEMONS.contains(&b))
    }
}

/// Pure core of [`app_keys_for`]: own key, then the responsible process's key,
/// then the outermost bundle's key; deduplicated.
///
/// Neither promotion happens when `own` is a shared daemon, and the
/// responsible process's key is not added when that process is itself a shared
/// daemon. `SHARED_DAEMONS` is an explicit list on purpose: there is no
/// `/System` path rule, because system helpers inside an app bundle (WebKit
/// networking for Safari) must promote to their host app.
pub fn compose_keys(
    own: &Ident,
    responsible: impl FnOnce() -> Option<Ident>,
    bundle_key: impl FnOnce(&str) -> Option<String>,
) -> Vec<String> {
    let mut keys = vec![own.key.clone()];
    let mut push = |k: String| {
        if !keys.contains(&k) {
            keys.push(k);
        }
    };
    if !own.is_shared_daemon() {
        if let Some(r) = responsible()
            && !r.is_shared_daemon()
        {
            push(r.key);
        }
        if let Some(b) = own.exe_path.as_deref().and_then(outermost_bundle)
            && let Some(k) = bundle_key(&b)
        {
            push(k);
        }
    }
    keys
}

/// Every app key `pid` should be matched under, own key first.
///
/// Callers must check the uid of the connecting `pid`, never of the
/// responsible process, and treat an unreadable uid (`None`) as deny.
pub fn app_keys_for(pm: &mut ProcMap, pid: i32) -> Vec<String> {
    let own_info = pm.app_info(pid, "unknown");
    let own = Ident::of(&own_info);
    let responsible = if own.is_shared_daemon() {
        None
    } else {
        responsible_pid(pid)
            .filter(|r| *r != pid)
            .map(|r| Ident::of(&pm.app_info(r, "unknown")))
    };
    let bundle = if own.is_shared_daemon() {
        None
    } else {
        own.exe_path
            .as_deref()
            .and_then(outermost_bundle)
            .map(|b| (pm.bundle_key(&b), b))
    };
    compose_keys(
        &own,
        || responsible,
        |b| bundle.filter(|(_, p)| p == b).map(|(k, _)| k),
    )
}

impl ProcMap {
    /// Key of the app at `bundle` as the rules engine computes it for its main
    /// process: the bundle's valid signing id, else its main executable path,
    /// else (last resort) the bundle path.
    fn bundle_key(&mut self, bundle: &str) -> String {
        let dir = Path::new(bundle);
        let stamp = dir.join("Contents/Info.plist");
        let sign = self.signature_with_mtime(dir, &stamp);
        if let (Some(id), SignStatus::Valid) = (&sign.signing_id, sign.status) {
            return id.clone();
        }
        main_executable(dir).unwrap_or_else(|| bundle.to_owned())
    }
}

/// Main executable of the bundle at `dir`, from CFBundle.
fn main_executable(dir: &Path) -> Option<String> {
    use core_foundation::bundle::CFBundle;
    use core_foundation::url::CFURL;
    let url = CFURL::from_path(dir, true)?;
    let exe = CFBundle::new(url)?.executable_url()?;
    exe.to_path().map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcMapConfig;

    fn id(key: &str, exe: &str) -> Ident {
        Ident {
            key: key.into(),
            exe_path: Some(exe.into()),
        }
    }

    #[test]
    fn own_pid_keys() {
        let mut pm = ProcMap::new(ProcMapConfig::default());
        let me = std::process::id() as i32;
        let keys = app_keys_for(&mut pm, me);
        let own = app_key(&pm.app_info(me, "x"));
        assert_eq!(keys[0], own);
        assert!(!keys.is_empty());
        let set: std::collections::HashSet<_> = keys.iter().collect();
        assert_eq!(set.len(), keys.len());
    }

    #[test]
    fn shared_daemon_not_promoted() {
        let own = id("com.apple.trustd", "/usr/libexec/trustd");
        let keys = compose_keys(
            &own,
            || panic!("responsible must not be consulted"),
            |_| panic!("bundle must not be consulted"),
        );
        assert_eq!(keys, vec!["com.apple.trustd"]);
        // Matched by exe basename when the signing id is not trusted.
        let own = id("/usr/libexec/cloudd", "/usr/libexec/cloudd");
        let keys = compose_keys(
            &own,
            || Some(id("com.foo", "/Applications/Foo.app/x")),
            |_| None,
        );
        assert_eq!(keys, vec!["/usr/libexec/cloudd"]);
        // An ordinary process is promoted, deduplicated.
        let own = id("com.foo.helper", "/opt/foo/helper");
        let keys = compose_keys(
            &own,
            || Some(id("com.foo", "/Applications/Foo.app/Contents/MacOS/Foo")),
            |_| None,
        );
        assert_eq!(keys, vec!["com.foo.helper", "com.foo"]);
        let keys = compose_keys(&own, || Some(own.clone()), |_| None);
        assert_eq!(keys, vec!["com.foo.helper"]);
    }

    #[test]
    fn helper_maps_to_bundle_key() {
        let exe =
            "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper";
        let own = id("com.foo.helper", exe);
        let keys = compose_keys(
            &own,
            || None,
            |b| {
                assert_eq!(b, "/Applications/Foo.app");
                Some("com.foo".into())
            },
        );
        assert_eq!(keys, vec!["com.foo.helper", "com.foo"]);
        // Same key as own: not repeated.
        let keys = compose_keys(&own, || None, |_| Some("com.foo.helper".into()));
        assert_eq!(keys, vec!["com.foo.helper"]);
    }

    #[test]
    fn responsible_shared_daemon_not_added() {
        let own = id("com.foo.helper", "/opt/foo/helper");
        let keys = compose_keys(
            &own,
            || Some(id("com.apple.trustd", "/usr/libexec/trustd")),
            |_| None,
        );
        assert_eq!(keys, vec!["com.foo.helper"]);
    }

    #[test]
    fn bundle_key_from_signature() {
        let calc = "/System/Applications/Calculator.app";
        if !Path::new(calc).exists() {
            return;
        }
        let mut pm = ProcMap::new(ProcMapConfig::default());
        assert_eq!(pm.bundle_key(calc), "com.apple.calculator");
        assert!(
            main_executable(Path::new(calc))
                .is_some_and(|e| e.ends_with("Contents/MacOS/Calculator"))
        );
    }

    #[test]
    fn responsible_pid_self_or_none() {
        let me = std::process::id() as i32;
        if let Some(r) = responsible_pid(me) {
            assert!(r > 0);
        }
        assert_eq!(responsible_pid(-5), None);
    }
}
