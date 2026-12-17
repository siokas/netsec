//! The system proxy override: a temporary dynamic-store value that points
//! HTTP and HTTPS at our loopback listener, and detection of a proxy that
//! someone else already set.
//!
//! The value is written with `SCDynamicStoreAddTemporaryValue` on a store
//! session owned by [`ProxyOverride`]. It is removed on drop, and it
//! disappears by itself when the session ends or the process dies, so apps
//! connect directly again (fail-open).

use super::ffi::{self, Plist, Store};
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;

/// Our own service id's Proxies key (`ProxyTarget::OwnService`).
pub const PROXY_KEY: &str = "State:/Network/Service/netsec/Proxies";
const GLOBAL_PROXIES: &str = "State:/Network/Global/Proxies";
const GLOBAL_V4: &str = "State:/Network/Global/IPv4";

/// Which key the override is written to. Which one configd honours is what
/// the spike finds out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyTarget {
    /// `State:/Network/Service/netsec/Proxies`.
    OwnService,
    /// `State:/Network/Service/<primary IPv4 service id>/Proxies`, only if
    /// that service has no Proxies value yet.
    PrimaryService,
}

/// The proxy settings we publish, as plain data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySettings {
    pub http: Option<(String, u16)>,
    pub https: Option<(String, u16)>,
    pub exceptions: Vec<String>,
    pub exclude_simple: bool,
}

/// Local destinations that never go through the proxy (it refuses them).
pub const PROXY_EXCEPTIONS: [&str; 5] = ["localhost", "127.0.0.1", "::1", "*.local", "169.254/16"];

/// HTTP and HTTPS through `127.0.0.1:port`; local destinations excepted.
pub fn proxy_settings(port: u16) -> ProxySettings {
    ProxySettings {
        http: Some(("127.0.0.1".to_owned(), port)),
        https: Some(("127.0.0.1".to_owned(), port)),
        exceptions: PROXY_EXCEPTIONS.iter().map(|e| (*e).to_owned()).collect(),
        exclude_simple: false,
    }
}

fn to_cf(s: &ProxySettings) -> CFDictionary<CFString, CFType> {
    let mut pairs: Vec<(CFString, CFType)> = Vec::new();
    let num = |n: i32| CFNumber::from(n).as_CFType();
    for (prefix, v) in [("HTTP", &s.http), ("HTTPS", &s.https)] {
        pairs.push((
            CFString::new(&format!("{prefix}Enable")),
            num(i32::from(v.is_some())),
        ));
        if let Some((host, port)) = v {
            pairs.push((
                CFString::new(&format!("{prefix}Proxy")),
                CFString::new(host).as_CFType(),
            ));
            pairs.push((
                CFString::new(&format!("{prefix}Port")),
                num(i32::from(*port)),
            ));
        }
    }
    let items: Vec<CFString> = s.exceptions.iter().map(|e| CFString::new(e)).collect();
    pairs.push((
        CFString::new("ExceptionsList"),
        CFArray::from_CFTypes(&items).as_CFType(),
    ));
    pairs.push((
        CFString::new("ExcludeSimpleHostnames"),
        num(i32::from(s.exclude_simple)),
    ));
    CFDictionary::from_CFType_pairs(&pairs)
}

/// A live override. The value is temporary: it ends with this session.
pub struct ProxyOverride {
    store: Store,
    key: String,
    /// What we wrote; Drop removes the key only while it still holds this.
    written: Plist,
    target: ProxyTarget,
}

impl ProxyOverride {
    /// Writes the temporary Proxies value for `target`, pointing at
    /// `127.0.0.1:port`. Errs (and writes nothing) if the primary service
    /// already has a State: Proxies value.
    pub fn start(target: ProxyTarget, port: u16) -> Result<ProxyOverride, String> {
        let store = Store::new("netsec.proxy")?;
        let key = match target {
            ProxyTarget::OwnService => PROXY_KEY.to_owned(),
            ProxyTarget::PrimaryService => {
                let id = store
                    .value(GLOBAL_V4)
                    .and_then(|v| {
                        v.get("PrimaryService")
                            .and_then(|s| s.as_str().map(str::to_owned))
                    })
                    .ok_or("no primary IPv4 service")?;
                let key = format!("State:/Network/Service/{id}/Proxies");
                // A failed read is an error; add_temporary below also refuses
                // an existing key, so a race cannot overwrite it either.
                if store.value_checked(&key)?.is_some() {
                    return Err(format!("{key} already exists; not overwriting it"));
                }
                key
            }
        };
        let value = to_cf(&proxy_settings(port)).as_CFType();
        store.add_temporary(&key, &value)?;
        let written = ffi::plist_of(&value);
        Ok(ProxyOverride {
            store,
            key,
            written,
            target,
        })
    }

    /// Whether the value is still ours and, for `PrimaryService`, still on
    /// the current primary service (the network may have changed). Err when
    /// the store cannot be read.
    pub fn still_current(&self) -> Result<bool, String> {
        if self.store.value_checked(&self.key)?.as_ref() != Some(&self.written) {
            return Ok(false);
        }
        if self.target == ProxyTarget::PrimaryService {
            let primary = self.store.value_checked(GLOBAL_V4)?.and_then(|v| {
                v.get("PrimaryService")
                    .and_then(|s| s.as_str().map(str::to_owned))
            });
            return Ok(primary
                .is_some_and(|id| self.key == format!("State:/Network/Service/{id}/Proxies")));
        }
        Ok(true)
    }

    /// The key that was written.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Removes the value now.
    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for ProxyOverride {
    fn drop(&mut self) {
        // Never delete a value another component put there in the meantime.
        match self.store.value_checked(&self.key) {
            Ok(Some(cur)) if cur == self.written => {}
            Ok(None) => return,
            Ok(Some(_)) => {
                tracing::warn!(key = %self.key, "proxy value was replaced by someone else; leaving it");
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the proxy override before removing it; it ends with the session");
                return;
            }
        }
        if let Err(e) = self.store.remove(&self.key) {
            tracing::warn!(error = %e, "removing the proxy override failed; it ends with the session");
        }
    }
}

/// The flags of `State:/Network/Global/Proxies` that matter, as plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalProxies {
    pub http: Option<(String, u16)>,
    pub https: Option<(String, u16)>,
    pub pac: bool,
    pub auto_discovery: bool,
    pub socks: bool,
}

fn flag(p: &Plist, name: &str) -> bool {
    // Fail closed: anything but an explicit 0 / false counts as set.
    !matches!(p.get(name), None | Some(Plist::Num(0) | Plist::Bool(false)))
}

fn endpoint(p: &Plist, prefix: &str) -> Option<(String, u16)> {
    if !flag(p, &format!("{prefix}Enable")) {
        return None;
    }
    let host = p
        .get(&format!("{prefix}Proxy"))
        .and_then(Plist::as_str)
        .unwrap_or("");
    let port = match p.get(&format!("{prefix}Port")) {
        Some(Plist::Num(n)) => u16::try_from(*n).unwrap_or(0),
        _ => 0,
    };
    Some((host.to_owned(), port))
}

fn parse_global(p: &Plist) -> GlobalProxies {
    GlobalProxies {
        http: endpoint(p, "HTTP"),
        https: endpoint(p, "HTTPS"),
        pac: flag(p, "ProxyAutoConfigEnable"),
        auto_discovery: flag(p, "ProxyAutoDiscoveryEnable"),
        socks: flag(p, "SOCKSEnable"),
    }
}

/// Describes a proxy in force that is not ours; `None` if there is none.
/// An HTTP/HTTPS proxy at `127.0.0.1`/`::1` on `own_port` is ours, and does
/// not count unless something else (PAC, auto-discovery, SOCKS) is set too.
fn describe(g: &GlobalProxies, own_port: Option<u16>) -> Option<String> {
    let ours =
        |e: &(String, u16)| own_port == Some(e.1) && matches!(e.0.as_str(), "127.0.0.1" | "::1");
    let mut parts = Vec::new();
    for (name, e) in [("HTTP", &g.http), ("HTTPS", &g.https)] {
        if let Some(e) = e
            && !ours(e)
        {
            parts.push(format!("{name} proxy {}:{}", e.0, e.1));
        }
    }
    if g.pac {
        parts.push("automatic proxy configuration (PAC)".to_owned());
    }
    if g.auto_discovery {
        parts.push("proxy auto-discovery".to_owned());
    }
    if g.socks {
        parts.push("SOCKS proxy".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// The Mac's computer name (`Setup:/System` `ComputerName`), if readable.
pub fn computer_name() -> Option<String> {
    let store = Store::new("netsec.name").ok()?;
    store
        .value("Setup:/System")?
        .get("ComputerName")?
        .as_str()
        .map(str::to_owned)
        .filter(|s| !s.trim().is_empty())
}

/// A proxy already set on this Mac by something other than us, described in
/// words; `None` if there is none. `own_port` is the port of our own
/// listener, whose loopback entry is not reported.
pub fn existing_proxy(own_port: Option<u16>) -> Result<Option<String>, String> {
    let store = Store::new("netsec.proxy.read")?;
    // An absent key is "no proxy"; a failed read is an error, not all-clear.
    Ok(store
        .value_checked(GLOBAL_PROXIES)?
        .and_then(|p| describe(&parse_global(&p), own_port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(v: i64) -> Plist {
        Plist::Num(v)
    }
    fn s(v: &str) -> Plist {
        Plist::Str(v.to_owned())
    }

    #[test]
    fn proxies_dict_shape() {
        let p = proxy_settings(8443);
        assert_eq!(p.http, Some(("127.0.0.1".to_owned(), 8443)));
        assert_eq!(p.https, p.http);
        assert_eq!(
            p.exceptions,
            ["localhost", "127.0.0.1", "::1", "*.local", "169.254/16"]
        );
        assert!(!p.exclude_simple);
        let d = to_cf(&p);
        let names = [
            "ExceptionsList",
            "ExcludeSimpleHostnames",
            "HTTPEnable",
            "HTTPPort",
            "HTTPProxy",
            "HTTPSEnable",
            "HTTPSPort",
            "HTTPSProxy",
        ];
        assert_eq!(d.len(), names.len());
        for k in names {
            assert!(d.find(CFString::new(k)).is_some(), "missing {k}");
        }
        let ex = d.find(CFString::new("ExceptionsList")).unwrap();
        let ex = ex.downcast::<CFArray>().unwrap();
        assert_eq!(ex.len(), 5);
    }

    #[test]
    fn existing_proxy_parses_flags() {
        let none = Plist::Dict(vec![("HTTPEnable".into(), n(0))]);
        assert_eq!(describe(&parse_global(&none), None), None);

        let corp = Plist::Dict(vec![
            ("HTTPEnable".into(), n(1)),
            ("HTTPPort".into(), n(3128)),
            ("HTTPProxy".into(), s("proxy.corp")),
            ("ProxyAutoConfigEnable".into(), n(1)),
        ]);
        let d = describe(&parse_global(&corp), Some(8443)).unwrap();
        assert!(
            d.contains("HTTP proxy proxy.corp:3128") && d.contains("PAC"),
            "{d}"
        );

        let ours = Plist::Dict(vec![
            ("HTTPEnable".into(), n(1)),
            ("HTTPPort".into(), n(8443)),
            ("HTTPProxy".into(), s("127.0.0.1")),
            ("HTTPSEnable".into(), n(1)),
            ("HTTPSPort".into(), n(8443)),
            ("HTTPSProxy".into(), s("127.0.0.1")),
        ]);
        assert_eq!(describe(&parse_global(&ours), Some(8443)), None);
        // Another port, or no own port given, is someone else's.
        assert!(describe(&parse_global(&ours), Some(9000)).is_some());
        assert!(describe(&parse_global(&ours), None).is_some());

        // Boolean-valued and odd-typed Enable flags count as enabled.
        let b = Plist::Dict(vec![("HTTPSEnable".into(), Plist::Bool(true))]);
        assert!(describe(&parse_global(&b), None).unwrap().contains("HTTPS"));
        let off = Plist::Dict(vec![("SOCKSEnable".into(), Plist::Bool(false))]);
        assert_eq!(describe(&parse_global(&off), None), None);
        let other = Plist::Dict(vec![("ProxyAutoConfigEnable".into(), Plist::Other)]);
        assert!(
            describe(&parse_global(&other), None)
                .unwrap()
                .contains("PAC")
        );

        let socks = Plist::Dict(vec![("SOCKSEnable".into(), n(1))]);
        assert!(
            describe(&parse_global(&socks), None)
                .unwrap()
                .contains("SOCKS")
        );
        let ours_plus_pac = Plist::Dict(vec![
            ("HTTPEnable".into(), n(1)),
            ("HTTPPort".into(), n(8443)),
            ("HTTPProxy".into(), s("::1")),
            ("ProxyAutoDiscoveryEnable".into(), n(1)),
        ]);
        assert!(
            describe(&parse_global(&ours_plus_pac), Some(8443))
                .unwrap()
                .contains("auto-discovery")
        );
    }

    /// Needs root (writing the dynamic store). Run by hand:
    /// `sudo cargo test -p netsec-dns --lib -- --ignored override_removed_on_drop`
    #[test]
    #[ignore = "needs root"]
    fn override_removed_on_drop() {
        let reader = Store::new("netsec.proxy.test").unwrap();
        let o = ProxyOverride::start(ProxyTarget::OwnService, 18443).unwrap();
        assert!(reader.value(PROXY_KEY).is_some());
        drop(o);
        assert!(reader.value(PROXY_KEY).is_none());
    }
}
