//! SystemConfiguration dynamic store FFI. The only `unsafe` code in the crate.
//!
//! Ownership: every object returned by an SC `Create`/`Copy` function is
//! wrapped at once with `wrap_under_create_rule`, so it is released exactly
//! once, when the wrapper drops. Objects reached through an array or a
//! dictionary are borrowed and wrapped with `wrap_under_get_rule` (retain +
//! release). Nothing is released by hand.

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::array::CFArrayRef;
use core_foundation_sys::base::{Boolean, CFAllocatorRef, CFTypeRef};
use core_foundation_sys::string::CFStringRef;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;

type SCDynamicStoreRef = CFTypeRef;
type CFPropertyListRef = CFTypeRef;

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: CFAllocatorRef,
        name: CFStringRef,
        callout: *const c_void,
        context: *mut c_void,
    ) -> SCDynamicStoreRef;
    fn SCDynamicStoreCopyValue(store: SCDynamicStoreRef, key: CFStringRef) -> CFPropertyListRef;
    fn SCDynamicStoreCopyKeyList(store: SCDynamicStoreRef, pattern: CFStringRef) -> CFArrayRef;
    fn SCDynamicStoreAddTemporaryValue(
        store: SCDynamicStoreRef,
        key: CFStringRef,
        value: CFPropertyListRef,
    ) -> Boolean;
    fn SCDynamicStoreRemoveValue(store: SCDynamicStoreRef, key: CFStringRef) -> Boolean;
    fn SCError() -> c_int;
    fn SCErrorString(status: c_int) -> *const c_char;
}

/// `kSCStatusNoKey`: the key does not exist.
const SC_STATUS_NO_KEY: c_int = 1004;

/// A plain Rust copy of a property list, as far as configd's DNS keys need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Plist {
    Str(String),
    Num(i64),
    Bool(bool),
    Arr(Vec<Plist>),
    /// Sorted by key.
    Dict(Vec<(String, Plist)>),
    Other,
}

impl Plist {
    pub(super) fn get(&self, key: &str) -> Option<&Plist> {
        match self {
            Plist::Dict(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Plist::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(super) fn strings(&self) -> Vec<String> {
        match self {
            Plist::Arr(items) => items
                .iter()
                .filter_map(|i| i.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// Copies a CF property list into a [`Plist`].
pub(super) fn plist_of(v: &CFType) -> Plist {
    if let Some(s) = v.downcast::<CFString>() {
        return Plist::Str(s.to_string());
    }
    if let Some(b) = v.downcast::<CFBoolean>() {
        return Plist::Bool(b.into());
    }
    if let Some(n) = v.downcast::<CFNumber>() {
        return n.to_i64().map_or(Plist::Other, Plist::Num);
    }
    if let Some(a) = v.downcast::<CFArray>() {
        let items = a
            .get_all_values()
            .into_iter()
            .map(|p| plist_of(&borrowed(p)))
            .collect();
        return Plist::Arr(items);
    }
    if let Some(d) = v.downcast::<CFDictionary>() {
        let (keys, values) = d.get_keys_and_values();
        let mut kv: Vec<(String, Plist)> = keys
            .into_iter()
            .zip(values)
            .filter_map(|(k, val)| {
                let k = borrowed(k).downcast::<CFString>()?.to_string();
                Some((k, plist_of(&borrowed(val))))
            })
            .collect();
        kv.sort_by(|a, b| a.0.cmp(&b.0));
        return Plist::Dict(kv);
    }
    Plist::Other
}

/// Wraps a borrowed element of a live array or dictionary (+1 retain, released on drop).
fn borrowed(p: *const c_void) -> CFType {
    assert!(!p.is_null(), "CF collections never hold NULL");
    // SAFETY: `p` is a valid CF object owned by a collection that outlives
    // this call; the get rule retains it, so the wrapper owns its own reference.
    unsafe { CFType::wrap_under_get_rule(p) }
}

/// The text of the last SystemConfiguration error on this thread.
fn last_error() -> (c_int, String) {
    // SAFETY: SCError has no preconditions; SCErrorString returns a static
    // C string (or NULL) for any status.
    unsafe {
        let code = SCError();
        let s = SCErrorString(code);
        let text = if s.is_null() {
            format!("SystemConfiguration error {code}")
        } else {
            CStr::from_ptr(s).to_string_lossy().into_owned()
        };
        (code, text)
    }
}

/// A dynamic store session. Its temporary values vanish when it is dropped
/// (the session ends) or the process exits.
pub(super) struct Store(CFType);

impl Store {
    pub(super) fn new(name: &str) -> Result<Store, String> {
        let name = CFString::new(name);
        // SAFETY: valid CFString; no callout and no context. The result is a
        // +1 reference (Create rule) owned by the wrapper.
        let raw = unsafe {
            SCDynamicStoreCreate(
                ptr::null(),
                name.as_concrete_TypeRef(),
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if raw.is_null() {
            return Err(last_error().1);
        }
        // SAFETY: non-null +1 reference from a Create function.
        Ok(Store(unsafe { CFType::wrap_under_create_rule(raw) }))
    }

    fn raw(&self) -> SCDynamicStoreRef {
        self.0.as_CFTypeRef()
    }

    pub(super) fn value(&self, key: &str) -> Option<Plist> {
        let key = CFString::new(key);
        // SAFETY: valid store and key; the result is NULL or +1 (Copy rule).
        let raw = unsafe { SCDynamicStoreCopyValue(self.raw(), key.as_concrete_TypeRef()) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: non-null +1 reference from a Copy function.
        let v = unsafe { CFType::wrap_under_create_rule(raw) };
        Some(plist_of(&v))
    }

    /// Like [`Store::value`], but tells an absent key (`Ok(None)`) from a
    /// failed read (`Err`): a NULL result is "absent" only when SystemConfiguration
    /// says `kSCStatusNoKey`.
    pub(super) fn value_checked(&self, key: &str) -> Result<Option<Plist>, String> {
        let cfkey = CFString::new(key);
        // SAFETY: valid store and key; the result is NULL or +1 (Copy rule).
        let raw = unsafe { SCDynamicStoreCopyValue(self.raw(), cfkey.as_concrete_TypeRef()) };
        if raw.is_null() {
            return match last_error() {
                (SC_STATUS_NO_KEY, _) => Ok(None),
                (_, text) => Err(format!("reading {key}: {text}")),
            };
        }
        // SAFETY: non-null +1 reference from a Copy function.
        let v = unsafe { CFType::wrap_under_create_rule(raw) };
        Ok(Some(plist_of(&v)))
    }

    /// Keys matching a POSIX regular expression.
    pub(super) fn keys(&self, pattern: &str) -> Vec<String> {
        let pattern = CFString::new(pattern);
        // SAFETY: valid store and pattern; the result is NULL or +1 (Copy rule).
        let raw = unsafe { SCDynamicStoreCopyKeyList(self.raw(), pattern.as_concrete_TypeRef()) };
        if raw.is_null() {
            return Vec::new();
        }
        // SAFETY: non-null +1 CFArray reference from a Copy function.
        let v = unsafe { CFType::wrap_under_create_rule(raw.cast()) };
        plist_of(&v).strings()
    }

    pub(super) fn add_temporary(&self, key: &str, value: &CFType) -> Result<(), String> {
        let key = CFString::new(key);
        // SAFETY: valid store, key and property list; nothing is transferred.
        let ok = unsafe {
            SCDynamicStoreAddTemporaryValue(
                self.raw(),
                key.as_concrete_TypeRef(),
                value.as_CFTypeRef(),
            )
        };
        if ok != 0 { Ok(()) } else { Err(last_error().1) }
    }

    /// Removes `key`; a key that does not exist counts as removed.
    pub(super) fn remove(&self, key: &str) -> Result<(), String> {
        let key = CFString::new(key);
        // SAFETY: valid store and key.
        let ok = unsafe { SCDynamicStoreRemoveValue(self.raw(), key.as_concrete_TypeRef()) };
        if ok != 0 {
            return Ok(());
        }
        match last_error() {
            (SC_STATUS_NO_KEY, _) => Ok(()),
            (_, text) => Err(text),
        }
    }
}

/// Interface index for a scoped IPv6 address, `None` if no such interface.
pub(super) fn if_index(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    // SAFETY: NUL-terminated string that lives for the call.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    (idx != 0).then_some(idx)
}

/// Raises the soft `RLIMIT_NOFILE` to `min(want, hard)` if it is lower;
/// returns the soft limit in force afterwards (the old one if raising is
/// refused). Errs only when the limit cannot be read.
pub(super) fn raise_nofile(want: u64) -> std::io::Result<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable rlimit for the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let target = want.min(lim.rlim_max);
    if lim.rlim_cur >= target {
        return Ok(lim.rlim_cur);
    }
    let new = libc::rlimit {
        rlim_cur: target,
        rlim_max: lim.rlim_max,
    };
    // SAFETY: `new` is a valid rlimit that lives for the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new) } != 0 {
        let e = std::io::Error::last_os_error();
        tracing::warn!(error = %e, soft = lim.rlim_cur, want = target, "cannot raise the open-file limit");
        return Ok(lim.rlim_cur);
    }
    Ok(target)
}
