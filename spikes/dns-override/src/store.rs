//! All `unsafe` lives here: SystemConfiguration FFI plus safe wrappers.
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::propertylist::CFPropertyList;
use core_foundation::string::CFString;
use core_foundation_sys::array::CFArrayRef;
use core_foundation_sys::base::{CFAllocatorRef, CFTypeRef};
use core_foundation_sys::dictionary::{CFDictionaryGetValue, CFDictionaryRef};
use core_foundation_sys::propertylist::CFPropertyListRef;
use core_foundation_sys::string::CFStringRef;
use std::os::raw::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

type SCDynamicStoreRef = *const c_void;

#[link(name = "SystemConfiguration", kind = "framework")]
extern "C" {
    fn SCDynamicStoreCreate(
        alloc: CFAllocatorRef,
        name: CFStringRef,
        callout: *const c_void,
        context: *const c_void,
    ) -> SCDynamicStoreRef;
    fn SCDynamicStoreCopyValue(store: SCDynamicStoreRef, key: CFStringRef) -> CFPropertyListRef;
    fn SCDynamicStoreCopyKeyList(store: SCDynamicStoreRef, pattern: CFStringRef) -> CFArrayRef;
    fn SCDynamicStoreAddTemporaryValue(
        store: SCDynamicStoreRef,
        key: CFStringRef,
        value: CFPropertyListRef,
    ) -> u8;
    fn SCDynamicStoreRemoveValue(store: SCDynamicStoreRef, key: CFStringRef) -> u8;
    fn SCError() -> i32;
    fn SCErrorString(status: i32) -> *const std::os::raw::c_char;
}

extern "C" {
    // libSystem, no libc crate needed.
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: i32) {
    STOP.store(true, Ordering::SeqCst);
}

/// Install SIGINT/SIGTERM handlers that set the stop flag.
pub fn install_signal_handlers() {
    unsafe {
        signal(2, on_signal);
        signal(15, on_signal);
    }
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

pub struct Store {
    raw: SCDynamicStoreRef,
}

impl Store {
    pub fn new(name: &str) -> Store {
        let name = CFString::new(name);
        let raw = unsafe {
            SCDynamicStoreCreate(std::ptr::null(), name.as_concrete_TypeRef(), std::ptr::null(), std::ptr::null())
        };
        assert!(!raw.is_null(), "SCDynamicStoreCreate failed");
        Store { raw }
    }

    pub fn get(&self, key: &str) -> Option<CFPropertyList> {
        let key = CFString::new(key);
        let v = unsafe { SCDynamicStoreCopyValue(self.raw, key.as_concrete_TypeRef()) };
        if v.is_null() {
            None
        } else {
            Some(unsafe { CFPropertyList::wrap_under_create_rule(v) })
        }
    }

    pub fn keys(&self, pattern: &str) -> Vec<String> {
        let pattern = CFString::new(pattern);
        let arr = unsafe { SCDynamicStoreCopyKeyList(self.raw, pattern.as_concrete_TypeRef()) };
        if arr.is_null() {
            return Vec::new();
        }
        let arr: CFArray<CFString> = unsafe { CFArray::wrap_under_create_rule(arr) };
        arr.iter().map(|s| s.to_string()).collect()
    }

    pub fn add_temporary(&self, key: &str, value: &CFDictionary) -> bool {
        let key = CFString::new(key);
        let ok = unsafe {
            SCDynamicStoreAddTemporaryValue(
                self.raw,
                key.as_concrete_TypeRef(),
                value.as_concrete_TypeRef() as CFPropertyListRef,
            )
        };
        ok != 0
    }

    pub fn remove(&self, key: &str) -> bool {
        let key = CFString::new(key);
        unsafe { SCDynamicStoreRemoveValue(self.raw, key.as_concrete_TypeRef()) != 0 }
    }
}

/// Look up `key` in a property-list value that is a dictionary.
pub fn dict_get(value: &CFPropertyList, key: &str) -> Option<CFType> {
    if !value.instance_of::<CFDictionary>() {
        return None;
    }
    let key = CFString::new(key);
    let v = unsafe {
        CFDictionaryGetValue(
            value.as_CFTypeRef() as CFDictionaryRef,
            key.as_concrete_TypeRef() as *const c_void,
        )
    };
    if v.is_null() {
        None
    } else {
        Some(unsafe { CFType::wrap_under_get_rule(v as CFTypeRef) })
    }
}

/// Interpret a value as an array of strings (anything else gives an empty list).
pub fn string_array(value: &CFType) -> Vec<String> {
    if !value.instance_of::<CFArray<CFType>>() {
        return Vec::new();
    }
    let arr: CFArray<CFType> = unsafe { CFArray::wrap_under_get_rule(value.as_CFTypeRef() as CFArrayRef) };
    arr.iter()
        .filter_map(|v| v.downcast::<CFString>().map(|s| s.to_string()))
        .collect()
}

pub fn as_string(value: &CFType) -> Option<String> {
    value.downcast::<CFString>().map(|s| s.to_string())
}

pub fn as_bytes(value: &CFType) -> Option<Vec<u8>> {
    value.downcast::<CFData>().map(|d| d.bytes().to_vec())
}

/// Copy a dictionary value into (key, value) pairs.
pub fn dict_pairs(value: &CFPropertyList) -> Vec<(CFType, CFType)> {
    if !value.instance_of::<CFDictionary>() {
        return Vec::new();
    }
    let d: CFDictionary<*const c_void, *const c_void> =
        unsafe { CFDictionary::wrap_under_get_rule(value.as_CFTypeRef() as CFDictionaryRef) };
    let (ks, vs) = d.get_keys_and_values();
    ks.into_iter()
        .zip(vs)
        .map(|(k, v)| unsafe {
            (CFType::wrap_under_get_rule(k as CFTypeRef), CFType::wrap_under_get_rule(v as CFTypeRef))
        })
        .collect()
}

/// Last SystemConfiguration error as "code: text".
pub fn last_error() -> String {
    unsafe {
        let code = SCError();
        let p = SCErrorString(code);
        let text = if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() };
        format!("SCError {code}: {text}")
    }
}
