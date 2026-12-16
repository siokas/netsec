//! Code-signing information through Security.framework.
//!
//! Uses `SecStaticCodeCreateWithPath` + `SecStaticCodeCheckValidity` (without
//! resource validation, to stay fast) + `SecCodeCopySigningInformation`.
//! Results are cached by the caller per path + mtime.

use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation::url::CFURL;
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::string::CFStringRef;
use security_framework_sys::base::errSecSuccess;
use security_framework_sys::code_signing::{
    SecCSFlags, SecStaticCodeCheckValidity, SecStaticCodeCreateWithPath, SecStaticCodeRef,
    kSecCSDoNotValidateResources,
};
use std::path::Path;
use std::ptr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignStatus {
    Valid,
    Adhoc,
    Unsigned,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInfo {
    pub status: SignStatus,
    pub team_id: Option<String>,
    pub signing_id: Option<String>,
    pub platform_binary: bool,
}

impl SignInfo {
    pub fn unknown() -> Self {
        Self {
            status: SignStatus::Unknown,
            team_id: None,
            signing_id: None,
            platform_binary: false,
        }
    }
}

const K_SEC_CS_SIGNING_INFORMATION: SecCSFlags = 1 << 1;
const K_SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;
/// `errSecCSUnsigned`
const ERR_UNSIGNED: i32 = -67062;

// Not exposed by security-framework-sys.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: SecCSFlags,
        info: *mut CFDictionaryRef,
    ) -> i32;
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoPlatformIdentifier: CFStringRef;
}

pub fn inspect(path: &Path) -> SignInfo {
    let Some(url) = CFURL::from_path(path, false) else {
        return SignInfo::unknown();
    };
    let mut code: SecStaticCodeRef = ptr::null_mut();
    // SAFETY: valid CFURL; `code` receives a +1 reference we release below.
    let st = unsafe { SecStaticCodeCreateWithPath(url.as_concrete_TypeRef(), 0, &mut code) };
    if st != errSecSuccess || code.is_null() {
        return SignInfo::unknown();
    }
    // SAFETY: `code` is a valid SecStaticCode; no requirement is passed.
    let validity =
        unsafe { SecStaticCodeCheckValidity(code, kSecCSDoNotValidateResources, ptr::null_mut()) };
    let mut dict_ref: CFDictionaryRef = ptr::null();
    // SAFETY: as above; on success `dict_ref` is a +1 CFDictionary.
    let st =
        unsafe { SecCodeCopySigningInformation(code, K_SEC_CS_SIGNING_INFORMATION, &mut dict_ref) };
    // SAFETY: balance SecStaticCodeCreateWithPath.
    unsafe { core_foundation_sys::base::CFRelease(code as _) };
    if st != errSecSuccess || dict_ref.is_null() {
        return SignInfo::unknown();
    }
    // SAFETY: take ownership of the +1 dictionary (released on drop).
    let dict: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_create_rule(dict_ref) };
    let get = |k: CFStringRef| {
        // SAFETY: the kSecCodeInfo* keys are immutable framework constants.
        let key = unsafe { CFString::wrap_under_get_rule(k) };
        dict.find(&key).map(|v| v.clone())
    };
    // SAFETY: reading framework-provided extern statics.
    let (k_id, k_team, k_flags, k_platform) = unsafe {
        (
            kSecCodeInfoIdentifier,
            kSecCodeInfoTeamIdentifier,
            kSecCodeInfoFlags,
            kSecCodeInfoPlatformIdentifier,
        )
    };
    let as_string = |v: Option<CFType>| {
        v.and_then(|v| v.downcast::<CFString>())
            .map(|s| s.to_string())
    };
    let signing_id = as_string(get(k_id));
    let team_id = as_string(get(k_team));
    let flags = get(k_flags)
        .and_then(|v| v.downcast::<CFNumber>())
        .and_then(|n| n.to_i64())
        .unwrap_or(0) as u32;
    let platform_binary = get(k_platform)
        .and_then(|v| v.downcast::<CFNumber>())
        .and_then(|n| n.to_i64())
        .is_some_and(|n| n != 0);
    let status = if validity == ERR_UNSIGNED || signing_id.is_none() {
        SignStatus::Unsigned
    } else if validity != errSecSuccess {
        SignStatus::Invalid
    } else if flags & K_SEC_CODE_SIGNATURE_ADHOC != 0 {
        SignStatus::Adhoc
    } else {
        SignStatus::Valid
    };
    SignInfo {
        status,
        team_id,
        signing_id,
        platform_binary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_platform_binary() {
        let s = inspect(Path::new("/usr/bin/curl"));
        assert_eq!(s.status, SignStatus::Valid);
        assert_eq!(s.signing_id.as_deref(), Some("com.apple.curl"));
        assert!(s.platform_binary);
    }

    #[test]
    fn missing_file_is_unknown() {
        assert_eq!(
            inspect(Path::new("/nonexistent/binary")).status,
            SignStatus::Unknown
        );
    }
}
