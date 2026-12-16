//! Per-process details: parent, user, start time and a redacted command line.
//!
//! The kernel calls (`getpwuid_r`, `sysctl KERN_PROCARGS2`) are the only
//! `unsafe` here; buffer parsing and redaction are safe code.

use libproc::bsd_info::BSDInfo;
use libproc::proc_pid;

/// Maximum size of the joined command line we keep.
pub const MAX_ARGS_BYTES: usize = 1024;
const REDACTED: &str = "•••";
const SECRET_WORDS: [&str; 6] = ["token", "password", "passwd", "secret", "key", "auth"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcDetails {
    pub ppid: i32,
    pub parent_name: Option<String>,
    pub uid: u32,
    pub user: Option<String>,
    pub start_secs: i64,
    pub args: Option<Vec<String>>,
}

/// Reads details for `pid`. `None` when the process is gone or unreadable.
pub fn details(pid: i32) -> Option<ProcDetails> {
    let bsd = proc_pid::pidinfo::<BSDInfo>(pid, 0).ok()?;
    let ppid = i32::try_from(bsd.pbi_ppid).ok()?;
    let args = read_procargs2(pid)
        .and_then(|buf| parse_procargs2(&buf))
        .map(|a| cap_args(redact_args(&a), MAX_ARGS_BYTES));
    Some(ProcDetails {
        ppid,
        parent_name: proc_pid::name(ppid).ok().filter(|n| !n.is_empty()),
        uid: bsd.pbi_uid,
        user: user_name(bsd.pbi_uid),
        start_secs: i64::try_from(bsd.pbi_start_tvsec).ok()?,
        args,
    })
}

/// Start time of `pid` as (seconds, microseconds); `None` when unreadable.
pub fn start_time(pid: i32) -> Option<(u64, u64)> {
    let bsd = proc_pid::pidinfo::<BSDInfo>(pid, 0).ok()?;
    Some((bsd.pbi_start_tvsec, bsd.pbi_start_tvusec))
}

fn user_name(uid: u32) -> Option<String> {
    let mut buf = vec![0u8; 1024];
    // SAFETY: an all-zero `passwd` is a valid value for the out-parameter (null pointers, zero ints).
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pwd` and `result` are valid for writes, `buf` is valid for `buf.len()` bytes.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success `pw_name` points to a NUL-terminated string inside `buf`, which is alive.
    let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
    Some(name.to_string_lossy().into_owned()).filter(|n| !n.is_empty())
}

/// Raw `KERN_PROCARGS2` buffer for `pid`.
fn read_procargs2(pid: i32) -> Option<Vec<u8>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // The size can change between the query and the read; retry a few times.
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: `mib` has 3 valid entries; a null `oldp` only asks for the needed size,
        // written to `len`. No new value is set.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len];
        // SAFETY: `buf` is valid for `len` writable bytes and `len` is updated to the bytes written.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(len);
            return Some(buf);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return None;
        }
    }
    None
}

/// Parses a `KERN_PROCARGS2` buffer: `argc` (i32), exec path, NUL padding, then `argc` strings.
fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc).ok()?;
    let mut rest = &buf[4..];
    // Exec path, then the NUL padding that follows it.
    let end = rest.iter().position(|b| *b == 0)?;
    rest = &rest[end..];
    let start = rest.iter().position(|b| *b != 0)?;
    rest = &rest[start..];
    let mut args = Vec::new();
    for _ in 0..argc {
        if rest.is_empty() {
            break;
        }
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        args.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        rest = rest.get(end + 1..).unwrap_or(&[]);
    }
    Some(args)
}

fn is_secret_name(arg: &str) -> bool {
    let lower = arg.to_lowercase();
    SECRET_WORDS.iter().any(|w| lower.contains(w))
}

/// Replaces values of secret-looking options with `•••`. `args[0]` is never touched.
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for (i, a) in args.iter().enumerate() {
        if i == 0 {
            out.push(a.clone());
            continue;
        }
        if std::mem::take(&mut redact_next) && !a.starts_with('-') {
            out.push(REDACTED.to_owned());
            continue;
        }
        if a.starts_with('-') {
            if let Some((name, _)) = a.split_once('=') {
                if is_secret_name(name) {
                    out.push(format!("{name}={REDACTED}"));
                    continue;
                }
            } else if is_secret_name(a) {
                redact_next = true;
            }
        }
        out.push(a.clone());
    }
    out
}

/// Keeps whole args while the space-joined length stays within `max_bytes`;
/// appends `…` when anything was dropped.
pub fn cap_args(args: Vec<String>, max_bytes: usize) -> Vec<String> {
    let total: usize = args.iter().map(String::len).sum::<usize>() + args.len().saturating_sub(1);
    if total <= max_bytes {
        return args;
    }
    let mut out = Vec::new();
    let mut used = 0usize;
    for a in args {
        let add = a.len() + usize::from(!out.is_empty());
        if used + add > max_bytes {
            break;
        }
        used += add;
        out.push(a);
    }
    out.push("…".to_owned());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn redacts_next_arg() {
        assert_eq!(
            redact_args(&v(&["curl", "--token", "abc", "-v"])),
            v(&["curl", "--token", "•••", "-v"])
        );
    }

    #[test]
    fn redacts_equals_form() {
        assert_eq!(
            redact_args(&v(&["x", "--api-key=abc"])),
            v(&["x", "--api-key=•••"])
        );
    }

    #[test]
    fn redacts_case_insensitive_and_leaves_others() {
        assert_eq!(
            redact_args(&v(&["x", "--Password", "p", "--name", "n"])),
            v(&["x", "--Password", "•••", "--name", "n"])
        );
    }

    #[test]
    fn no_value_is_unchanged() {
        assert_eq!(redact_args(&v(&["x", "--auth"])), v(&["x", "--auth"]));
        assert_eq!(
            redact_args(&v(&["x", "--auth", "--other"])),
            v(&["x", "--auth", "--other"])
        );
    }

    #[test]
    fn program_path_not_redacted() {
        assert_eq!(redact_args(&v(&["/opt/token/bin"])), v(&["/opt/token/bin"]));
    }

    #[test]
    fn caps_whole_args() {
        let args: Vec<String> = (0..10).map(|_| "a".repeat(200)).collect();
        let out = cap_args(args, 1024);
        // 5 args joined = 5*200 + 4 = 1004 <= 1024; a 6th would be 1205.
        assert_eq!(out.len(), 6);
        assert_eq!(out[5], "…");
        assert!(out[..5].iter().all(|a| a.len() == 200));
    }

    #[test]
    fn short_args_unchanged() {
        let a = v(&["a", "b"]);
        assert_eq!(cap_args(a.clone(), 1024), a);
    }

    #[test]
    fn parses_procargs2() {
        let mut buf = 3i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/usr/bin/curl\0\0\0\0");
        buf.extend_from_slice(b"curl\0--token\0abc\0");
        buf.extend_from_slice(b"HOME=/Users/x\0");
        assert_eq!(parse_procargs2(&buf), Some(v(&["curl", "--token", "abc"])));
        assert_eq!(parse_procargs2(&[1, 0]), None);
    }

    #[test]
    fn own_process_details() {
        let d = details(std::process::id() as i32).expect("own details");
        assert!(d.ppid > 0);
        // SAFETY: getuid has no preconditions.
        assert_eq!(d.uid, unsafe { libc::getuid() });
        assert!(d.args.as_ref().is_some_and(|a| !a.is_empty()));
        assert!(d.start_secs > 0);
        assert!(d.user.is_some());
    }

    #[test]
    fn missing_process_is_none() {
        assert!(details(i32::MAX).is_none());
    }
}
