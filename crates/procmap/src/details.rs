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

/// Owner uid of `pid`; `None` when the process is gone or unreadable.
pub fn uid_of(pid: i32) -> Option<u32> {
    Some(proc_pid::pidinfo::<BSDInfo>(pid, 0).ok()?.pbi_uid)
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
///
/// Ambiguity: an empty `argv[0]` is a lone NUL that cannot be told apart from
/// the padding after the exec path, so it is skipped and the strings shift by
/// one: the first environment string (`NAME=value`) is read as the last arg.
/// [`redact_args`] hides such a string when its name looks secret.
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

/// `NAME=value` with a shell variable name: the shape of an environment
/// string.
fn is_env_shaped(arg: &str) -> bool {
    arg.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// Replaces the password of every `scheme://user:password@` in `arg`.
fn redact_url_passwords(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let auth_end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
        let auth = &tail[..auth_end];
        match auth.rfind('@').and_then(|at| {
            let user_info = &auth[..at];
            user_info.find(':').map(|c| (c, at))
        }) {
            Some((colon, at)) => {
                out.push_str(&auth[..=colon]);
                out.push_str(REDACTED);
                out.push_str(&auth[at..]);
            }
            None => out.push_str(auth),
        }
        rest = &tail[auth_end..];
    }
    out.push_str(rest);
    out
}

/// `name=value`, `name: value` or `name:value` where the name contains a
/// secret word: keeps the name and separator, hides the value. `None` when
/// the arg has no such shape. A `:` that starts `://` is a URL, not a name.
fn redact_named_value(arg: &str) -> Option<String> {
    let sep = arg.find(['=', ':'])?;
    let (name, rest) = arg.split_at(sep);
    if name.is_empty() || name.chars().any(char::is_whitespace) || rest.starts_with("://") {
        return None;
    }
    if !is_secret_name(name) {
        return None;
    }
    let value = &rest[1..];
    let gap = value.len() - value.trim_start().len();
    let kept = &arg[..sep + 1 + gap];
    Some(format!("{kept}{REDACTED}"))
}

/// Hides common secret shapes with `•••`:
/// * the value after a secret-named option (`--token abc`),
/// * `name=value` and `name: value` where the name contains a secret word
///   (`--api-key=…`, `API_TOKEN=…`, `Authorization: Bearer …`),
/// * the password in URL userinfo (`https://user:pass@host`).
///
/// `args[0]` (the program) is left alone, except when it is an
/// environment-shaped `NAME=value` with a secret name: that happens when a
/// process set an empty `argv[0]` and the first environment string was read
/// in its place (see [`parse_procargs2`]).
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for (i, a) in args.iter().enumerate() {
        if i == 0 {
            match redact_named_value(a) {
                Some(r) if is_env_shaped(a) => out.push(r),
                _ => out.push(a.clone()),
            }
            continue;
        }
        if std::mem::take(&mut redact_next) && !a.starts_with('-') {
            out.push(REDACTED.to_owned());
            continue;
        }
        let a = redact_url_passwords(a);
        if let Some(r) = redact_named_value(&a) {
            out.push(r);
            continue;
        }
        if a.starts_with('-') && !a.contains('=') && is_secret_name(&a) {
            redact_next = true;
        }
        out.push(a);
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
    fn redacts_header_value() {
        assert_eq!(
            redact_args(&v(&["curl", "-H", "Authorization: Bearer x"])),
            v(&["curl", "-H", "Authorization: •••"])
        );
        assert_eq!(
            redact_args(&v(&["x", "X-Api-Key:abc"])),
            v(&["x", "X-Api-Key:•••"])
        );
    }

    #[test]
    fn redacts_env_assignment() {
        assert_eq!(
            redact_args(&v(&["env", "API_TOKEN=x", "cmd"])),
            v(&["env", "API_TOKEN=•••", "cmd"])
        );
        assert_eq!(
            redact_args(&v(&["env", "HOME=/Users/x"])),
            v(&["env", "HOME=/Users/x"])
        );
    }

    #[test]
    fn redacts_url_password() {
        assert_eq!(
            redact_args(&v(&["git", "clone", "https://user:ghp_x@github.com/a/b"])),
            v(&["git", "clone", "https://user:•••@github.com/a/b"])
        );
        assert_eq!(
            redact_args(&v(&["psql", "postgres://u:p@h/db"])),
            v(&["psql", "postgres://u:•••@h/db"])
        );
        assert_eq!(
            redact_args(&v(&[
                "x",
                "DATABASE_URL=mysql://a:b@h",
                "https://h/p?q=a:b@c"
            ])),
            v(&["x", "DATABASE_URL=mysql://a:•••@h", "https://h/p?q=a:b@c"])
        );
        // No password, or no userinfo: unchanged.
        assert_eq!(
            redact_args(&v(&["x", "ssh://git@host/r", "https://example.com:8443/"])),
            v(&["x", "ssh://git@host/r", "https://example.com:8443/"])
        );
        // args[0] is never touched.
        assert_eq!(redact_args(&v(&["https://u:p@h"])), v(&["https://u:p@h"]));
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
    fn empty_argv0_shifts_into_env_and_is_redacted() {
        // argv = ["", "run"]; the empty argv[0] cannot be told apart from
        // the exec path padding, so the first env string is read as an arg.
        let mut buf = 2i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/usr/local/bin/tool\0\0\0");
        buf.extend_from_slice(b"\0run\0");
        buf.extend_from_slice(b"API_TOKEN=secret\0HOME=/Users/x\0");
        let args = parse_procargs2(&buf).unwrap();
        assert_eq!(args, v(&["run", "API_TOKEN=secret"]));
        assert_eq!(redact_args(&args), v(&["run", "API_TOKEN=•••"]));
        // argv = [""]: the env string lands in args[0].
        let mut buf = 1i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/usr/local/bin/tool\0\0\0\0");
        buf.extend_from_slice(b"GITHUB_TOKEN=secret\0");
        let args = parse_procargs2(&buf).unwrap();
        assert_eq!(redact_args(&args), v(&["GITHUB_TOKEN=•••"]));
        // A real program path with a secret word stays.
        assert_eq!(
            redact_args(&v(&["/opt/key=tools/bin"])),
            v(&["/opt/key=tools/bin"])
        );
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
    fn uid_of_self() {
        // SAFETY: getuid has no preconditions.
        assert_eq!(
            uid_of(std::process::id() as i32),
            Some(unsafe { libc::getuid() })
        );
        assert_eq!(uid_of(i32::MAX), None);
    }

    #[test]
    fn missing_process_is_none() {
        assert!(details(i32::MAX).is_none());
    }
}
