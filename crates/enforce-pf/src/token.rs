//! Reference-counted pf enable (`pfctl -E` / `pfctl -X <token>`).
//!
//! The pfctl crate only wraps the plain DIOCSTART/DIOCSTOP, which would turn
//! pf on or off for everyone. These two ioctls take and release one
//! reference instead. Request codes were read from this macOS's
//! `/sbin/pfctl` (the calls next to "pf enabled\nToken : %llu"):
//! `DIOCSTARTREF = _IOR('D', 8, u_int64_t)`,
//! `DIOCSTOPREF = _IOWR('D', 9, struct pfioc_remove_token)`.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const DIOCSTARTREF: libc::c_ulong = 0x4008_4408;
const DIOCSTOPREF: libc::c_ulong = 0xc010_4409;

#[repr(C)]
struct RemoveToken {
    token_value: u64,
    refcount: u64,
}

fn dev() -> io::Result<std::fs::File> {
    OpenOptions::new().read(true).write(true).open("/dev/pf")
}

/// Takes a pf enable reference (enabling pf if it was off). Returns the token.
pub fn acquire() -> io::Result<u64> {
    let f = dev()?;
    let mut token: u64 = 0;
    // SAFETY: DIOCSTARTREF writes one u64 through the pointer, which points
    // to a live, correctly sized and aligned local.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), DIOCSTARTREF, &mut token as *mut u64) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(token)
}

/// Releases a reference. Returns how many references remain (pf is
/// disabled by the kernel when this reaches zero).
pub fn release(token: u64) -> io::Result<u64> {
    let f = dev()?;
    let mut arg = RemoveToken {
        token_value: token,
        refcount: 0,
    };
    // SAFETY: DIOCSTOPREF reads and writes a `struct pfioc_remove_token`
    // (two u64), which `RemoveToken` matches with repr(C).
    let r = unsafe { libc::ioctl(f.as_raw_fd(), DIOCSTOPREF, &mut arg as *mut RemoveToken) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(arg.refcount)
}

pub fn read_file(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Writes the token (root-only, 0600) so it can be released after a crash.
pub fn write_file(path: &Path, token: u64) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        io::Write::write_all(&mut f, format!("{token}\n").as_bytes())?;
    }
    std::fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t");
        write_file(&p, 1234567890123).unwrap();
        assert_eq!(read_file(&p), Some(1234567890123));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn request_codes_match_ioctl_encoding() {
        // _IOR / _IOWR: dir bits | (size << 16) | ('D' << 8) | number
        let enc = |dir: libc::c_ulong, size: libc::c_ulong, nr: libc::c_ulong| {
            dir | (size << 16) | (0x44 << 8) | nr
        };
        assert_eq!(DIOCSTARTREF, enc(0x4000_0000, 8, 8));
        assert_eq!(
            DIOCSTOPREF,
            enc(
                0xc000_0000,
                std::mem::size_of::<RemoveToken>() as libc::c_ulong,
                9
            )
        );
    }
}
