//! Default gateway lookup from the kernel routing table (one `sysctl`, no external programs).
//!
//! This is the only module in the crate that uses `unsafe`: the `sysctl` and
//! `if_nametoindex` FFI calls. Parsing is safe code over `&[u8]`.

use std::ffi::CString;
use std::net::Ipv4Addr;

/// Size of `rt_msghdr` on macOS (`libc::rt_msghdr`), the fixed header before the sockaddrs.
const RT_MSGHDR_LEN: usize = std::mem::size_of::<libc::rt_msghdr>();
// Field offsets inside `rt_msghdr` (see <net/route.h>).
const OFF_MSGLEN: usize = 0;
const OFF_INDEX: usize = 4;
const OFF_FLAGS: usize = 8;
const OFF_ADDRS: usize = 12;

/// Gateway of the default route (destination 0.0.0.0) that leaves through `iface`.
pub fn default_gateway(iface: &str) -> Option<Ipv4Addr> {
    let cname = CString::new(iface).ok()?;
    // SAFETY: `cname` is a valid NUL-terminated string that outlives the call.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    let ifindex = u16::try_from(idx).ok().filter(|i| *i != 0)?;

    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_FLAGS,
        libc::RTF_GATEWAY,
    ];
    // The table can grow between the size query and the read, so retry a few times.
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: `mib` has 6 valid entries; a null `oldp` asks only for the needed size,
        // which is written to `len`. No new value is set.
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
        if rc != 0 {
            return None;
        }
        let mut buf = vec![0u8; len + len / 8 + 512];
        let mut len = buf.len();
        // SAFETY: `buf` is a writable allocation of `len` bytes; the kernel writes at most
        // `len` bytes and updates `len` to the amount written.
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
            buf.truncate(len.min(buf.len()));
            return parse_route_dump(&buf, ifindex);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return None;
        }
    }
    None
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn i32_at(b: &[u8], o: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Sockaddrs are padded to 4 bytes; a zero length still takes 4.
fn sa_step(len: usize) -> usize {
    if len == 0 { 4 } else { (len + 3) & !3 }
}

/// Walk `rt_msghdr` records and return the gateway of the default route on `ifindex`.
/// Truncated or malformed input yields `None`.
pub fn parse_route_dump(buf: &[u8], ifindex: u16) -> Option<Ipv4Addr> {
    let mut pos = 0usize;
    while pos + RT_MSGHDR_LEN <= buf.len() {
        let msglen = usize::from(u16_at(buf, pos + OFF_MSGLEN)?);
        if msglen < RT_MSGHDR_LEN || pos + msglen > buf.len() {
            return None;
        }
        let rec = &buf[pos..pos + msglen];
        pos += msglen;
        if u16_at(rec, OFF_INDEX)? != ifindex {
            continue;
        }
        let flags = i32_at(rec, OFF_FLAGS)?;
        if flags & libc::RTF_GATEWAY == 0 {
            continue;
        }
        let addrs = i32_at(rec, OFF_ADDRS)?;
        let mut off = RT_MSGHDR_LEN;
        let mut dst: Option<Ipv4Addr> = None;
        let mut gw: Option<Ipv4Addr> = None;
        for bit in 0..libc::RTAX_MAX {
            if addrs & (1 << bit) == 0 {
                continue;
            }
            let Some(&len) = rec.get(off) else { break };
            let len = usize::from(len);
            let sa = rec.get(off..(off + len).min(rec.len())).unwrap_or(&[]);
            // sockaddr_in: len, family, port(2), addr(4). A default route may be shortened to
            // fewer than 8 bytes, which means 0.0.0.0.
            let ip = if sa.get(1) == Some(&(libc::AF_INET as u8)) && sa.len() >= 8 {
                Some(Ipv4Addr::new(sa[4], sa[5], sa[6], sa[7]))
            } else if bit == libc::RTAX_DST && len < 8 {
                Some(Ipv4Addr::UNSPECIFIED)
            } else {
                None
            };
            if bit == libc::RTAX_DST {
                dst = ip;
            } else if bit == libc::RTAX_GATEWAY {
                gw = ip;
            }
            off += sa_step(len);
            if bit >= libc::RTAX_GATEWAY {
                break;
            }
        }
        if let (Some(Ipv4Addr::UNSPECIFIED), Some(g)) = (dst, gw) {
            return Some(g);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sockaddr_in(ip: [u8; 4]) -> Vec<u8> {
        let mut v = vec![16, libc::AF_INET as u8, 0, 0];
        v.extend_from_slice(&ip);
        v.extend_from_slice(&[0; 8]);
        v
    }

    /// Hand-built route message: header, then dst and gateway sockaddrs.
    fn record(ifindex: u16, flags: i32, dst: [u8; 4], gw: [u8; 4]) -> Vec<u8> {
        let mut body = sockaddr_in(dst);
        body.extend(sockaddr_in(gw));
        let total = RT_MSGHDR_LEN + body.len();
        let mut r = vec![0u8; RT_MSGHDR_LEN];
        r[OFF_MSGLEN..OFF_MSGLEN + 2].copy_from_slice(&(total as u16).to_ne_bytes());
        r[2] = 5; // rtm_version
        r[3] = 4; // RTM_GET
        r[OFF_INDEX..OFF_INDEX + 2].copy_from_slice(&ifindex.to_ne_bytes());
        r[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&flags.to_ne_bytes());
        let addrs = libc::RTA_DST | libc::RTA_GATEWAY;
        r[OFF_ADDRS..OFF_ADDRS + 4].copy_from_slice(&addrs.to_ne_bytes());
        r.extend(body);
        r
    }

    fn dump() -> Vec<u8> {
        let flags = libc::RTF_UP | libc::RTF_GATEWAY;
        let mut b = record(4, flags, [10, 9, 9, 9], [192, 168, 1, 7]); // not default
        b.extend(record(4, flags, [0, 0, 0, 0], [192, 168, 1, 1]));
        b
    }

    #[test]
    fn parse_route_dump_finds_default() {
        assert_eq!(
            parse_route_dump(&dump(), 4),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(parse_route_dump(&dump(), 7), None);
    }

    #[test]
    fn parse_route_dump_truncated_is_none() {
        let d = dump();
        for cut in [0, 10, RT_MSGHDR_LEN, d.len() / 2, d.len() - 1] {
            // Cutting inside the second record must not find it, and must not panic.
            let r = parse_route_dump(&d[..cut], 4);
            assert_eq!(r, None, "cut {cut}");
        }
    }

    #[test]
    fn parse_route_dump_garbage_does_not_panic() {
        let mut d = dump();
        d[0] = 0;
        d[1] = 0; // msglen 0
        assert_eq!(parse_route_dump(&d, 4), None);
    }
}
