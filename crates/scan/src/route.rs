//! Default gateway lookup from the kernel routing table (one `sysctl`, no external programs).
//!
//! This is the only module in the crate that uses `unsafe`: the `sysctl`,
//! `if_nametoindex` and `getifaddrs` (interface MAC) FFI calls. Parsing is safe code over `&[u8]`.

use std::ffi::CString;
use std::net::Ipv4Addr;

/// Size of `rt_msghdr` on macOS (`libc::rt_msghdr`), the fixed header before the sockaddrs.
const RT_MSGHDR_LEN: usize = std::mem::size_of::<libc::rt_msghdr>();
// Field offsets inside `rt_msghdr` (see <net/route.h>).
const OFF_MSGLEN: usize = std::mem::offset_of!(libc::rt_msghdr, rtm_msglen);
const OFF_INDEX: usize = std::mem::offset_of!(libc::rt_msghdr, rtm_index);
const OFF_FLAGS: usize = std::mem::offset_of!(libc::rt_msghdr, rtm_flags);
const OFF_ADDRS: usize = std::mem::offset_of!(libc::rt_msghdr, rtm_addrs);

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

// Field offsets inside `sockaddr_dl` (see <net/if_dl.h>).
const OFF_DL_NLEN: usize = std::mem::offset_of!(libc::sockaddr_dl, sdl_nlen);
const OFF_DL_ALEN: usize = std::mem::offset_of!(libc::sockaddr_dl, sdl_alen);
const OFF_DL_DATA: usize = std::mem::offset_of!(libc::sockaddr_dl, sdl_data);

/// Hardware (MAC) address of interface `iface`, from its `AF_LINK` entry in `getifaddrs`.
pub fn iface_mac(iface: &str) -> Option<[u8; 6]> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is a valid out-pointer; on success the kernel-built list is owned by us
    // and freed below with `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut result = None;
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node of the list returned by `getifaddrs`, which stays
        // valid until `freeifaddrs`.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a non-null NUL-terminated string owned by the list.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
        if name.to_bytes() != iface.as_bytes() {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null and points to a sockaddr whose first byte is its
        // length and second its family; both are within the smallest possible sockaddr.
        let (sa_len, family) = unsafe {
            let p = ifa.ifa_addr.cast::<u8>();
            (usize::from(*p), i32::from(*p.add(1)))
        };
        if family != libc::AF_LINK {
            continue;
        }
        // SAFETY: the kernel allocates `sa_len` bytes for this sockaddr, all readable while
        // the list is alive; the slice is copied out by the parser before `freeifaddrs`.
        let bytes = unsafe { std::slice::from_raw_parts(ifa.ifa_addr.cast::<u8>(), sa_len) };
        if let Some(mac) = parse_sockaddr_dl(bytes) {
            result = Some(mac);
            break;
        }
    }
    // SAFETY: `list` came from a successful `getifaddrs` and is freed exactly once; no
    // references into it are used afterwards (`result` is a copied array).
    unsafe { libc::freeifaddrs(list) };
    result
}

/// MAC address (`LLADDR`, i.e. `sdl_data + sdl_nlen`) from raw `sockaddr_dl` bytes.
/// Requires family `AF_LINK`, `sdl_alen == 6` and everything within both `sdl_len` and the
/// buffer; anything else is `None`.
pub(crate) fn parse_sockaddr_dl(b: &[u8]) -> Option<[u8; 6]> {
    let len = usize::from(*b.first()?);
    if i32::from(*b.get(1)?) != libc::AF_LINK {
        return None;
    }
    let b = b.get(..len)?;
    let nlen = usize::from(*b.get(OFF_DL_NLEN)?);
    if *b.get(OFF_DL_ALEN)? != 6 {
        return None;
    }
    let start = OFF_DL_DATA.checked_add(nlen)?;
    b.get(start..start.checked_add(6)?)?.try_into().ok()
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

/// Address bytes of a (possibly shortened) sockaddr_in: bytes 4..8, missing ones read as zero.
fn sa_addr(sa: &[u8]) -> [u8; 4] {
    let mut out = [0u8; 4];
    if let Some(have) = sa.get(4..) {
        let n = have.len().min(4);
        out[..n].copy_from_slice(&have[..n]);
    }
    out
}

/// Walk `rt_msghdr` records and return the gateway of the default route (0.0.0.0/0, not a
/// split default such as 0.0.0.0/1) on `ifindex`.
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
        if flags & libc::RTF_GATEWAY == 0 || flags & libc::RTF_HOST != 0 {
            continue;
        }
        let addrs = i32_at(rec, OFF_ADDRS)?;
        let mut off = RT_MSGHDR_LEN;
        let mut dst: Option<[u8; 4]> = None;
        let mut gw: Option<Ipv4Addr> = None;
        // No netmask sockaddr means a host-wide default, so it counts as all zero.
        let mut mask_zero = true;
        for bit in 0..=libc::RTAX_NETMASK {
            if addrs & (1 << bit) == 0 {
                continue;
            }
            let Some(&len) = rec.get(off) else { break };
            let len = usize::from(len);
            let sa = rec.get(off..(off + len).min(rec.len())).unwrap_or(&[]);
            let inet = len < 2 || sa.get(1) == Some(&(libc::AF_INET as u8));
            if bit == libc::RTAX_DST {
                dst = inet.then(|| sa_addr(sa));
            } else if bit == libc::RTAX_GATEWAY {
                // An AF_LINK gateway (directly attached route) is not a router address.
                gw = (len >= 8 && inet).then(|| Ipv4Addr::from(sa_addr(sa)));
            } else if bit == libc::RTAX_NETMASK {
                // Masks often carry no family, so only the address bytes are read.
                mask_zero = sa_addr(sa) == [0; 4];
            }
            off += sa_step(len);
        }
        if let (Some([0, 0, 0, 0]), Some(g), true) = (dst, gw, mask_zero) {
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

    fn sockaddr_link() -> Vec<u8> {
        // sockaddr_dl, 20 bytes: len, AF_LINK, index, then name/addr lengths and data.
        let mut v = vec![20, libc::AF_LINK as u8, 4, 0, 3, 0, 0, 0];
        v.extend_from_slice(b"en0\0\0\0\0\0\0\0\0\0");
        v
    }

    /// Hand-built route message: header, then the sockaddrs selected by `addrs`.
    fn record(ifindex: u16, flags: i32, addrs: i32, body: Vec<u8>) -> Vec<u8> {
        let total = RT_MSGHDR_LEN + body.len();
        let mut r = vec![0u8; RT_MSGHDR_LEN];
        r[OFF_MSGLEN..OFF_MSGLEN + 2].copy_from_slice(&(total as u16).to_ne_bytes());
        r[2] = 5; // rtm_version
        r[3] = 4; // RTM_GET
        r[OFF_INDEX..OFF_INDEX + 2].copy_from_slice(&ifindex.to_ne_bytes());
        r[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&flags.to_ne_bytes());
        r[OFF_ADDRS..OFF_ADDRS + 4].copy_from_slice(&addrs.to_ne_bytes());
        r.extend(body);
        r
    }

    const GW: i32 = libc::RTF_UP | libc::RTF_GATEWAY;
    const DST_GW: i32 = libc::RTA_DST | libc::RTA_GATEWAY;
    const FULL: i32 = DST_GW | libc::RTA_NETMASK | libc::RTA_IFP;

    /// dst, gateway, then a netmask and an AF_LINK interface sockaddr.
    fn route(ifindex: u16, flags: i32, dst: [u8; 4], gw: [u8; 4], mask: Vec<u8>) -> Vec<u8> {
        let mut body = sockaddr_in(dst);
        body.extend(sockaddr_in(gw));
        body.extend(mask);
        body.extend(sockaddr_link());
        record(ifindex, flags, FULL, body)
    }

    fn dump() -> Vec<u8> {
        // A real host route (RTF_HOST), then the default with a len-0 netmask and AF_LINK IFP.
        let mut b = route(
            4,
            GW | libc::RTF_HOST,
            [10, 9, 9, 9],
            [192, 168, 1, 7],
            sockaddr_in([255, 255, 255, 255]),
        );
        b.extend(route(
            4,
            GW,
            [0, 0, 0, 0],
            [192, 168, 1, 1],
            vec![0, 0, 0, 0],
        ));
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
        let first = usize::from(u16_at(&d, 0).unwrap()); // length of the first record
        for cut in [0, 10, RT_MSGHDR_LEN, first + 10, d.len() - 1] {
            // Cuts end inside or before the second record (the only default), so nothing is
            // found, and nothing panics.
            let r = parse_route_dump(&d[..cut], 4);
            assert_eq!(r, None, "cut {cut}");
        }
    }

    #[test]
    fn split_default_is_skipped() {
        let flags = GW;
        let mut b = route(
            4,
            flags,
            [0, 0, 0, 0],
            [10, 8, 0, 1],
            sockaddr_in([128, 0, 0, 0]), // 0.0.0.0/1
        );
        b.extend(route(
            4,
            flags,
            [0, 0, 0, 0],
            [192, 168, 1, 1],
            vec![0, 0, 0, 0],
        ));
        assert_eq!(parse_route_dump(&b, 4), Some(Ipv4Addr::new(192, 168, 1, 1)));
        let only_split = route(
            4,
            flags,
            [0, 0, 0, 0],
            [10, 8, 0, 1],
            sockaddr_in([128, 0, 0, 0]),
        );
        assert_eq!(parse_route_dump(&only_split, 4), None);
    }

    #[test]
    fn short_sockaddrs() {
        assert_eq!(sa_addr(&[5, 2, 0, 0, 7]), [7, 0, 0, 0]);
        assert_eq!(sa_addr(&[7, 2, 0, 0, 1, 2, 3]), [1, 2, 3, 0]);
        assert_eq!(sa_addr(&[0]), [0; 4]);
        // Non-zero shortened mask (/8) is not a default.
        let r = route(
            4,
            GW,
            [0, 0, 0, 0],
            [192, 168, 1, 1],
            vec![5, 0, 0, 0, 255, 0, 0, 0],
        );
        assert_eq!(parse_route_dump(&r, 4), None);
    }

    #[test]
    fn parse_sockaddr_dl_reads_lladdr() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let sdl = sockaddr_dl_bytes(b"en0", &mac);
        assert_eq!(parse_sockaddr_dl(&sdl), Some(mac));
        // Wrong address length (e.g. a 8-byte link address) is rejected.
        assert_eq!(
            parse_sockaddr_dl(&sockaddr_dl_bytes(b"en0", &mac[..4])),
            None
        );
        // Not AF_LINK.
        let mut bad = sdl.clone();
        bad[1] = libc::AF_INET as u8;
        assert_eq!(parse_sockaddr_dl(&bad), None);
        // Truncated at every length never panics and yields None.
        for n in 0..sdl.len() {
            assert_eq!(parse_sockaddr_dl(&sdl[..n]), None, "len {n}");
        }
        // sdl_len larger than the buffer, or nlen pointing past the end.
        let mut lie = sdl.clone();
        lie[0] = 200;
        assert_eq!(parse_sockaddr_dl(&lie), None);
        let mut lie = sdl.clone();
        lie[OFF_DL_NLEN] = 250;
        assert_eq!(parse_sockaddr_dl(&lie), None);
    }

    fn sockaddr_dl_bytes(name: &[u8], addr: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; OFF_DL_DATA];
        v.extend_from_slice(name);
        v.extend_from_slice(addr);
        v[0] = v.len() as u8;
        v[1] = libc::AF_LINK as u8;
        v[OFF_DL_NLEN] = name.len() as u8;
        v[OFF_DL_ALEN] = addr.len() as u8;
        v
    }

    #[test]
    fn parse_route_dump_garbage_does_not_panic() {
        let mut d = dump();
        d[0] = 0;
        d[1] = 0; // msglen 0
        assert_eq!(parse_route_dump(&d, 4), None);
    }
}
