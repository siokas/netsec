//! Link-layer helpers, including Apple's PKTAP metadata header.
//!
//! PKTAP layout (`struct pktap_header`, xnu `bsd/net/pktap.h`), host byte
//! order, natural alignment:
//!
//! | off | field                | off | field             |
//! |-----|----------------------|-----|-------------------|
//! | 0   | pth_length  u32      | 80  | pth_iftype u16    |
//! | 4   | pth_type_next u32    | 82  | pth_ifunit u16    |
//! | 8   | pth_dlt u32          | 84  | pth_epid i32      |
//! | 12  | pth_ifname [24]      | 88  | pth_ecomm [17]    |
//! | 36  | pth_flags u32        | 108 | pth_flowid u32    |
//! | 40  | pth_protocol_family  | 112 | pth_ipproto u32   |
//! | 44  | pth_frame_pre_length | 116 | pth_tstamp (8)    |
//! | 48  | pth_frame_post_length| 124 | pth_uuid [16]     |
//! | 52  | pth_pid i32          | 140 | pth_euuid [16]    |
//! | 56  | pth_comm [17]        | 156 | (end)             |
//! | 76  | pth_svc u32          |     |                   |
//!
//! The inner frame starts at `pth_length`, which newer kernels may grow; we
//! only rely on fields up to `pth_ecomm` and always honour `pth_length`.

use crate::source::{Comm, PacketDir, ProcHint};
use nom::IResult;
use nom::bytes::complete::take;
use nom::number::complete::{le_i32, le_u32};

/// A link-layer discovery protocol: a device announcing itself to its
/// direct neighbours. Never routed, so the frame's source is the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryProto {
    /// IEEE 802.1AB, EtherType `0x88cc`.
    Lldp,
    /// Cisco Discovery Protocol, LLC/SNAP `00:00:0c` / `0x2000`.
    Cdp,
}

const ETHERTYPE_LLDP: u16 = 0x88cc;
const ETHERTYPE_VLAN: [u16; 2] = [0x8100, 0x88a8];
/// LLC `aa aa 03`, then the Cisco OUI and the CDP protocol id.
const CDP_SNAP: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00];

/// When an Ethernet frame carries LLDP or CDP: the protocol, the sender's
/// MAC address and the protocol's payload. Up to two VLAN tags are skipped.
pub fn discovery(frame: &[u8]) -> Option<(DiscoveryProto, [u8; 6], &[u8])> {
    let mut src = [0u8; 6];
    src.copy_from_slice(frame.get(6..12)?);
    let mut at = 12;
    let mut ty = u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?]);
    for _ in 0..2 {
        if !ETHERTYPE_VLAN.contains(&ty) {
            break;
        }
        at += 4;
        ty = u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?]);
    }
    let payload = frame.get(at + 2..)?;
    if ty == ETHERTYPE_LLDP {
        return Some((DiscoveryProto::Lldp, src, payload));
    }
    // An 802.3 frame: the type field is a length, and LLC follows.
    if ty <= 1500 && payload.starts_with(&CDP_SNAP) {
        return Some((DiscoveryProto::Cdp, src, &payload[CDP_SNAP.len()..]));
    }
    None
}

/// Minimum header we need (through `pth_ecomm`).
pub const PKTAP_MIN_LEN: usize = 108;

const PTH_FLAG_DIR_IN: u32 = 0x0000_0001;
const PTH_FLAG_DIR_OUT: u32 = 0x0000_0002;

/// DLT values that can appear as the inner link type.
pub mod dlt {
    pub const NULL: u32 = 0;
    pub const EN10MB: u32 = 1;
    pub const RAW: u32 = 12;
    pub const RAW_ALT: u32 = 14;
    pub const LOOP: u32 = 108;
    pub const LINKTYPE_RAW: u32 = 101;
}

#[derive(Debug, Clone, Copy)]
pub struct PktapHeader<'a> {
    pub header_len: usize,
    pub dlt: u32,
    pub ifname: &'a [u8],
    pub flags: u32,
    pub proc: Option<ProcHint>,
}

impl<'a> PktapHeader<'a> {
    pub fn dir(&self) -> Option<PacketDir> {
        if self.flags & PTH_FLAG_DIR_IN != 0 {
            Some(PacketDir::In)
        } else if self.flags & PTH_FLAG_DIR_OUT != 0 {
            Some(PacketDir::Out)
        } else {
            None
        }
    }

    /// Interface name without the trailing NULs.
    pub fn ifname_trimmed(&self) -> &'a [u8] {
        let end = self
            .ifname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.ifname.len());
        &self.ifname[..end]
    }
}

type E<'a> = nom::error::Error<&'a [u8]>;
/// (len, dlt, ifname, flags, pid, comm, epid, ecomm)
type PktapFields<'a> = (u32, u32, &'a [u8], u32, i32, &'a [u8], i32, &'a [u8]);

fn pktap_fields(i: &[u8]) -> IResult<&[u8], PktapFields<'_>> {
    let (i, len) = le_u32::<_, E>(i)?;
    let (i, _type_next) = le_u32::<_, E>(i)?;
    let (i, dlt) = le_u32::<_, E>(i)?;
    let (i, ifname) = take::<_, _, E>(24usize)(i)?;
    let (i, flags) = le_u32::<_, E>(i)?;
    let (i, _) = take::<_, _, E>(12usize)(i)?; // family, pre, post
    let (i, pid) = le_i32::<_, E>(i)?;
    let (i, comm) = take::<_, _, E>(17usize)(i)?;
    let (i, _) = take::<_, _, E>(3usize + 4 + 2 + 2)(i)?; // pad, svc, iftype, ifunit
    let (i, epid) = le_i32::<_, E>(i)?;
    let (i, ecomm) = take::<_, _, E>(17usize)(i)?;
    Ok((i, (len, dlt, ifname, flags, pid, comm, epid, ecomm)))
}

/// Parses a PKTAP header. Returns the header and the inner frame.
pub fn parse_pktap(data: &[u8]) -> Option<(PktapHeader<'_>, &[u8])> {
    if data.len() < PKTAP_MIN_LEN {
        return None;
    }
    let (_, (len, dlt, ifname, flags, pid, comm, epid, ecomm)) = pktap_fields(data).ok()?;
    let len = len as usize;
    if len < PKTAP_MIN_LEN || len > data.len() {
        return None;
    }
    let proc = (pid > 0).then(|| ProcHint {
        pid,
        comm: Comm::from_bytes(comm),
        epid: if epid > 0 { epid } else { pid },
        ecomm: if epid > 0 && epid != pid {
            Comm::from_bytes(ecomm)
        } else {
            Comm::from_bytes(comm)
        },
    });
    Some((
        PktapHeader {
            header_len: len,
            dlt,
            ifname,
            flags,
            proc,
        },
        &data[len..],
    ))
}

/// Strips a BSD loopback (DLT_NULL / DLT_LOOP) header. Returns the IP packet
/// if the address family is IPv4 or IPv6.
pub fn strip_null(data: &[u8], big_endian: bool) -> Option<&[u8]> {
    let af_bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
    let af = if big_endian {
        u32::from_be_bytes(af_bytes)
    } else {
        u32::from_le_bytes(af_bytes)
    };
    // AF_INET = 2; AF_INET6 is 24 (NetBSD), 28 (FreeBSD), 30 (Darwin).
    matches!(af, 2 | 24 | 28 | 30).then(|| &data[4..])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a synthetic PKTAP header for tests.
    pub fn pktap_header(
        dlt: u32,
        ifname: &str,
        flags: u32,
        pid: i32,
        comm: &str,
        epid: i32,
        ecomm: &str,
    ) -> Vec<u8> {
        let mut h = vec![0u8; 156];
        h[0..4].copy_from_slice(&156u32.to_le_bytes());
        h[4..8].copy_from_slice(&1u32.to_le_bytes());
        h[8..12].copy_from_slice(&dlt.to_le_bytes());
        h[12..12 + ifname.len()].copy_from_slice(ifname.as_bytes());
        h[36..40].copy_from_slice(&flags.to_le_bytes());
        h[52..56].copy_from_slice(&pid.to_le_bytes());
        h[56..56 + comm.len()].copy_from_slice(comm.as_bytes());
        h[84..88].copy_from_slice(&epid.to_le_bytes());
        h[88..88 + ecomm.len()].copy_from_slice(ecomm.as_bytes());
        h
    }

    #[test]
    fn parses_pktap_header() {
        let mut pkt = pktap_header(
            dlt::EN10MB,
            "en0",
            PTH_FLAG_DIR_OUT,
            412,
            "Safari",
            900,
            "com.apple.WebKi",
        );
        pkt.extend_from_slice(b"inner");
        let (h, inner) = parse_pktap(&pkt).unwrap();
        assert_eq!(h.ifname_trimmed(), b"en0");
        assert_eq!(h.dlt, dlt::EN10MB);
        assert_eq!(h.dir(), Some(PacketDir::Out));
        let p = h.proc.unwrap();
        assert_eq!((p.pid, p.epid), (412, 900));
        assert_eq!(p.comm.as_str(), "Safari");
        assert_eq!(p.ecomm.as_str(), "com.apple.WebKi");
        assert_eq!(inner, b"inner");
    }

    #[test]
    fn rejects_bad_pktap_length() {
        let mut pkt = pktap_header(1, "en0", 0, -1, "", -1, "");
        pkt[0..4].copy_from_slice(&5000u32.to_le_bytes());
        assert!(parse_pktap(&pkt).is_none());
        assert!(parse_pktap(&pkt[..50]).is_none());
    }

    #[test]
    fn no_proc_when_pid_unknown() {
        let pkt = pktap_header(1, "en0", 0, -1, "", -1, "");
        assert!(parse_pktap(&pkt).unwrap().0.proc.is_none());
    }

    #[test]
    fn discovery_frames() {
        let mut lldp = vec![0x01, 0x80, 0xc2, 0, 0, 0x0e, 2, 0, 0, 0, 0, 7, 0x88, 0xcc];
        lldp.extend_from_slice(&[0x02, 0x03, 5, b'e', b'0']);
        let (p, src, payload) = discovery(&lldp).unwrap();
        assert_eq!((p, src), (DiscoveryProto::Lldp, [2, 0, 0, 0, 0, 7]));
        assert_eq!(payload, &[0x02, 0x03, 5, b'e', b'0']);

        // The same behind a VLAN tag.
        let mut tagged = lldp[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x05]);
        tagged.extend_from_slice(&lldp[12..]);
        assert_eq!(discovery(&tagged).unwrap().2, payload);

        let mut cdp = vec![
            0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc, 2, 0, 0, 0, 0, 8, 0x00, 0x20,
        ];
        cdp.extend_from_slice(&CDP_SNAP);
        cdp.extend_from_slice(&[2, 180, 0, 0]);
        let (p, src, payload) = discovery(&cdp).unwrap();
        assert_eq!((p, src), (DiscoveryProto::Cdp, [2, 0, 0, 0, 0, 8]));
        assert_eq!(payload, &[2, 180, 0, 0]);

        // IPv4, another SNAP protocol (VTP), and truncated frames are not discovery.
        let mut ip = lldp.clone();
        ip[12..14].copy_from_slice(&[0x08, 0x00]);
        assert!(discovery(&ip).is_none());
        let mut vtp = cdp.clone();
        vtp[20..22].copy_from_slice(&[0x20, 0x03]);
        assert!(discovery(&vtp).is_none());
        assert!(discovery(&lldp[..13]).is_none());
        assert!(discovery(&tagged[..15]).is_none());
        assert!(discovery(&[]).is_none());
    }

    #[test]
    fn null_header() {
        assert_eq!(strip_null(&[2, 0, 0, 0, 0x45], false), Some(&[0x45][..]));
        assert_eq!(strip_null(&[30, 0, 0, 0, 0x60], false), Some(&[0x60][..]));
        assert_eq!(strip_null(&[7, 0, 0, 0, 0x60], false), None);
    }
}
