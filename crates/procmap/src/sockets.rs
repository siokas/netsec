//! Socket table built from libproc (`proc_pidinfo` / `proc_pidfdinfo`).
//! Seeing other users' processes requires root, which the daemon has.

use libproc::file_info::{ListFDs, ProcFDType, pidfdinfo};
use libproc::net_info::{InSockInfo, SocketFDInfo, SocketInfoKind};
use libproc::proc_pid::listpidinfo;
use libproc::processes::{ProcFilter, pids_by_type};

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SockProto {
    Tcp,
    Udp,
}

#[derive(Debug, Default)]
pub struct SocketTable {
    /// Connected sockets: (proto, local port, remote addr, remote port) → pid.
    exact: HashMap<(SockProto, u16, IpAddr, u16), i32>,
    /// Any socket bound to a local port (covers unconnected UDP) → pid.
    by_port: HashMap<(SockProto, u16), i32>,
}

impl SocketTable {
    pub fn find(
        &self,
        proto: SockProto,
        local: (IpAddr, u16),
        remote: (IpAddr, u16),
    ) -> Option<i32> {
        let r = canonical(remote.0);
        self.exact
            .get(&(proto, local.1, r, remote.1))
            .or_else(|| self.by_port.get(&(proto, local.1)))
            .copied()
    }

    /// Only an exact connected-socket match (no by-port fallback): for
    /// sockets whose four-tuple is known, such as loopback proxy clients.
    pub fn find_exact(
        &self,
        proto: SockProto,
        local_port: u16,
        remote: (IpAddr, u16),
    ) -> Option<i32> {
        self.exact
            .get(&(proto, local_port, canonical(remote.0), remote.1))
            .copied()
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.by_port.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// IPv4-mapped IPv6 addresses (dual-stack sockets) compare as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

const INI_IPV4: u8 = 0x1;
const INI_IPV6: u8 = 0x2;

fn remote_of(ini: &InSockInfo) -> (IpAddr, u16) {
    let port = u16::from_be(ini.insi_fport as u16);
    // SAFETY: libproc fills `insi_faddr` as `ina_46` for IPv4 and `ina_6` for
    // IPv6, as indicated by `insi_vflag`. Both union members are plain bytes,
    // so reading either is defined; we only pick the meaningful one.
    let ip = unsafe {
        if ini.insi_vflag & INI_IPV4 != 0 {
            IpAddr::V4(Ipv4Addr::from(u32::from_be(
                ini.insi_faddr.ina_46.i46a_addr4.s_addr,
            )))
        } else if ini.insi_vflag & INI_IPV6 != 0 {
            IpAddr::V6(Ipv6Addr::from(ini.insi_faddr.ina_6.s6_addr))
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    };
    (canonical(ip), port)
}

/// Scans every process's sockets. Errors for individual processes (exited,
/// not permitted) are skipped.
pub fn scan() -> Result<SocketTable, String> {
    let mut t = SocketTable::default();
    for pid in pids_by_type(ProcFilter::All).map_err(|e| e.to_string())? {
        let pid = pid as i32;
        if pid <= 0 {
            continue;
        }
        let Ok(fds) = listpidinfo::<ListFDs>(pid, 4096) else {
            continue;
        };
        for fd in fds {
            if !matches!(ProcFDType::from(fd.proc_fdtype), ProcFDType::Socket) {
                continue;
            }
            let Ok(info) = pidfdinfo::<SocketFDInfo>(pid, fd.proc_fd) else {
                continue;
            };
            let si = &info.psi;
            let kind = si.soi_kind;
            // SAFETY: `soi_kind` says which union member libproc filled:
            // Tcp → `pri_tcp`, In (UDP and raw) → `pri_in`.
            let (proto, ini) = unsafe {
                if kind == SocketInfoKind::Tcp as i32 {
                    (SockProto::Tcp, si.soi_proto.pri_tcp.tcpsi_ini)
                } else if kind == SocketInfoKind::In as i32 && si.soi_protocol == libc_ipproto_udp()
                {
                    (SockProto::Udp, si.soi_proto.pri_in)
                } else {
                    continue;
                }
            };
            let lport = u16::from_be(ini.insi_lport as u16);
            if lport == 0 {
                continue;
            }
            let (raddr, rport) = remote_of(&ini);
            if rport != 0 {
                t.exact.insert((proto, lport, raddr, rport), pid);
            }
            t.by_port.entry((proto, lport)).or_insert(pid);
        }
    }
    Ok(t)
}

const fn libc_ipproto_udp() -> i32 {
    17
}
