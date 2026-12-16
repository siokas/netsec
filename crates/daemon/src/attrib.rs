//! Process attribution thread. libproc scans and code-signature checks take
//! milliseconds, so they run here, off both the analysis thread and tokio.

use crate::convert;
use netsec_procmap::{Lookup, ProcMap, ProcMapConfig, SockProto};
use netsec_proto::v1 as p;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

pub enum AttribReq {
    Flow {
        flow_id: u64,
        proto: SockProto,
        local: (IpAddr, u16),
        remote: (IpAddr, u16),
        /// pid and name from pktap, when available.
        hint: Option<(i32, String)>,
    },
    Forget(u64),
}

pub struct AttribRes {
    pub flow_id: u64,
    /// `None`: no process could be found.
    pub app: Option<p::AppRef>,
}

struct Pending {
    flow_id: u64,
    proto: SockProto,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
}

pub fn run(rx: Receiver<AttribReq>, tx: tokio::sync::mpsc::Sender<AttribRes>) {
    let mut pm = ProcMap::new(ProcMapConfig::default());
    let mut pending: Vec<Pending> = Vec::new();
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(AttribReq::Flow {
                flow_id,
                proto,
                local,
                remote,
                hint,
            }) => {
                if let Some((pid, name)) = hint {
                    let app = convert::app(&pm.app_info(pid, &name));
                    if tx
                        .blocking_send(AttribRes {
                            flow_id,
                            app: Some(app),
                        })
                        .is_err()
                    {
                        return;
                    }
                } else {
                    pending.push(Pending {
                        flow_id,
                        proto,
                        local,
                        remote,
                    });
                }
            }
            Ok(AttribReq::Forget(id)) => {
                pending.retain(|p| p.flow_id != id);
                pm.forget(id);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        // Retry everything pending (ProcMap rate-limits the actual scans).
        let mut still = Vec::with_capacity(pending.len());
        for p in pending.drain(..) {
            let app = match pm.lookup(p.flow_id, p.proto, p.local, p.remote) {
                Lookup::Found(pid) => Some(convert::app(&pm.app_info(pid, ""))),
                Lookup::Unknown => None,
                Lookup::Pending => {
                    still.push(p);
                    continue;
                }
            };
            if tx
                .blocking_send(AttribRes {
                    flow_id: p.flow_id,
                    app,
                })
                .is_err()
            {
                return;
            }
        }
        pending = still;
        if pending.len() > 50_000 {
            pending.drain(..pending.len() - 50_000);
        }
    }
}
