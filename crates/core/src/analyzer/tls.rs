//! Extracts SNI, ALPN and version from TLS hellos, with bounded in-order
//! reassembly of the first bytes of each direction.

use super::{Analyzer, Ctx, Interests};
use crate::flow::{Flow, L4Kind};
use crate::parse::tls::{self, Extract, MAX_HELLO_STREAM};
use crate::parse::{L4, ParsedPacket};

#[derive(Debug, Default)]
pub struct TlsAnalyzer;

/// Appends an in-order segment to `buf`. Returns false when the stream can no
/// longer be followed (gap or too large) and collection should stop.
fn append(buf: &mut Vec<u8>, next: &mut Option<u32>, seq: u32, payload: &[u8]) -> bool {
    match *next {
        None => {
            if !tls::looks_like_tls(payload) {
                return false;
            }
        }
        Some(n) if seq == n => {}
        // Retransmission of data we already have: ignore it.
        Some(n) if (n.wrapping_sub(seq) as i32) > 0 => return true,
        Some(_) => return false, // gap (lost or reordered segment)
    }
    if buf.len() + payload.len() > MAX_HELLO_STREAM {
        return false;
    }
    if buf.capacity() == 0 {
        buf.reserve(payload.len().max(2048));
    }
    buf.extend_from_slice(payload);
    *next = Some(seq.wrapping_add(payload.len() as u32));
    true
}

impl Analyzer for TlsAnalyzer {
    fn id(&self) -> &'static str {
        "tls.hello"
    }

    fn interests(&self) -> Interests {
        Interests::TCP_PAYLOAD
    }

    fn on_packet(
        &mut self,
        _ctx: &mut Ctx<'_>,
        pkt: &ParsedPacket<'_>,
        flow: Option<&mut Flow>,
        outbound: bool,
    ) {
        let Some(flow) = flow else { return };
        let L4::Tcp { seq, payload, .. } = pkt.l4 else {
            return;
        };
        if flow.kind != L4Kind::Tcp || flow.tls.done || payload.is_empty() {
            return;
        }
        // The client is the side that initiated; for inbound flows that is the remote.
        let from_client = outbound == (flow.direction != crate::flow::Direction::Inbound);
        let t = &mut flow.tls;
        let (buf, next, done) = if from_client {
            (&mut t.client, &mut t.client_next, &mut t.client_done)
        } else {
            (&mut t.server, &mut t.server_next, &mut t.server_done)
        };
        if *done {
            return;
        }
        if !append(buf, next, seq, payload) {
            *done = true;
        } else {
            match tls::extract_handshake(buf) {
                Extract::NeedMore => {}
                Extract::NotTls => *done = true,
                Extract::Done(msg) => {
                    if from_client {
                        if let Some(ch) = tls::parse_client_hello(&msg) {
                            flow.ja4 = Some(crate::parse::ja4::ja4(&ch, false));
                            flow.sni = ch.sni;
                            flow.alpn = ch.alpn;
                            flow.tls_version.get_or_insert(ch.max_version);
                        }
                    } else if let Some(sh) = tls::parse_server_hello(&msg) {
                        flow.tls_version = Some(sh.version);
                        if let Some(a) = sh.alpn {
                            flow.alpn = smallvec::smallvec![a];
                        }
                    }
                    *done = true;
                }
            }
        }
        if *done {
            *buf = Vec::new(); // free the buffer
        }
        if t.client_done && t.server_done {
            t.done = true;
        }
        flow.mark_dirty();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_handles_retransmit_and_gap() {
        let mut buf = Vec::new();
        let mut next = None;
        assert!(append(&mut buf, &mut next, 100, &[0x16, 3, 1, 0, 10]));
        assert!(
            append(&mut buf, &mut next, 100, &[0x16, 3, 1, 0, 10]),
            "retransmit ignored"
        );
        assert_eq!(buf.len(), 5);
        assert!(append(&mut buf, &mut next, 105, &[1, 2]));
        assert!(
            !append(&mut buf, &mut next, 200, &[1]),
            "gap stops collection"
        );
        let mut b2 = Vec::new();
        assert!(
            !append(&mut b2, &mut None, 1, b"GET /"),
            "non-TLS first segment"
        );
    }
}
