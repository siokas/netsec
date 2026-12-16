//! Parses DNS responses, fills the IP → name cache and records DNS events.

use super::{Analyzer, Ctx, DnsRecord, Interests};
use crate::flow::Flow;
use crate::parse::dns::{AnswerData, parse_response};
use crate::parse::{L4, Net, ParsedPacket};
use std::sync::Arc;

#[derive(Debug, Default)]
pub struct DnsAnalyzer;

const DNS_PORTS: [u16; 2] = [53, 5353];

impl Analyzer for DnsAnalyzer {
    fn id(&self) -> &'static str {
        "dns.log"
    }

    fn interests(&self) -> Interests {
        Interests::UDP
    }

    fn on_packet(
        &mut self,
        ctx: &mut Ctx<'_>,
        pkt: &ParsedPacket<'_>,
        _flow: Option<&mut Flow>,
        _outbound: bool,
    ) {
        let L4::Udp {
            sport,
            dport,
            payload,
        } = pkt.l4
        else {
            return;
        };
        if !DNS_PORTS.contains(&sport) {
            return;
        }
        let Net::Ip { src, dst, .. } = pkt.net else {
            return;
        };
        let Some(resp) = parse_response(payload) else {
            return;
        };
        // Map every address in the answer back to the name that was asked for:
        // that is the name the user (and the app) actually used.
        let query: Arc<str> = Arc::from(resp.query.as_str());
        for a in &resp.answers {
            if let AnswerData::Addr(ip) = a.data {
                ctx.names.insert(ip, query.clone(), a.ttl, ctx.now);
            }
        }
        if sport == 53 {
            ctx.dns.push(DnsRecord {
                ts: ctx.now,
                response: resp,
                server: (src, sport),
                client: (dst, dport),
                proc: pkt.proc,
            });
        }
    }
}
