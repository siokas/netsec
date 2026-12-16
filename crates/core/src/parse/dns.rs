//! DNS response parsing (UDP/53 and mDNS are both standard DNS messages).

use super::tls::clean_hostname;
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::RData;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerData {
    Addr(IpAddr),
    Cname(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub ttl: u32,
    pub data: AnswerData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub query: String,
    pub qtype: String,
    pub rcode: String,
    pub answers: Vec<DnsAnswer>,
}

/// Upper bound on answers we keep from one message.
const MAX_ANSWERS: usize = 64;

/// Parses a DNS response. Queries and malformed messages yield `None`.
pub fn parse_response(payload: &[u8]) -> Option<DnsResponse> {
    if payload.len() < 12 {
        return None;
    }
    let msg = Message::from_vec(payload).ok()?;
    if msg.metadata.message_type != MessageType::Response {
        return None;
    }
    let q = msg.queries.first()?;
    let query = clean_hostname(q.name().to_ascii().as_bytes())?;
    let answers = msg
        .answers
        .iter()
        .take(MAX_ANSWERS)
        .filter_map(|r| {
            let name = clean_hostname(r.name.to_ascii().as_bytes())?;
            let data = match &r.data {
                RData::A(a) => AnswerData::Addr(IpAddr::V4(a.0)),
                RData::AAAA(a) => AnswerData::Addr(IpAddr::V6(a.0)),
                RData::CNAME(c) => AnswerData::Cname(clean_hostname(c.0.to_ascii().as_bytes())?),
                _ => return None,
            };
            Some(DnsAnswer {
                name,
                ttl: r.ttl,
                data,
            })
        })
        .collect();
    Some(DnsResponse {
        query,
        qtype: q.query_type().to_string(),
        rcode: format!("{:?}", msg.metadata.response_code),
        answers,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Hand-built response: `www.example.com CNAME edge.example.net`, `edge.example.net A 93.184.215.14`.
    pub fn sample_response() -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        let qname: &[u8] = b"\x03www\x07example\x03com\x00";
        m.extend_from_slice(qname);
        m.extend_from_slice(&[0, 1, 0, 1]);
        // answer 1: pointer to qname (offset 12), CNAME
        let target: &[u8] = b"\x04edge\x07example\x03net\x00";
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        m.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let target_off = m.len();
        m.extend_from_slice(target);
        // answer 2: pointer to target, A
        m.extend_from_slice(&[
            0xc0,
            target_off as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            1,
            0x2c,
            0,
            4,
            93,
            184,
            215,
            14,
        ]);
        m
    }

    #[test]
    fn parses_cname_chain() {
        let r = parse_response(&sample_response()).unwrap();
        assert_eq!(r.query, "www.example.com");
        assert_eq!(r.qtype, "A");
        assert_eq!(r.rcode, "NoError");
        assert_eq!(r.answers.len(), 2);
        assert_eq!(
            r.answers[0].data,
            AnswerData::Cname("edge.example.net".into())
        );
        assert_eq!(r.answers[1].name, "edge.example.net");
        assert_eq!(
            r.answers[1].data,
            AnswerData::Addr("93.184.215.14".parse().unwrap())
        );
        assert_eq!(r.answers[1].ttl, 300);
    }

    #[test]
    fn ignores_queries_and_garbage() {
        let mut q = sample_response();
        q[2] &= 0x7f; // clear QR bit
        assert!(parse_response(&q).is_none());
        assert!(parse_response(&[0xff; 40]).is_none());
        assert!(parse_response(&[]).is_none());
    }
}
