//! RDP X.224 negotiation ([MS-RDPBCGR] 2.2.1.1 / 2.2.1.2). Only the negotiation is exchanged.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdpProto {
    Standard,
    Tls,
    Nla,
}

/// X.224 Connection Request carrying RDP_NEG_REQ that asks for TLS or CredSSP (NLA).
pub fn rdp_request() -> Vec<u8> {
    vec![
        0x03, 0x00, 0x00, 0x13, // TPKT, length 19
        0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR, no cookie
        0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00,
        0x00, // RDP_NEG_REQ: PROTOCOL_SSL | PROTOCOL_HYBRID
    ]
}

/// Parse an X.224 Connection Confirm into the protocol the server selected or insists on.
pub fn parse_rdp(resp: &[u8]) -> Option<RdpProto> {
    if resp.len() < 11 || resp[0] != 3 || resp[1] != 0 || resp[5] & 0xf0 != 0xd0 {
        return None;
    }
    let tpkt_len = usize::from(u16::from_be_bytes([resp[2], resp[3]]));
    if tpkt_len < 11 || tpkt_len > resp.len() {
        return None;
    }
    if tpkt_len == 11 {
        // Confirm without negotiation data: the server only speaks classic RDP security.
        return Some(RdpProto::Standard);
    }
    if tpkt_len < 19 || u16::from_le_bytes([resp[13], resp[14]]) != 8 {
        return None;
    }
    let value = u32::from_le_bytes([resp[15], resp[16], resp[17], resp[18]]);
    match (resp[11], value) {
        // RDP_NEG_RSP: selectedProtocol.
        (2, 0) => Some(RdpProto::Standard),
        (2, 1) => Some(RdpProto::Tls),
        (2, 2 | 8) => Some(RdpProto::Nla),
        // RDP_NEG_FAILURE: SSL_REQUIRED_BY_SERVER, SSL_NOT_ALLOWED_BY_SERVER,
        // HYBRID_REQUIRED_BY_SERVER, SSL_WITH_USER_AUTH_REQUIRED.
        (3, 1 | 6) => Some(RdpProto::Tls),
        (3, 2) => Some(RdpProto::Standard),
        (3, 5) => Some(RdpProto::Nla),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [MS-RDPBCGR] 2.2.1.2 X.224 Connection Confirm, 19 bytes:
    //   TPKT: 03 00 00 13 | X.224: LI 0x0e, CC 0xd0, dst 0000, src 1234, class 00
    //   | RDP_NEG_RSP (type 2) or RDP_NEG_FAILURE (type 3): flags 0, length 8 (LE), u32 LE value.
    //   rdp_nla: selectedProtocol 2 (HYBRID). rdp_standard: 0 (PROTOCOL_RDP).
    //   rdp_failure_ssl_required: RDP_NEG_FAILURE, failureCode 1 (SSL_REQUIRED_BY_SERVER).
    const NLA: &[u8] = include_bytes!("../../tests/fixtures/rdp_nla");
    const STANDARD: &[u8] = include_bytes!("../../tests/fixtures/rdp_standard");
    const FAIL_SSL: &[u8] = include_bytes!("../../tests/fixtures/rdp_failure_ssl_required");

    #[test]
    fn rdp_nla() {
        assert_eq!(parse_rdp(NLA), Some(RdpProto::Nla));
    }

    #[test]
    fn rdp_standard() {
        assert_eq!(parse_rdp(STANDARD), Some(RdpProto::Standard));
    }

    #[test]
    fn rdp_tls_and_failures() {
        let mut b = NLA.to_vec();
        b[15] = 1; // selectedProtocol SSL
        assert_eq!(parse_rdp(&b), Some(RdpProto::Tls));
        b[15] = 8; // HYBRID_EX
        assert_eq!(parse_rdp(&b), Some(RdpProto::Nla));
        assert_eq!(parse_rdp(FAIL_SSL), Some(RdpProto::Tls));
        let mut f = FAIL_SSL.to_vec();
        f[15] = 5; // HYBRID_REQUIRED_BY_SERVER
        assert_eq!(parse_rdp(&f), Some(RdpProto::Nla));
        f[15] = 3; // SSL_CERT_NOT_ON_SERVER: says nothing about the protocol
        assert_eq!(parse_rdp(&f), None);
    }

    #[test]
    fn confirm_without_negotiation_data_is_standard() {
        let b = [0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0, 0, 0x12, 0x34, 0x00];
        assert_eq!(parse_rdp(&b), Some(RdpProto::Standard));
    }

    #[test]
    fn rejects_non_confirm() {
        let mut b = NLA.to_vec();
        b[5] = 0xe0; // a Connection Request, not a Confirm
        assert_eq!(parse_rdp(&b), None);
        assert_eq!(parse_rdp(b"HTTP/1.1 200 OK\r\n\r\n"), None);
        assert_eq!(parse_rdp(b""), None);
    }

    #[test]
    fn request_is_exact() {
        assert_eq!(
            rdp_request(),
            vec![
                0x03, 0x00, 0x00, 0x13, // TPKT, length 19
                0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR
                0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ: SSL | HYBRID
            ]
        );
    }

    #[test]
    fn truncation_sweep_never_panics() {
        for f in [NLA, STANDARD, FAIL_SSL] {
            for i in 0..=f.len() {
                let _ = parse_rdp(&f[..i]);
                let _ = parse_rdp(&f[i..]);
            }
            assert_eq!(parse_rdp(&f[..f.len() - 1]), None);
        }
    }
}
