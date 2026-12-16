//! SMB negotiate probes ([MS-SMB2] 2.2.3/2.2.4, [MS-CIFS] 2.2.4.52). Negotiate only: no session setup.

use serde::{Deserialize, Serialize};

const SMB2_MAGIC: &[u8; 4] = b"\xfeSMB";
const SMB1_MAGIC: &[u8; 4] = b"\xffSMB";
/// SMB2 header size, and the fixed part of a NEGOTIATE response body.
const SMB2_HEADER: usize = 64;
const SMB2_NEG_BODY: usize = 64;
const SECURITY_MODE_SIGNING_REQUIRED: u16 = 0x02;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmbInfo {
    pub dialects: Vec<u16>,
    pub smb1: bool,
    pub signing_required: bool,
    pub guid: Option<String>,
}

fn nbss(msg: Vec<u8>) -> Vec<u8> {
    let n = msg.len();
    let mut out = vec![0, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    out.extend_from_slice(&msg);
    out
}

/// SMB2 NEGOTIATE request offering 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1 (with the mandatory
/// pre-auth integrity context), wrapped in a NetBIOS session header.
pub fn smb2_negotiate_request() -> Vec<u8> {
    const DIALECTS: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
    let mut m = Vec::with_capacity(160);
    // Header: magic, size 64, credit charge, status, command 0 (NEGOTIATE), credits, flags,
    // next command, message id, reserved, tree id, session id, signature.
    m.extend_from_slice(SMB2_MAGIC);
    m.extend_from_slice(&64u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&[0; 4 + 4 + 8 + 4 + 4 + 8 + 16]);
    debug_assert_eq!(m.len(), SMB2_HEADER);
    // Body: size 36, dialect count, security mode (signing enabled), reserved, capabilities,
    // client GUID, negotiate context offset/count, reserved.
    let ctx_offset = (SMB2_HEADER + 36 + DIALECTS.len() * 2).next_multiple_of(8);
    m.extend_from_slice(&36u16.to_le_bytes());
    m.extend_from_slice(&(DIALECTS.len() as u16).to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&[0; 16]);
    m.extend_from_slice(&(ctx_offset as u32).to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    for d in DIALECTS {
        m.extend_from_slice(&d.to_le_bytes());
    }
    m.resize(ctx_offset, 0);
    // SMB2_PREAUTH_INTEGRITY_CAPABILITIES: SHA-512, 32-byte salt.
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&38u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&32u16.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&[0; 32]);
    nbss(m)
}

/// Strip the optional NetBIOS session header and check the 4-byte protocol magic.
fn smb_body<'a>(resp: &'a [u8], magic: &[u8; 4]) -> Option<&'a [u8]> {
    if resp.starts_with(magic) {
        Some(resp)
    } else if resp.len() >= 8 && resp[0] == 0 && resp[4..8] == magic[..] {
        Some(&resp[4..])
    } else {
        None
    }
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// GUID in the canonical mixed-endian text form.
fn guid_string(g: &[u8]) -> Option<String> {
    let g: &[u8; 16] = g.try_into().ok()?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    ))
}

/// Parse an SMB2 NEGOTIATE response. `smb1` is always false here; the caller fills it in.
pub fn parse_smb2_negotiate(resp: &[u8]) -> Option<SmbInfo> {
    let smb = smb_body(resp, SMB2_MAGIC)?;
    if smb.len() < SMB2_HEADER + SMB2_NEG_BODY
        || le16(smb, 4)? != 64
        || le32(smb, 8)? != 0 // status: success
        || le16(smb, 12)? != 0 // command: NEGOTIATE
        || le16(smb, SMB2_HEADER)? != 65
    {
        return None;
    }
    let mode = le16(smb, SMB2_HEADER + 2)?;
    let dialect = le16(smb, SMB2_HEADER + 4)?;
    Some(SmbInfo {
        dialects: vec![dialect],
        smb1: false,
        signing_required: mode & SECURITY_MODE_SIGNING_REQUIRED != 0,
        guid: guid_string(smb.get(SMB2_HEADER + 8..SMB2_HEADER + 24)?),
    })
}

/// SMB1 NEGOTIATE offering only `NT LM 0.12`, wrapped in a NetBIOS session header.
pub fn smb1_negotiate_request() -> Vec<u8> {
    let mut m = Vec::with_capacity(47);
    m.extend_from_slice(SMB1_MAGIC);
    m.push(0x72); // SMB_COM_NEGOTIATE
    m.extend_from_slice(&0u32.to_le_bytes()); // status
    m.push(0x18); // flags
    m.extend_from_slice(&0xc853u16.to_le_bytes()); // flags2
    m.extend_from_slice(&0u16.to_le_bytes()); // PID high
    m.extend_from_slice(&[0; 8]); // signature
    m.extend_from_slice(&0u16.to_le_bytes()); // reserved
    m.extend_from_slice(&0u16.to_le_bytes()); // TID
    m.extend_from_slice(&0xfeffu16.to_le_bytes()); // PID
    m.extend_from_slice(&0u16.to_le_bytes()); // UID
    m.extend_from_slice(&0u16.to_le_bytes()); // MID
    debug_assert_eq!(m.len(), 32);
    m.push(0); // WordCount
    m.extend_from_slice(&12u16.to_le_bytes()); // ByteCount
    m.push(0x02); // dialect buffer format
    m.extend_from_slice(b"NT LM 0.12\0");
    nbss(m)
}

/// True when the server picked a dialect from an SMB1 NEGOTIATE (that is, SMB1 is enabled).
pub fn smb1_accepted(resp: &[u8]) -> bool {
    let Some(smb) = smb_body(resp, SMB1_MAGIC) else {
        return false;
    };
    let (Some(&cmd), Some(status), Some(&words)) = (smb.get(4), le32(smb, 5), smb.get(32)) else {
        return false;
    };
    if cmd != 0x72 || status != 0 || words == 0 || smb.len() < 33 + usize::from(words) * 2 {
        return false;
    }
    le16(smb, 33).is_some_and(|idx| idx != 0xffff)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture layout ([MS-SMB2] 2.2.4 NEGOTIATE Response), 132 bytes:
    //   0..4    NetBIOS session header: 0x00 + 24-bit big-endian length (128)
    //   4..68   SMB2 header: FE 'S' 'M' 'B', StructureSize 64, Command 0 (NEGOTIATE), Flags 1 (response)
    //   68..132 body: StructureSize 65, SecurityMode @70 (0x03 = signing enabled + required, 0x01 = enabled only),
    //           DialectRevision @72 (0x0311 / 0x0210), NegotiateContextCount 0, ServerGuid @76..92
    //           (11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00), capabilities, sizes, times, no security buffer.
    const REQUIRED: &[u8] = include_bytes!("../../tests/fixtures/smb2_signing_required");
    const NOT_REQUIRED: &[u8] = include_bytes!("../../tests/fixtures/smb2_signing_not_required");
    // [MS-CIFS] 2.2.4.52.2 SMB_COM_NEGOTIATE response (NT LM 0.12, 34-byte word block), NBSS framed.
    //   smb1_rejected: WordCount 1, DialectIndex 0xFFFF (no common dialect), ByteCount 0.
    //   smb1_accepted: WordCount 17, DialectIndex 0.
    const SMB1_REJECTED: &[u8] = include_bytes!("../../tests/fixtures/smb1_rejected");
    const SMB1_ACCEPTED: &[u8] = include_bytes!("../../tests/fixtures/smb1_accepted");

    #[test]
    fn smb2_signing_required() {
        assert_eq!(
            parse_smb2_negotiate(REQUIRED),
            Some(SmbInfo {
                dialects: vec![0x0311],
                smb1: false,
                signing_required: true,
                guid: Some("44332211-6655-8877-99aa-bbccddeeff00".into()),
            })
        );
    }

    #[test]
    fn smb2_signing_not_required() {
        let i = parse_smb2_negotiate(NOT_REQUIRED).unwrap();
        assert_eq!(i.dialects, vec![0x0210]);
        assert!(!i.signing_required);
        assert!(!i.smb1);
    }

    #[test]
    fn smb2_without_netbios_header() {
        assert!(
            parse_smb2_negotiate(&REQUIRED[4..])
                .unwrap()
                .signing_required
        );
    }

    #[test]
    fn smb2_rejects_wrong_command_status_or_magic() {
        let mut b = REQUIRED.to_vec();
        b[4 + 12] = 1; // command SESSION_SETUP
        assert_eq!(parse_smb2_negotiate(&b), None);
        let mut b = REQUIRED.to_vec();
        b[4 + 8] = 0x0d; // status != success
        assert_eq!(parse_smb2_negotiate(&b), None);
        assert_eq!(parse_smb2_negotiate(SMB1_ACCEPTED), None);
        assert_eq!(parse_smb2_negotiate(b"garbage garbage garbage"), None);
    }

    #[test]
    fn smb1_rejected() {
        assert!(!smb1_accepted(SMB1_REJECTED));
        assert!(!smb1_accepted(REQUIRED));
        assert!(!smb1_accepted(b""));
    }

    #[test]
    fn smb1_accepted_when_dialect_chosen() {
        assert!(smb1_accepted(SMB1_ACCEPTED));
    }

    fn nbss_len_ok(r: &[u8]) -> bool {
        r[0] == 0
            && (usize::from(r[1]) << 16 | usize::from(r[2]) << 8 | usize::from(r[3])) == r.len() - 4
    }

    #[test]
    fn requests_are_well_formed() {
        let r2 = smb2_negotiate_request();
        assert!(nbss_len_ok(&r2));
        assert_eq!(&r2[4..8], b"\xfeSMB");
        assert_eq!(u16::from_le_bytes([r2[4 + 4], r2[4 + 5]]), 64); // header size
        assert_eq!(u16::from_le_bytes([r2[4 + 12], r2[4 + 13]]), 0); // NEGOTIATE
        assert_eq!(u16::from_le_bytes([r2[4 + 64], r2[4 + 65]]), 36); // body size
        let r1 = smb1_negotiate_request();
        assert!(nbss_len_ok(&r1));
        assert_eq!(&r1[4..8], b"\xffSMB");
        assert_eq!(r1[8], 0x72);
        assert!(r1.windows(11).any(|w| w == b"NT LM 0.12\0"));
    }

    #[test]
    fn smb2_request_negotiate_contexts_are_in_bounds() {
        let r = smb2_negotiate_request();
        let smb = &r[4..];
        let count = u16::from_le_bytes([smb[64 + 2], smb[64 + 3]]) as usize;
        assert_eq!(count, 5);
        let ctx_off =
            u32::from_le_bytes([smb[64 + 28], smb[64 + 29], smb[64 + 30], smb[64 + 31]]) as usize;
        assert_eq!(ctx_off % 8, 0);
        assert!(ctx_off < smb.len());
        assert_eq!(u16::from_le_bytes([smb[ctx_off], smb[ctx_off + 1]]), 1); // PREAUTH_INTEGRITY
        let dlen = u16::from_le_bytes([smb[ctx_off + 2], smb[ctx_off + 3]]) as usize;
        assert_eq!(ctx_off + 8 + dlen, smb.len());
    }

    #[test]
    fn truncation_sweep_never_panics() {
        for f in [REQUIRED, NOT_REQUIRED, SMB1_REJECTED, SMB1_ACCEPTED] {
            for i in 0..=f.len() {
                let _ = parse_smb2_negotiate(&f[..i]);
                let _ = smb1_accepted(&f[..i]);
                let _ = parse_smb2_negotiate(&f[i..]);
                let _ = smb1_accepted(&f[i..]);
            }
        }
        // Truncated responses are never accepted as complete.
        assert_eq!(parse_smb2_negotiate(&REQUIRED[..REQUIRED.len() - 1]), None);
        assert!(!smb1_accepted(&SMB1_ACCEPTED[..40]));
    }
}
