//! JA4 TLS client fingerprint (FoxIO, BSD-3-Clause spec), computed from the
//! fields kept in [`ClientHelloInfo`].
//!
//! Format: `{t|q}{version}{d|i}{ciphers:02}{extensions:02}{alpn}_{b}_{c}` where
//! `b` is the truncated SHA-256 of the sorted cipher list and `c` of the
//! sorted extension list (without SNI and ALPN) followed by the signature
//! algorithms in wire order. GREASE values are ignored everywhere.

use super::tls::{ClientHelloInfo, is_grease};
use sha2::{Digest, Sha256};
use std::fmt::Write;

const EXT_SNI: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;

fn version_code(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// First 12 hex characters of SHA-256 over `s`, or twelve zeros when `s` is empty.
fn hash12(s: &str) -> String {
    if s.is_empty() {
        return "0".repeat(12);
    }
    let d = Sha256::digest(s.as_bytes());
    let mut out = String::with_capacity(12);
    for b in &d[..6] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_list(v: &[u16]) -> String {
    let mut out = String::with_capacity(v.len() * 5);
    for (i, x) in v.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{x:04x}");
    }
    out
}

fn alpn_code(alpn: Option<&str>) -> String {
    let Some(a) = alpn.map(str::as_bytes).filter(|a| !a.is_empty()) else {
        return "00".into();
    };
    let (first, last) = (a[0], a[a.len() - 1]);
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", first as char, last as char)
    } else {
        // Spec: non-alphanumeric → first char of the first byte's hex and last
        // char of the last byte's hex.
        let f = format!("{first:02x}");
        let l = format!("{last:02x}");
        format!("{}{}", &f[..1], &l[1..])
    }
}

/// Computes the JA4 fingerprint. `quic` selects the `q` prefix.
pub fn ja4(ch: &ClientHelloInfo, quic: bool) -> String {
    let ciphers: Vec<u16> = ch
        .ciphers
        .iter()
        .copied()
        .filter(|c| !is_grease(*c))
        .collect();
    let exts: Vec<u16> = ch
        .extensions
        .iter()
        .copied()
        .filter(|e| !is_grease(*e))
        .collect();
    let sni = if exts.contains(&EXT_SNI) { 'd' } else { 'i' };
    let a = format!(
        "{}{}{}{:02}{:02}{}",
        if quic { 'q' } else { 't' },
        version_code(ch.max_version),
        sni,
        ciphers.len().min(99),
        exts.len().min(99),
        alpn_code(ch.alpn.first().map(String::as_str)),
    );

    let mut sorted_c = ciphers;
    sorted_c.sort_unstable();
    let b = hash12(&hex_list(&sorted_c));

    let mut sorted_e: Vec<u16> = exts
        .into_iter()
        .filter(|e| *e != EXT_SNI && *e != EXT_ALPN)
        .collect();
    sorted_e.sort_unstable();
    let sigs: Vec<u16> = ch
        .sig_algs
        .iter()
        .copied()
        .filter(|s| !is_grease(*s))
        .collect();
    let c_input = if sorted_e.is_empty() {
        String::new()
    } else if sigs.is_empty() {
        hex_list(&sorted_e)
    } else {
        format!("{}_{}", hex_list(&sorted_e), hex_list(&sigs))
    };
    format!("{a}_{b}_{}", hash12(&c_input))
}

/// Cheap syntactic check for user-supplied JA4 strings (rules).
pub fn is_valid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('_').collect();
    parts.len() == 3
        && parts[0].len() == 10
        && parts[0].is_ascii()
        && parts[0].bytes().all(|b| b.is_ascii_alphanumeric())
        && parts[1..]
            .iter()
            .all(|p| p.len() == 12 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use smallvec::smallvec;

    #[test]
    fn hash_of_known_string() {
        // Checked with: printf 1301,1302,1303 | shasum -a 256
        assert_eq!(hash12("1301,1302,1303"), "55b375c5d22e");
        assert_eq!(hash12(""), "000000000000");
    }

    fn sha_prefix(s: &str) -> String {
        let d = Sha256::digest(s.as_bytes());
        d[..6].iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn builds_all_three_parts() {
        let ch = ClientHelloInfo {
            sni: Some("example.com".into()),
            alpn: smallvec!["h2".into(), "http/1.1".into()],
            max_version: 0x0304,
            ciphers: vec![0x0a0a, 0x1302, 0x1301, 0x1303],
            extensions: vec![0x1a1a, 0x0000, 0x0010, 0x002b, 0x000d, 0x000a],
            sig_algs: vec![0x0403, 0x0804, 0x0401],
        };
        let fp = ja4(&ch, false);
        assert!(fp.starts_with("t13d0305h2_"), "{fp}");
        let parts: Vec<&str> = fp.split('_').collect();
        assert_eq!(parts[1], sha_prefix("1301,1302,1303"));
        assert_eq!(parts[2], sha_prefix("000a,000d,002b_0403,0804,0401"));
        assert!(is_valid(&fp));
    }

    #[test]
    fn no_sni_no_alpn() {
        let ch = ClientHelloInfo {
            max_version: 0x0303,
            ciphers: vec![0xc02f],
            extensions: vec![0x000b],
            ..Default::default()
        };
        let fp = ja4(&ch, false);
        assert!(fp.starts_with("t12i010100_"), "{fp}");
        assert!(fp.ends_with(&sha_prefix("000b")));
    }

    #[test]
    fn alpn_non_alnum_uses_hex() {
        assert_eq!(alpn_code(Some("h2")), "h2");
        assert_eq!(alpn_code(Some("http/1.1")), "h1");
        assert_eq!(alpn_code(None), "00");
        // '*' = 0x2a, '!' = 0x21 → "2" + "1"
        let odd = String::from_utf8(vec![b'*', b'x', b'!']).unwrap();
        assert_eq!(alpn_code(Some(&odd)), "21");
    }

    #[test]
    fn validation() {
        assert!(is_valid("t13d1516h2_8daaf6152771_b186095e22b6"));
        assert!(!is_valid("t13d1516h2_8daaf6152771"));
        assert!(!is_valid("t13d1516h2_8daaf615277z_b186095e22b6"));
    }
}
