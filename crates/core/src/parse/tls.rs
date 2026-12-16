//! TLS ClientHello / ServerHello extraction.
//!
//! The caller passes the in-order TCP byte stream it has reassembled so far
//! (bounded, see [`MAX_HELLO_STREAM`]). We walk TLS records, join handshake
//! fragments and hand the complete first handshake message to `tls-parser`.

use smallvec::SmallVec;
use std::borrow::Cow;
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_client_hello_extensions,
    parse_tls_message_handshake, parse_tls_server_hello_extensions,
};

/// Upper bound on bytes buffered per direction while waiting for a hello.
pub const MAX_HELLO_STREAM: usize = 16 * 1024;

const CONTENT_HANDSHAKE: u8 = 0x16;
const MAX_RECORD: usize = 16384 + 2048;

#[derive(Debug, PartialEq, Eq)]
pub enum Extract<'a> {
    /// Not a TLS handshake stream; stop looking.
    NotTls,
    /// Looks like TLS but more bytes are needed.
    NeedMore,
    /// First complete handshake message (type + length + body).
    Done(Cow<'a, [u8]>),
}

/// Quick check on the first bytes of a stream.
pub fn looks_like_tls(stream: &[u8]) -> bool {
    stream.len() >= 3 && stream[0] == CONTENT_HANDSHAKE && stream[1] == 3 && stream[2] <= 4
}

/// Collects the first handshake message from a stream of TLS records.
pub fn extract_handshake(stream: &[u8]) -> Extract<'_> {
    let mut pos = 0;
    let mut joined: Option<Vec<u8>> = None;
    let mut first: &[u8] = &[];
    loop {
        let Some(hdr) = stream.get(pos..pos + 5) else {
            return Extract::NeedMore;
        };
        if hdr[0] != CONTENT_HANDSHAKE || hdr[1] != 3 {
            return Extract::NotTls;
        }
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if len == 0 || len > MAX_RECORD {
            return Extract::NotTls;
        }
        let Some(frag) = stream.get(pos + 5..pos + 5 + len) else {
            return Extract::NeedMore;
        };
        pos += 5 + len;
        let msg: &[u8] = match &mut joined {
            None if first.is_empty() => {
                first = frag;
                first
            }
            None => {
                let mut v = Vec::with_capacity(first.len() + frag.len());
                v.extend_from_slice(first);
                v.extend_from_slice(frag);
                joined = Some(v);
                joined.as_deref().unwrap_or_default()
            }
            Some(v) => {
                v.extend_from_slice(frag);
                v
            }
        };
        if msg.len() >= 4 {
            let need =
                4 + (usize::from(msg[1]) << 16 | usize::from(msg[2]) << 8 | usize::from(msg[3]));
            if msg.len() >= need {
                return Extract::Done(match joined {
                    None => Cow::Borrowed(&first[..need]),
                    Some(mut v) => {
                        v.truncate(need);
                        Cow::Owned(v)
                    }
                });
            }
            if need > MAX_HELLO_STREAM {
                return Extract::NotTls;
            }
        }
    }
}

/// What we keep from a ClientHello.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: SmallVec<[String; 2]>,
    /// Highest non-GREASE version offered (supported_versions, else legacy).
    pub max_version: u16,
    /// Raw fields kept for JA4 (in wire order, GREASE included).
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub sig_algs: Vec<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerHelloInfo {
    pub version: u16,
    pub alpn: Option<String>,
}

/// GREASE values (RFC 8701) are 0x?A?A with equal bytes.
pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

pub fn version_str(v: u16) -> Option<&'static str> {
    Some(match v {
        0x0304 => "1.3",
        0x0303 => "1.2",
        0x0302 => "1.1",
        0x0301 => "1.0",
        0x0300 => "SSL3",
        _ => return None,
    })
}

/// Raw extension type codes, in order (tls-parser's typed view drops unknown ones).
fn extension_types(mut ext: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    while ext.len() >= 4 {
        let ty = u16::from_be_bytes([ext[0], ext[1]]);
        let len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        out.push(ty);
        ext = ext.get(4 + len..).unwrap_or_default();
    }
    out
}

/// Parses a complete handshake message as a ClientHello.
pub fn parse_client_hello(msg: &[u8]) -> Option<ClientHelloInfo> {
    let (_, TlsMessage::Handshake(TlsMessageHandshake::ClientHello(ch))) =
        parse_tls_message_handshake(msg).ok()?
    else {
        return None;
    };
    let mut info = ClientHelloInfo {
        max_version: ch.version.0,
        ciphers: ch.ciphers.iter().map(|c| c.0).collect(),
        ..Default::default()
    };
    if let Some(ext) = ch.ext {
        info.extensions = extension_types(ext);
        if let Ok((_, exts)) = parse_tls_client_hello_extensions(ext) {
            for e in exts {
                match e {
                    TlsExtension::SNI(names) => {
                        info.sni = names
                            .iter()
                            .find(|(ty, _)| ty.0 == 0)
                            .and_then(|(_, n)| clean_hostname(n));
                    }
                    TlsExtension::ALPN(protos) => {
                        info.alpn = protos.iter().filter_map(|p| printable(p)).collect();
                    }
                    TlsExtension::SupportedVersions(vs) => {
                        if let Some(v) = vs.iter().map(|v| v.0).filter(|v| !is_grease(*v)).max() {
                            info.max_version = v;
                        }
                    }
                    TlsExtension::SignatureAlgorithms(algs) => info.sig_algs = algs,
                    _ => {}
                }
            }
        }
    }
    Some(info)
}

/// Parses a complete handshake message as a ServerHello.
pub fn parse_server_hello(msg: &[u8]) -> Option<ServerHelloInfo> {
    let (_, TlsMessage::Handshake(TlsMessageHandshake::ServerHello(sh))) =
        parse_tls_message_handshake(msg).ok()?
    else {
        return None;
    };
    let mut info = ServerHelloInfo {
        version: sh.version.0,
        alpn: None,
    };
    if let Some(ext) = sh.ext
        && let Ok((_, exts)) = parse_tls_server_hello_extensions(ext)
    {
        for e in exts {
            match e {
                TlsExtension::SupportedVersions(vs) => {
                    if let Some(v) = vs.first() {
                        info.version = v.0;
                    }
                }
                TlsExtension::ALPN(p) => info.alpn = p.first().and_then(|p| printable(p)),
                _ => {}
            }
        }
    }
    Some(info)
}

fn printable(b: &[u8]) -> Option<String> {
    (!b.is_empty() && b.len() <= 255 && b.iter().all(|c| c.is_ascii_graphic()))
        .then(|| String::from_utf8_lossy(b).into_owned())
}

/// Accepts only plausible DNS hostnames, lower-cased. Packet data is untrusted.
pub fn clean_hostname(b: &[u8]) -> Option<String> {
    let ok = !b.is_empty()
        && b.len() <= 253
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'));
    ok.then(|| {
        String::from_utf8_lossy(b)
            .trim_end_matches('.')
            .to_ascii_lowercase()
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Minimal TLS 1.3-style ClientHello record with SNI, ALPN and
    /// supported_versions (including a GREASE value).
    pub fn client_hello_record(sni: &str, alpn: &[&str], pad: usize) -> Vec<u8> {
        let mut ext = Vec::new();
        // server_name
        let name = sni.as_bytes();
        let mut sn = Vec::new();
        sn.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sn.push(0);
        sn.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sn.extend_from_slice(name);
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(sn.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sn);
        // ALPN
        let mut al = Vec::new();
        for p in alpn {
            al.push(p.len() as u8);
            al.extend_from_slice(p.as_bytes());
        }
        ext.extend_from_slice(&[0, 16]);
        ext.extend_from_slice(&((al.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(al.len() as u16).to_be_bytes());
        ext.extend_from_slice(&al);
        // supported_versions: GREASE, 1.3, 1.2
        ext.extend_from_slice(&[0, 43, 0, 7, 6, 0x5a, 0x5a, 3, 4, 3, 3]);
        // padding extension (21) to simulate large post-quantum hellos
        ext.extend_from_slice(&[0, 21]);
        ext.extend_from_slice(&(pad as u16).to_be_bytes());
        ext.extend(std::iter::repeat_n(0u8, pad));

        let mut body = vec![3, 3];
        body.extend_from_slice(&[7u8; 32]); // random
        body.push(0); // session id
        body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x0a, 0x0a]); // ciphers incl. GREASE
        body.extend_from_slice(&[1, 0]); // compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![1];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_synthetic_client_hello() {
        let rec = client_hello_record("Www.Example.COM", &["h2", "http/1.1"], 10);
        let Extract::Done(msg) = extract_handshake(&rec) else {
            panic!()
        };
        let ch = parse_client_hello(&msg).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("www.example.com"));
        assert_eq!(ch.alpn.as_slice(), ["h2", "http/1.1"]);
        assert_eq!(ch.max_version, 0x0304);
        assert_eq!(ch.extensions, vec![0, 16, 43, 21]);
        assert_eq!(ch.ciphers, vec![0x1301, 0x0a0a]);
    }

    #[test]
    fn needs_more_until_complete() {
        let rec = client_hello_record("a.example", &[], 3000);
        for cut in [0, 3, 5, 100, rec.len() - 1] {
            assert_eq!(
                extract_handshake(&rec[..cut]),
                Extract::NeedMore,
                "cut {cut}"
            );
        }
        assert!(matches!(
            extract_handshake(&rec),
            Extract::Done(Cow::Borrowed(_))
        ));
    }

    #[test]
    fn joins_handshake_split_across_records() {
        let rec = client_hello_record("split.example", &["h2"], 500);
        let hs = &rec[5..];
        let (a, b) = hs.split_at(200);
        let mut stream = Vec::new();
        for part in [a, b] {
            stream.extend_from_slice(&[0x16, 3, 3]);
            stream.extend_from_slice(&(part.len() as u16).to_be_bytes());
            stream.extend_from_slice(part);
        }
        let Extract::Done(msg) = extract_handshake(&stream) else {
            panic!()
        };
        assert!(matches!(msg, Cow::Owned(_)));
        assert_eq!(
            parse_client_hello(&msg).unwrap().sni.as_deref(),
            Some("split.example")
        );
    }

    #[test]
    fn non_tls_is_rejected() {
        assert_eq!(
            extract_handshake(b"GET / HTTP/1.1\r\n\r\n"),
            Extract::NotTls
        );
        assert!(!looks_like_tls(b"SSH-2.0"));
    }

    #[test]
    fn hostname_cleaning() {
        assert_eq!(clean_hostname(b"Example.com."), Some("example.com".into()));
        assert_eq!(clean_hostname(b"bad\nname"), None);
        assert_eq!(clean_hostname(b""), None);
    }

    #[test]
    fn grease() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa) && !is_grease(0x0304) && !is_grease(0x0a1a));
    }
}
