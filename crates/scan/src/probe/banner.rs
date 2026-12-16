//! Identify a service from the first bytes it sends.

use super::Service;
use super::text::sanitize;

/// Longest version string kept.
const VERSION_MAX: usize = 256;

fn first_line(b: &[u8]) -> &[u8] {
    let end = b
        .iter()
        .position(|&c| c == b'\r' || c == b'\n')
        .unwrap_or(b.len());
    &b[..end]
}

fn version(s: &[u8]) -> Option<String> {
    let v = sanitize(s.trim_ascii(), VERSION_MAX);
    (!v.is_empty()).then_some(v)
}

/// [`identify_banner`] plus port knowledge: a `220` greeting on a mail port is SMTP, whatever
/// the greeting text says.
pub fn identify_banner_for_port(port: u16, b: &[u8]) -> (Service, Option<String>) {
    let (svc, v) = identify_banner(b);
    if svc == Service::Ftp && matches!(port, 25 | 465 | 587) {
        return (Service::Smtp, v);
    }
    (svc, v)
}

/// Guess the service (and its version text) from a server-first banner.
pub fn identify_banner(b: &[u8]) -> (Service, Option<String>) {
    // MySQL handshake: 3-byte length, sequence 0, protocol 10, NUL-terminated version.
    if b.len() > 5 && b[3] == 0 && b[4] == 0x0a && b[5].is_ascii_digit() {
        let end = b[5..]
            .iter()
            .position(|&c| c == 0)
            .map_or(b.len(), |p| 5 + p);
        return (Service::Mysql, version(&b[5..end]));
    }
    // Telnet option negotiation: IAC WILL/WONT/DO/DONT.
    if b.len() >= 3 && b[0] == 0xff && (251..=254).contains(&b[1]) {
        return (Service::Telnet, None);
    }
    let line = first_line(b);
    if let Some(rest) = line.strip_prefix(b"SSH-") {
        let v = rest.iter().position(|&c| c == b'-').map(|p| &rest[p + 1..]);
        return (Service::Ssh, v.and_then(version));
    }
    if let Some(rest) = line.strip_prefix(b"RFB ") {
        return (Service::Vnc, version(rest));
    }
    if line.starts_with(b"HTTP/") {
        return (Service::Http, None);
    }
    if let Some(rest) = line.strip_prefix(b"220")
        && (rest.is_empty() || rest[0] == b' ' || rest[0] == b'-')
    {
        let text = rest.get(1..).unwrap_or(&[]).trim_ascii();
        let svc = if text.to_ascii_lowercase().windows(4).any(|w| w == b"smtp") {
            Service::Smtp
        } else {
            Service::Ftp
        };
        let text = text
            .strip_prefix(b"(")
            .and_then(|t| t.strip_suffix(b")"))
            .unwrap_or(text);
        return (svc, version(text));
    }
    if let Some(rest) = line.strip_prefix(b"+OK") {
        return (Service::Pop3, version(rest));
    }
    if let Some(rest) = line.strip_prefix(b"* OK") {
        return (Service::Imap, version(rest));
    }
    (Service::Unknown, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_banner() {
        let b = include_bytes!("../../tests/fixtures/ssh_banner");
        assert_eq!(
            identify_banner(b),
            (Service::Ssh, Some("OpenSSH_9.6p1 Ubuntu-3ubuntu13".into()))
        );
    }

    #[test]
    fn ftp_banner() {
        let b = include_bytes!("../../tests/fixtures/ftp_banner");
        assert_eq!(
            identify_banner(b),
            (Service::Ftp, Some("vsFTPd 3.0.5".into()))
        );
    }

    #[test]
    fn smtp_by_port() {
        let g = b"220 mx.example.net ready\r\n";
        assert_eq!(identify_banner_for_port(587, g).0, Service::Smtp);
        assert_eq!(identify_banner_for_port(25, g).0, Service::Smtp);
        assert_eq!(identify_banner_for_port(21, g).0, Service::Ftp);
        assert_eq!(
            identify_banner_for_port(25, b"SSH-2.0-x\r\n").0,
            Service::Ssh
        );
    }

    #[test]
    fn rfb_banner() {
        let b = include_bytes!("../../tests/fixtures/rfb_banner");
        assert_eq!(identify_banner(b), (Service::Vnc, Some("003.008".into())));
    }

    #[test]
    fn other_banners() {
        let s = |b: &[u8]| identify_banner(b).0;
        assert_eq!(s(b"220 mail.example.com ESMTP Postfix\r\n"), Service::Smtp);
        assert_eq!(s(b"220 ProFTPD Server ready.\r\n"), Service::Ftp);
        assert_eq!(s(b"+OK Dovecot ready.\r\n"), Service::Pop3);
        assert_eq!(s(b"* OK [CAPABILITY IMAP4rev1] ready\r\n"), Service::Imap);
        assert_eq!(s(b"HTTP/1.1 400 Bad Request\r\n"), Service::Http);
        assert_eq!(s(&[0xff, 0xfd, 0x18, 0xff, 0xfd, 0x20]), Service::Telnet);
        assert_eq!(s(b"hello"), Service::Unknown);
        assert_eq!(s(b""), Service::Unknown);
        assert_eq!(
            identify_banner(b"+OK Dovecot ready.\r\n").1.as_deref(),
            Some("Dovecot ready.")
        );
        let mut my = vec![0x4a, 0, 0, 0, 0x0a];
        my.extend_from_slice(b"8.0.36\0\x01\x02\x03");
        assert_eq!(
            identify_banner(&my),
            (Service::Mysql, Some("8.0.36".into()))
        );
    }

    #[test]
    fn version_is_sanitized_and_capped() {
        let mut b = b"SSH-2.0-".to_vec();
        b.extend_from_slice(&[b'x'; 5000]);
        b.extend_from_slice(b"\x00\xff\r\n");
        let (svc, v) = identify_banner(&b);
        assert_eq!(svc, Service::Ssh);
        assert!(v.unwrap().len() <= 256);
        let (_, v) = identify_banner(b"SSH-2.0-a\x00b\xffc\r\n");
        assert_eq!(v.as_deref(), Some("a.b.c"));
    }

    #[test]
    fn never_panics_on_garbage() {
        let all: Vec<u8> = (0..=255u8).collect();
        for i in 0..all.len() {
            let _ = identify_banner(&all[i..]);
            let _ = identify_banner(&all[..i]);
        }
        for p in [
            &b"SSH-"[..],
            b"220",
            b"220 ",
            b"RFB ",
            b"+OK",
            b"* OK",
            &[0, 0, 0, 0, 0x0a],
        ] {
            let _ = identify_banner(p);
        }
    }
}
