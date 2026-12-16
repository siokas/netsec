//! Minimal, tolerant HTTP/1.x response parser. Redirects are reported, never followed.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::text::sanitize;

const TITLE_MAX: usize = 256;
const HEADER_MAX: usize = 256;
const SCHEME_MAX: usize = 32;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpInfo {
    pub status: u16,
    pub server: Option<String>,
    pub title: Option<String>,
    pub auth_scheme: Option<String>,
    pub location: Option<String>,
    pub password_form: bool,
}

/// The one request sent to HTTP ports.
pub fn http_request(ip: IpAddr) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: netsec\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn status_code(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/")?;
    let sp = rest.iter().position(|&b| b == b' ')?;
    let code = &rest[sp + 1..];
    if code.len() < 3 || !code[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if code.len() > 3 && code[3] != b' ' {
        return None;
    }
    let n = code[..3]
        .iter()
        .fold(0u16, |a, &d| a * 10 + u16::from(d - b'0'));
    (100..=599).contains(&n).then_some(n)
}

fn title(body: &[u8], lower: &[u8]) -> Option<String> {
    let mut from = 0;
    let open = loop {
        let o = from + find(&lower[from..], b"<title")?;
        match lower.get(o + 6) {
            Some(c) if *c == b'>' || c.is_ascii_whitespace() => break o,
            Some(_) => from = o + 6,
            None => return None,
        }
    };
    let gt = open + find(&lower[open..], b">")?;
    let close = gt + 1 + find(&lower[gt + 1..], b"</title")?;
    let words: Vec<&[u8]> = body[gt + 1..close]
        .split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty())
        .collect();
    let t = sanitize(&words.join(&b' '), TITLE_MAX);
    (!t.is_empty()).then_some(t)
}

/// Parse a (possibly truncated) HTTP response. `None` unless it starts with a valid status line.
pub fn parse_http(resp: &[u8]) -> Option<HttpInfo> {
    let (head, body) = match (find(resp, b"\r\n\r\n"), find(resp, b"\n\n")) {
        (Some(a), Some(b)) if b < a => (&resp[..b], &resp[b + 2..]),
        (Some(a), _) => (&resp[..a], &resp[a + 4..]),
        (None, Some(b)) => (&resp[..b], &resp[b + 2..]),
        (None, None) => (resp, &resp[resp.len()..]),
    };
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status = status_code(lines.next()?)?;
    let (mut server, mut auth_scheme, mut location) = (None, None, None);
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = line[..colon].trim_ascii().to_ascii_lowercase();
        let value = line[colon + 1..].trim_ascii();
        match name.as_slice() {
            b"server" if server.is_none() => server = Some(sanitize(value, HEADER_MAX)),
            b"location" if location.is_none() => location = Some(sanitize(value, HEADER_MAX)),
            b"www-authenticate" if auth_scheme.is_none() => {
                let end = value
                    .iter()
                    .position(|&b| b.is_ascii_whitespace() || b == b',')
                    .unwrap_or(value.len());
                auth_scheme = Some(sanitize(&value[..end], SCHEME_MAX));
            }
            _ => {}
        }
    }
    let lower = body.to_ascii_lowercase();
    // Whitespace removed, so `type = "password"` matches too.
    let compact: Vec<u8> = lower
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let password_form = [
        &b"type=\"password\""[..],
        b"type='password'",
        b"type=password",
    ]
    .iter()
    .any(|p| find(&compact, p).is_some());
    Some(HttpInfo {
        status,
        server,
        title: title(body, &lower),
        auth_scheme,
        location,
        password_form,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_title_and_server() {
        let b = include_bytes!("../../tests/fixtures/http_title_and_server");
        let h = parse_http(b).unwrap();
        assert_eq!(h.status, 200);
        assert_eq!(h.server.as_deref(), Some("lighttpd/1.4"));
        assert_eq!(h.title.as_deref(), Some("Router Login"));
        assert!(h.password_form);
        assert_eq!(h.auth_scheme, None);
        assert_eq!(h.location, None);
    }

    #[test]
    fn http_basic_auth() {
        let b = include_bytes!("../../tests/fixtures/http_basic_auth");
        let h = parse_http(b).unwrap();
        assert_eq!(h.status, 401);
        assert_eq!(h.auth_scheme.as_deref(), Some("Basic"));
        assert_eq!(h.location.as_deref(), Some("/login"));
        assert!(!h.password_form);
        assert_eq!(h.title, None);
    }

    #[test]
    fn http_garbage_is_none() {
        let b = include_bytes!("../../tests/fixtures/http_garbage");
        assert_eq!(parse_http(b), None);
        assert_eq!(parse_http(b""), None);
        assert_eq!(parse_http(b"HTTP/1.1 abc OK\r\n\r\n"), None);
        assert_eq!(parse_http(b"HTTP/1.1 999 Nope\r\n\r\n"), None);
        assert_eq!(parse_http(b"SSH-2.0-OpenSSH\r\n"), None);
    }

    #[test]
    fn title_is_capped_and_sanitized() {
        let mut r = b"HTTP/1.1 200 OK\r\n\r\n<title>".to_vec();
        r.extend_from_slice(&[b'T'; 1000]);
        r.extend_from_slice(b"</title>");
        assert_eq!(parse_http(&r).unwrap().title.unwrap().len(), 256);
        let r = b"HTTP/1.1 200 OK\r\n\r\n<title>a\x00b\xffc</title>";
        assert_eq!(parse_http(r).unwrap().title.as_deref(), Some("a.b.c"));
    }

    #[test]
    fn unterminated_title_and_headers_only() {
        let r = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n<title>never closed";
        assert_eq!(parse_http(r).unwrap().title, None);
        let r = b"HTTP/1.1 302 Found\r\nSERVER: nginx\r\nLocation: https://10.0.0.1/\r\n";
        let h = parse_http(r).unwrap();
        assert_eq!(h.status, 302);
        assert_eq!(h.server.as_deref(), Some("nginx"));
        assert_eq!(h.location.as_deref(), Some("https://10.0.0.1/"));
    }

    #[test]
    fn title_tag_prefix_and_spaced_password_attr() {
        let r = b"HTTP/1.1 200 OK\r\n\r\n<titlebar>x</titlebar><title>Real</title>";
        assert_eq!(parse_http(r).unwrap().title.as_deref(), Some("Real"));
        let r = b"HTTP/1.1 200 OK\r\n\r\n<titlebar>x</titlebar>";
        assert_eq!(parse_http(r).unwrap().title, None);
        for attr in [
            "type = \"password\"",
            "type ='password'",
            "TYPE=\"Password\"",
        ] {
            let r = format!("HTTP/1.1 200 OK\r\n\r\n<input {attr}>");
            assert!(parse_http(r.as_bytes()).unwrap().password_form, "{attr}");
        }
        let r = b"HTTP/1.1 200 OK\r\n\r\n<input type=\"text\">";
        assert!(!parse_http(r).unwrap().password_form);
    }

    #[test]
    fn bearer_and_digest_schemes() {
        let r = b"HTTP/1.1 401 U\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\"\r\n\r\n";
        assert_eq!(
            parse_http(r).unwrap().auth_scheme.as_deref(),
            Some("Digest")
        );
    }

    #[test]
    fn request_is_exact() {
        let ip: std::net::IpAddr = "192.168.1.10".parse().unwrap();
        assert_eq!(
            http_request(ip),
            b"GET / HTTP/1.1\r\nHost: 192.168.1.10\r\nUser-Agent: netsec\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn truncation_sweep_never_panics() {
        for name in [
            &include_bytes!("../../tests/fixtures/http_title_and_server")[..],
            &include_bytes!("../../tests/fixtures/http_basic_auth")[..],
            &include_bytes!("../../tests/fixtures/http_garbage")[..],
        ] {
            for i in 0..=name.len() {
                let _ = parse_http(&name[..i]);
                let _ = parse_http(&name[i..]);
            }
        }
    }
}
