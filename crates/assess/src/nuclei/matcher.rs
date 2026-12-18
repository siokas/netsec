//! Reply parsing for the Nuclei check: status line, headers and a (de-chunked) body.

/// One HTTP reply, as text. Bytes that are not UTF-8 are replaced, never rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    /// Status line and headers.
    pub header: String,
    pub body: String,
    pub(super) all: String,
    pub(super) header_lc: String,
    pub(super) body_lc: String,
    pub(super) all_lc: String,
}

impl Reply {
    pub fn new(status: u16, header: String, body: String) -> Self {
        let all = format!("{header}\r\n\r\n{body}");
        Self {
            status,
            header_lc: header.to_lowercase(),
            body_lc: body.to_lowercase(),
            all_lc: all.to_lowercase(),
            all,
            header,
            body,
        }
    }
}

/// Parses a raw HTTP/1.x reply. `None` when there is no status line. A reply cut short (the
/// read cap, a deadline) is parsed as far as it goes.
pub fn parse_reply(raw: &[u8]) -> Option<Reply> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match split {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &raw[raw.len()..]),
    };
    let header = String::from_utf8_lossy(head).into_owned();
    let status: u16 = header
        .split("\r\n")
        .next()?
        .strip_prefix("HTTP/")?
        .split(' ')
        .nth(1)?
        .parse()
        .ok()?;
    let chunked = header.split("\r\n").skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let body = if chunked {
        dechunk(body)
    } else {
        body.to_vec()
    };
    Some(Reply::new(
        status,
        header,
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

/// Decodes a chunked body. Stops at the first thing it cannot read and keeps what it has.
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    while let Some(eol) = b.windows(2).position(|w| w == b"\r\n") {
        let line = String::from_utf8_lossy(&b[..eol]);
        let hex = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(hex, 16) else {
            break;
        };
        b = &b[eol + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(b.len());
        out.extend_from_slice(&b[..take]);
        if take < size {
            break;
        }
        b = &b[take..];
        b = b.strip_prefix(b"\r\n").unwrap_or(b);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_reply() {
        let r = parse_reply(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\nhello").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header, "HTTP/1.1 200 OK\r\nServer: x");
        assert_eq!(r.body, "hello");
    }

    #[test]
    fn headers_only_reply() {
        let r = parse_reply(b"HTTP/1.0 404 Not Found\r\nServer: x").unwrap();
        assert_eq!((r.status, r.body.as_str()), (404, ""));
    }

    #[test]
    fn chunked_reply() {
        let r = parse_reply(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=1\r\npedia\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.body, "Wikipedia");
    }

    #[test]
    fn chunked_cut_short_keeps_what_was_read() {
        let r = parse_reply(
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n4\r\nWiki\r\n9\r\nped",
        )
        .unwrap();
        assert_eq!(r.body, "Wikiped");
        let r =
            parse_reply(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc").unwrap();
        assert_eq!(r.body, "");
    }

    #[test]
    fn garbage_is_none() {
        assert!(parse_reply(b"").is_none());
        assert!(parse_reply(b"SSH-2.0-OpenSSH_9.6\r\n").is_none());
        assert!(parse_reply(b"HTTP/1.1 abc\r\n\r\n").is_none());
    }

    #[test]
    fn invalid_utf8_does_not_panic() {
        let r = parse_reply(b"HTTP/1.1 200 OK\r\nX: \xff\r\n\r\n\xff\xfeok\xc3").unwrap();
        assert!(r.body.contains("ok"));
    }
}
