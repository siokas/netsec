//! Passive HTTP/1.1 exchange observer. Fed copies of relayed bytes; never
//! modifies the relay. Memory is bounded: per message at most 64 KiB of header
//! bytes and 16 KiB of raw body are kept, full sizes are only counted.

use std::collections::VecDeque;

use crate::body::{CAP, Preview, preview};

const HEAD_CAP: usize = 64 * 1024;
// One byte beyond the preview cap, so `preview` can tell the input was cut.
const BODY_KEEP: usize = CAP + 1;
const MAX_HEADERS: usize = 256;
const LINE_CAP: usize = 8 * 1024;
const MAX_PENDING: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeState {
    Complete,
    Partial,
    Unparsed,
}

#[derive(Clone, PartialEq)]
pub struct Exchange {
    pub id: u64,
    pub app_key: String,
    pub app_name: String,
    pub pid: i32,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub target: String,
    pub status: Option<u16>,
    pub req_headers: Vec<(String, String)>,
    pub resp_headers: Vec<(String, String)>,
    pub req_size: u64,
    pub resp_size: u64,
    pub started_ms: i64,
    pub duration_ms: Option<u32>,
    pub req_preview: Preview,
    pub resp_preview: Preview,
    pub req_truncated: bool,
    pub resp_truncated: bool,
    pub state: ExchangeState,
}

impl std::fmt::Debug for Exchange {
    /// Never prints header values or body content (credentials, decrypted data).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = |h: &[(String, String)]| h.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
        f.debug_struct("Exchange")
            .field("id", &self.id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("status", &self.status)
            .field("req_size", &self.req_size)
            .field("resp_size", &self.resp_size)
            .field("state", &self.state)
            .field("req_header_names", &names(&self.req_headers))
            .field("resp_header_names", &names(&self.resp_headers))
            .field("req_preview", &self.req_preview)
            .field("resp_preview", &self.resp_preview)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    None,
    Length(u64),
    Chunked,
    UntilClose,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chunk {
    Size,
    Data,
    DataEnd(u8),
    Trailer,
}

/// Raw body kept for preview plus a full-size counter.
#[derive(Clone, Default)]
struct Acc {
    kept: Vec<u8>,
    size: u64,
}

impl Acc {
    fn push(&mut self, b: &[u8]) {
        self.size += b.len() as u64;
        let room = BODY_KEEP.saturating_sub(self.kept.len());
        self.kept.extend_from_slice(&b[..b.len().min(room)]);
    }
}

struct BodyState {
    kind: Kind,
    remaining: u64,
    chunk: Chunk,
    line: Vec<u8>,
}

impl BodyState {
    fn new(kind: Kind) -> Self {
        let remaining = if let Kind::Length(n) = kind { n } else { 0 };
        Self {
            kind,
            remaining,
            chunk: Chunk::Size,
            line: Vec::new(),
        }
    }

    fn finished_at_start(&self) -> bool {
        matches!(self.kind, Kind::None | Kind::Length(0))
    }

    /// Consume from `data`. Returns (consumed, done) or Err on a framing error.
    fn step(&mut self, data: &[u8], acc: &mut Acc) -> Result<(usize, bool), ()> {
        match self.kind {
            Kind::None => Ok((0, true)),
            Kind::Length(_) => {
                let take = (self.remaining.min(data.len() as u64)) as usize;
                acc.push(&data[..take]);
                self.remaining -= take as u64;
                Ok((take, self.remaining == 0))
            }
            Kind::UntilClose => {
                acc.push(data);
                Ok((data.len(), false))
            }
            Kind::Chunked => self.step_chunked(data, acc),
        }
    }

    fn step_chunked(&mut self, data: &[u8], acc: &mut Acc) -> Result<(usize, bool), ()> {
        let mut i = 0;
        while i < data.len() {
            match self.chunk {
                Chunk::Size | Chunk::Trailer => {
                    let b = data[i];
                    i += 1;
                    if b != b'\n' {
                        if self.line.len() >= LINE_CAP {
                            return Err(());
                        }
                        self.line.push(b);
                        continue;
                    }
                    let line = std::mem::take(&mut self.line);
                    let line = line.strip_suffix(b"\r").unwrap_or(&line);
                    if self.chunk == Chunk::Trailer {
                        if line.is_empty() {
                            return Ok((i, true));
                        }
                        continue;
                    }
                    let digits = line.split(|&c| c == b';').next().unwrap_or(&[]);
                    let digits = std::str::from_utf8(digits).map_err(|_| ())?.trim();
                    if digits.is_empty()
                        || digits.len() > 16
                        || !digits.bytes().all(|c| c.is_ascii_hexdigit())
                    {
                        return Err(());
                    }
                    let n = u64::from_str_radix(digits, 16).map_err(|_| ())?;
                    if n == 0 {
                        self.chunk = Chunk::Trailer;
                    } else {
                        self.remaining = n;
                        self.chunk = Chunk::Data;
                    }
                }
                Chunk::Data => {
                    let take = (self.remaining.min((data.len() - i) as u64)) as usize;
                    acc.push(&data[i..i + take]);
                    i += take;
                    self.remaining -= take as u64;
                    if self.remaining == 0 {
                        self.chunk = Chunk::DataEnd(0);
                    }
                }
                Chunk::DataEnd(seen) => {
                    let b = data[i];
                    i += 1;
                    match (seen, b) {
                        (0, b'\r') => self.chunk = Chunk::DataEnd(1),
                        (_, b'\n') => self.chunk = Chunk::Size,
                        _ => return Err(()),
                    }
                }
            }
        }
        Ok((i, false))
    }
}

type Headers = Vec<(String, String)>;

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Split a head block (ending in CRLFCRLF) into start line and headers.
fn parse_head(head: &[u8]) -> Result<(String, Headers), ()> {
    let text = std::str::from_utf8(head).map_err(|_| ())?;
    let text = text.strip_suffix("\r\n\r\n").ok_or(())?;
    let mut lines = text.split("\r\n");
    let start = lines.next().ok_or(())?.to_string();
    if start.is_empty() {
        return Err(());
    }
    let mut headers = Vec::new();
    for l in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(());
        }
        let (n, v) = l.split_once(':').ok_or(())?;
        if !is_token(n) {
            return Err(());
        }
        headers.push((n.to_string(), v.trim_matches([' ', '\t']).to_string()));
    }
    Ok((start, headers))
}

fn body_kind(headers: &[(String, String)], request: bool) -> Result<Kind, ()> {
    if let Some(te) = header(headers, "transfer-encoding") {
        let last = te.rsplit(',').next().unwrap_or("").trim();
        if last.eq_ignore_ascii_case("chunked") {
            return Ok(Kind::Chunked);
        }
        return if request {
            Err(())
        } else {
            Ok(Kind::UntilClose)
        };
    }
    let mut len: Option<u64> = None;
    for (_, v) in headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        for part in v.split(',') {
            let part = part.trim();
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let n: u64 = part.parse().map_err(|_| ())?;
            if len.is_some_and(|l| l != n) {
                return Err(());
            }
            len = Some(n);
        }
    }
    Ok(match len {
        Some(n) => Kind::Length(n),
        None if request => Kind::None,
        None => Kind::UntilClose,
    })
}

enum Head {
    /// Need more bytes; consumed this many of the input.
    Need(usize),
    /// Complete head block; consumed this many of the input.
    Done(usize),
    TooBig,
}

fn take_head(buf: &mut Vec<u8>, data: &[u8]) -> Head {
    let prev = buf.len();
    let room = (HEAD_CAP + 4).saturating_sub(prev);
    let take = room.min(data.len());
    buf.extend_from_slice(&data[..take]);
    let from = prev.saturating_sub(3);
    if let Some(p) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
        let end = from + p + 4;
        if end > HEAD_CAP {
            return Head::TooBig;
        }
        buf.truncate(end);
        return Head::Done(end - prev);
    }
    if buf.len() >= HEAD_CAP {
        Head::TooBig
    } else {
        Head::Need(take)
    }
}

#[derive(Clone)]
struct Pending {
    method: String,
    target: String,
    headers: Headers,
    acc: Acc,
    started_ms: i64,
    /// Final response already sent while the request body was still arriving.
    orphaned: bool,
}

struct InResp {
    req: Pending,
    status: u16,
    headers: Headers,
    acc: Acc,
    body: BodyState,
}

pub struct Http1Observer {
    host: String,
    port: u16,
    done: Vec<Exchange>,
    dead: bool,
    pending: VecDeque<Pending>,
    cur_req: Option<(Pending, BodyState)>,
    req_head: Vec<u8>,
    req_started: i64,
    cur_resp: Option<InResp>,
    resp_head: Vec<u8>,
}

impl Http1Observer {
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            done: Vec::new(),
            dead: false,
            pending: VecDeque::new(),
            cur_req: None,
            req_head: Vec::new(),
            req_started: 0,
            cur_resp: None,
            resp_head: Vec::new(),
        }
    }

    pub fn take_completed(&mut self) -> Vec<Exchange> {
        std::mem::take(&mut self.done)
    }

    pub fn client_bytes(&mut self, b: &[u8], now_ms: i64) {
        let mut data = b;
        while !data.is_empty() && !self.dead {
            let used = self.req_step(data, now_ms);
            data = &data[used..];
        }
    }

    pub fn server_bytes(&mut self, b: &[u8], now_ms: i64) {
        let mut data = b;
        while !data.is_empty() && !self.dead {
            let used = self.resp_step(data, now_ms);
            data = &data[used..];
        }
    }

    /// The connection ended: flush whatever is in flight as Partial (a
    /// close-delimited response counts as Complete).
    pub fn finish(&mut self, now_ms: i64) {
        if self.dead {
            return;
        }
        if let Some(r) = self.cur_resp.take() {
            let state = if r.body.kind == Kind::UntilClose {
                ExchangeState::Complete
            } else {
                ExchangeState::Partial
            };
            self.emit(
                r.req,
                Some((r.status, r.headers, r.acc)),
                state,
                Some(now_ms),
            );
        }
        while let Some(p) = self.pending.pop_front() {
            self.emit(p, None, ExchangeState::Partial, None);
        }
        if let Some((p, _)) = self.cur_req.take()
            && !p.orphaned
        {
            self.emit(p, None, ExchangeState::Partial, None);
        }
        self.req_head.clear();
        self.resp_head.clear();
    }

    fn req_step(&mut self, data: &[u8], now: i64) -> usize {
        if let Some((p, body)) = self.cur_req.as_mut() {
            return match body.step(data, &mut p.acc) {
                Ok((n, done)) => {
                    if done
                        && let Some((p, _)) = self.cur_req.take()
                        && !p.orphaned
                    {
                        self.pending.push_back(p);
                    }
                    n
                }
                Err(()) => {
                    self.fail(true);
                    data.len()
                }
            };
        }
        if self.req_head.is_empty() {
            // Tolerate stray CRLF between requests.
            let skip = data
                .iter()
                .take_while(|&&b| b == b'\r' || b == b'\n')
                .count();
            if skip > 0 {
                return skip;
            }
            self.req_started = now;
        }
        let used = match take_head(&mut self.req_head, data) {
            Head::Need(n) => return n,
            Head::TooBig => {
                self.fail(true);
                return data.len();
            }
            Head::Done(n) => n,
        };
        let head = std::mem::take(&mut self.req_head);
        match self.start_request(&head, self.req_started) {
            Ok(()) => used,
            Err(()) => {
                self.fail(true);
                data.len()
            }
        }
    }

    fn start_request(&mut self, head: &[u8], started_ms: i64) -> Result<(), ()> {
        let (start, headers) = parse_head(head)?;
        let mut parts = start.split(' ');
        let (method, target, version) = (parts.next(), parts.next(), parts.next());
        let (Some(method), Some(target), Some(version), None) =
            (method, target, version, parts.next())
        else {
            return Err(());
        };
        if !is_token(method) || target.is_empty() || !version.starts_with("HTTP/1.") {
            return Err(());
        }
        let kind = body_kind(&headers, true)?;
        let p = Pending {
            method: method.to_string(),
            target: target.to_string(),
            headers,
            acc: Acc::default(),
            started_ms,
            orphaned: false,
        };
        let body = BodyState::new(kind);
        if body.finished_at_start() {
            self.pending.push_back(p);
        } else {
            self.cur_req = Some((p, body));
        }
        if self.pending.len() > MAX_PENDING {
            return Err(());
        }
        Ok(())
    }

    fn resp_step(&mut self, data: &[u8], now: i64) -> usize {
        if let Some(r) = self.cur_resp.as_mut() {
            return match r.body.step(data, &mut r.acc) {
                Ok((n, done)) => {
                    if done && let Some(r) = self.cur_resp.take() {
                        self.emit(
                            r.req,
                            Some((r.status, r.headers, r.acc)),
                            ExchangeState::Complete,
                            Some(now),
                        );
                    }
                    n
                }
                Err(()) => {
                    self.fail(false);
                    data.len()
                }
            };
        }
        let used = match take_head(&mut self.resp_head, data) {
            Head::Need(n) => return n,
            Head::TooBig => {
                self.fail(false);
                return data.len();
            }
            Head::Done(n) => n,
        };
        let head = std::mem::take(&mut self.resp_head);
        match self.start_response(&head, now) {
            Ok(()) => used,
            Err(()) => {
                self.fail(false);
                data.len()
            }
        }
    }

    fn start_response(&mut self, head: &[u8], now: i64) -> Result<(), ()> {
        let (start, headers) = parse_head(head)?;
        let mut parts = start.splitn(3, ' ');
        let (version, code) = (parts.next().ok_or(())?, parts.next().ok_or(())?);
        if !version.starts_with("HTTP/1.")
            || code.len() != 3
            || !code.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(());
        }
        let status: u16 = code.parse().map_err(|_| ())?;
        if (100..200).contains(&status) && status != 101 {
            return Ok(()); // interim (100-continue, 103); the final response follows
        }
        let method = match self.pending.front() {
            Some(p) => p.method.as_str(),
            None => match self.cur_req.as_ref() {
                Some((p, _)) if !p.orphaned => p.method.as_str(),
                _ => return Err(()),
            },
        };
        let is_connect_ok = method.eq_ignore_ascii_case("CONNECT") && (200..300).contains(&status);
        let kind = if method.eq_ignore_ascii_case("HEAD")
            || status == 101
            || status == 204
            || status == 304
            || is_connect_ok
        {
            Kind::None
        } else {
            body_kind(&headers, false)?
        };
        let req = match self.pending.pop_front() {
            Some(p) => p,
            None => match self.cur_req.as_mut() {
                Some((p, _)) => {
                    let snapshot = p.clone();
                    p.orphaned = true;
                    snapshot
                }
                None => return Err(()),
            },
        };
        let body = BodyState::new(kind);
        if body.finished_at_start() {
            self.emit(
                req,
                Some((status, headers, Acc::default())),
                ExchangeState::Complete,
                Some(now),
            );
            if status == 101 || is_connect_ok {
                self.stop();
            }
        } else {
            self.cur_resp = Some(InResp {
                req,
                status,
                headers,
                acc: Acc::default(),
                body,
            });
        }
        Ok(())
    }

    fn stop(&mut self) {
        self.dead = true;
        self.pending.clear();
        self.cur_req = None;
        self.cur_resp = None;
        self.req_head = Vec::new();
        self.resp_head = Vec::new();
    }

    /// Parse error: emit pending requests as Partial (request side) and one
    /// Unparsed exchange, then stop parsing this connection.
    fn fail(&mut self, request_side: bool) {
        if request_side {
            // Earlier well-formed requests that never got a response.
            while let Some(p) = self.pending.pop_front() {
                self.emit(p, None, ExchangeState::Partial, None);
            }
        }
        let info = if let Some(r) = self.cur_resp.take() {
            Some((r.req, Some((r.status, r.headers))))
        } else if let Some(p) = self.pending.pop_front() {
            Some((p, None))
        } else {
            self.cur_req.take().map(|(p, _)| (p, None))
        };
        let (req, resp) = match info {
            Some((r, s)) => (Some(r), s),
            None => (None, None),
        };
        let (method, target, req_headers, started_ms) = match req {
            Some(p) => (p.method, p.target, p.headers, p.started_ms),
            None => (String::new(), String::new(), Vec::new(), self.req_started),
        };
        let (status, resp_headers) = match resp {
            Some((s, h)) => (Some(s), h),
            None => (None, Vec::new()),
        };
        self.done.push(Exchange {
            id: 0,
            app_key: String::new(),
            app_name: String::new(),
            pid: 0,
            host: self.host.clone(),
            port: self.port,
            method,
            target,
            status,
            req_headers,
            resp_headers,
            req_size: 0,
            resp_size: 0,
            started_ms,
            duration_ms: None,
            req_preview: Preview::None,
            resp_preview: Preview::None,
            req_truncated: false,
            resp_truncated: false,
            state: ExchangeState::Unparsed,
        });
        self.stop();
    }

    fn emit(
        &mut self,
        req: Pending,
        resp: Option<(u16, Headers, Acc)>,
        state: ExchangeState,
        end_ms: Option<i64>,
    ) {
        let (req_preview, req_pt) = preview(&req.acc.kept, &req.headers, CAP);
        let req_truncated = req_pt || req.acc.size > req.acc.kept.len() as u64;
        let (status, resp_headers, resp_acc) = match resp {
            Some((s, h, a)) => (Some(s), h, a),
            None => (None, Vec::new(), Acc::default()),
        };
        let (resp_preview, resp_pt) = preview(&resp_acc.kept, &resp_headers, CAP);
        let resp_truncated = resp_pt || resp_acc.size > resp_acc.kept.len() as u64;
        let duration_ms = end_ms
            .filter(|_| status.is_some())
            .map(|e| (e - req.started_ms).clamp(0, i64::from(u32::MAX)) as u32);
        self.done.push(Exchange {
            id: 0,
            app_key: String::new(),
            app_name: String::new(),
            pid: 0,
            host: self.host.clone(),
            port: self.port,
            method: req.method,
            target: req.target,
            status,
            req_headers: req.headers,
            resp_headers,
            req_size: req.acc.size,
            resp_size: resp_acc.size,
            started_ms: req.started_ms,
            duration_ms,
            req_preview,
            resp_preview,
            req_truncated,
            resp_truncated,
            state,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn obs() -> Http1Observer {
        Http1Observer::new("example.test".into(), 443)
    }

    fn hv<'a>(h: &'a [(String, String)], n: &str) -> Option<&'a str> {
        h.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn content_length_exchange() {
        let mut o = obs();
        o.client_bytes(
            b"POST /up?x=1 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nhello",
            1000,
        );
        assert!(o.take_completed().is_empty());
        o.server_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
            1050,
        );
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        let e = &v[0];
        assert_eq!(e.id, 0);
        assert_eq!((e.host.as_str(), e.port, e.pid), ("example.test", 443, 0));
        assert!(e.app_key.is_empty() && e.app_name.is_empty());
        assert_eq!(e.method, "POST");
        assert_eq!(e.target, "/up?x=1");
        assert_eq!(e.status, Some(200));
        assert_eq!(e.req_size, 5);
        assert_eq!(e.resp_size, 2);
        assert_eq!(e.req_preview, Preview::Text("hello".into()));
        assert_eq!(e.resp_preview, Preview::Text("ok".into()));
        assert_eq!(e.started_ms, 1000);
        assert_eq!(e.duration_ms, Some(50));
        assert_eq!(e.state, ExchangeState::Complete);
        assert_eq!(hv(&e.req_headers, "host"), Some("example.test"));
        assert!(o.take_completed().is_empty());
    }

    #[test]
    fn chunked_exchange() {
        let mut o = obs();
        o.client_bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        let resp: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n";
        for b in resp {
            o.server_bytes(std::slice::from_ref(b), 5);
        }
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].resp_size, 11);
        assert_eq!(v[0].resp_preview, Preview::Text("hello world".into()));
        assert_eq!(v[0].state, ExchangeState::Complete);
    }

    #[test]
    fn keepalive_two_exchanges() {
        let mut o = obs();
        o.client_bytes(b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        o.server_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", 1);
        o.client_bytes(b"GET /2 HTTP/1.1\r\nHost: a\r\n\r\n", 10);
        o.server_bytes(b"HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\nb", 12);
        let v = o.take_completed();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].target.as_str(), v[0].status), ("/1", Some(200)));
        assert_eq!((v[1].target.as_str(), v[1].status), ("/2", Some(404)));
        assert_eq!(v[1].started_ms, 10);
        assert_eq!(v[1].duration_ms, Some(2));
    }

    #[test]
    fn pipelined_requests() {
        let mut o = obs();
        o.client_bytes(
            b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n",
            0,
        );
        o.server_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 201 Created\r\nContent-Length: 1\r\n\r\nb",
            3,
        );
        let v = o.take_completed();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].target.as_str(), v[0].status), ("/1", Some(200)));
        assert_eq!((v[1].target.as_str(), v[1].status), ("/2", Some(201)));
    }

    #[test]
    fn head_and_304_no_body() {
        let mut o = obs();
        o.client_bytes(b"HEAD /h HTTP/1.1\r\nHost: a\r\n\r\nGET /c HTTP/1.1\r\nHost: a\r\n\r\nGET /n HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        o.server_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nHTTP/1.1 304 Not Modified\r\nContent-Length: 7\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
            1,
        );
        let v = o.take_completed();
        assert_eq!(v.len(), 3);
        for e in &v {
            assert_eq!(e.resp_size, 0);
            assert_eq!(e.resp_preview, Preview::None);
            assert_eq!(e.state, ExchangeState::Complete);
        }
        assert_eq!(v[2].status, Some(204));
    }

    #[test]
    fn expect_continue_interim_response_skipped() {
        let mut o = obs();
        o.client_bytes(
            b"POST /p HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
            0,
        );
        o.server_bytes(b"HTTP/1.1 100 Continue\r\n\r\n", 1);
        assert!(o.take_completed().is_empty());
        o.client_bytes(b"abc", 2);
        o.server_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 3);
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].status, Some(200));
        assert_eq!(v[0].req_preview, Preview::Text("abc".into()));
    }

    #[test]
    fn early_final_response_before_request_body_done() {
        let mut o = obs();
        o.client_bytes(
            b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc",
            0,
        );
        o.server_bytes(b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n", 1);
        assert_eq!(o.take_completed().len(), 1);
        o.client_bytes(b"defghij", 2);
        o.client_bytes(b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n", 3);
        o.server_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 4);
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].target, "/n");
    }

    #[test]
    fn malformed_marks_unparsed() {
        let mut o = obs();
        o.client_bytes(b"\x16\x03\x01 not http at all\r\n\r\n", 0);
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Unparsed);
        // parsing stopped for this connection
        o.client_bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 1);
        o.server_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 2);
        assert!(o.take_completed().is_empty());
    }

    #[test]
    fn unsolicited_response_is_unparsed() {
        let mut o = obs();
        o.server_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0);
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Unparsed);
    }

    #[test]
    fn oversized_header_block_is_unparsed() {
        let mut o = obs();
        o.client_bytes(b"GET / HTTP/1.1\r\nX: ", 0);
        let junk = vec![b'a'; 1024];
        for _ in 0..100 {
            o.client_bytes(&junk, 0);
        }
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Unparsed);
    }

    #[test]
    fn too_many_headers_unparsed() {
        let mut o = obs();
        let mut req = String::from("GET / HTTP/1.1\r\n");
        for i in 0..257 {
            req.push_str(&format!("h{i}: v\r\n"));
        }
        req.push_str("\r\n");
        o.client_bytes(req.as_bytes(), 0);
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Unparsed);
        // exactly 256 is fine
        let mut o = obs();
        let mut req = String::from("GET / HTTP/1.1\r\n");
        for i in 0..256 {
            req.push_str(&format!("h{i}: v\r\n"));
        }
        req.push_str("\r\n");
        o.client_bytes(req.as_bytes(), 0);
        o.server_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 1);
        assert_eq!(o.take_completed()[0].state, ExchangeState::Complete);
    }

    #[test]
    fn debug_redacts_values_and_preview() {
        let mut o = obs();
        o.client_bytes(
            b"POST /p HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer topsecret\r\nContent-Length: 11\r\n\r\nbodysecret!",
            0,
        );
        o.server_bytes(
            b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=cookiesecret\r\nContent-Length: 9\r\n\r\nrespsecre",
            1,
        );
        let e = &o.take_completed()[0];
        let d = format!("{e:?}");
        for s in ["topsecret", "bodysecret", "cookiesecret", "respsecre"] {
            assert!(!d.contains(s), "{s} leaked in {d}");
        }
        assert!(d.contains("Authorization") && d.contains("POST"));
    }

    #[test]
    fn connect_2xx_stops_parsing() {
        let mut o = obs();
        o.client_bytes(b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n", 0);
        o.server_bytes(
            b"HTTP/1.1 200 Connection established\r\n\r\n\x16\x03\x01tls",
            1,
        );
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Complete);
        o.server_bytes(b"\x17\x03\x03", 2);
        assert!(o.take_completed().is_empty());
    }

    #[test]
    fn parse_error_emits_earlier_pending_as_partial() {
        let mut o = obs();
        o.client_bytes(b"GET /ok HTTP/1.1\r\nHost: a\r\n\r\n\x01garbage\r\n\r\n", 0);
        let v = o.take_completed();
        assert_eq!(v.len(), 2);
        assert_eq!(
            (v[0].target.as_str(), v[0].state),
            ("/ok", ExchangeState::Partial)
        );
        assert_eq!(v[1].state, ExchangeState::Unparsed);
    }

    #[test]
    fn stray_crlf_before_request_is_skipped() {
        let mut o = obs();
        o.client_bytes(
            b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\n\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n",
            0,
        );
        o.server_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 1);
        let v = o.take_completed();
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|e| e.state == ExchangeState::Complete));
    }

    #[test]
    fn chunk_size_with_plus_sign_is_unparsed() {
        let mut o = obs();
        o.client_bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        o.server_bytes(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            1,
        );
        assert_eq!(o.take_completed()[0].state, ExchangeState::Unparsed);
    }

    #[test]
    fn bad_chunk_size_is_unparsed() {
        let mut o = obs();
        o.client_bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        o.server_bytes(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            1,
        );
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Unparsed);
    }

    #[test]
    fn large_body_counts_size_but_bounds_preview() {
        let mut o = obs();
        o.client_bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        let total: u64 = 5_000_000;
        o.server_bytes(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n").as_bytes(),
            1,
        );
        let chunk = vec![b'z'; 65536];
        let mut sent = 0u64;
        while sent < total {
            let n = (total - sent).min(chunk.len() as u64) as usize;
            o.server_bytes(&chunk[..n], 2);
            sent += n as u64;
        }
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].resp_size, total);
        assert!(v[0].resp_truncated);
        match &v[0].resp_preview {
            Preview::Text(s) => assert_eq!(s.len(), 16 * 1024),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn gzip_response_body_is_decoded_in_preview() {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"squeezed text").unwrap();
        let z = e.finish().unwrap();
        let mut o = obs();
        o.client_bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        let mut r = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            z.len()
        )
        .into_bytes();
        r.extend_from_slice(&z);
        o.server_bytes(&r, 1);
        let v = o.take_completed();
        assert_eq!(v[0].resp_preview, Preview::Text("squeezed text".into()));
        assert_eq!(v[0].resp_size, z.len() as u64);
    }

    #[test]
    fn finish_flushes_partial_and_close_delimited() {
        let mut o = obs();
        o.client_bytes(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        o.finish(5);
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Partial);
        assert_eq!(v[0].status, None);

        let mut o = obs();
        o.client_bytes(b"GET /b HTTP/1.1\r\nHost: a\r\n\r\n", 0);
        o.server_bytes(b"HTTP/1.0 200 OK\r\n\r\nstreamed", 1);
        assert!(o.take_completed().is_empty());
        o.finish(9);
        let v = o.take_completed();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ExchangeState::Complete);
        assert_eq!(v[0].resp_preview, Preview::Text("streamed".into()));
    }

    proptest::proptest! {
        #[test]
        fn never_panics_on_arbitrary_bytes(
            a in proptest::collection::vec(proptest::num::u8::ANY, 0..2000),
            b in proptest::collection::vec(proptest::num::u8::ANY, 0..2000),
            cut in 1usize..64,
        ) {
            let mut o = obs();
            for c in a.chunks(cut) { o.client_bytes(c, 1); }
            for c in b.chunks(cut) { o.server_bytes(c, 2); }
            o.finish(3);
            let _ = o.take_completed();
        }

        #[test]
        fn never_panics_on_mutated_http(
            flips in proptest::collection::vec((0usize..200, proptest::num::u8::ANY), 0..8),
            cut in 1usize..40,
        ) {
            let mut req = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec();
            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Encoding: gzip\r\n\r\nabcd".to_vec();
            for (i, v) in flips {
                let n = req.len(); req[i % n] = v;
                let n = resp.len(); resp[i % n] = v;
            }
            let mut o = obs();
            for c in req.chunks(cut) { o.client_bytes(c, 1); }
            for c in resp.chunks(cut) { o.server_bytes(c, 2); }
            o.finish(3);
            let _ = o.take_completed();
        }
    }
}
