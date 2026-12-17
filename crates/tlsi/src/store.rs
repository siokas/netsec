//! Bounded in-memory exchange store. Never persisted.

use std::collections::VecDeque;

use crate::body::Preview;
use crate::http1::Exchange;

const MAX_LIST: usize = 1000;
const MASKED: &str = "<masked>";
const CREDENTIAL_HEADERS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

fn is_credential(name: &str) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|c| name.eq_ignore_ascii_case(c))
}

/// `limit` 0 or above 1000 is clamped to 1000. With `since_id` the first `limit` entries after it
/// are returned (oldest first, for polling); otherwise the newest `limit`, oldest first.
#[derive(Debug, Clone, Default)]
pub struct ExchangeFilter {
    pub app_key: Option<String>,
    pub host: Option<String>,
    pub since_id: Option<u64>,
    pub limit: usize,
}

pub struct ExchangeStore {
    items: VecDeque<(Exchange, usize)>,
    max_count: usize,
    max_bytes: usize,
    bytes: usize,
    next_id: u64,
}

fn estimate(e: &Exchange) -> usize {
    let headers: usize = e
        .req_headers
        .iter()
        .chain(e.resp_headers.iter())
        .map(|(n, v)| n.len() + v.len())
        .sum();
    let prev = |p: &Preview| match p {
        Preview::None => 0,
        Preview::Text(s) => s.len(),
        Preview::Binary { content_type } => content_type.as_ref().map_or(0, String::len),
        Preview::Compressed { encoding } => encoding.len(),
    };
    let hdr_count = e.req_headers.len() + e.resp_headers.len();
    512 + hdr_count * 64
        + e.method.len()
        + e.app_key.len()
        + e.app_name.len()
        + headers
        + prev(&e.req_preview)
        + prev(&e.resp_preview)
        + e.target.len()
        + e.host.len()
}

impl ExchangeStore {
    pub fn new(max_count: usize, max_bytes: usize) -> Self {
        Self {
            items: VecDeque::new(),
            max_count,
            max_bytes,
            bytes: 0,
            next_id: 1,
        }
    }

    /// Assigns the next id (monotonic from 1), stores, and evicts oldest first
    /// until both caps hold. Returns the assigned id.
    pub fn push(&mut self, mut e: Exchange) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        e.id = id;
        let sz = estimate(&e);
        self.bytes += sz;
        self.items.push_back((e, sz));
        while !self.items.is_empty()
            && (self.items.len() > self.max_count || self.bytes > self.max_bytes)
        {
            if let Some((_, s)) = self.items.pop_front() {
                self.bytes -= s;
            }
        }
        id
    }

    pub fn list(&self, f: &ExchangeFilter) -> Vec<Exchange> {
        let matching = self.items.iter().map(|(e, _)| e).filter(|e| {
            f.app_key.as_ref().is_none_or(|k| &e.app_key == k)
                && f.host.as_ref().is_none_or(|h| &e.host == h)
                && f.since_id.is_none_or(|s| e.id > s)
        });
        let limit = if f.limit == 0 || f.limit > MAX_LIST {
            MAX_LIST
        } else {
            f.limit
        };
        if f.since_id.is_some() {
            matching.take(limit).map(mask).collect()
        } else {
            let all: Vec<&Exchange> = matching.collect();
            let skip = all.len().saturating_sub(limit);
            all.into_iter().skip(skip).map(mask).collect()
        }
    }

    /// The real value of the first header called `name` (request headers first).
    pub fn reveal(&self, id: u64, name: &str) -> Option<String> {
        let e = &self.items.iter().find(|(e, _)| e.id == id)?.0;
        e.req_headers
            .iter()
            .chain(e.resp_headers.iter())
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.bytes = 0;
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

fn mask(e: &Exchange) -> Exchange {
    let mut e = e.clone();
    for (n, v) in e.req_headers.iter_mut().chain(e.resp_headers.iter_mut()) {
        if is_credential(n) {
            *v = MASKED.to_string();
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::Preview;
    use crate::http1::{Exchange, ExchangeState};

    fn ex(app: &str, host: &str, preview_len: usize) -> Exchange {
        Exchange {
            id: 0,
            app_key: app.into(),
            app_name: app.into(),
            pid: 1,
            host: host.into(),
            port: 443,
            method: "GET".into(),
            target: "/".into(),
            status: Some(200),
            req_headers: vec![
                ("Authorization".into(), "Bearer s3cret".into()),
                ("Cookie".into(), "sid=abc".into()),
                ("Accept".into(), "*/*".into()),
            ],
            resp_headers: vec![
                ("Set-Cookie".into(), "sid=zzz".into()),
                ("Content-Type".into(), "text/plain".into()),
            ],
            req_size: 0,
            resp_size: preview_len as u64,
            started_ms: 0,
            duration_ms: Some(1),
            req_preview: Preview::None,
            resp_preview: Preview::Text("x".repeat(preview_len)),
            req_truncated: false,
            resp_truncated: false,
            state: ExchangeState::Complete,
        }
    }

    fn all() -> ExchangeFilter {
        ExchangeFilter {
            limit: 0,
            ..Default::default()
        }
    }

    #[test]
    fn ids_are_assigned_monotonically_from_one() {
        let mut s = ExchangeStore::new(10, 1 << 20);
        s.push(ex("a", "h", 1));
        s.push(ex("a", "h", 1));
        let ids: Vec<u64> = s.list(&all()).iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn store_evicts_by_count_and_bytes() {
        let mut s = ExchangeStore::new(3, 1 << 20);
        for _ in 0..5 {
            s.push(ex("a", "h", 1));
        }
        let ids: Vec<u64> = s.list(&all()).iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![3, 4, 5]);

        let one = {
            let mut t = ExchangeStore::new(10, 1 << 20);
            t.push(ex("a", "h", 1000));
            t.bytes()
        };
        assert!(one >= 1000);
        let mut s = ExchangeStore::new(100, one * 2 + one / 2);
        for _ in 0..5 {
            s.push(ex("a", "h", 1000));
        }
        assert_eq!(s.list(&all()).len(), 2);
        assert!(s.bytes() <= one * 2 + one / 2);
        let ids: Vec<u64> = s.list(&all()).iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![4, 5]);
    }

    #[test]
    fn credential_headers_masked() {
        let mut s = ExchangeStore::new(10, 1 << 20);
        s.push(ex("a", "h", 1));
        let e = &s.list(&all())[0];
        let dump = format!("{e:?}");
        for secret in ["s3cret", "sid=abc", "sid=zzz"] {
            assert!(!dump.contains(secret), "{secret} leaked");
        }
        assert!(
            e.req_headers
                .iter()
                .any(|(n, v)| n == "Authorization" && v == "<masked>")
        );
        assert!(
            e.req_headers
                .iter()
                .any(|(n, v)| n == "Accept" && v == "*/*")
        );
        assert!(
            e.resp_headers
                .iter()
                .any(|(n, v)| n == "Set-Cookie" && v == "<masked>")
        );
        assert_eq!(
            s.reveal(1, "authorization").as_deref(),
            Some("Bearer s3cret")
        );
        assert_eq!(s.reveal(1, "COOKIE").as_deref(), Some("sid=abc"));
        assert_eq!(s.reveal(1, "set-cookie").as_deref(), Some("sid=zzz"));
        assert_eq!(s.reveal(1, "x-none"), None);
        assert_eq!(s.reveal(99, "cookie"), None);
    }

    #[test]
    fn filter_by_app_host_since_and_limit() {
        let mut s = ExchangeStore::new(10, 1 << 20);
        s.push(ex("a", "x.test", 1));
        s.push(ex("b", "y.test", 1));
        s.push(ex("a", "y.test", 1));
        let f = ExchangeFilter {
            app_key: Some("a".into()),
            limit: 0,
            ..Default::default()
        };
        assert_eq!(s.list(&f).len(), 2);
        let f = ExchangeFilter {
            host: Some("y.test".into()),
            limit: 0,
            ..Default::default()
        };
        assert_eq!(s.list(&f).len(), 2);
        let f = ExchangeFilter {
            since_id: Some(1),
            limit: 0,
            ..Default::default()
        };
        assert_eq!(s.list(&f).len(), 2);
        let f = ExchangeFilter {
            limit: 1,
            ..Default::default()
        };
        assert_eq!(s.list(&f)[0].id, 3);
    }

    #[test]
    fn estimate_counts_headers_and_overhead() {
        let mut e = ex("a", "h", 0);
        e.req_headers = (0..256).map(|i| (format!("h{i}"), String::new())).collect();
        e.resp_headers = vec![];
        let mut s = ExchangeStore::new(10, 1 << 30);
        s.push(e);
        assert!(s.bytes() >= 256 * 64);
    }

    #[test]
    fn list_limit_is_clamped_to_1000() {
        let mut s = ExchangeStore::new(5000, 1 << 30);
        for _ in 0..1200 {
            s.push(ex("a", "h", 0));
        }
        let all = ExchangeFilter {
            limit: 0,
            ..Default::default()
        };
        assert_eq!(s.list(&all).len(), 1000);
        let big = ExchangeFilter {
            limit: 5000,
            ..Default::default()
        };
        assert_eq!(s.list(&big).len(), 1000);
    }

    #[test]
    fn clear_empties() {
        let mut s = ExchangeStore::new(10, 1 << 20);
        s.push(ex("a", "h", 10));
        s.clear();
        assert!(s.list(&all()).is_empty());
        assert_eq!(s.bytes(), 0);
    }
}
