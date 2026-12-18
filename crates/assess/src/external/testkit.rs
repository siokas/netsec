//! Canned stand-ins for the network, for tests only.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use futures::future::BoxFuture;

use super::dns::{DnsUsage, Lookup, LookupError, Resolver};
use super::http::{Capped, Fetch, FetchError};

/// Answers from a table. An unknown name answers `NxDomain`; every call
/// counts one query to 192.0.2.53.
pub struct CannedResolver {
    txt: HashMap<String, Result<Lookup, LookupError>>,
    mx: HashMap<String, Result<Lookup, LookupError>>,
    asked: Mutex<Vec<String>>,
    usage: Mutex<DnsUsage>,
    servers: Vec<IpAddr>,
}

impl CannedResolver {
    pub fn new() -> Self {
        Self {
            txt: HashMap::new(),
            mx: HashMap::new(),
            asked: Mutex::new(Vec::new()),
            usage: Mutex::new(DnsUsage::default()),
            servers: vec![IpAddr::from([192, 0, 2, 53])],
        }
    }

    pub fn txt(mut self, name: &str, r: Result<Lookup, LookupError>) -> Self {
        self.txt.insert(name.to_string(), r);
        self
    }

    pub fn mx(mut self, name: &str, r: Result<Lookup, LookupError>) -> Self {
        self.mx.insert(name.to_string(), r);
        self
    }

    pub fn no_servers(mut self) -> Self {
        self.servers.clear();
        self
    }

    /// Every name asked, in order (TXT and MX).
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn answer(
        &self,
        table: &HashMap<String, Result<Lookup, LookupError>>,
        name: &str,
    ) -> Result<Lookup, LookupError> {
        let Some(server) = self.servers.first() else {
            return Err(LookupError::NoResolver);
        };
        self.asked.lock().unwrap().push(name.to_string());
        let mut u = self.usage.lock().unwrap();
        u.queries += 1;
        if !u.servers.contains(server) {
            u.servers.push(*server);
        }
        table.get(name).cloned().unwrap_or(Ok(Lookup::NxDomain))
    }
}

impl Resolver for CannedResolver {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>> {
        let r = self.answer(&self.txt, name);
        Box::pin(async move { r })
    }

    fn mx<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>> {
        let r = self.answer(&self.mx, name);
        Box::pin(async move { r })
    }

    fn take_usage(&self) -> DnsUsage {
        std::mem::take(&mut *self.usage.lock().unwrap())
    }

    fn has_servers(&self) -> bool {
        !self.servers.is_empty()
    }
}

/// Shorthand for a TXT/MX answer with records.
pub fn records(v: &[&str]) -> Result<Lookup, LookupError> {
    Ok(Lookup::Records(v.iter().map(|s| s.to_string()).collect()))
}

/// Answers URLs from a table; an unknown URL answers `Status(404)`.
pub struct CannedFetch {
    replies: HashMap<String, Result<Capped, FetchError>>,
    asked: Mutex<Vec<String>>,
}

impl CannedFetch {
    pub fn new() -> Self {
        Self {
            replies: HashMap::new(),
            asked: Mutex::new(Vec::new()),
        }
    }

    pub fn reply(mut self, url: &str, r: Result<Capped, FetchError>) -> Self {
        self.replies.insert(url.to_string(), r);
        self
    }

    /// Every URL asked, in order.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Fetch for CannedFetch {
    fn get<'a>(&'a self, url: &'a str, max: usize) -> BoxFuture<'a, Result<Capped, FetchError>> {
        self.asked.lock().unwrap().push(url.to_string());
        let r = self
            .replies
            .get(url)
            .cloned()
            .unwrap_or(Err(FetchError::Status(404)))
            .map(|mut c| {
                if c.body.len() > max {
                    c.body.truncate(max);
                    c.cut = true;
                }
                c
            });
        Box::pin(async move { r })
    }
}

/// A whole body.
pub fn body(b: &[u8]) -> Result<Capped, FetchError> {
    Ok(Capped {
        body: b.to_vec(),
        cut: false,
    })
}
