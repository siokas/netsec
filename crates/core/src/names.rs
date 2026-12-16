//! IP address → hostname cache filled from DNS answers.

use crate::Timestamp;
use lru::LruCache;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;

/// Names outlive their DNS TTL on purpose: connections routinely last longer
/// than the record that created them.
const MIN_KEEP_SECS: i64 = 600;
const MAX_KEEP_SECS: i64 = 24 * 3600;

pub struct NameCache {
    map: LruCache<IpAddr, (Arc<str>, Timestamp)>,
}

impl NameCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            map: LruCache::new(NonZeroUsize::new(capacity.max(1)).expect("nonzero")),
        }
    }

    pub fn insert(&mut self, ip: IpAddr, name: Arc<str>, ttl: u32, now: Timestamp) {
        let keep = i64::from(ttl).clamp(MIN_KEEP_SECS, MAX_KEEP_SECS);
        self.map.put(ip, (name, now.plus_secs(keep)));
    }

    pub fn get(&mut self, ip: &IpAddr, now: Timestamp) -> Option<Arc<str>> {
        match self.map.get(ip) {
            Some((n, exp)) if *exp >= now => Some(n.clone()),
            Some(_) => {
                self.map.pop(ip);
                None
            }
            None => None,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_and_capacity() {
        let mut c = NameCache::new(2);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        c.insert(ip("1.1.1.1"), "one.one".into(), 30, Timestamp(0));
        assert_eq!(
            c.get(&ip("1.1.1.1"), Timestamp(0)).as_deref(),
            Some("one.one")
        );
        // Kept for at least MIN_KEEP_SECS even with a 30 s TTL.
        assert!(
            c.get(&ip("1.1.1.1"), Timestamp::from_secs_micros(599, 0))
                .is_some()
        );
        assert!(
            c.get(&ip("1.1.1.1"), Timestamp::from_secs_micros(601, 0))
                .is_none()
        );
        c.insert(ip("1.1.1.1"), "a".into(), 60, Timestamp(0));
        c.insert(ip("2.2.2.2"), "b".into(), 60, Timestamp(0));
        c.insert(ip("3.3.3.3"), "c".into(), 60, Timestamp(0));
        assert_eq!(c.len(), 2);
    }
}
