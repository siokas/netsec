//! In-memory alert store. Findings with the same key are one alert: a repeat
//! bumps `count` and `last_ts_ms`, refreshes the text and data, and makes the
//! alert unacknowledged again so a recurring problem is noticed.

use netsec_proto::v1 as p;
use std::collections::{BTreeMap, HashMap};

pub struct NewAlert {
    pub key: Option<String>,
    pub tool_id: String,
    pub severity: p::Severity,
    pub title: String,
    pub detail: String,
    pub ts_ms: i64,
    pub flow_id: Option<u64>,
    pub app: Option<p::AppRef>,
    pub rule_id: Option<u64>,
    pub data: serde_json::Value,
}

pub struct AlertStore {
    max: usize,
    next_id: u64,
    items: BTreeMap<u64, p::Finding>,
    by_key: HashMap<String, u64>,
}

impl AlertStore {
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            next_id: 1,
            items: BTreeMap::new(),
            by_key: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Records an alert and returns its current state (to publish).
    pub fn record(&mut self, a: NewAlert) -> p::Finding {
        if let Some(id) = a.key.as_ref().and_then(|k| self.by_key.get(k))
            && let Some(f) = self.items.get_mut(id)
        {
            f.count += 1;
            f.last_ts_ms = f.last_ts_ms.max(a.ts_ms);
            f.severity = f.severity.max(a.severity);
            f.title = a.title;
            f.detail = a.detail;
            f.data = a.data;
            f.acknowledged = false;
            if a.flow_id.is_some() {
                f.flow_id = a.flow_id;
            }
            if a.app.is_some() {
                f.app = a.app;
            }
            return f.clone();
        }
        let id = self.next_id;
        self.next_id += 1;
        let f = p::Finding {
            finding_id: id,
            tool_id: a.tool_id,
            severity: a.severity,
            title: a.title,
            detail: a.detail,
            ts_ms: a.ts_ms,
            last_ts_ms: a.ts_ms,
            count: 1,
            acknowledged: false,
            rule_id: a.rule_id,
            flow_id: a.flow_id,
            app: a.app,
            data: a.data,
        };
        if let Some(k) = a.key {
            self.by_key.insert(k, id);
        }
        self.items.insert(id, f.clone());
        self.evict();
        f
    }

    /// Drops the oldest alerts beyond `max`, acknowledged ones first.
    fn evict(&mut self) {
        while self.items.len() > self.max {
            let victim = self
                .items
                .values()
                .filter(|f| f.acknowledged)
                .min_by_key(|f| f.last_ts_ms)
                .or_else(|| self.items.values().min_by_key(|f| f.last_ts_ms))
                .map(|f| f.finding_id);
            match victim {
                Some(id) => {
                    self.remove(id);
                }
                None => break,
            }
        }
    }

    fn remove(&mut self, id: u64) -> bool {
        if self.items.remove(&id).is_some() {
            self.by_key.retain(|_, v| *v != id);
            true
        } else {
            false
        }
    }

    /// Most recently updated first.
    pub fn list(&self, limit: usize, since_ms: Option<i64>) -> Vec<p::Finding> {
        let mut v: Vec<&p::Finding> = self
            .items
            .values()
            .filter(|f| since_ms.is_none_or(|s| f.last_ts_ms >= s))
            .collect();
        v.sort_unstable_by_key(|f| std::cmp::Reverse((f.last_ts_ms, f.finding_id)));
        v.into_iter().take(limit).cloned().collect()
    }

    fn select(&self, ids: &[u64], all: bool) -> Vec<u64> {
        if all {
            self.items.keys().copied().collect()
        } else {
            ids.iter()
                .copied()
                .filter(|i| self.items.contains_key(i))
                .collect()
        }
    }

    /// Returns the ids that changed.
    pub fn acknowledge(&mut self, ids: &[u64], all: bool) -> Vec<u64> {
        let mut changed = Vec::new();
        for id in self.select(ids, all) {
            if let Some(f) = self.items.get_mut(&id)
                && !f.acknowledged
            {
                f.acknowledged = true;
                changed.push(id);
            }
        }
        changed
    }

    pub fn delete(&mut self, ids: &[u64], all: bool) -> Vec<u64> {
        self.select(ids, all)
            .into_iter()
            .filter(|id| self.remove(*id))
            .collect()
    }

    pub fn has_key(&self, key: &str) -> bool {
        self.by_key.contains_key(key)
    }

    /// The keys starting with `prefix` of the alerts `ids`.
    pub fn keys_with_prefix(&self, ids: &[u64], prefix: &str) -> Vec<String> {
        let wanted: std::collections::HashSet<u64> = ids.iter().copied().collect();
        let mut keys: Vec<String> = self
            .by_key
            .iter()
            .filter(|(k, id)| wanted.contains(id) && k.starts_with(prefix))
            .map(|(k, _)| k.clone())
            .collect();
        keys.sort_unstable();
        keys
    }

    /// Keys starting with `prefix`, sorted.
    pub fn keys_starting_with(&self, prefix: &str) -> Vec<String> {
        let mut keys: Vec<String> = self
            .by_key
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        keys.sort_unstable();
        keys
    }

    /// Removes the alerts with these keys; returns the ids removed.
    pub fn remove_keys(&mut self, keys: &[String]) -> Vec<u64> {
        let ids: Vec<u64> = keys
            .iter()
            .filter_map(|k| self.by_key.get(k).copied())
            .collect();
        ids.into_iter().filter(|id| self.remove(*id)).collect()
    }

    pub fn unacknowledged(&self) -> u64 {
        self.items.values().filter(|f| !f.acknowledged).count() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(key: Option<&str>, ts: i64, sev: p::Severity) -> NewAlert {
        NewAlert {
            key: key.map(str::to_owned),
            tool_id: "scan.detect".into(),
            severity: sev,
            title: format!("t{ts}"),
            detail: String::new(),
            ts_ms: ts,
            flow_id: None,
            app: None,
            rule_id: None,
            data: serde_json::Value::Null,
        }
    }

    #[test]
    fn same_key_updates_one_alert() {
        let mut s = AlertStore::new(10);
        let a = s.record(alert(Some("k"), 1, p::Severity::Low));
        s.acknowledge(&[a.finding_id], false);
        let b = s.record(alert(Some("k"), 5, p::Severity::High));
        assert_eq!(a.finding_id, b.finding_id);
        assert_eq!((b.count, b.last_ts_ms, b.ts_ms), (2, 5, 1));
        assert_eq!(b.severity, p::Severity::High);
        assert!(!b.acknowledged, "a repeat re-opens the alert");
        assert_eq!(s.len(), 1);
        let c = s.record(alert(None, 6, p::Severity::Low));
        assert_ne!(c.finding_id, a.finding_id);
        assert_eq!(s.list(10, None)[0].finding_id, c.finding_id);
        assert_eq!(s.list(10, Some(6)).len(), 1);
    }

    #[test]
    fn eviction_prefers_acknowledged_and_old() {
        let mut s = AlertStore::new(3);
        let ids: Vec<u64> = (0..3)
            .map(|i| {
                s.record(alert(Some(&format!("k{i}")), i, p::Severity::Low))
                    .finding_id
            })
            .collect();
        s.acknowledge(&[ids[1]], false);
        s.record(alert(Some("new"), 10, p::Severity::Low));
        let left: Vec<u64> = s.list(10, None).iter().map(|f| f.finding_id).collect();
        assert!(!left.contains(&ids[1]), "acknowledged one evicted first");
        assert_eq!(left.len(), 3);
        // The evicted key starts a fresh alert.
        let again = s.record(alert(Some("k1"), 11, p::Severity::Low));
        assert_eq!(again.count, 1);
    }

    #[test]
    fn ack_and_delete_selection() {
        let mut s = AlertStore::new(10);
        for i in 0..4 {
            s.record(alert(None, i, p::Severity::Low));
        }
        assert_eq!(s.acknowledge(&[1, 2, 99], false), vec![1, 2]);
        assert_eq!(s.acknowledge(&[1], false), Vec::<u64>::new());
        assert_eq!(s.unacknowledged(), 2);
        assert_eq!(s.delete(&[2], false), vec![2]);
        assert_eq!(s.delete(&[], true).len(), 3);
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn keys_by_prefix_and_removal_by_key() {
        let mut s = AlertStore::new(10);
        let a = s.record(alert(
            Some("device:n:m:telnet.open:23"),
            1,
            p::Severity::High,
        ));
        let b = s.record(alert(Some("rule:1:app:host"), 2, p::Severity::Low));
        let c = s.record(alert(None, 3, p::Severity::Low));
        assert!(s.has_key("device:n:m:telnet.open:23"));
        assert!(!s.has_key("device:other"));
        assert_eq!(
            s.keys_with_prefix(&[a.finding_id, b.finding_id, c.finding_id], "device:"),
            vec!["device:n:m:telnet.open:23".to_string()]
        );
        assert_eq!(
            s.remove_keys(&["device:n:m:telnet.open:23".into(), "device:gone".into()]),
            vec![a.finding_id]
        );
        assert!(!s.has_key("device:n:m:telnet.open:23"));
        assert_eq!(s.len(), 2);
        s.record(alert(Some("device:n:a:x"), 4, p::Severity::Low));
        s.record(alert(Some("device:n:a:y:80"), 5, p::Severity::Low));
        s.record(alert(Some("device:n:ab:x"), 6, p::Severity::Low));
        assert_eq!(
            s.keys_starting_with("device:n:a:"),
            vec!["device:n:a:x".to_string(), "device:n:a:y:80".to_string()]
        );
    }
}
