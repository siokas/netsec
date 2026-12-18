//! The local copy of the lists: one JSON file (root, 0600, written atomically)
//! with each feed's indicators, when it was last updated, and the outcome of
//! the last update. A missing file is an empty store. A damaged file is an
//! error: the caller matches against nothing and does not overwrite the file
//! until an update succeeds.

use crate::{Feed, Indicator};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Outcome of a feed's last update.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedState {
    /// Never downloaded.
    #[default]
    Never,
    Ok,
    /// Skipped: the feed needs an abuse.ch Auth-Key and none was given.
    NeedsKey,
    /// The last download or parse failed; the previous indicators are kept.
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FeedRecord {
    #[serde(default)]
    pub state: FeedState,
    /// When the indicators were last replaced by a successful download.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_ms: Option<i64>,
    /// Why the last update failed (names the feed, never a URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub indicators: Vec<Indicator>,
}

impl FeedRecord {
    pub fn entries(&self) -> u64 {
        self.indicators.len() as u64
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("cannot read the threat-intel file: {0}")]
    Io(String),
    #[error("the threat-intel file is damaged: {0}")]
    Damaged(String),
}

const VERSION: u32 = 1;

fn version() -> u32 {
    VERSION
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Store {
    #[serde(default = "version")]
    version: u32,
    #[serde(default)]
    feeds: BTreeMap<Feed, FeedRecord>,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            version: VERSION,
            feeds: BTreeMap::new(),
        }
    }
}

impl Store {
    /// Missing file: an empty store. Unreadable or damaged: an error.
    pub fn load(path: &Path) -> Result<Store, StoreError> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Store::default()),
            Err(e) => return Err(StoreError::Io(e.kind().to_string())),
        };
        let s: Store =
            serde_json::from_slice(&bytes).map_err(|e| StoreError::Damaged(e.to_string()))?;
        if s.version != VERSION {
            return Err(StoreError::Damaged(format!(
                "unknown version {}",
                s.version
            )));
        }
        if s.feeds
            .iter()
            .any(|(f, r)| r.indicators.iter().any(|i| i.feed != *f))
        {
            return Err(StoreError::Damaged(
                "an entry is filed under the wrong list".into(),
            ));
        }
        Ok(s)
    }

    /// Writes the whole store to a temporary file (mode 0600) and renames it
    /// over `path`, so a crash leaves the old file or the new one.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let body = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }

    /// The feed's record (an empty one when it was never updated).
    pub fn record(&self, feed: Feed) -> FeedRecord {
        self.feeds.get(&feed).cloned().unwrap_or_default()
    }

    pub fn get(&self, feed: Feed) -> Option<&FeedRecord> {
        self.feeds.get(&feed)
    }

    pub fn record_mut(&mut self, feed: Feed) -> &mut FeedRecord {
        self.feeds.entry(feed).or_default()
    }

    /// Indicators over all feeds.
    pub fn total(&self) -> u64 {
        self.feeds.values().map(FeedRecord::entries).sum()
    }

    /// The latest successful download of any feed.
    pub fn last_success_ms(&self) -> Option<i64> {
        self.feeds.values().filter_map(|r| r.updated_ms).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IndicatorKind;
    use std::os::unix::fs::PermissionsExt;

    fn ind(feed: Feed, v: &str) -> Indicator {
        Indicator {
            kind: IndicatorKind::Ip,
            value: v.into(),
            feed,
            threat: "QakBot".into(),
            first_seen: None,
        }
    }

    #[test]
    fn missing_file_is_empty() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::load(&d.path().join("intel.json")).unwrap();
        assert_eq!(s.total(), 0);
        assert_eq!(s.record(Feed::Feodo).state, FeedState::Never);
        assert_eq!(s.last_success_ms(), None);
    }

    #[test]
    fn round_trip_is_0600_and_atomic() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("intel.json");
        let mut s = Store::default();
        let r = s.record_mut(Feed::Feodo);
        r.state = FeedState::Ok;
        r.updated_ms = Some(5);
        r.indicators = vec![ind(Feed::Feodo, "50.16.16.211")];
        let r = s.record_mut(Feed::Urlhaus);
        r.state = FeedState::Failed;
        r.error = Some("URLhaus: the server answered HTTP 403".into());
        s.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!path.with_extension("json.tmp").exists());
        let back = Store::load(&path).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.total(), 1);
        assert_eq!(back.last_success_ms(), Some(5));
    }

    #[test]
    fn damaged_file_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("intel.json");
        std::fs::write(&path, b"{\"feeds\": [").unwrap();
        assert!(matches!(Store::load(&path), Err(StoreError::Damaged(_))));
        // An entry filed under another list is damage too.
        std::fs::write(
            &path,
            br#"{"version":1,"feeds":{"urlhaus":{"indicators":[{"kind":"ip","value":"8.8.8.8","feed":"feodo","threat":""}]}}}"#,
        )
        .unwrap();
        assert!(matches!(Store::load(&path), Err(StoreError::Damaged(_))));
    }
}
