//! Threat intelligence for netsec: the abuse.ch lists (Feodo Tracker, URLhaus,
//! ThreatFox), downloaded whole when the user asks, kept in one local file,
//! and matched against this Mac's own connections by the daemon.
//!
//! Nothing about the user's traffic leaves the Mac: the lists come down, and
//! the comparison happens locally. Watch-only: a match raises an alert, it
//! never blocks.
//!
//! Secrets: URLhaus and ThreatFox need the user's abuse.ch Auth-Key, and it
//! travels inside the download URL. So no error, log line, status or `Debug`
//! output here ever holds a URL: errors name the feed and, at most, the HTTP
//! status. [`AuthKey`] prints as `<redacted>`.

pub mod matcher;
pub mod parse;
pub mod store;
pub mod update;
pub mod zip;

pub use matcher::{Hit, Matcher};
pub use store::{FeedRecord, FeedState, Store, StoreError};
pub use update::{AuthKey, FeedUrls, Fetch, FetchError, HttpFetch, UpdateSummary};

use serde::{Deserialize, Serialize};

/// Largest download accepted for one feed (compressed size).
pub const MAX_DOWNLOAD: usize = 64 << 20;
/// Largest decompressed file accepted for one feed.
pub const MAX_DECOMPRESSED: usize = 512 << 20;
/// Most indicators kept over all feeds together; a feed that would go over fails.
pub const MAX_INDICATORS: usize = 2_000_000;
/// Longest indicator value (a DNS name is at most 253 characters).
pub const MAX_VALUE: usize = 253;
/// Longest threat text kept (printable ASCII only).
pub const MAX_THREAT: usize = 64;

/// One of the supported lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feed {
    Feodo,
    Urlhaus,
    Threatfox,
}

impl Feed {
    /// In display order. Matching prefers the earlier feed when two list the same value.
    pub const ALL: [Feed; 3] = [Feed::Feodo, Feed::Threatfox, Feed::Urlhaus];

    /// Stable id used in the store and on the wire.
    pub fn id(self) -> &'static str {
        match self {
            Feed::Feodo => "feodo",
            Feed::Urlhaus => "urlhaus",
            Feed::Threatfox => "threatfox",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Feed::Feodo => "Feodo Tracker",
            Feed::Urlhaus => "URLhaus",
            Feed::Threatfox => "ThreatFox",
        }
    }

    /// URLhaus and ThreatFox bulk exports need the user's abuse.ch Auth-Key.
    pub fn needs_key(self) -> bool {
        !matches!(self, Feed::Feodo)
    }

    pub fn from_id(id: &str) -> Option<Feed> {
        Feed::ALL.into_iter().find(|f| f.id() == id)
    }
}

/// What an indicator names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    /// An address, any port.
    Ip,
    /// An address and one port; `value` is a socket address (`1.2.3.4:443`, `[2001:db8::1]:443`).
    IpPort,
    /// A hostname, matched exactly (no parent-domain matching).
    Host,
}

/// One entry of a list, already normalised: hostnames lower-case without a
/// trailing dot, addresses public only, text bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
    pub feed: Feed,
    /// Malware family or threat type; may be empty. For ThreatFox it starts
    /// with the threat type (`botnet_cc: Cobalt Strike`).
    pub threat: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
}

impl Indicator {
    /// A botnet command-and-control server: Feodo Tracker lists only those,
    /// ThreatFox marks them with the threat type `botnet_cc`.
    pub fn is_c2(&self) -> bool {
        match self.feed {
            Feed::Feodo => true,
            Feed::Threatfox => self.threat.starts_with("botnet_cc"),
            Feed::Urlhaus => false,
        }
    }
}

/// `2026-03-04 14:28 UTC` from Unix milliseconds (no time zone database needed).
pub fn format_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_ids_and_names() {
        for f in Feed::ALL {
            assert_eq!(Feed::from_id(f.id()), Some(f));
        }
        assert_eq!(Feed::Feodo.name(), "Feodo Tracker");
        assert!(!Feed::Feodo.needs_key());
        assert!(Feed::Urlhaus.needs_key() && Feed::Threatfox.needs_key());
        assert_eq!(Feed::from_id("sslbl"), None);
    }

    #[test]
    fn utc_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        // 2026-03-04 14:28:39 UTC
        assert_eq!(format_utc(1_772_634_519_000), "2026-03-04 14:28 UTC");
    }

    #[test]
    fn c2_marking() {
        let mut i = Indicator {
            kind: IndicatorKind::Ip,
            value: "50.16.16.211".into(),
            feed: Feed::Feodo,
            threat: String::new(),
            first_seen: None,
        };
        assert!(i.is_c2());
        i.feed = Feed::Threatfox;
        i.threat = "botnet_cc: Cobalt Strike".into();
        assert!(i.is_c2());
        i.threat = "payload_delivery: Emotet".into();
        assert!(!i.is_c2());
        i.feed = Feed::Urlhaus;
        assert!(!i.is_c2());
    }
}
