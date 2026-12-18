//! Downloading the lists, only when the user asks. Each feed is independent
//! and soft-fails: a failed download or parse leaves that feed's previous
//! indicators in place and never touches another feed's new data.
//!
//! Key safety: the abuse.ch Auth-Key goes into the download URL. The URL is
//! built here, handed to [`Fetch::get`] and dropped. [`FetchError`] cannot
//! carry text, errors name the feed and the HTTP status only, and
//! [`AuthKey`] prints as `<redacted>`.

use crate::parse::parse_body;
use crate::store::{FeedState, Store};
use crate::{Feed, MAX_DOWNLOAD, MAX_INDICATORS};
use std::future::Future;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const DEFAULT_FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv";
pub const DEFAULT_URLHAUS_URL: &str =
    "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv";
pub const DEFAULT_THREATFOX_URL: &str =
    "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip";
/// Placeholder in a feed URL that is replaced by the Auth-Key.
pub const KEY_PLACEHOLDER: &str = "{key}";

/// The user's abuse.ch Auth-Key. No `Display`; `Debug` is `<redacted>`.
#[derive(Clone)]
pub struct AuthKey(String);

impl std::fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthKey(<redacted>)")
    }
}

/// 1 to 128 characters from `A-Z a-z 0-9 - _ .`: the key goes into a URL
/// path, so nothing that could change the URL's shape is accepted.
pub fn valid_key(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && s != "."
        && s != ".."
}

impl AuthKey {
    pub fn new(s: &str) -> Option<AuthKey> {
        let s = s.trim();
        valid_key(s).then(|| AuthKey(s.to_string()))
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

/// Download URL templates. Keyed feeds carry [`KEY_PLACEHOLDER`]; a template
/// holds no secret, so printing one is safe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedUrls {
    pub feodo: String,
    pub urlhaus: String,
    pub threatfox: String,
}

impl Default for FeedUrls {
    fn default() -> Self {
        Self {
            feodo: DEFAULT_FEODO_URL.into(),
            urlhaus: DEFAULT_URLHAUS_URL.into(),
            threatfox: DEFAULT_THREATFOX_URL.into(),
        }
    }
}

impl FeedUrls {
    pub fn template(&self, feed: Feed) -> &str {
        match feed {
            Feed::Feodo => &self.feodo,
            Feed::Urlhaus => &self.urlhaus,
            Feed::Threatfox => &self.threatfox,
        }
    }
}

/// Why a download failed. Deliberately no text: nothing from the request
/// (its URL, and so the key) can end up in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("the server answered HTTP {0}")]
    Status(u16),
    #[error("could not connect")]
    Connect,
    #[error("the download timed out")]
    Timeout,
    #[error("the download is larger than {0} bytes")]
    TooLarge(usize),
    #[error("the address is not https")]
    NotHttps,
    #[error("network error")]
    Network,
}

/// Source of feed bodies: HTTPS in production, canned bytes in tests.
pub trait Fetch {
    /// The whole body, failing once more than `max` bytes have arrived.
    fn get(
        &self,
        url: &str,
        max: usize,
    ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send;
}

/// Most redirects followed in one download.
const MAX_REDIRECTS: usize = 5;

/// Whether a redirect to `next` is followed. `previous` is the chain so far,
/// its first entry the URL first asked for (which may hold the key). Only
/// https, only to the first URL's own host, at most [`MAX_REDIRECTS`].
fn follow_redirect(next: &reqwest::Url, previous: &[reqwest::Url]) -> bool {
    let Some(first) = previous.first() else {
        return false;
    };
    next.scheme() == "https"
        && previous.len() < MAX_REDIRECTS
        && next.host_str().is_some()
        && next.host_str() == first.host_str()
}

/// The download client: https only, redirects as [`follow_redirect`]
/// allows, and no `Referer` header, which would carry the previous URL
/// (and so the key) to the next request.
fn client() -> Result<reqwest::Client, FetchError> {
    let policy = reqwest::redirect::Policy::custom(|a| {
        if follow_redirect(a.url(), a.previous()) {
            a.follow()
        } else {
            a.stop()
        }
    });
    reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent("netsec")
        .https_only(true)
        .referer(false)
        .redirect(policy)
        .build()
        .map_err(|_| FetchError::Network)
}

/// HTTPS only (also after a redirect, and only to the same host), 120 s per download.
pub struct HttpFetch {
    http: reqwest::Client,
}

impl HttpFetch {
    pub fn new() -> Result<Self, FetchError> {
        Ok(Self { http: client()? })
    }
}

/// A reqwest error reduced to a category: its text can hold the URL.
fn category(e: &reqwest::Error) -> FetchError {
    if e.is_timeout() {
        FetchError::Timeout
    } else if e.is_connect() {
        FetchError::Connect
    } else if let Some(s) = e.status() {
        FetchError::Status(s.as_u16())
    } else {
        FetchError::Network
    }
}

impl Fetch for HttpFetch {
    fn get(
        &self,
        url: &str,
        max: usize,
    ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send {
        let req = url.starts_with("https://").then(|| self.http.get(url));
        async move {
            let req = req.ok_or(FetchError::NotHttps)?;
            let mut resp = req.send().await.map_err(|e| category(&e))?;
            let status = resp.status();
            if !status.is_success() {
                // A redirect that was not followed (to plain http or another host) ends here too.
                return Err(FetchError::Status(status.as_u16()));
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| category(&e))? {
                if body.len() + chunk.len() > max {
                    return Err(FetchError::TooLarge(max));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        }
    }
}

/// What an update did, per feed. Holds no URL and no key.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UpdateSummary {
    /// Feeds downloaded and replaced, with their new entry counts.
    pub updated: Vec<(Feed, u64)>,
    /// Feeds that failed, with the message stored for them.
    pub failed: Vec<(Feed, String)>,
    /// Keyed feeds skipped for want of a key.
    pub needs_key: Vec<Feed>,
    /// Stopped by the user; the feeds finished before that are kept.
    pub cancelled: bool,
}

/// The message stored and shown for a failed download.
pub fn fetch_message(feed: Feed, e: FetchError) -> String {
    match e {
        FetchError::Status(s @ (401 | 403)) => format!(
            "{}: the server refused the download (HTTP {s}); check the abuse.ch Auth-Key",
            feed.name()
        ),
        FetchError::Status(404) => format!(
            "{}: the file was not found (HTTP 404); its address in netsecd.toml may need correcting",
            feed.name()
        ),
        e => format!("{}: {e}", feed.name()),
    }
}

/// Downloads every feed in turn into `store`. `progress` is called as each
/// feed starts. Never fails as a whole: see [`UpdateSummary`].
pub async fn update<F: Fetch>(
    store: &mut Store,
    fetch: &F,
    urls: &FeedUrls,
    key: Option<&AuthKey>,
    now_ms: i64,
    progress: &(dyn Fn(Feed) + Send + Sync),
    cancel: &CancellationToken,
) -> UpdateSummary {
    update_capped(
        store,
        fetch,
        urls,
        key,
        now_ms,
        progress,
        cancel,
        MAX_INDICATORS,
    )
    .await
}

/// [`update`] with the total-entries cap as a parameter (tests use a small one).
#[allow(clippy::too_many_arguments)]
async fn update_capped<F: Fetch>(
    store: &mut Store,
    fetch: &F,
    urls: &FeedUrls,
    key: Option<&AuthKey>,
    now_ms: i64,
    progress: &(dyn Fn(Feed) + Send + Sync),
    cancel: &CancellationToken,
    cap: usize,
) -> UpdateSummary {
    let mut sum = UpdateSummary::default();
    for feed in Feed::ALL {
        if cancel.is_cancelled() {
            sum.cancelled = true;
            break;
        }
        let template = urls.template(feed);
        let url = match (feed.needs_key(), key) {
            (true, None) => {
                let r = store.record_mut(feed);
                r.state = FeedState::NeedsKey;
                r.error = None;
                sum.needs_key.push(feed);
                tracing::info!(
                    feed = feed.id(),
                    "threat-intel feed skipped: it needs an abuse.ch Auth-Key"
                );
                continue;
            }
            (true, Some(k)) => template.replace(KEY_PLACEHOLDER, k.expose()),
            (false, _) => template.to_string(),
        };
        progress(feed);
        if cancel.is_cancelled() {
            sum.cancelled = true;
            break;
        }
        let fetched = tokio::select! {
            () = cancel.cancelled() => None,
            r = fetch.get(&url, MAX_DOWNLOAD) => Some(r),
        };
        drop(url);
        let Some(fetched) = fetched else {
            sum.cancelled = true;
            break;
        };
        let parsed = match fetched {
            // Inflating and splitting a big list takes a while: on the
            // blocking pool, not the two async threads the hub shares.
            Ok(body) => {
                let job = tokio::task::spawn_blocking(move || {
                    parse_body(feed, &body).map_err(|e| e.to_string())
                });
                let joined = tokio::select! {
                    () = cancel.cancelled() => None,
                    r = job => Some(r),
                };
                let Some(joined) = joined else {
                    sum.cancelled = true;
                    break;
                };
                joined
                    .unwrap_or_else(|_| Err(format!("{}: the file could not be read", feed.name())))
            }
            Err(e) => Err(fetch_message(feed, e)),
        };
        // A cancel that came while the file was parsed still stops here.
        if cancel.is_cancelled() {
            sum.cancelled = true;
            break;
        }
        let others = store.total() - store.get(feed).map_or(0, |r| r.entries());
        let parsed = parsed.and_then(|v| {
            if others as usize + v.len() > cap {
                Err(format!(
                    "{}: the lists together would hold more than {cap} entries",
                    feed.name()
                ))
            } else {
                Ok(v)
            }
        });
        let r = store.record_mut(feed);
        match parsed {
            Ok(v) => {
                let n = v.len() as u64;
                r.indicators = v;
                r.state = FeedState::Ok;
                r.updated_ms = Some(now_ms);
                r.error = None;
                tracing::info!(feed = feed.id(), entries = n, "threat-intel feed updated");
                sum.updated.push((feed, n));
            }
            Err(m) => {
                r.state = FeedState::Failed;
                r.error = Some(m.clone());
                tracing::warn!(feed = feed.id(), error = %m, "threat-intel feed failed; its previous entries are kept");
                sum.failed.push((feed, m));
            }
        }
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IndicatorKind;
    use std::collections::HashMap;
    use std::sync::Mutex;

    const KEY: &str = "SECRETKEY0123456789abcdef";

    const FEODO: &str = "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n\"2025-12-30 13:56:31\",\"50.16.16.211\",\"443\",\"online\",\"2026-03-12\",\"QakBot\"\n";
    const URLHAUS: &str = "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\"1\",\"2026-12-17\",\"http://evil.example/x\",\"online\",\"\",\"malware_download\",\"\",\"\",\"\"\n";
    const THREATFOX: &str = "# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\"\n\"2026-12-17\", \"1\", \"198.51.100.7:4444\", \"ip:port\", \"botnet_cc\", \"x\", \"\", \"Cobalt Strike\"\n";

    /// Answers by URL; records every URL it was asked for.
    #[derive(Default)]
    struct Canned {
        bodies: HashMap<String, Result<Vec<u8>, FetchError>>,
        asked: Mutex<Vec<String>>,
    }

    impl Canned {
        fn with(mut self, url: &str, r: Result<&[u8], FetchError>) -> Self {
            self.bodies.insert(url.into(), r.map(<[u8]>::to_vec));
            self
        }
        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Fetch for Canned {
        fn get(
            &self,
            url: &str,
            _max: usize,
        ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send {
            self.asked.lock().unwrap().push(url.to_string());
            let r = self
                .bodies
                .get(url)
                .cloned()
                .unwrap_or(Err(FetchError::Status(404)));
            async move { r }
        }
    }

    fn keyed(t: &str) -> String {
        t.replace(KEY_PLACEHOLDER, KEY)
    }

    fn all_ok() -> Canned {
        let urls = FeedUrls::default();
        let zip = crate::zip::build(&[("full.csv", 8, THREATFOX.as_bytes())]);
        Canned::default()
            .with(&urls.feodo, Ok(FEODO.as_bytes()))
            .with(&keyed(&urls.urlhaus), Ok(URLHAUS.as_bytes()))
            .with(&keyed(&urls.threatfox), Ok(&zip))
    }

    async fn run(store: &mut Store, f: &Canned, key: Option<&str>, now: i64) -> UpdateSummary {
        let key = key.and_then(AuthKey::new);
        update(
            store,
            f,
            &FeedUrls::default(),
            key.as_ref(),
            now,
            &|_| {},
            &CancellationToken::new(),
        )
        .await
    }

    #[tokio::test]
    async fn all_three_feeds() {
        let mut s = Store::default();
        let f = all_ok();
        let sum = run(&mut s, &f, Some(KEY), 1000).await;
        assert_eq!(
            sum.updated,
            [(Feed::Feodo, 1), (Feed::Threatfox, 1), (Feed::Urlhaus, 1)]
        );
        assert!(sum.failed.is_empty() && sum.needs_key.is_empty() && !sum.cancelled);
        assert_eq!(s.total(), 3);
        for feed in Feed::ALL {
            let r = s.record(feed);
            assert_eq!(r.state, FeedState::Ok);
            assert_eq!(r.updated_ms, Some(1000));
            assert_eq!(r.error, None);
        }
        assert_eq!(
            s.record(Feed::Threatfox).indicators[0].kind,
            IndicatorKind::IpPort
        );
        // The key went into the keyed URLs only.
        let asked = f.asked();
        assert_eq!(asked.len(), 3);
        assert!(!asked[0].contains(KEY));
        assert!(asked[1..].iter().all(|u| u.contains(KEY)));
    }

    #[tokio::test]
    async fn without_a_key_keyed_feeds_need_one() {
        let mut s = Store::default();
        let f = all_ok();
        let sum = run(&mut s, &f, None, 1000).await;
        assert_eq!(sum.updated, [(Feed::Feodo, 1)]);
        assert_eq!(sum.needs_key, [Feed::Threatfox, Feed::Urlhaus]);
        assert!(sum.failed.is_empty());
        assert_eq!(s.record(Feed::Urlhaus).state, FeedState::NeedsKey);
        assert_eq!(s.record(Feed::Urlhaus).error, None);
        assert_eq!(f.asked().len(), 1, "nothing asked of the keyed feeds");
    }

    #[tokio::test]
    async fn one_failure_keeps_old_data_and_others_new_data() {
        let mut s = Store::default();
        run(&mut s, &all_ok(), Some(KEY), 1000).await;
        // Second run: URLhaus is refused, ThreatFox returns HTML, Feodo works.
        let urls = FeedUrls::default();
        let f = Canned::default()
            .with(
                &urls.feodo,
                Ok(FEODO.replace("50.16.16.211", "50.16.16.212").as_bytes()),
            )
            .with(&keyed(&urls.urlhaus), Err(FetchError::Status(403)))
            .with(&keyed(&urls.threatfox), Ok(b"<html>Not here</html>"));
        let sum = run(&mut s, &f, Some(KEY), 2000).await;
        assert_eq!(sum.updated, [(Feed::Feodo, 1)]);
        assert_eq!(sum.failed.len(), 2);
        let feodo = s.record(Feed::Feodo);
        assert_eq!(feodo.indicators[0].value, "50.16.16.212");
        assert_eq!(feodo.updated_ms, Some(2000));
        let uh = s.record(Feed::Urlhaus);
        assert_eq!(uh.state, FeedState::Failed);
        assert_eq!(uh.updated_ms, Some(1000), "old time kept");
        assert_eq!(uh.indicators[0].value, "evil.example", "old data kept");
        assert_eq!(
            uh.error.as_deref(),
            Some(
                "URLhaus: the server refused the download (HTTP 403); check the abuse.ch Auth-Key"
            )
        );
        let tf = s.record(Feed::Threatfox);
        assert_eq!(tf.state, FeedState::Failed);
        assert_eq!(tf.entries(), 1);
        assert!(
            tf.error
                .unwrap()
                .starts_with("ThreatFox: the file did not have the expected columns")
        );
    }

    #[tokio::test]
    async fn success_clears_a_previous_error() {
        let mut s = Store::default();
        let urls = FeedUrls::default();
        let f = Canned::default().with(&urls.feodo, Err(FetchError::Timeout));
        run(&mut s, &f, None, 1).await;
        assert_eq!(
            s.record(Feed::Feodo).error.as_deref(),
            Some("Feodo Tracker: the download timed out")
        );
        run(&mut s, &all_ok(), None, 2).await;
        assert_eq!(s.record(Feed::Feodo).error, None);
        assert_eq!(s.record(Feed::Feodo).state, FeedState::Ok);
    }

    #[tokio::test]
    async fn cancel_keeps_finished_feeds() {
        let mut s = Store::default();
        let f = all_ok();
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let key = AuthKey::new(KEY);
        // Cancel as the second feed starts.
        let progress = move |feed: Feed| {
            if feed == Feed::Threatfox {
                c2.cancel();
            }
        };
        let sum = update(
            &mut s,
            &f,
            &FeedUrls::default(),
            key.as_ref(),
            5,
            &progress,
            &cancel,
        )
        .await;
        assert!(sum.cancelled);
        assert_eq!(sum.updated, [(Feed::Feodo, 1)]);
        assert_eq!(s.record(Feed::Threatfox).state, FeedState::Never);
        assert_eq!(s.record(Feed::Urlhaus).state, FeedState::Never);
    }

    /// Returns the Feodo body and cancels the update as it does.
    struct CancelsOnReturn(CancellationToken);

    impl Fetch for CancelsOnReturn {
        fn get(
            &self,
            _url: &str,
            _max: usize,
        ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send {
            let c = self.0.clone();
            async move {
                c.cancel();
                Ok(FEODO.as_bytes().to_vec())
            }
        }
    }

    #[tokio::test]
    async fn cancel_that_arrives_with_the_body_stores_nothing() {
        let mut s = Store::default();
        let cancel = CancellationToken::new();
        let f = CancelsOnReturn(cancel.clone());
        let sum = update(&mut s, &f, &FeedUrls::default(), None, 5, &|_| {}, &cancel).await;
        assert!(sum.cancelled);
        assert!(sum.updated.is_empty());
        assert_eq!(s.record(Feed::Feodo).state, FeedState::Never);
        assert_eq!(s.total(), 0);
    }

    #[tokio::test]
    async fn total_cap_fails_the_feed_that_overflows() {
        let mut s = Store::default();
        // Fill the store to a small cap with fake Feodo entries.
        let cap = 10;
        let r = s.record_mut(Feed::Feodo);
        r.indicators = (0..cap)
            .map(|i| crate::Indicator {
                kind: IndicatorKind::Ip,
                value: format!("x{i}"),
                feed: Feed::Feodo,
                threat: String::new(),
                first_seen: None,
            })
            .collect();
        let urls = FeedUrls::default();
        let f = Canned::default()
            .with(&urls.feodo, Err(FetchError::Connect))
            .with(&keyed(&urls.urlhaus), Ok(URLHAUS.as_bytes()));
        let key = AuthKey::new(KEY);
        let sum = update_capped(
            &mut s,
            &f,
            &urls,
            key.as_ref(),
            1,
            &|_| {},
            &CancellationToken::new(),
            cap,
        )
        .await;
        let uh = s.record(Feed::Urlhaus);
        assert_eq!(uh.state, FeedState::Failed);
        assert_eq!(uh.entries(), 0);
        assert!(
            sum.failed
                .iter()
                .any(|(f, m)| *f == Feed::Urlhaus && m.contains("more than 10 entries"))
        );
    }

    #[test]
    fn key_validation() {
        assert!(AuthKey::new("  abcDEF-123_x.y  ").is_some());
        for bad in [
            "",
            "a/b",
            "a b",
            "a?b",
            "a#b",
            "..",
            "%2e",
            &"k".repeat(129),
        ] {
            assert!(AuthKey::new(bad).is_none(), "{bad}");
        }
        assert_eq!(
            format!("{:?}", AuthKey::new(KEY).unwrap()),
            "AuthKey(<redacted>)"
        );
    }

    #[test]
    fn messages() {
        assert_eq!(
            fetch_message(Feed::Threatfox, FetchError::Status(404)),
            "ThreatFox: the file was not found (HTTP 404); its address in netsecd.toml may need correcting"
        );
        assert_eq!(
            fetch_message(Feed::Feodo, FetchError::Status(502)),
            "Feodo Tracker: the server answered HTTP 502"
        );
    }

    fn url(s: &str) -> reqwest::Url {
        s.parse().unwrap()
    }

    #[test]
    fn redirect_to_another_host_is_refused() {
        let first = [url(
            "https://urlhaus-api.abuse.ch/v2/files/exports/K/recent.csv",
        )];
        assert!(!follow_redirect(&url("https://evil.example/x"), &first));
        assert!(!follow_redirect(&url("https://abuse.ch/x"), &first));
        // The first URL of the chain decides, not the latest one.
        let chain = [
            first[0].clone(),
            url("https://urlhaus-api.abuse.ch/elsewhere"),
        ];
        assert!(!follow_redirect(&url("https://cdn.example/x"), &chain));
    }

    #[test]
    fn redirect_to_the_same_host_over_https_is_followed() {
        let first = [url(
            "https://urlhaus-api.abuse.ch/v2/files/exports/K/recent.csv",
        )];
        assert!(follow_redirect(
            &url("https://urlhaus-api.abuse.ch/v2/files/other.csv"),
            &first
        ));
        // At most 5 redirects.
        let five: Vec<reqwest::Url> = (0..5).map(|_| first[0].clone()).collect();
        assert!(!follow_redirect(&first[0], &five));
        assert!(!follow_redirect(&first[0], &[]), "no chain, no follow");
    }

    #[test]
    fn redirect_to_plain_http_is_refused() {
        let first = [url(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        )];
        assert!(!follow_redirect(
            &url("http://feodotracker.abuse.ch/downloads/ipblocklist.csv"),
            &first
        ));
    }

    #[test]
    fn client_sends_no_referer() {
        // reqwest's Debug output names `referer` only while it is turned on.
        assert!(format!("{:?}", reqwest::Client::new()).contains("referer"));
        let c = client().unwrap();
        assert!(!format!("{c:?}").contains("referer"));
    }

    #[tokio::test]
    async fn http_fetch_refuses_plain_http() {
        let f = HttpFetch::new().unwrap();
        assert_eq!(
            f.get("http://127.0.0.1:9/x", 10).await,
            Err(FetchError::NotHttps)
        );
    }
}
