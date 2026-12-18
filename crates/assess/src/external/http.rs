//! A strict HTTPS client for the third-party lookups (crt.sh, InternetDB).
//! Same rules as the threat-intel download: https only, redirects only to
//! the same host, no `Referer`, bodies capped, errors reduced to a category.

use std::time::Duration;

use futures::future::BoxFuture;

/// Why a request failed. Deliberately no text from the request or answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("the server answered HTTP {0}")]
    Status(u16),
    #[error("could not connect")]
    Connect,
    #[error("the request timed out")]
    Timeout,
    #[error("the address is not HTTPS")]
    NotHttps,
    #[error("network error")]
    Network,
}

/// A body read up to a cap; `cut` when more was on offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capped {
    pub body: Vec<u8>,
    pub cut: bool,
}

/// Source of answers: HTTPS in production, canned bytes in tests.
pub trait Fetch: Send + Sync {
    /// Reads at most `max` bytes; stops there with `cut = true` (not an error).
    fn get<'a>(&'a self, url: &'a str, max: usize) -> BoxFuture<'a, Result<Capped, FetchError>>;
}

/// Most redirects followed in one request.
pub const MAX_REDIRECTS: usize = 5;
/// Per request, redirects included.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Whether a redirect to `next` is followed. `previous` is the chain so far,
/// its first entry the URL first asked for. Only https, only to that URL's
/// host, at most [`MAX_REDIRECTS`].
pub fn follow_redirect(next: &reqwest::Url, previous: &[reqwest::Url]) -> bool {
    let Some(first) = previous.first() else {
        return false;
    };
    next.scheme() == "https"
        && previous.len() < MAX_REDIRECTS
        && next.host_str().is_some()
        && next.host_str() == first.host_str()
}

/// Appends at most `max - body.len()` bytes of `chunk`; true when it cut.
pub fn push_capped(body: &mut Vec<u8>, chunk: &[u8], max: usize) -> bool {
    let room = max.saturating_sub(body.len());
    let take = room.min(chunk.len());
    body.extend_from_slice(chunk.get(..take).unwrap_or(&[]));
    chunk.len() > room
}

fn client() -> Result<reqwest::Client, FetchError> {
    let policy = reqwest::redirect::Policy::custom(|a| {
        if follow_redirect(a.url(), a.previous()) {
            a.follow()
        } else {
            a.stop()
        }
    });
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .user_agent("netsec")
        .https_only(true)
        .referer(false)
        .redirect(policy)
        .build()
        .map_err(|_| FetchError::Network)
}

/// The production client: https only (also after a redirect, and only to the
/// same host), no `Referer`, 30 s per request.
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
    fn get<'a>(&'a self, url: &'a str, max: usize) -> BoxFuture<'a, Result<Capped, FetchError>> {
        Box::pin(async move {
            if !url.starts_with("https://") {
                return Err(FetchError::NotHttps);
            }
            let mut resp = self.http.get(url).send().await.map_err(|e| category(&e))?;
            let status = resp.status();
            if !status.is_success() {
                // A redirect that was not followed (to plain http or another host) ends here too.
                return Err(FetchError::Status(status.as_u16()));
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| category(&e))? {
                if push_capped(&mut body, &chunk, max) {
                    return Ok(Capped { body, cut: true });
                }
            }
            Ok(Capped { body, cut: false })
        })
    }
}

/// Replaces `placeholder` in `template`; the value is a validated DNS name or
/// a dotted quad, so it cannot change the URL's shape.
pub fn url_for(template: &str, placeholder: &str, value: &str) -> String {
    template.replace(placeholder, value)
}

/// The host of a URL template, for the audit text (`"crt.sh"`), or
/// `"the configured service"` when it does not parse.
pub fn service_host(template: &str) -> String {
    let probe = template
        .replace("{domain}", "example.com")
        .replace("{address}", "192.0.2.1");
    reqwest::Url::parse(&probe)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "the configured service".into())
}

/// Spaces requests to one service at least `gap` apart.
pub struct Pacer {
    gap: Duration,
    last: Option<tokio::time::Instant>,
}

impl Pacer {
    pub fn new(gap: Duration) -> Self {
        Self { gap, last: None }
    }

    pub async fn wait(&mut self) {
        if let Some(last) = self.last {
            tokio::time::sleep_until(last + self.gap).await;
        }
        self.last = Some(tokio::time::Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external::{DEFAULT_CRTSH_URL, DEFAULT_INTERNETDB_URL};

    fn url(s: &str) -> reqwest::Url {
        reqwest::Url::parse(s).unwrap()
    }

    #[test]
    fn redirect_to_another_host_is_refused() {
        let first = [url("https://crt.sh/?Identity=example.com&output=json")];
        assert!(!follow_redirect(&url("https://evil.example/x"), &first));
        assert!(!follow_redirect(&url("https://sub.crt.sh/x"), &first));
        // The first URL of the chain decides, not the latest one.
        let chain = [first[0].clone(), url("https://crt.sh/elsewhere")];
        assert!(!follow_redirect(&url("https://cdn.example/x"), &chain));
    }

    #[test]
    fn redirect_to_the_same_host_over_https_is_followed() {
        let first = [url("https://crt.sh/?Identity=example.com&output=json")];
        assert!(follow_redirect(&url("https://crt.sh/other"), &first));
        assert!(!follow_redirect(&first[0], &[]), "no chain, no follow");
    }

    #[test]
    fn redirect_to_plain_http_is_refused() {
        let first = [url("https://internetdb.shodan.io/1.1.1.1")];
        assert!(!follow_redirect(
            &url("http://internetdb.shodan.io/1.1.1.1"),
            &first
        ));
    }

    #[test]
    fn sixth_redirect_is_refused() {
        let first = url("https://crt.sh/a");
        let five: Vec<reqwest::Url> = (0..5).map(|_| first.clone()).collect();
        assert!(!follow_redirect(&first, &five));
        let four: Vec<reqwest::Url> = (0..4).map(|_| first.clone()).collect();
        assert!(follow_redirect(&first, &four));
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
        assert!(matches!(
            f.get("http://127.0.0.1:9/x", 10).await,
            Err(FetchError::NotHttps)
        ));
    }

    #[test]
    fn push_capped_cuts_at_max() {
        let mut body = vec![1u8; 10];
        assert!(push_capped(&mut body, &[2u8; 10], 15));
        assert_eq!(body.len(), 15);
        let mut body = vec![1u8; 10];
        assert!(!push_capped(&mut body, &[2u8; 5], 15));
        assert_eq!(body.len(), 15);
        // Already full: nothing added, cut.
        assert!(push_capped(&mut body, &[3u8], 15));
        assert_eq!(body.len(), 15);
    }

    #[test]
    fn errors_carry_no_url() {
        for e in [
            FetchError::Status(404),
            FetchError::Connect,
            FetchError::Timeout,
            FetchError::NotHttps,
            FetchError::Network,
        ] {
            let t = e.to_string();
            assert!(!t.contains("http") && !t.contains("crt.sh"), "{t}");
        }
    }

    #[test]
    fn url_for_and_service_host() {
        assert_eq!(
            url_for(DEFAULT_CRTSH_URL, "{domain}", "example.com"),
            "https://crt.sh/?Identity=example.com&deduplicate=Y&output=json"
        );
        assert_eq!(
            url_for(DEFAULT_INTERNETDB_URL, "{address}", "1.1.1.1"),
            "https://internetdb.shodan.io/1.1.1.1"
        );
        assert_eq!(service_host(DEFAULT_INTERNETDB_URL), "internetdb.shodan.io");
        assert_eq!(service_host(DEFAULT_CRTSH_URL), "crt.sh");
        assert_eq!(service_host("not a url {domain}"), "the configured service");
    }

    #[tokio::test]
    async fn pacer_spaces_requests() {
        let mut p = Pacer::new(Duration::from_millis(50));
        let t = std::time::Instant::now();
        p.wait().await;
        p.wait().await;
        assert!(t.elapsed() >= Duration::from_millis(50));
        let mut p = Pacer::new(Duration::ZERO);
        let t = std::time::Instant::now();
        for _ in 0..5 {
            p.wait().await;
        }
        assert!(t.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test]
    async fn canned_fetch_answers_from_its_table() {
        use crate::external::testkit::{CannedFetch, body};
        let f = CannedFetch::new().reply("https://crt.sh/a", body(b"0123456789"));
        assert_eq!(
            f.get("https://crt.sh/a", 4).await,
            Ok(Capped {
                body: b"0123".to_vec(),
                cut: true
            })
        );
        assert_eq!(
            f.get("https://crt.sh/b", 4).await,
            Err(FetchError::Status(404))
        );
        assert_eq!(f.asked(), ["https://crt.sh/a", "https://crt.sh/b"]);
    }
}
