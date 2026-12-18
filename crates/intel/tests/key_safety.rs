//! The abuse.ch Auth-Key travels inside the download URL. This proves it never
//! reaches an error, a stored status, the store file, `Debug` output or a log
//! line, however the keyed downloads fail. Its own test binary: the scoped log
//! subscriber must not race other tests.

use netsec_intel::update::{self, AuthKey, FeedUrls, Fetch, FetchError, KEY_PLACEHOLDER};
use netsec_intel::{MAX_DOWNLOAD, Store};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

const KEY: &str = "SECRETKEY0123456789abcdef";
const FEODO: &str = "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n\"2025-12-30 13:56:31\",\"50.16.16.211\",\"443\",\"online\",\"2026-03-12\",\"QakBot\"\n";

#[derive(Default)]
struct Canned {
    bodies: HashMap<String, Result<Vec<u8>, FetchError>>,
    asked: Mutex<Vec<String>>,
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
            .unwrap_or(Err(FetchError::Network));
        async move { r }
    }
}

struct Writer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn key_never_leaks() {
    let logs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || Writer(sink.clone()))
        .finish();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let urls = FeedUrls::default();
    let keyed = |t: &str| t.replace(KEY_PLACEHOLDER, KEY);
    let key = AuthKey::new(KEY);
    let mut store = Store::default();
    let mut sums = Vec::new();
    tracing::subscriber::with_default(subscriber, || {
        for err in [
            FetchError::Status(401),
            FetchError::Status(403),
            FetchError::Status(500),
            FetchError::Network,
            FetchError::Connect,
            FetchError::Timeout,
            FetchError::TooLarge(MAX_DOWNLOAD),
        ] {
            let mut f = Canned::default();
            f.bodies
                .insert(urls.feodo.clone(), Ok(FEODO.as_bytes().to_vec()));
            f.bodies.insert(keyed(&urls.urlhaus), Err(err));
            f.bodies
                .insert(keyed(&urls.threatfox), Ok(b"garbage, not a list".to_vec()));
            let sum = rt.block_on(update::update(
                &mut store,
                &f,
                &urls,
                key.as_ref(),
                7,
                &|_| {},
                &CancellationToken::new(),
            ));
            // The key did go out, in the two keyed URLs.
            let asked = f.asked.lock().unwrap().clone();
            assert_eq!(asked.iter().filter(|u| u.contains(KEY)).count(), 2);
            assert_eq!(sum.failed.len(), 2);
            sums.push(sum);
        }
    });
    let mut shown = format!("{sums:?} {store:?} {key:?}");
    shown.push_str(&serde_json::to_string(&store).unwrap());
    for sum in &sums {
        for (_, m) in &sum.failed {
            shown.push_str(m);
        }
    }
    for feed in netsec_intel::Feed::ALL {
        shown.push_str(&format!("{:?}", store.record(feed)));
    }
    let logged = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("URLhaus: the server refused the download (HTTP 403)"),
        "{logged}"
    );
    assert!(shown.contains("check the abuse.ch Auth-Key"));
    for haystack in [&shown, &logged] {
        assert!(!haystack.contains(KEY), "key leaked: {haystack}");
        assert!(
            !haystack.contains("/v2/files/exports/"),
            "URL leaked: {haystack}"
        );
    }
}
