//! Local inspection CA (ECDSA P-256) and per-host leaf certificates.

use std::fs;
use std::io::Write;
use std::num::NonZeroUsize;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lru::LruCache;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, date_time_ymd,
};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};

use crate::error::TlsiError;

const KEY_FILE: &str = "tlsi-ca.key";
const CERT_FILE: &str = "tlsi-ca.pem";

const CA_VALIDITY: Duration = Duration::from_secs(2 * 365 * 24 * 3600);
/// Leaves start slightly in the past to tolerate clock skew.
const LEAF_BACKDATE: Duration = Duration::from_secs(3600);
/// not_before..not_after is 6 days 1 hour, within the 7-day cap.
const LEAF_FORWARD: Duration = Duration::from_secs(6 * 24 * 3600);
/// A cached leaf is replaced when less than this remains.
const LEAF_RENEW_MARGIN: Duration = Duration::from_secs(3600);

fn cert_err(e: rcgen::Error) -> TlsiError {
    TlsiError::Cert(e.to_string())
}

/// `rcgen` takes `time::OffsetDateTime`, which it does not re-export; build
/// it from the unix epoch without naming the type (or the `time` crate).
macro_rules! odt {
    ($t:expr) => {
        match $t.duration_since(UNIX_EPOCH) {
            Ok(d) => date_time_ymd(1970, 1, 1) + d,
            Err(e) => date_time_ymd(1970, 1, 1) - e.duration(),
        }
    };
}

pub struct LocalCa {
    cert_der: Vec<u8>,
    cert_pem: String,
    key_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for LocalCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCa")
            .field("fingerprint_sha256", &self.fingerprint_sha256())
            .finish_non_exhaustive()
    }
}

impl LocalCa {
    /// Generate a new CA valid for two years from `now`.
    pub fn create(hostname: &str, now: SystemTime) -> Result<LocalCa, TlsiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(cert_err)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("netsec local inspection CA ({hostname})"),
        );
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = odt!(now);
        params.not_after = odt!(now + CA_VALIDITY);
        let cert = params.self_signed(&key).map_err(cert_err)?;
        let cert_der = cert.der().to_vec();
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        Ok(LocalCa {
            cert_der,
            cert_pem,
            key_pem,
            issuer: Issuer::new(params, key),
        })
    }

    /// Load the CA from `dir`. `Ok(None)` when neither file exists.
    pub fn load(dir: &Path) -> Result<Option<LocalCa>, TlsiError> {
        let read = |name: &str| match fs::read_to_string(dir.join(name)) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(TlsiError::Io(e)),
        };
        let (key_pem, cert_pem) = match (read(KEY_FILE)?, read(CERT_FILE)?) {
            (None, None) => return Ok(None),
            (Some(k), Some(c)) => (k, c),
            _ => {
                return Err(TlsiError::Parse(
                    "CA key and certificate files are not both present".into(),
                ));
            }
        };
        let key = KeyPair::from_pem(&key_pem).map_err(|e| TlsiError::Parse(e.to_string()))?;
        let mut certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes());
        let der = match (certs.next(), certs.next()) {
            (Some(Ok(d)), None) => d,
            _ => {
                return Err(TlsiError::Parse(
                    "certificate file must hold exactly one valid PEM certificate".into(),
                ));
            }
        };
        // The cert's SubjectPublicKeyInfo is a contiguous DER run inside the cert.
        let spki = key.subject_public_key_info();
        if !der.windows(spki.len()).any(|w| w == spki.as_slice()) {
            return Err(TlsiError::Parse("CA key does not match certificate".into()));
        }
        let issuer =
            Issuer::from_ca_cert_der(&der, key).map_err(|e| TlsiError::Parse(e.to_string()))?;
        Ok(Some(LocalCa {
            cert_der: der.to_vec(),
            cert_pem,
            key_pem,
            issuer,
        }))
    }

    /// Write `tlsi-ca.key` (0600) and `tlsi-ca.pem` (0644), each through a
    /// temporary file in the same directory and an atomic rename.
    pub fn save(&self, dir: &Path) -> Result<(), TlsiError> {
        fs::create_dir_all(dir)?;
        // Cert first, key second: an interruption leaves "cert without key",
        // which load reports as an error, never a loadable mismatched pair
        // (except when replacing an existing CA, which load's key check catches).
        write_atomic(dir, CERT_FILE, self.cert_pem.as_bytes(), 0o644)?;
        write_atomic(dir, KEY_FILE, self.key_pem.as_bytes(), 0o600)?;
        Ok(())
    }

    /// Delete both CA files; missing files are not an error.
    pub fn remove(dir: &Path) -> Result<(), TlsiError> {
        for name in [KEY_FILE, CERT_FILE] {
            match fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(TlsiError::Io(e)),
            }
        }
        Ok(())
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn cert_pem(&self) -> String {
        self.cert_pem.clone()
    }

    /// SHA-256 of the DER certificate as upper-case hex pairs joined by `:`.
    pub fn fingerprint_sha256(&self) -> String {
        let digest = Sha256::digest(&self.cert_der);
        let parts: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
        parts.join(":")
    }

    fn mint_leaf(
        &self,
        host: &str,
        now: SystemTime,
    ) -> Result<(CertifiedKey, SystemTime), TlsiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(cert_err)?;
        // rcgen parses IP literals into IP SANs and everything else into DNS SANs.
        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(cert_err)?;
        let mut dn = DistinguishedName::new();
        if host.len() <= 64 {
            dn.push(DnType::CommonName, host);
        }
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let not_after = now + LEAF_FORWARD;
        params.not_before = odt!(now - LEAF_BACKDATE);
        params.not_after = odt!(not_after);
        let cert = params.signed_by(&key, &self.issuer).map_err(cert_err)?;
        let pkcs8 = PrivatePkcs8KeyDer::from(key.serialize_der());
        let signing = any_supported_type(&PrivateKeyDer::Pkcs8(pkcs8))
            .map_err(|e| TlsiError::Tls(e.to_string()))?;
        Ok((
            CertifiedKey::new(vec![cert.der().clone()], signing),
            not_after,
        ))
    }
}

fn write_atomic(dir: &Path, name: &str, data: &[u8], mode: u32) -> Result<(), TlsiError> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, dir.join(name))
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map_err(TlsiError::Io)
}

/// Lower-case, strip `[]` around IPv6 literals and one trailing dot; reject
/// wildcards, empty names and characters outside `[A-Za-z0-9.-]`.
fn normalize_host(host: &str) -> Result<String, TlsiError> {
    let bad = || TlsiError::Cert(format!("unsupported host name {host:?}"));
    let h = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if h.parse::<std::net::IpAddr>().is_ok() {
        return Ok(h.to_ascii_lowercase());
    }
    let h = h.strip_suffix('.').unwrap_or(h);
    if h.is_empty()
        || !h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(bad());
    }
    Ok(h.to_ascii_lowercase())
}

struct Entry {
    key: Arc<CertifiedKey>,
    not_after: SystemTime,
}

/// In-memory LRU of per-host leaf certificates signed by the local CA.
pub struct LeafCache {
    ca: Arc<LocalCa>,
    cache: Mutex<LruCache<String, Entry>>,
}

impl LeafCache {
    pub fn new(ca: Arc<LocalCa>, capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::MIN);
        LeafCache {
            ca,
            cache: Mutex::new(LruCache::new(cap)),
        }
    }

    /// Cached leaf for `host`, minted on a miss or when nearly expired.
    pub fn get(&self, host: &str, now: SystemTime) -> Result<Arc<CertifiedKey>, TlsiError> {
        let name = normalize_host(host)?;
        {
            let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(e) = c.get(&name)
                && now + LEAF_RENEW_MARGIN < e.not_after
            {
                return Ok(e.key.clone());
            }
        }
        // Minting happens outside the lock; a concurrent duplicate mint is harmless.
        let (ck, not_after) = self.ca.mint_leaf(&name, now)?;
        let key = Arc::new(ck);
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        c.put(
            name,
            Entry {
                key: key.clone(),
                not_after,
            },
        );
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use std::os::unix::fs::PermissionsExt;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::prelude::*;

    fn now() -> SystemTime {
        SystemTime::now()
    }

    fn secs(t: SystemTime) -> u64 {
        t.duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    fn verifier(ca: &LocalCa) -> Arc<dyn ServerCertVerifier> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap()
    }

    #[test]
    fn ca_fields() {
        let t = now();
        let ca = LocalCa::create("mac-1", t).unwrap();
        let (_, x) = X509Certificate::from_der(ca.cert_der()).unwrap();
        assert_eq!(
            x.subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "netsec local inspection CA (mac-1)"
        );
        let bc = x.basic_constraints().unwrap().unwrap().value;
        assert!(bc.ca);
        assert_eq!(bc.path_len_constraint, Some(0));
        let days =
            (x.validity().not_after.timestamp() - x.validity().not_before.timestamp()) / 86_400;
        assert!((729..=731).contains(&days), "validity {days} days");
        assert!(ca.cert_pem().contains("BEGIN CERTIFICATE"));
        let fp = ca.fingerprint_sha256();
        assert_eq!(fp.len(), 32 * 3 - 1);
    }

    #[test]
    fn leaf_chains_to_ca() {
        let t = now();
        let ca = Arc::new(LocalCa::create("h", t).unwrap());
        let cache = LeafCache::new(ca.clone(), 8);
        let ck = cache.get("example.com", t).unwrap();
        let leaf = &ck.cert[0];
        let (_, x) = X509Certificate::from_der(leaf).unwrap();
        let sans: Vec<String> = x
            .extensions()
            .iter()
            .filter_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(s) => Some(s),
                _ => None,
            })
            .flat_map(|s| s.general_names.iter())
            .map(|g| match g {
                GeneralName::DNSName(d) => d.to_string(),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(sans, vec!["example.com".to_string()]);
        let life = x.validity().not_after.timestamp() - x.validity().not_before.timestamp();
        assert!(life <= 7 * 86_400, "leaf validity {life}s");
        assert!(!x.is_ca());

        let v = verifier(&ca);
        let name = ServerName::try_from("example.com").unwrap();
        v.verify_server_cert(
            leaf,
            &[],
            &name,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(secs(t))),
        )
        .expect("leaf verifies against local CA");
        let wrong = ServerName::try_from("other.example").unwrap();
        assert!(
            v.verify_server_cert(
                leaf,
                &[],
                &wrong,
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(secs(t)))
            )
            .is_err()
        );
        // Signing key is usable with the ring provider.
        assert!(
            ck.key
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_some()
        );
    }

    #[test]
    fn leaf_cached_and_reminted_on_expiry() {
        let t = now();
        let ca = Arc::new(LocalCa::create("h", t).unwrap());
        let cache = LeafCache::new(ca, 8);
        let a = cache.get("a.example", t).unwrap();
        let b = cache.get("A.example", t + Duration::from_secs(60)).unwrap();
        assert!(Arc::ptr_eq(&a, &b), "cached");
        let c = cache
            .get("a.example", t + Duration::from_secs(8 * 24 * 3600))
            .unwrap();
        assert!(!Arc::ptr_eq(&a, &c), "reminted after expiry");
    }

    #[test]
    fn leaf_cache_evicts_lru() {
        let t = now();
        let ca = Arc::new(LocalCa::create("h", t).unwrap());
        let cache = LeafCache::new(ca, 1);
        let a = cache.get("a.example", t).unwrap();
        let _b = cache.get("b.example", t).unwrap();
        let a2 = cache.get("a.example", t).unwrap();
        assert!(!Arc::ptr_eq(&a, &a2));
    }

    #[test]
    fn save_load_roundtrip_and_modes() {
        let t = now();
        let dir = tempfile::tempdir().unwrap();
        assert!(LocalCa::load(dir.path()).unwrap().is_none());
        let ca = LocalCa::create("h", t).unwrap();
        ca.save(dir.path()).unwrap();
        let mode = |n: &str| {
            fs::metadata(dir.path().join(n))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("tlsi-ca.key"), 0o600);
        assert_eq!(mode("tlsi-ca.pem"), 0o644);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "no temp files left: {names:?}");
        // Saving again over existing files works.
        ca.save(dir.path()).unwrap();

        let loaded = LocalCa::load(dir.path()).unwrap().unwrap();
        assert_eq!(loaded.cert_der(), ca.cert_der());
        assert_eq!(loaded.fingerprint_sha256(), ca.fingerprint_sha256());
        // A loaded CA signs leaves that chain to the original certificate.
        let loaded = Arc::new(loaded);
        let ck = LeafCache::new(loaded, 2).get("example.com", t).unwrap();
        let v = verifier(&ca);
        v.verify_server_cert(
            &ck.cert[0],
            &[],
            &ServerName::try_from("example.com").unwrap(),
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(secs(t))),
        )
        .expect("leaf from loaded CA verifies");
    }

    #[test]
    fn load_with_missing_half_is_error() {
        let dir = tempfile::tempdir().unwrap();
        LocalCa::create("h", now())
            .unwrap()
            .save(dir.path())
            .unwrap();
        fs::remove_file(dir.path().join("tlsi-ca.pem")).unwrap();
        assert!(matches!(
            LocalCa::load(dir.path()),
            Err(TlsiError::Parse(_))
        ));
    }

    #[test]
    fn remove_deletes_files() {
        let dir = tempfile::tempdir().unwrap();
        LocalCa::create("h", now())
            .unwrap()
            .save(dir.path())
            .unwrap();
        LocalCa::remove(dir.path()).unwrap();
        assert!(!dir.path().join("tlsi-ca.key").exists());
        assert!(!dir.path().join("tlsi-ca.pem").exists());
        LocalCa::remove(dir.path()).unwrap(); // idempotent
        assert!(LocalCa::load(dir.path()).unwrap().is_none());
    }

    #[test]
    fn ip_host_gets_ip_san() {
        let t = now();
        let ca = Arc::new(LocalCa::create("h", t).unwrap());
        let ck = LeafCache::new(ca.clone(), 4).get("192.0.2.7", t).unwrap();
        let (_, x) = X509Certificate::from_der(&ck.cert[0]).unwrap();
        let ips: Vec<Vec<u8>> = x
            .extensions()
            .iter()
            .filter_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(s) => Some(s),
                _ => None,
            })
            .flat_map(|s| s.general_names.iter())
            .filter_map(|g| match g {
                GeneralName::IPAddress(b) => Some(b.to_vec()),
                _ => None,
            })
            .collect();
        assert_eq!(ips, vec![vec![192, 0, 2, 7]]);
        verifier(&ca)
            .verify_server_cert(
                &ck.cert[0],
                &[],
                &ServerName::try_from("192.0.2.7").unwrap(),
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(secs(t))),
            )
            .expect("IP leaf verifies");
    }

    #[test]
    fn load_rejects_mismatched_pair() {
        let t = now();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        LocalCa::create("a", t).unwrap().save(a.path()).unwrap();
        LocalCa::create("b", t).unwrap().save(b.path()).unwrap();
        fs::copy(b.path().join("tlsi-ca.key"), a.path().join("tlsi-ca.key")).unwrap();
        match LocalCa::load(a.path()) {
            Err(TlsiError::Parse(m)) => assert_eq!(m, "CA key does not match certificate"),
            other => panic!("expected mismatch error, got {other:?}"),
        }
    }

    #[test]
    fn load_rejects_malformed_pem() {
        let t = now();
        let src = tempfile::tempdir().unwrap();
        LocalCa::create("a", t).unwrap().save(src.path()).unwrap();
        let good = fs::read_to_string(src.path().join("tlsi-ca.pem")).unwrap();
        let truncated = &good[..good.len() / 2];
        let two = format!("{good}{good}");
        for bad in ["garbage", "", truncated, two.as_str()] {
            let d = tempfile::tempdir().unwrap();
            fs::copy(src.path().join("tlsi-ca.key"), d.path().join("tlsi-ca.key")).unwrap();
            fs::write(d.path().join("tlsi-ca.pem"), bad).unwrap();
            assert!(
                matches!(LocalCa::load(d.path()), Err(TlsiError::Parse(_))),
                "accepted {bad:.20?}"
            );
        }
    }

    #[test]
    fn leaf_has_authority_key_identifier() {
        let t = now();
        let ca = Arc::new(LocalCa::create("h", t).unwrap());
        let ck = LeafCache::new(ca, 2).get("example.com", t).unwrap();
        let (_, x) = X509Certificate::from_der(&ck.cert[0]).unwrap();
        assert!(
            x.get_extension_unique(
                &x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER
            )
            .unwrap()
            .is_some()
        );
    }

    #[test]
    fn ipv6_bracketed_gets_ip_san() {
        let t = now();
        let ca = Arc::new(LocalCa::create("h", t).unwrap());
        let cache = LeafCache::new(ca, 4);
        let ck = cache.get("[2001:db8::1]", t).unwrap();
        let (_, x) = X509Certificate::from_der(&ck.cert[0]).unwrap();
        let has_ip = x.extensions().iter().any(|e| {
            matches!(e.parsed_extension(), ParsedExtension::SubjectAlternativeName(s)
                if s.general_names.iter().any(|g| matches!(g, GeneralName::IPAddress(b) if b.len() == 16)))
        });
        assert!(has_ip);
        assert!(Arc::ptr_eq(&ck, &cache.get("2001:db8::1", t).unwrap()));
    }

    #[test]
    fn wildcard_host_rejected() {
        let ca = Arc::new(LocalCa::create("h", now()).unwrap());
        let cache = LeafCache::new(ca, 4);
        for h in ["*", "*.example.com", "", ".", "a b.example", "exa_mple.com"] {
            assert!(
                matches!(cache.get(h, now()), Err(TlsiError::Cert(_))),
                "{h:?}"
            );
        }
    }

    #[test]
    fn trailing_dot_normalized() {
        let t = now();
        let ca = Arc::new(LocalCa::create("h", t).unwrap());
        let cache = LeafCache::new(ca, 4);
        let a = cache.get("Example.com.", t).unwrap();
        assert!(Arc::ptr_eq(&a, &cache.get("example.com", t).unwrap()));
    }
}
