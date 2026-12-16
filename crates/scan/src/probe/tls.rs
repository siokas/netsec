//! TLS probe: handshake without trust, then read the leaf certificate.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use super::text::sanitize;

/// What the TLS handshake and the leaf certificate reveal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TlsInfo {
    pub version: String,
    pub cipher: String,
    pub subject: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub self_signed: bool,
    pub key: String,
    pub rsa_bits: Option<u32>,
    pub sha256: String,
}

/// Certificate fields extracted from a DER leaf certificate.
#[derive(Debug, Clone, PartialEq)]
pub struct CertFields {
    pub subject: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub self_signed: bool,
    pub key: String,
    pub rsa_bits: Option<u32>,
    pub sha256: String,
}

/// Longest stored subject, issuer or SAN entry.
const FIELD_MAX: usize = 256;
/// Most subject alternative names stored.
const SANS_MAX: usize = 32;

/// Read the interesting fields of a DER certificate. Returns `None` for anything that does not
/// parse; never panics on hostile input. All text is sanitised to printable ASCII.
///
/// `self_signed` means issuer == subject and the signature verifies with the certificate's own
/// public key.
pub fn cert_info(der: &[u8]) -> Option<CertFields> {
    use x509_parser::prelude::*;
    use x509_parser::public_key::PublicKey;

    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject = sanitize(cert.subject().to_string().as_bytes(), FIELD_MAX);
    let issuer = sanitize(cert.issuer().to_string().as_bytes(), FIELD_MAX);

    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            if sans.len() >= SANS_MAX {
                break;
            }
            let text = match name {
                GeneralName::DNSName(s) | GeneralName::RFC822Name(s) | GeneralName::URI(s) => {
                    sanitize(s.as_bytes(), FIELD_MAX)
                }
                GeneralName::IPAddress(b) => {
                    if let Ok(o) = <[u8; 4]>::try_from(*b) {
                        IpAddr::from(o).to_string()
                    } else if let Ok(o) = <[u8; 16]>::try_from(*b) {
                        IpAddr::from(o).to_string()
                    } else {
                        continue;
                    }
                }
                _ => continue,
            };
            sans.push(text);
        }
    }

    let spki = cert.public_key();
    let (key, rsa_bits) = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = rsa_bits(rsa.modulus);
            (format!("RSA {bits}"), Some(bits))
        }
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string());
            let name = match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => "P-256",
                Some("1.3.132.0.34") => "P-384",
                Some("1.3.132.0.35") => "P-521",
                _ => "unknown curve",
            };
            (format!("EC {name}"), None)
        }
        _ if spki.algorithm.algorithm.to_id_string() == "1.3.101.112" => {
            ("Ed25519".to_string(), None)
        }
        _ if spki.algorithm.algorithm.to_id_string() == "1.3.101.113" => {
            ("Ed448".to_string(), None)
        }
        _ => ("unknown".to_string(), None),
    };

    // Same issuer and subject, and either the signature verifies with the certificate's own key
    // or it cannot be checked (ring rejects RSA under 2048 bits and weak digests). In that case
    // a missing authority key id, or one equal to the subject key id, decides.
    let self_signed = cert.issuer().as_raw() == cert.subject().as_raw()
        && (cert.verify_signature(None).is_ok() || aki_matches_ski(&cert));

    Some(CertFields {
        subject,
        sans,
        issuer,
        not_before_ms: cert.validity().not_before.timestamp().saturating_mul(1000),
        not_after_ms: cert.validity().not_after.timestamp().saturating_mul(1000),
        self_signed,
        key,
        rsa_bits,
        sha256: hex(&Sha256::digest(der)),
    })
}

/// Bit length of an RSA modulus given as big-endian bytes, ignoring leading zero bytes.
fn rsa_bits(modulus: &[u8]) -> u32 {
    let m = match modulus.iter().position(|b| *b != 0) {
        Some(i) => &modulus[i..],
        None => return 0,
    };
    let bytes = u32::try_from(m.len()).unwrap_or(u32::MAX / 8);
    8 * (bytes - 1) + (8 - m[0].leading_zeros())
}

/// True when the certificate has no authority key id, or it names the certificate's own key.
fn aki_matches_ski(cert: &x509_parser::certificate::X509Certificate<'_>) -> bool {
    use x509_parser::extensions::ParsedExtension;
    let mut aki = None;
    let mut ski = None;
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                aki = Some(a.key_identifier.as_ref().map(|k| k.0.to_vec()));
            }
            ParsedExtension::SubjectKeyIdentifier(k) => ski = Some(k.0.to_vec()),
            _ => {}
        }
    }
    match aki {
        None | Some(None) => true,
        Some(Some(a)) => ski.is_some_and(|k| k == a),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A certificate verifier that accepts every certificate and signature, and remembers the chain
/// the server presented. It exists only so the probe can READ certificates: it never establishes
/// trust, and nothing that passes through it may be treated as authenticated.
#[derive(Debug)]
struct RecordingVerifier {
    schemes: Vec<SignatureScheme>,
    chain: Mutex<Vec<Vec<u8>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.as_ref().to_vec()];
        chain.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        if let Ok(mut g) = self.chain.lock() {
            *g = chain;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// TLS handshake on `stream` (TLS 1.2 and 1.3, no certificate validation) and read the leaf
/// certificate. `sni` is sent only when given; with `None` no server name is sent at all, since
/// a scan only knows an IP. The returned stream stays usable for an HTTP request. The handshake
/// must finish by `end`. `None` if the peer does not speak TLS. If the handshake works but the
/// certificate does not parse, the version and cipher are still reported with empty
/// certificate fields.
pub async fn probe(
    stream: TcpStream,
    sni: Option<&str>,
    end: Instant,
) -> Option<(TlsInfo, tokio_rustls::client::TlsStream<TcpStream>)> {
    // The ring default provider is deprecated only for lacking post-quantum key exchange, which
    // does not matter for reading a certificate.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(RecordingVerifier {
        schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
        chain: Mutex::new(Vec::new()),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = match sni {
        Some(n) => ServerName::try_from(n.to_owned()).ok()?,
        None => ServerName::IpAddress(stream.peer_addr().ok()?.ip().into()),
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tls = timeout_at(end, connector.connect(name, stream))
        .await
        .ok()?
        .ok()?;
    let cert = verifier
        .chain
        .lock()
        .ok()
        .and_then(|c| c.first().and_then(|leaf| cert_info(leaf)))
        .unwrap_or(CertFields {
            subject: String::new(),
            sans: Vec::new(),
            issuer: String::new(),
            not_before_ms: 0,
            not_after_ms: 0,
            self_signed: false,
            key: String::new(),
            rsa_bits: None,
            sha256: String::new(),
        });
    let (_, conn) = tls.get_ref();
    let version = conn.protocol_version().map(|v| format!("{v:?}"))?;
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))?;
    let info = TlsInfo {
        version,
        cipher,
        subject: cert.subject,
        sans: cert.sans,
        issuer: cert.issuer,
        not_before_ms: cert.not_before_ms,
        not_after_ms: cert.not_after_ms,
        self_signed: cert.self_signed,
        key: cert.key,
        rsa_bits: cert.rsa_bits,
        sha256: cert.sha256,
    };
    Some((info, tls))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    // Fixtures in crates/scan/tests/fixtures were generated once with LibreSSL:
    //   cat > san.cnf <<'E'
    //   [req]
    //   distinguished_name=dn
    //   x509_extensions=ext
    //   prompt=no
    //   [dn]
    //   CN=netsec-test
    //   [ext]
    //   subjectAltName=DNS:netsec.test,IP:192.0.2.10
    //   E
    //   openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 36500 -config san.cnf
    //   openssl x509 -in c.pem -outform DER -out selfsigned.der
    //   openssl pkcs8 -topk8 -nocrypt -in k.pem -outform DER -out selfsigned.key.der
    //   openssl req -x509 -newkey rsa:1024 -nodes -keyout k2.pem -out c2.pem -days 36500 -subj "/CN=netsec-weak"
    //   openssl x509 -in c2.pem -outform DER -out weak.der
    const CERT: &[u8] = include_bytes!("../../tests/fixtures/selfsigned.der");
    const KEY: &[u8] = include_bytes!("../../tests/fixtures/selfsigned.key.der");
    const WEAK: &[u8] = include_bytes!("../../tests/fixtures/weak.der");

    #[test]
    fn cert_info_self_signed() {
        let c = cert_info(CERT).unwrap();
        assert_eq!(c.subject, "CN=netsec-test");
        assert_eq!(c.issuer, "CN=netsec-test");
        assert_eq!(c.sans, vec!["netsec.test", "192.0.2.10"]);
        assert!(c.self_signed);
        assert_eq!(c.rsa_bits, Some(2048));
        assert_eq!(c.key, "RSA 2048");
        assert_eq!(c.sha256.len(), 64);
        assert!(
            c.sha256
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
        );
        assert!(c.not_after_ms > c.not_before_ms && c.not_before_ms > 0);
    }

    fn far() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(3)
    }

    #[test]
    fn cert_info_weak_key() {
        let w = cert_info(WEAK).unwrap();
        assert_eq!(w.rsa_bits, Some(1024));
        assert_eq!(w.key, "RSA 1024");
        // ring refuses to verify 1024-bit RSA, but the certificate is still self-signed.
        assert!(w.self_signed);
        assert_eq!(cert_info(CERT).unwrap().rsa_bits, Some(2048));
    }

    #[test]
    fn cert_info_garbage_is_none() {
        assert!(cert_info(b"").is_none());
        assert!(cert_info(b"not a certificate at all").is_none());
        assert!(cert_info(&CERT[..CERT.len() / 2]).is_none());
        let mut bad = CERT.to_vec();
        for b in bad.iter_mut().skip(4) {
            *b ^= 0xA5;
        }
        let _ = cert_info(&bad); // must not panic
    }

    #[allow(deprecated)]
    pub(crate) fn acceptor() -> TlsAcceptor {
        let cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(CERT.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
        )
        .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    }

    #[tokio::test]
    async fn probe_reads_cert_from_local_server() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let acc = acceptor();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let _ = acc.accept(s).await;
        });
        let s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (info, _stream) = probe(s, None, far()).await.unwrap();
        assert_eq!(info.sha256, cert_info(CERT).unwrap().sha256);
        assert_eq!(info.version, "TLSv1_3");
        assert!(info.cipher.starts_with("TLS13_"), "{}", info.cipher);
        assert!(info.self_signed);
        assert_eq!(info.subject, "CN=netsec-test");
    }

    #[tokio::test]
    async fn probe_non_tls_peer_is_none() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"SSH-2.0-x\r\n").await;
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        });
        let s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        assert!(probe(s, None, far()).await.is_none());
    }
}
