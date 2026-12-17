//! Upstream (proxy → origin) TLS verification: the system trust store via
//! `rustls-platform-verifier`, wrapped so a chain involving netsec's own CA is
//! always rejected. There is no unverified fallback anywhere.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, OtherError, SignatureScheme};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::TlsiError;

/// The only crypto provider used by the proxy.
#[allow(deprecated)] // ring is the project's provider; aws-lc is not allowed.
pub(crate) fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug)]
struct OwnCaChain;

impl std::fmt::Display for OwnCaChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("certificate chain involves netsec's own inspection CA")
    }
}

impl std::error::Error for OwnCaChain {}

#[derive(Debug)]
struct RejectOwnCa {
    inner: Arc<dyn ServerCertVerifier>,
    own_der: Vec<u8>,
    /// Raw DER of the own CA's subject name, or empty if it did not parse
    /// (then only the byte-equality check applies).
    own_subject: Vec<u8>,
}

impl RejectOwnCa {
    /// Rejects when any presented cert is our CA or names it as issuer.
    /// Unparsable certificates are rejected too.
    fn check(&self, certs: &[&CertificateDer<'_>]) -> Result<(), Error> {
        for c in certs {
            if c.as_ref() == self.own_der.as_slice() {
                return Err(own_ca_error());
            }
            let Ok((_, x)) = X509Certificate::from_der(c.as_ref()) else {
                return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
            };
            if !self.own_subject.is_empty() && x.issuer().as_raw() == self.own_subject.as_slice() {
                return Err(own_ca_error());
            }
        }
        Ok(())
    }
}

fn own_ca_error() -> Error {
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(OwnCaChain))))
}

impl ServerCertVerifier for RejectOwnCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let all: Vec<&CertificateDer<'_>> =
            std::iter::once(end_entity).chain(intermediates).collect();
        self.check(&all)?;
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// Wraps `inner` so any chain that is, or is issued by, `own_ca_der` fails
/// before `inner` is consulted. Used with the platform verifier in production
/// and with a test-CA verifier in tests.
pub fn reject_own_ca(
    inner: Arc<dyn ServerCertVerifier>,
    own_ca_der: &[u8],
) -> Arc<dyn ServerCertVerifier> {
    let own_subject = X509Certificate::from_der(own_ca_der)
        .map(|(_, x)| x.subject().as_raw().to_vec())
        .unwrap_or_default();
    Arc::new(RejectOwnCa {
        inner,
        own_der: own_ca_der.to_vec(),
        own_subject,
    })
}

/// System trust store verifier that never accepts netsec's own CA.
pub fn upstream_verifier(own_ca_der: &[u8]) -> Result<Arc<dyn ServerCertVerifier>, TlsiError> {
    let platform = rustls_platform_verifier::Verifier::new(ring_provider())
        .map_err(|e| TlsiError::Tls(e.to_string()))?;
    Ok(reject_own_ca(Arc::new(platform), own_ca_der))
}

fn client_config(
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<Arc<rustls::ClientConfig>, TlsiError> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsiError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// How the proxy reaches origins: the upstream TLS client config, and
/// whether local destinations (loopback, unspecified) are refused.
///
/// In production it is built only by [`upstream_client_config`]: system
/// trust store, own CA rejected, local destinations refused.
#[derive(Clone)]
pub struct UpstreamTls {
    pub(crate) config: Arc<rustls::ClientConfig>,
    pub(crate) allow_local: bool,
}

impl std::fmt::Debug for UpstreamTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTls")
            .field("allow_local", &self.allow_local)
            .finish_non_exhaustive()
    }
}

impl UpstreamTls {
    /// Test-only: any verifier (e.g. one trusting a test CA), and optionally
    /// allow loopback origins. The proxy's own listeners stay refused.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_tests(
        verifier: Arc<dyn ServerCertVerifier>,
        allow_local_destinations: bool,
    ) -> Result<UpstreamTls, TlsiError> {
        Ok(UpstreamTls {
            config: client_config(verifier)?,
            allow_local: allow_local_destinations,
        })
    }
}

/// Production upstream: [`upstream_verifier`] (system trust store, never our
/// own CA), ALPN `http/1.1`, local destinations refused.
pub fn upstream_client_config(own_ca_der: &[u8]) -> Result<UpstreamTls, TlsiError> {
    Ok(UpstreamTls {
        config: client_config(upstream_verifier(own_ca_der)?)?,
        allow_local: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LeafCache, LocalCa};
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use std::time::SystemTime;

    fn trusting(ca: &LocalCa) -> Arc<dyn ServerCertVerifier> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .unwrap();
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), ring_provider())
            .build()
            .unwrap()
    }

    fn leaf(ca: &Arc<LocalCa>, host: &str) -> CertificateDer<'static> {
        let cache = LeafCache::new(ca.clone(), 4);
        cache.get(host, SystemTime::now()).unwrap().cert[0].clone()
    }

    fn verify(
        v: &dyn ServerCertVerifier,
        ee: &CertificateDer<'_>,
        im: &[CertificateDer<'_>],
    ) -> Result<ServerCertVerified, Error> {
        let name = ServerName::try_from("example.com").unwrap();
        v.verify_server_cert(ee, im, &name, &[], UnixTime::now())
    }

    #[test]
    fn inner_accepts_foreign_ca_chain() {
        let other = Arc::new(LocalCa::create("other", SystemTime::now()).unwrap());
        let own = LocalCa::create("own", SystemTime::now()).unwrap();
        let v = reject_own_ca(trusting(&other), own.cert_der());
        assert!(verify(v.as_ref(), &leaf(&other, "example.com"), &[]).is_ok());
    }

    #[test]
    fn upstream_chain_to_own_ca_rejected_unit() {
        let own = Arc::new(LocalCa::create("own", SystemTime::now()).unwrap());
        // The inner verifier trusts our CA (as if it were in the system store):
        // without the wrapper the leaf would verify.
        let inner = trusting(&own);
        let ee = leaf(&own, "example.com");
        assert!(verify(inner.as_ref(), &ee, &[]).is_ok());
        let v = reject_own_ca(inner, own.cert_der());
        let err = verify(v.as_ref(), &ee, &[]).unwrap_err();
        assert!(
            matches!(&err, Error::InvalidCertificate(CertificateError::Other(o)) if o.0.to_string().contains("own inspection CA")),
            "{err}"
        );
        // Our CA presented as an intermediate, or as the end entity.
        let other = Arc::new(LocalCa::create("other", SystemTime::now()).unwrap());
        let ca_der = CertificateDer::from(own.cert_der().to_vec());
        let v2 = reject_own_ca(trusting(&other), own.cert_der());
        assert!(
            verify(
                v2.as_ref(),
                &leaf(&other, "example.com"),
                std::slice::from_ref(&ca_der)
            )
            .is_err()
        );
        assert!(verify(v2.as_ref(), &ca_der, &[]).is_err());
    }

    #[test]
    fn garbage_cert_rejected() {
        let own = LocalCa::create("own", SystemTime::now()).unwrap();
        let other = LocalCa::create("other", SystemTime::now()).unwrap();
        let v = reject_own_ca(trusting(&other), own.cert_der());
        assert!(verify(v.as_ref(), &CertificateDer::from(vec![1, 2, 3]), &[]).is_err());
    }

    #[test]
    fn platform_verifier_builds() {
        let own = LocalCa::create("own", SystemTime::now()).unwrap();
        let u = upstream_client_config(own.cert_der()).unwrap();
        assert!(!u.allow_local);
        assert_eq!(u.config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
