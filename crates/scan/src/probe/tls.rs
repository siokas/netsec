//! TLS probe result. The probe itself arrives in Task 6; this is only the stored shape.

use serde::{Deserialize, Serialize};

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
