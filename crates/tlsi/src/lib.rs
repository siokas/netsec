//! TLS inspection building blocks: local CA and per-host leaf certificates.
#![deny(unsafe_code)]

pub mod ca;
pub mod error;

pub use ca::{LeafCache, LocalCa};
pub use error::TlsiError;
