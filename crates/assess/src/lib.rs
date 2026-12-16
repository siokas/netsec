//! Vulnerability assessment: the local CVE store, version matching and reports.

#![deny(unsafe_code)]

pub mod cvedb;
pub mod error;

pub use error::AssessError;
