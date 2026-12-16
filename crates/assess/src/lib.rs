//! Vulnerability assessment: the local CVE store, version matching and reports.

#![deny(unsafe_code)]

pub mod cvedb;
pub mod engagement;
pub mod error;
pub mod gate;

pub use engagement::{Engagement, EngagementState, Engagements};
pub use error::AssessError;
pub use gate::{DenyReason, GateDecision, NetworkContext, gate};
