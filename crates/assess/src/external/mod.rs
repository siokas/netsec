//! External posture: checks of the customer's public domains and addresses
//! made only through third parties (DNS resolvers, crt.sh, Shodan
//! InternetDB). Nothing here sends a packet to the customer's own hosts.
//!
//! Every byte from the network is hostile input: answers are capped, parsed
//! without panics and never followed without bounds.

pub mod ct;
pub mod dns;
pub mod email;
pub mod exposure;
pub mod http;
#[cfg(test)]
pub(crate) mod testkit;

use netsec_proto::v1::Severity;
use serde::{Deserialize, Serialize};

pub const CHECK_SPF: &str = "ext.spf";
pub const CHECK_DMARC: &str = "ext.dmarc";
pub const CHECK_DKIM: &str = "ext.dkim";
pub const CHECK_CT: &str = "ext.ct";
pub const CHECK_EXPOSURE: &str = "ext.exposure";

/// crt.sh's JSON answer for a domain (undocumented by crt.sh; a config value).
pub const DEFAULT_CRTSH_URL: &str = "https://crt.sh/?Identity={domain}&deduplicate=Y&output=json";
/// Shodan InternetDB's answer for an address.
pub const DEFAULT_INTERNETDB_URL: &str = "https://internetdb.shodan.io/{address}";

/// Common DKIM selectors tried for every domain (selectors cannot be listed).
pub const DKIM_SELECTORS: [&str; 20] = [
    "default",
    "selector1",
    "selector2",
    "google",
    "k1",
    "k2",
    "k3",
    "s1",
    "s2",
    "mail",
    "dkim",
    "smtp",
    "email",
    "key1",
    "key2",
    "mandrill",
    "zoho",
    "protonmail",
    "fm1",
    "sig1",
];

/// One external finding. `entry` is the engagement domain or address it
/// belongs to (a hostname finding's entry is its domain); `condition` makes
/// the key `<target>|<check_id>|<condition>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalFinding {
    pub check_id: String,
    pub target: String,
    pub entry: String,
    pub condition: String,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    /// `"open"` or `"resolved"`.
    pub state: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

impl ExternalFinding {
    /// A fresh finding: state `"open"`, times 0 (the merge sets them).
    #[allow(clippy::too_many_arguments)]
    pub fn raised(
        check_id: &str,
        entry: &str,
        target: &str,
        condition: &str,
        severity: Severity,
        title: String,
        evidence: String,
        remediation: String,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            target: target.into(),
            entry: entry.into(),
            condition: condition.into(),
            severity,
            title,
            evidence,
            remediation,
            state: "open".into(),
            first_seen_ms: 0,
            last_seen_ms: 0,
        }
    }
}

/// What one check did for one target. `error: None` means every lookup it
/// needed answered.
#[derive(Debug, Default)]
pub struct CheckOutcome {
    pub findings: Vec<ExternalFinding>,
    pub error: Option<String>,
}
