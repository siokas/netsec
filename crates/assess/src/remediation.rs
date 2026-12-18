//! "What to do" text for findings: one step per line, in the order to carry them out.
//!
//! The steps are general guidance. netsec never logs in to a device, so it cannot know
//! how a device is configured; every step is something an administrator can check.

use crate::cvedb::r#match::CveMatch;

/// Splits remediation text into its steps (one per non-empty line).
pub fn steps(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// The step to act on first in a summary: the upgrade step when there is one.
pub fn headline(text: &str) -> Option<&str> {
    let all = steps(text);
    all.iter()
        .find(|l| l.starts_with("Upgrade "))
        .or(all.first())
        .copied()
}

/// `(product, version)` of an "Upgrade {product} to {version} or later." step.
pub fn parse_upgrade(step: &str) -> Option<(&str, &str)> {
    let rest = step.strip_prefix("Upgrade ")?.strip_suffix(" or later.")?;
    let (product, version) = rest.rsplit_once(" to ")?;
    let numeric = !version.is_empty() && version.chars().all(|c| c.is_ascii_digit() || c == '.');
    (!product.is_empty() && numeric).then_some((product, version))
}

/// Whether a finding should be handled before the others: known exploited, or an EPSS
/// score at or above the report's threshold.
pub fn fix_first(kev: bool, epss: Option<f32>) -> bool {
    kev || epss.is_some_and(|e| e >= crate::report::EPSS_NOTABLE)
}

fn upgrade_step(display: &str, m: &CveMatch) -> String {
    match (&m.fixed_in, &m.last_affected) {
        (Some(v), _) => format!("Upgrade {display} to {v} or later."),
        (None, Some(v)) => format!(
            "Upgrade {display} to a release later than {v}; the CVE record lists {v} as the last affected version."
        ),
        (None, None) => format!(
            "Upgrade {display} to a release the vendor lists as fixed for {}; the CVE record does not name a fixed version.",
            m.cve_id
        ),
    }
}

/// What to do until the update is installed, by service.
fn hardening(service: &str, port: u16) -> String {
    match service {
        "ssh" => format!(
            "Until it is updated, limit SSH (port {port}) to the hosts that administer this device, and use key-based sign-in instead of passwords where the device supports it."
        ),
        "telnet" => format!(
            "Telnet (port {port}) sends everything unencrypted, passwords included. Turn it off and use SSH; if the device offers only Telnet, limit it to a management network."
        ),
        "ftp" => format!(
            "FTP sends passwords unencrypted. Until it is updated, limit port {port} to the hosts that need it; where possible replace it with SFTP or FTPS and turn off anonymous access."
        ),
        "http" | "https" => format!(
            "Until it is updated, limit this web service (port {port}) to the hosts that need it. If it is a device's administration page, keep it off guest and general user networks."
        ),
        "smb" => format!(
            "Until it is updated, limit SMB (port {port}) to the hosts that need file sharing, never expose it to the internet, and turn off SMBv1 if it is still on."
        ),
        "rdp" => format!(
            "Until it is updated, limit Remote Desktop (port {port}) to the hosts that need it, require Network Level Authentication, and never expose it directly to the internet."
        ),
        "vnc" => format!(
            "Until it is updated, limit VNC (port {port}) to the hosts that administer this device and reach it through a VPN or an SSH tunnel; many VNC servers do not encrypt the session."
        ),
        "mysql" => format!(
            "Until it is updated, limit the database (port {port}) to the application servers that use it; it should not be reachable from user networks."
        ),
        "redis" => format!(
            "Until it is updated, limit Redis (port {port}) to the application servers that use it and require a password; it should not be reachable from user networks."
        ),
        "smtp" | "pop3" | "imap" => format!(
            "Until it is updated, limit this mail service (port {port}) to the hosts that need it and require TLS for sign-in, so passwords are not sent unencrypted."
        ),
        _ => format!(
            "Until it is updated, limit port {port} to the hosts that need it, or turn the service off if nobody uses it."
        ),
    }
}

/// Steps for a CVE found by version: check, upgrade, reduce exposure meanwhile, verify.
pub fn cve_steps(display: &str, version: &str, m: &CveMatch, service: &str, port: u16) -> String {
    [
        format!(
            "Check the installed version on the device itself. This finding rests on the version the service reports ({display} {version}); some vendors fix a vulnerability without changing that number."
        ),
        upgrade_step(display, m),
        hardening(service, port),
        "Run the assessment again. The finding is marked resolved once the service no longer reports an affected version.".to_string(),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvedb::r#match::Confidence;
    use netsec_proto::v1::Severity;

    fn m(fixed: Option<&str>, last: Option<&str>) -> CveMatch {
        CveMatch {
            cve_id: "CVE-2021-41773".into(),
            cvss: Some(7.5),
            severity: Severity::High,
            kev: false,
            confidence: Confidence::Potential,
            epss: None,
            epss_percentile: None,
            fixed_in: fixed.map(Into::into),
            last_affected: last.map(Into::into),
        }
    }

    #[test]
    fn steps_in_order_with_the_fixed_version() {
        let t = cve_steps(
            "Apache httpd",
            "2.4.49",
            &m(Some("2.4.50"), None),
            "http",
            80,
        );
        let s = steps(&t);
        assert_eq!(s.len(), 4);
        assert!(s[0].starts_with("Check the installed version"));
        assert!(s[0].contains("(Apache httpd 2.4.49)"));
        assert_eq!(s[1], "Upgrade Apache httpd to 2.4.50 or later.");
        assert!(s[2].contains("port 80"));
        assert!(s[3].starts_with("Run the assessment again"));
        assert_eq!(
            headline(&t),
            Some("Upgrade Apache httpd to 2.4.50 or later.")
        );
    }

    #[test]
    fn no_fixed_version_is_never_guessed() {
        let last = upgrade_step("X", &m(None, Some("1.2.3")));
        assert!(last.contains("later than 1.2.3"));
        assert_eq!(parse_upgrade(&last), None);
        let none = upgrade_step("X", &m(None, None));
        assert!(none.contains("does not name a fixed version"));
        assert!(none.contains("CVE-2021-41773"));
    }

    #[test]
    fn hardening_by_service() {
        assert!(hardening("ssh", 22).contains("key-based"));
        assert!(hardening("telnet", 23).contains("Turn it off"));
        assert!(hardening("https", 8443).contains("port 8443"));
        assert!(hardening("unknown", 9999).contains("limit port 9999"));
        assert!(hardening("something-new", 1).contains("limit port 1"));
    }

    #[test]
    fn upgrade_step_parses_back() {
        assert_eq!(
            parse_upgrade("Upgrade Apache HTTP Server to 2.4.50 or later."),
            Some(("Apache HTTP Server", "2.4.50"))
        );
        assert_eq!(parse_upgrade("Upgrade X to <b> or later."), None);
        assert_eq!(parse_upgrade("Check something."), None);
    }

    #[test]
    fn old_single_line_text_is_one_step() {
        assert_eq!(steps("Upgrade."), vec!["Upgrade."]);
        assert_eq!(headline("Do this.\n\nThen that."), Some("Do this."));
        assert_eq!(headline(""), None);
    }

    #[test]
    fn fix_first_rule() {
        assert!(fix_first(true, None));
        assert!(fix_first(false, Some(0.10)));
        assert!(!fix_first(false, Some(0.09)));
        assert!(!fix_first(false, None));
    }
}
