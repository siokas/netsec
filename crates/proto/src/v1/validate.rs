//! Input validation for client messages. Everything the daemon accepts goes
//! through [`ClientMessage::validate`] before it is acted on.

use super::*;
use thiserror::Error;

pub mod limits {
    pub const MAX_FLOWS: u32 = 5000;
    pub const MAX_DNS: u32 = 5000;
    pub const MIN_WINDOW_SECS: u32 = 60;
    pub const MAX_WINDOW_SECS: u32 = 86_400;
    pub const MAX_FILTER_TEXT: usize = 128;
    pub const MAX_CLIENT_NAME: usize = 64;
    pub const MAX_ENCODINGS: usize = 8;
    pub const MAX_ENCODING_LEN: usize = 16;
    pub const MAX_TOPICS: usize = 16;
    pub const MAX_FINDINGS: u32 = 2000;
    pub const MAX_SELECT: usize = 2000;
    pub const MAX_RULE_NAME: usize = 64;
    pub const MAX_APP: usize = 256;
    pub const MAX_HOST: usize = 253;
    pub const MAX_NETWORK_KEY: usize = 64;
    pub const MAX_NETWORK_NAME: usize = 32;
    pub const MAX_ENGAGEMENT_ID: usize = 64;
    pub const MAX_CLIENT: usize = 128;
    pub const MAX_NOTE: usize = 512;
    pub const MAX_SCOPE: usize = 64;
    pub const MAX_DOMAINS: usize = 16;
    pub const MAX_PUBLIC_ADDRESSES: usize = 32;
    pub const MAX_CHECKS: usize = 64;
    pub const MAX_CHECK_ID: usize = 64;
    pub const MAX_DEVICES: usize = 1024;
    pub const MAX_FINDING_KEY: usize = 256;
    pub const MAX_API_KEY: usize = 128;
    pub const MAX_INSPECTED_APPS: usize = 64;
    pub const MAX_APP_KEY: usize = 512;
    pub const MAX_BYPASS: usize = 256;
    pub const MAX_EXCHANGES: u32 = 1000;
    pub const MAX_HEADER_NAME: usize = 256;
    pub const MAX_IMPORT_BATCH_HOSTS: usize = 512;
    pub const MAX_IMPORT_NAMES: usize = 8;
    pub const MAX_IMPORT_PORTS: usize = 1024;
    pub const MAX_IMPORT_FINDINGS: usize = 2000;
    pub const MAX_IMPORT_CPES: usize = 8;
    pub const MAX_IMPORT_CVES: usize = 100;
    pub const MAX_ASSESS_PAGE: u32 = 200;
    pub const MAX_CAPTURE_IFACE: usize = 32;
    pub const MIN_AI_SAMPLE_SECS: u32 = 900;
    pub const MAX_AI_SAMPLE_SECS: u32 = 86_400;
    pub const MAX_AI_ID: usize = 64;
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid {field}: {reason}")]
pub struct ValidationError {
    pub field: &'static str,
    pub reason: &'static str,
}

fn err(field: &'static str, reason: &'static str) -> ValidationError {
    ValidationError { field, reason }
}

fn printable(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

impl ClientMessage {
    pub fn validate(&self) -> Result<(), ValidationError> {
        use limits::*;
        match self {
            Self::Hello(h) => {
                if h.client.len() > MAX_CLIENT_NAME || !printable(&h.client) {
                    return Err(err("client", "too long or not printable"));
                }
                if h.encodings.is_empty() || h.encodings.len() > MAX_ENCODINGS {
                    return Err(err("encodings", "must list 1..=8 encodings"));
                }
                if h.encodings
                    .iter()
                    .any(|e| e.len() > MAX_ENCODING_LEN || !printable(e))
                {
                    return Err(err("encodings", "entry too long or not printable"));
                }
            }
            Self::Subscribe(s) | Self::Unsubscribe(s) => {
                if s.topics.is_empty() || s.topics.len() > MAX_TOPICS {
                    return Err(err("topics", "must list 1..=16 topics"));
                }
            }
            Self::GetFlows(g) => {
                if g.limit == 0 || g.limit > MAX_FLOWS {
                    return Err(err("limit", "must be 1..=5000"));
                }
                if let Some(t) = g.filter.as_ref().and_then(|f| f.text.as_ref())
                    && (t.len() > MAX_FILTER_TEXT || !printable(t))
                {
                    return Err(err("filter.text", "too long or not printable"));
                }
            }
            Self::GetApps(g) => {
                if !(MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&g.window_secs) {
                    return Err(err("window_secs", "must be 60..=86400"));
                }
            }
            Self::GetDns(g) => {
                if g.limit == 0 || g.limit > MAX_DNS {
                    return Err(err("limit", "must be 1..=5000"));
                }
            }
            Self::GetFindings(g) => {
                if g.limit == 0 || g.limit > MAX_FINDINGS {
                    return Err(err("limit", "must be 1..=2000"));
                }
            }
            Self::AckFindings(s) | Self::DeleteFindings(s) => {
                if s.finding_ids.len() > MAX_SELECT {
                    return Err(err("finding_ids", "at most 2000 ids"));
                }
                if s.finding_ids.is_empty() != s.all {
                    return Err(err("finding_ids", "give ids or all=true, not both"));
                }
            }
            Self::SaveRule(r) => r.rule.validate()?,
            Self::StartScan(s) => {
                let Some((std::net::IpAddr::V4(_), prefix)) =
                    s.target.split_once('/').and(parse_net(&s.target))
                else {
                    return Err(err("target", "not an IPv4 network (a.b.c.d/n)"));
                };
                if !valid_iface(&s.interface) {
                    return Err(err("interface", "not an interface name"));
                }
                match s.profile.as_str() {
                    "quick" => {}
                    "full" if prefix == 32 => {}
                    "full" => return Err(err("target", "a full scan needs one host (/32)")),
                    _ => return Err(err("profile", "must be quick or full")),
                }
                if let Some(k) = &s.expected_network {
                    valid_network_key(k).map_err(|_| {
                        err(
                            "expected_network",
                            "not a network key (<cidr>@<mac|interface>)",
                        )
                    })?;
                }
            }
            Self::GetDevices(g) => valid_network_key(&g.network)?,
            Self::GetDevice(d) | Self::ForgetDevice(d) => {
                valid_network_key(&d.network)?;
                if !valid_device_id(&d.mac) {
                    return Err(err("mac", "not a MAC address (aa:bb:cc:dd:ee:ff)"));
                }
            }
            Self::RenameNetwork(r) => {
                valid_network_key(&r.network)?;
                let n = r.name.trim();
                if n.is_empty()
                    || n.chars().count() > MAX_NETWORK_NAME
                    || !printable(n)
                    || n.chars().any(is_format_char)
                {
                    return Err(err("name", "must be 1..=32 printable characters"));
                }
            }
            Self::CreateEngagement(c) => {
                text("client", &c.client, MAX_CLIENT)?;
                text("authorised_by", &c.authorised_by, MAX_CLIENT)?;
                opt_note(&c.note)?;
                scope(&c.scope)?;
                domains(&c.domains)?;
                public_addresses(&c.public_addresses)?;
                if c.scope.is_empty() && c.domains.is_empty() && c.public_addresses.is_empty() {
                    return Err(err(
                        "scope",
                        "give at least one range, domain or public address",
                    ));
                }
                checks(&c.intrusive)?;
                window(c.starts_ms, c.ends_ms)?;
            }
            Self::UpdateEngagement(u) => {
                engagement_id(&u.engagement_id)?;
                if let Some(v) = &u.client {
                    text("client", v, MAX_CLIENT)?;
                }
                if let Some(v) = &u.authorised_by {
                    text("authorised_by", v, MAX_CLIENT)?;
                }
                opt_note(&u.note)?;
                if let Some(v) = &u.scope {
                    scope(v)?;
                }
                if let Some(v) = &u.domains {
                    domains(v)?;
                }
                if let Some(v) = &u.public_addresses {
                    public_addresses(v)?;
                }
                if let (Some(a), Some(b)) = (u.starts_ms, u.ends_ms) {
                    window(a, b)?;
                }
            }
            Self::CloseEngagement(r)
            | Self::GetReport(r)
            | Self::GetExternal(r)
            | Self::GetNis2(r)
            | Self::GetNis2Report(r)
            | Self::RematchImports(r)
            | Self::GetImports(r) => {
                engagement_id(&r.engagement_id)?;
            }
            Self::GetAssessFindings(g) => {
                engagement_id(&g.engagement_id)?;
                if let Some(l) = g.limit
                    && !(1..=MAX_ASSESS_PAGE).contains(&l)
                {
                    return Err(err("limit", "must be 1..=200"));
                }
            }
            Self::ImportBegin(b) => import_begin(b)?,
            Self::ImportBatch(b) => {
                if b.hosts.len() > MAX_IMPORT_BATCH_HOSTS {
                    return Err(err("hosts", "at most 512 hosts per batch"));
                }
                for h in &b.hosts {
                    import_host(h)?;
                }
            }
            Self::ImportFinish(f) => opt_plain("scanner", &f.scanner, 64)?,
            Self::ImportCommit(_) | Self::ImportCancel(_) => {}
            Self::RemoveImport(r) => engagement_id(&r.engagement_id)?,
            Self::SetIntrusive(s) => {
                engagement_id(&s.engagement_id)?;
                checks(&s.checks)?;
            }
            Self::StartExternal(s) => engagement_id(&s.engagement_id)?,
            Self::SetNis2Answer(s) => {
                engagement_id(&s.engagement_id)?;
                nis2_id("control_id", &s.control_id)?;
                if let Some(a) = &s.answer {
                    nis2_text("note", &a.note, 2000)?;
                    nis2_text("owner", &a.owner, 120)?;
                    if let Some(r) = &a.override_reason {
                        nis2_text("override_reason", r, 500)?;
                    }
                }
            }
            Self::StartAiSample(s) => {
                engagement_id(&s.engagement_id)?;
                if !capture_iface(&s.interface) {
                    return Err(err("interface", "not an interface name"));
                }
                if !(MIN_AI_SAMPLE_SECS..=MAX_AI_SAMPLE_SECS).contains(&s.duration_s) {
                    return Err(err("duration_s", "must be 900..=86400"));
                }
            }
            Self::GetAiUsage(g) => {
                engagement_id(&g.engagement_id)?;
                if let Some(s) = &g.sample_id {
                    ai_sample_id(s)?;
                }
            }
            Self::DeleteAiSample(d) => {
                engagement_id(&d.engagement_id)?;
                ai_sample_id(&d.sample_id)?;
            }
            Self::SetAiApproved(s) => {
                engagement_id(&s.engagement_id)?;
                ai_service_id(&s.service_id)?;
            }
            Self::GetAiUsageReport(g) => {
                engagement_id(&g.engagement_id)?;
                ai_sample_id(&g.sample_id)?;
            }
            Self::StartAssessment(s) => {
                engagement_id(&s.engagement_id)?;
                if s.devices.len() > MAX_DEVICES
                    || s.devices
                        .iter()
                        .any(|d| d.parse::<std::net::Ipv4Addr>().is_err())
                {
                    return Err(err("devices", "at most 1024 IPv4 addresses"));
                }
            }
            Self::AcknowledgeFinding(a) => {
                engagement_id(&a.engagement_id)?;
                text("key", &a.key, MAX_FINDING_KEY)?;
                if a.key.split('|').count() < 4 {
                    return Err(err("key", "not a finding key (<ip>|<port>|cve|<id>)"));
                }
            }
            Self::UpdateCveDb(u) => {
                if let Some(k) = &u.nvd_api_key
                    && (k.trim().is_empty() || k.len() > MAX_API_KEY || !printable(k))
                {
                    return Err(err("nvd_api_key", "must be 1..=128 printable characters"));
                }
            }
            Self::UpdateIntel(u) => {
                if let Some(k) = &u.abuse_ch_key
                    && !abuse_ch_key(k)
                {
                    return Err(err(
                        "abuse_ch_key",
                        "must be 1..=128 characters from A-Z a-z 0-9 - _ .",
                    ));
                }
            }
            Self::SetInspectedApps(s) => {
                if s.apps.len() > MAX_INSPECTED_APPS {
                    return Err(err("apps", "at most 64 apps"));
                }
                for a in &s.apps {
                    app_key("apps", a)?;
                }
            }
            Self::SetBypassDomains(s) => {
                if s.domains.len() > MAX_BYPASS {
                    return Err(err("domains", "at most 256 entries"));
                }
                if !s.domains.iter().all(|d| bypass_entry(d)) {
                    return Err(err("domains", "must be hostnames or *.suffix"));
                }
            }
            Self::GetExchanges(g) => {
                if g.limit == 0 || g.limit > MAX_EXCHANGES {
                    return Err(err("limit", "must be 1..=1000"));
                }
                if let Some(a) = &g.app_key {
                    app_key("app_key", a)?;
                }
                if let Some(h) = &g.host
                    && (h.is_empty() || h.len() > MAX_HOST || !printable(h))
                {
                    return Err(err("host", "must be 1..=253 printable characters"));
                }
            }
            Self::RevealHeader(r) => {
                if r.name.is_empty() || r.name.len() > MAX_HEADER_NAME || !header_token(&r.name) {
                    return Err(err("name", "not a header name"));
                }
            }
            Self::GetIntelStatus(_)
            | Self::CancelIntelUpdate(_)
            | Self::GetTlsiStatus(_)
            | Self::CreateCa(_)
            | Self::RemoveCa(_)
            | Self::ExportCaCert(_)
            | Self::ClearExchanges(_)
            | Self::ListEngagements(_)
            | Self::CancelAssessment(_)
            | Self::CancelExternal(_)
            | Self::ListCaptureInterfaces(_)
            | Self::StopAiSample(_)
            | Self::CancelCveUpdate(_)
            | Self::GetCveDbStatus(_)
            | Self::DeleteRule(_)
            | Self::GetNetworks(_)
            | Self::CancelScan(_)
            | Self::GetRules(_)
            | Self::SetResolver(_)
            | Self::GetResolver(_)
            | Self::GetStatus(_)
            | Self::GetTools(_)
            | Self::Ping(_) => {}
        }
        Ok(())
    }
}

/// Optional text: at most `max` bytes, no control or format characters.
fn opt_plain(field: &'static str, v: &Option<String>, max: usize) -> Result<(), ValidationError> {
    if let Some(v) = v
        && (v.len() > max || !printable(v) || v.chars().any(is_format_char))
    {
        return Err(err(field, "too long or not printable"));
    }
    Ok(())
}

fn plain(field: &'static str, v: &str, max: usize) -> Result<(), ValidationError> {
    opt_plain(field, &Some(v.to_string()), max)
}

fn import_begin(b: &ImportBegin) -> Result<(), ValidationError> {
    engagement_id(&b.engagement_id)?;
    // One check: 1..=128 bytes, not blank, no control or format characters.
    let f = &b.file_name;
    if f.trim().is_empty() || f.len() > 128 || !printable(f) || f.chars().any(is_format_char) {
        return Err(err("file_name", "must be 1..=128 bytes of printable text"));
    }
    if b.file_sha256.len() != 64
        || !b
            .file_sha256
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(err("file_sha256", "must be 64 lower-case hex characters"));
    }
    opt_plain("scanner", &b.scanner, 64)
}

fn dotted_ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.to_string() == s)
}

/// `CVE-` + 4 digits + `-` + 4..=7 digits.
fn valid_cve_id(s: &str) -> bool {
    let b = s.as_bytes();
    s.starts_with("CVE-")
        && b.len() >= 13
        && b.len() <= 16
        && b[4..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'-'
        && b[9..].iter().all(u8::is_ascii_digit)
}

fn import_host(h: &ImportHost) -> Result<(), ValidationError> {
    use limits::*;
    if !dotted_ipv4(&h.ip) {
        return Err(err("ip", "must be a dotted IPv4 address"));
    }
    if let Some(m) = &h.mac
        && !valid_mac(m)
    {
        return Err(err("mac", "not a MAC address"));
    }
    if h.names.len() > MAX_IMPORT_NAMES || !h.names.iter().all(|n| valid_host(n)) {
        return Err(err("names", "at most 8 host names"));
    }
    if h.ports.len() > MAX_IMPORT_PORTS {
        return Err(err("ports", "at most 1024 ports per host"));
    }
    if h.findings.len() > MAX_IMPORT_FINDINGS {
        return Err(err("findings", "at most 2000 findings per host"));
    }
    for p in &h.ports {
        plain("service", &p.service, 32)?;
        opt_plain("product", &p.product, 128)?;
        opt_plain("version", &p.version, 128)?;
        opt_plain("banner", &p.banner, 1024)?;
        opt_plain("http_server", &p.http_server, 256)?;
        opt_plain("http_title", &p.http_title, 256)?;
        if p.cpes.len() > MAX_IMPORT_CPES {
            return Err(err("cpes", "at most 8 CPEs per port"));
        }
        for c in &p.cpes {
            plain("cpes", c, 128)?;
        }
    }
    for f in &h.findings {
        let r = &f.reference;
        if r.is_empty()
            || r.len() > 64
            || !r
                .bytes()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'-')
        {
            return Err(err("ref", "must be 1..=64 characters from a-z 0-9 -"));
        }
        if f.title.is_empty() {
            return Err(err("title", "must not be empty"));
        }
        plain("title", &f.title, 256)?;
        opt_plain("synopsis", &f.synopsis, 1024)?;
        opt_plain("solution", &f.solution, 1024)?;
        if let Some(c) = f.cvss
            && !(0.0..=10.0).contains(&c)
        {
            return Err(err("cvss", "must be 0.0..=10.0"));
        }
        if f.cves.len() > MAX_IMPORT_CVES || !f.cves.iter().all(|c| valid_cve_id(c)) {
            return Err(err("cves", "at most 100 ids like CVE-2021-41773"));
        }
    }
    Ok(())
}

/// The abuse.ch Auth-Key goes into a URL path: only characters that cannot
/// change the URL's shape.
fn abuse_ch_key(k: &str) -> bool {
    (1..=limits::MAX_API_KEY).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && k != "."
        && k != ".."
}

fn app_key(field: &'static str, v: &str) -> Result<(), ValidationError> {
    if v.is_empty() || v.chars().count() > limits::MAX_APP_KEY || !printable(v) {
        return Err(err(field, "must be 1..=512 printable characters"));
    }
    Ok(())
}

/// RFC 9110 token: the characters allowed in a header field name.
fn header_token(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A hostname (ASCII letters, digits, `-`, `.`; no empty label) or `*.suffix`.
fn bypass_entry(d: &str) -> bool {
    let host = d.strip_prefix("*.").unwrap_or(d);
    host.len() <= limits::MAX_HOST
        && !host.is_empty()
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn text(field: &'static str, v: &str, max: usize) -> Result<(), ValidationError> {
    let t = v.trim();
    if t.is_empty() || v.chars().count() > max || !printable(v) || t.chars().any(is_format_char) {
        return Err(err(field, "must be 1..=max printable characters"));
    }
    Ok(())
}

fn opt_note(n: &Option<String>) -> Result<(), ValidationError> {
    if let Some(n) = n
        && (n.chars().count() > limits::MAX_NOTE || !printable(n))
    {
        return Err(err("note", "too long or not printable"));
    }
    Ok(())
}

/// NIS2 control ids: non-empty, at most 128 characters (the assess crate checks the rest).
fn nis2_id(field: &'static str, v: &str) -> Result<(), ValidationError> {
    if v.is_empty() || v.chars().count() > 128 || !printable(v) {
        return Err(err(field, "must be 1..=128 printable characters"));
    }
    Ok(())
}

/// NIS2 free text: at most `max` characters; line breaks and tabs are allowed.
fn nis2_text(field: &'static str, v: &str, max: usize) -> Result<(), ValidationError> {
    if v.chars().count() > max
        || v.chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(err(field, "too long or not printable"));
    }
    Ok(())
}

fn engagement_id(v: &str) -> Result<(), ValidationError> {
    if v.is_empty()
        || v.len() > limits::MAX_ENGAGEMENT_ID
        || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(err("engagement_id", "not an engagement id"));
    }
    Ok(())
}

/// An interface to sample on; the daemon checks it against the ones it can open. Wider than
/// [`valid_iface`], which covers only the names macOS gives its own interfaces.
fn capture_iface(v: &str) -> bool {
    (1..=limits::MAX_CAPTURE_IFACE).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn ai_sample_id(v: &str) -> Result<(), ValidationError> {
    if v.is_empty()
        || v.len() > limits::MAX_AI_ID
        || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(err("sample_id", "not a sample id"));
    }
    Ok(())
}

fn ai_service_id(v: &str) -> Result<(), ValidationError> {
    if v.is_empty()
        || v.len() > limits::MAX_AI_ID
        || !v
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    {
        return Err(err("service_id", "not a service id ([a-z0-9._-])"));
    }
    Ok(())
}

/// IPv4 CIDRs; whether they are private is the daemon's call (it knows the rules).
/// May be empty: an engagement can list only domains or public addresses.
fn scope(v: &[String]) -> Result<(), ValidationError> {
    if v.len() > limits::MAX_SCOPE {
        return Err(err("scope", "at most 64 networks"));
    }
    for c in v {
        if !c.contains('/') || !matches!(parse_net(c), Some((std::net::IpAddr::V4(_), _))) {
            return Err(err("scope", "not an IPv4 network (a.b.c.d/n)"));
        }
    }
    Ok(())
}

/// DNS name syntax only; local names and normalisation are the daemon's call.
fn domains(v: &[String]) -> Result<(), ValidationError> {
    if v.len() > limits::MAX_DOMAINS
        || v.iter().any(|d| {
            d.is_empty()
                || d.len() > limits::MAX_HOST
                || !d
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
    {
        return Err(err("domains", "at most 16 DNS names"));
    }
    Ok(())
}

/// Single IPv4 addresses; whether they are public is the daemon's call.
fn public_addresses(v: &[String]) -> Result<(), ValidationError> {
    if v.len() > limits::MAX_PUBLIC_ADDRESSES
        || v.iter().any(|a| a.parse::<std::net::Ipv4Addr>().is_err())
    {
        return Err(err("public_addresses", "at most 32 IPv4 addresses"));
    }
    Ok(())
}

fn checks(v: &[String]) -> Result<(), ValidationError> {
    if v.len() > limits::MAX_CHECKS
        || v.iter().any(|c| {
            c.is_empty()
                || c.len() > limits::MAX_CHECK_ID
                || !c
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
    {
        return Err(err("checks", "at most 64 check ids ([a-z0-9._-])"));
    }
    Ok(())
}

fn window(starts: i64, ends: i64) -> Result<(), ValidationError> {
    if starts < 0 || ends <= starts {
        return Err(err("ends_ms", "must be after starts_ms"));
    }
    Ok(())
}

/// Parses `addr` or `addr/prefix`, returning the address and prefix length.
pub fn parse_net(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let addr: std::net::IpAddr = a.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match p {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
        None => max,
    };
    (prefix <= max).then_some((addr, prefix))
}

/// `^[a-z]{1,8}[0-9]{0,3}$`
fn valid_iface(s: &str) -> bool {
    let letters = s.bytes().take_while(u8::is_ascii_lowercase).count();
    let digits = &s.as_bytes()[letters..];
    (1..=8).contains(&letters) && digits.len() <= 3 && digits.iter().all(u8::is_ascii_digit)
}

/// `^([0-9a-f]{2}:){5}[0-9a-f]{2}$`
fn valid_mac(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 17
        && b.iter().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                *c == b':'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(c)
            }
        })
}

/// A MAC address, or `ip:<IPv4 address>` for a device without one (this Mac).
fn valid_device_id(s: &str) -> bool {
    match s.strip_prefix("ip:") {
        Some(ip) => ip.parse::<std::net::Ipv4Addr>().is_ok(),
        None => valid_mac(s),
    }
}

/// `<ipv4 cidr>@<gateway mac>` or `<ipv4 cidr>@<interface>`, at most 64
/// characters from `[0-9a-z./:@]`.
fn valid_network_key(k: &str) -> Result<(), ValidationError> {
    let charset = k
        .bytes()
        .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b"./:@".contains(&b));
    let shape = k.split_once('@').is_some_and(|(cidr, tail)| {
        cidr.contains('/')
            && matches!(parse_net(cidr), Some((std::net::IpAddr::V4(_), _)))
            && (valid_mac(tail) || valid_iface(tail))
    });
    if k.len() > limits::MAX_NETWORK_KEY || !charset || !shape {
        return Err(err("network", "not a network key (<cidr>@<mac|interface>)"));
    }
    Ok(())
}

/// Unicode format characters (general category Cf): bidi overrides,
/// zero-width characters and the like, which can disguise a name.
pub fn is_format_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Accepts `example.com` or `*.example.com`: DNS name characters only.
fn valid_host(h: &str) -> bool {
    let h = h.strip_prefix("*.").unwrap_or(h);
    !h.is_empty()
        && h.len() <= limits::MAX_HOST
        && !h.starts_with('.')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

fn valid_ja4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('_').collect();
    parts.len() == 3
        && parts[0].len() == 10
        && parts[0].bytes().all(|b| b.is_ascii_alphanumeric())
        && parts[1..]
            .iter()
            .all(|p| p.len() == 12 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl RuleSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        use limits::*;
        let n = self.name.trim();
        if n.is_empty() || n.chars().count() > MAX_RULE_NAME || !printable(n) {
            return Err(err("rule.name", "must be 1..=64 printable characters"));
        }
        let m = &self.matcher;
        if m.app.is_none()
            && m.host.is_none()
            && m.ip.is_none()
            && m.port.is_none()
            && m.ja4.is_none()
        {
            return Err(err("rule.match", "needs an app, host, ip, port or ja4"));
        }
        if let Some(a) = &m.app
            && (a.trim().is_empty() || a.len() > MAX_APP || !printable(a))
        {
            return Err(err(
                "rule.match.app",
                "must be 1..=256 printable characters",
            ));
        }
        if let Some(h) = &m.host
            && !valid_host(h.trim().trim_end_matches('.'))
        {
            return Err(err("rule.match.host", "not a domain name"));
        }
        if let Some(ip) = &m.ip {
            let Some((addr, prefix)) = parse_net(ip.trim()) else {
                return Err(err("rule.match.ip", "not an address or network"));
            };
            let too_wide = if addr.is_ipv4() {
                prefix < 8
            } else {
                prefix < 16
            };
            if self.action == RuleAction::Block
                && (too_wide || addr.is_loopback() || addr.is_unspecified())
            {
                return Err(err(
                    "rule.match.ip",
                    "refusing to block loopback, unspecified or very wide networks",
                ));
            }
        }
        if m.port == Some(0) {
            return Err(err("rule.match.port", "must be 1..=65535"));
        }
        if m.port.is_some() && matches!(m.proto, Some(L4Proto::Icmp | L4Proto::Other)) {
            return Err(err("rule.match.port", "ports need tcp, udp or no protocol"));
        }
        if let Some(j) = &m.ja4
            && !valid_ja4(j.trim())
        {
            return Err(err("rule.match.ja4", "not a JA4 fingerprint"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENG: &str = "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11";

    fn start(interface: &str, duration_s: u32) -> Result<(), ValidationError> {
        ClientMessage::StartAiSample(StartAiSample {
            id: None,
            engagement_id: ENG.into(),
            interface: interface.into(),
            duration_s,
        })
        .validate()
    }

    #[test]
    fn start_ai_sample_duration_bounds() {
        assert!(start("en7", 899).is_err());
        assert!(start("en7", 900).is_ok());
        assert!(start("en7", 86_400).is_ok());
        assert!(start("en7", 86_401).is_err());
    }

    #[test]
    fn start_ai_sample_interface_charset() {
        assert!(start("en7", 900).is_ok());
        assert!(start("USB_10.1-lan", 900).is_ok());
        assert!(start(&"e".repeat(32), 900).is_ok());
        for bad in ["en 7", "", "../x", "en7\n", &"e".repeat(33)] {
            assert!(start(bad, 900).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn set_ai_approved_service_id_charset() {
        let set = |service_id: &str| {
            ClientMessage::SetAiApproved(SetAiApproved {
                id: None,
                engagement_id: ENG.into(),
                service_id: service_id.into(),
                approved: Some(true),
            })
            .validate()
        };
        assert!(set("openai-api").is_ok());
        assert!(set("x.ai_2").is_ok());
        assert!(set(&"a".repeat(64)).is_ok());
        for bad in ["", "OpenAI", "a b", "a/b", &"a".repeat(65)] {
            assert!(set(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ai_sample_id_charset() {
        let delete = |sample_id: &str| {
            ClientMessage::DeleteAiSample(DeleteAiSample {
                id: None,
                engagement_id: ENG.into(),
                sample_id: sample_id.into(),
            })
            .validate()
        };
        let report = |sample_id: &str| {
            ClientMessage::GetAiUsageReport(GetAiUsageReport {
                id: None,
                engagement_id: ENG.into(),
                sample_id: sample_id.into(),
                show_device_names: false,
            })
            .validate()
        };
        for good in [ENG, "A-1", &"a".repeat(64)] {
            assert!(delete(good).is_ok() && report(good).is_ok(), "{good:?}");
        }
        for bad in ["", "a_b", "a.b", "../x", &"a".repeat(65)] {
            assert!(delete(bad).is_err() && report(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn get_ai_usage_sample_id_charset() {
        let get = |sample_id: Option<&str>| {
            ClientMessage::GetAiUsage(GetAiUsage {
                id: None,
                engagement_id: ENG.into(),
                sample_id: sample_id.map(Into::into),
            })
            .validate()
        };
        assert!(get(None).is_ok());
        assert!(get(Some(ENG)).is_ok());
        for bad in ["", "a_b", "../x", &"a".repeat(65)] {
            assert_eq!(get(Some(bad)).unwrap_err().field, "sample_id", "{bad:?}");
        }
    }

    #[test]
    fn get_ai_usage_sample_id_defaults_to_none() {
        let m: ClientMessage = serde_json::from_str(&format!(
            r#"{{"type":"get_ai_usage","engagement_id":"{ENG}"}}"#
        ))
        .unwrap();
        let ClientMessage::GetAiUsage(g) = m else {
            panic!("wrong variant: {m:?}");
        };
        assert_eq!(g.sample_id, None);
    }

    #[test]
    fn ai_usage_requests_check_the_engagement_id() {
        let bad = "../etc";
        let messages = [
            ClientMessage::GetAiUsage(GetAiUsage {
                id: None,
                engagement_id: bad.into(),
                sample_id: None,
            }),
            ClientMessage::StartAiSample(StartAiSample {
                id: None,
                engagement_id: bad.into(),
                interface: "en7".into(),
                duration_s: 900,
            }),
            ClientMessage::DeleteAiSample(DeleteAiSample {
                id: None,
                engagement_id: bad.into(),
                sample_id: "a".into(),
            }),
            ClientMessage::SetAiApproved(SetAiApproved {
                id: None,
                engagement_id: bad.into(),
                service_id: "a".into(),
                approved: None,
            }),
            ClientMessage::GetAiUsageReport(GetAiUsageReport {
                id: None,
                engagement_id: bad.into(),
                sample_id: "a".into(),
                show_device_names: true,
            }),
        ];
        for m in messages {
            assert_eq!(m.validate().unwrap_err().field, "engagement_id", "{m:?}");
        }
    }

    #[test]
    fn ai_usage_report_show_names_defaults_false() {
        let m: ClientMessage = serde_json::from_str(&format!(
            r#"{{"type":"get_ai_usage_report","engagement_id":"{ENG}","sample_id":"a"}}"#
        ))
        .unwrap();
        let ClientMessage::GetAiUsageReport(r) = m else {
            panic!("wrong variant: {m:?}");
        };
        assert!(!r.show_device_names);
    }
}
