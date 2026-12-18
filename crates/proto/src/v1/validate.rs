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
            | Self::GetAssessFindings(r)
            | Self::GetReport(r)
            | Self::GetExternal(r) => {
                engagement_id(&r.engagement_id)?;
            }
            Self::SetIntrusive(s) => {
                engagement_id(&s.engagement_id)?;
                checks(&s.checks)?;
            }
            Self::StartExternal(s) => engagement_id(&s.engagement_id)?,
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

fn engagement_id(v: &str) -> Result<(), ValidationError> {
    if v.is_empty()
        || v.len() > limits::MAX_ENGAGEMENT_ID
        || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(err("engagement_id", "not an engagement id"));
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
fn is_format_char(c: char) -> bool {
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
