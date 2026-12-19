//! SPF, DMARC and DKIM checks over TXT and MX lookups.
//!
//! Records come from the network: every reader below works on bounded input
//! (TXT records are already cut at 4096 bytes by the DNS client) and the SPF
//! include walk is bounded in depth and in lookups.

use netsec_proto::v1::Severity;
use tokio_util::sync::CancellationToken;

use super::dns::{Lookup, LookupError, Resolver};
use super::{CHECK_DKIM, CHECK_DMARC, CHECK_SPF, CheckOutcome, DKIM_SELECTORS, ExternalFinding};
use crate::engagement::{local_name, valid_dns_name};

/// Longest part of an SPF record read.
const MAX_SPF_BYTES: usize = 4096;
/// Most terms of an SPF record read (after `v=spf1`).
const MAX_SPF_TERMS: usize = 128;
/// Deepest include/redirect followed.
const MAX_SPF_DEPTH: usize = 10;
/// Most TXT lookups when following include/redirect.
const MAX_SPF_LOOKUPS: u32 = 30;
/// DNS-querying terms a receiver evaluates before it gives up (RFC 7208).
const SPF_TERM_LIMIT: u32 = 10;
/// Records quoted in evidence, and the longest quote of each.
const QUOTED_RECORDS: usize = 5;
const QUOTE_MAX: usize = 512;

/// What one SPF record says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpfPolicy {
    /// The qualifier of the first `all` term: `'+'`, `'-'`, `'~'` or `'?'`.
    pub all: Option<char>,
    pub includes: Vec<String>,
    pub redirect: Option<String>,
    /// include, a, mx, ptr, exists and redirect terms (a redirect only when
    /// there is no `all` term).
    pub dns_terms: u32,
    pub ptr: bool,
}

/// The TXT records that are SPF records: `v=spf1` then a space or the end,
/// case-insensitive.
pub fn spf_records(txts: &[String]) -> Vec<&str> {
    txts.iter()
        .map(String::as_str)
        .filter(|t| tagged(t, "v=spf1", |b| b == b' '))
        .collect()
}

/// `s` starts with `tag` (case-insensitive) followed by the end or a byte `next` accepts.
fn tagged(s: &str, tag: &str, next: impl Fn(u8) -> bool) -> bool {
    let b = s.as_bytes();
    b.len() >= tag.len()
        && b.get(..tag.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(tag.as_bytes()))
        && b.get(tag.len()).is_none_or(|c| next(*c))
}

/// At most `max` bytes of `s`, cut at a character boundary.
fn head(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// The record's terms after `v=spf1`, within the read caps.
fn spf_terms(record: &str) -> impl Iterator<Item = &str> {
    head(record, MAX_SPF_BYTES)
        .split_ascii_whitespace()
        .skip(1)
        .take(MAX_SPF_TERMS)
}

/// Splits a term into its qualifier and the rest.
fn qualified(term: &str) -> (char, &str) {
    match term.chars().next() {
        Some(q @ ('+' | '-' | '~' | '?')) => (q, term.get(1..).unwrap_or("")),
        _ => ('+', term),
    }
}

/// Reads at most 4096 bytes and 128 terms. A `redirect=` is ignored, neither
/// followed nor counted, when the record has an `all` term (RFC 7208 §6.1).
pub fn parse_spf(record: &str) -> SpfPolicy {
    let mut p = SpfPolicy::default();
    let mut redirects = 0u32;
    for term in spf_terms(record) {
        let (q, rest) = qualified(term);
        let cut = rest.find([':', '/', '=']).unwrap_or(rest.len());
        let name = rest.get(..cut).unwrap_or("").to_ascii_lowercase();
        let value = rest.get(cut + 1..).unwrap_or("");
        let sep = rest.as_bytes().get(cut).copied();
        match (name.as_str(), sep) {
            ("all", None) => {
                if p.all.is_none() {
                    p.all = Some(q);
                }
            }
            ("include", Some(b':')) => {
                p.includes.push(value.to_string());
                p.dns_terms += 1;
            }
            ("redirect", Some(b'=')) => {
                if p.redirect.is_none() {
                    p.redirect = Some(value.to_string());
                }
                redirects += 1;
            }
            ("a" | "mx" | "exists", _) => p.dns_terms += 1,
            ("ptr", _) => {
                p.dns_terms += 1;
                p.ptr = true;
            }
            _ => {}
        }
    }
    if p.all.is_some() {
        p.redirect = None;
    } else {
        p.dns_terms += redirects;
    }
    p
}

/// The `all` term as written (`"+all"`, `"all"`), for the title.
fn all_term(record: &str) -> String {
    spf_terms(record)
        .find(|t| qualified(t).1.eq_ignore_ascii_case("all"))
        .unwrap_or("all")
        .to_string()
}

/// How many DNS-querying terms the record needs, following include and redirect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpfLookups {
    pub terms: u32,
    /// `"an include loop"`, `"depth over 10"`, `"more than 30 lookups"` or
    /// [`SPF_CANCELLED`].
    pub stopped: Option<&'static str>,
    /// Include and redirect targets not looked up because they are local or
    /// single-label names (at most [`MAX_SKIPPED`] kept).
    pub skipped: Vec<String>,
}

/// Why the walk stopped when the run was cancelled.
pub const SPF_CANCELLED: &str = "cancelled";
/// Local or single-label names kept for the evidence.
const MAX_SKIPPED: usize = 5;

/// What the walk does with an include or redirect target.
enum Target {
    /// A DNS name to look up (underscores allowed, as in `_spf.example.net`).
    Follow(String),
    /// A local or single-label name: never queried, noted in the evidence.
    Local(String),
    /// A macro or not a name: counted, not followed.
    Ignore,
}

fn target(name: &str) -> Target {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    if n.contains('%') {
        return Target::Ignore;
    }
    let plain = n.replace('_', "x");
    let single = !n.is_empty()
        && !n.contains('.')
        && plain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if single || (valid_dns_name(&plain) && local_name(&n)) {
        return Target::Local(n);
    }
    if valid_dns_name(&plain) {
        Target::Follow(n)
    } else {
        Target::Ignore
    }
}

/// The names to follow; local and single-label ones go to `skipped`.
fn targets(p: &SpfPolicy, skipped: &mut Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for t in p.includes.iter().chain(&p.redirect) {
        match target(t) {
            Target::Follow(n) => out.push(n),
            Target::Local(n) => {
                if skipped.len() < MAX_SKIPPED && !skipped.contains(&n) {
                    skipped.push(n);
                }
            }
            Target::Ignore => {}
        }
    }
    out
}

/// Counts the record's DNS-querying terms, then follows `include:` and
/// `redirect=` depth first (depth at most 10, at most 30 TXT lookups, loops
/// detected along the path). Macros are counted, not followed; local and
/// single-label names are counted, never queried, and listed in `skipped`.
/// Stops with [`SPF_CANCELLED`] when `cancel` fires.
pub async fn count_spf_lookups(
    r: &dyn Resolver,
    domain: &str,
    policy: &SpfPolicy,
    cancel: &CancellationToken,
) -> Result<SpfLookups, LookupError> {
    let mut terms = policy.dns_terms;
    let mut stopped: Option<&'static str> = None;
    let mut skipped = Vec::new();
    let mut lookups = 0u32;
    let root = vec![domain.trim_end_matches('.').to_ascii_lowercase()];
    // (name, depth, path to it). The stack holds at most 30 lookups' worth of
    // children, each path at most 11 names.
    let mut stack: Vec<(String, usize, Vec<String>)> = targets(policy, &mut skipped)
        .into_iter()
        .rev()
        .map(|t| (t, 1, root.clone()))
        .collect();
    while let Some((name, depth, path)) = stack.pop() {
        if cancel.is_cancelled() {
            return Ok(SpfLookups {
                terms,
                stopped: Some(SPF_CANCELLED),
                skipped,
            });
        }
        if path.contains(&name) {
            stopped.get_or_insert("an include loop");
            continue;
        }
        if depth > MAX_SPF_DEPTH {
            stopped.get_or_insert("depth over 10");
            continue;
        }
        if lookups >= MAX_SPF_LOOKUPS {
            stopped.get_or_insert("more than 30 lookups");
            break;
        }
        lookups += 1;
        let txts = match r.txt(&name).await? {
            Lookup::Records(v) => v,
            Lookup::NxDomain | Lookup::NoData => continue,
        };
        let Some(rec) = spf_records(&txts).first().copied() else {
            continue;
        };
        let p = parse_spf(rec);
        terms = terms.saturating_add(p.dns_terms);
        let mut next = path.clone();
        next.push(name);
        for t in targets(&p, &mut skipped).into_iter().rev() {
            stack.push((t, depth + 1, next.clone()));
        }
    }
    Ok(SpfLookups {
        terms,
        stopped,
        skipped,
    })
}

fn mx_line(has_mx: Option<bool>) -> &'static str {
    match has_mx {
        Some(true) => "MX records: present.",
        Some(false) => "MX records: none.",
        None => "MX records: unknown (lookup failed).",
    }
}

fn quote(records: &[&str]) -> String {
    let mut out: Vec<String> = records
        .iter()
        .take(QUOTED_RECORDS)
        .map(|r| {
            let h = head(r, QUOTE_MAX);
            if h.len() < r.len() {
                format!("  {h}...")
            } else {
                format!("  {h}")
            }
        })
        .collect();
    if records.len() > QUOTED_RECORDS {
        out.push(format!("  and {} more", records.len() - QUOTED_RECORDS));
    }
    out.join("\n")
}

/// Findings for the TXT records at `domain` (`records`: all of them; only the
/// SPF ones are read).
pub fn spf_findings(
    domain: &str,
    records: &[String],
    lookups: Option<&SpfLookups>,
    has_mx: Option<bool>,
) -> Vec<ExternalFinding> {
    let d = domain;
    let mx = mx_line(has_mx);
    let spf = spf_records(records);
    let raise = |cond: &str, sev: Severity, title: String, evidence: String, fix: String| {
        ExternalFinding::raised(CHECK_SPF, d, d, cond, sev, title, evidence, fix)
    };
    let rec = match spf.as_slice() {
        [] => {
            return vec![raise(
                "missing",
                Severity::Medium,
                format!("No SPF record for {d}"),
                format!(
                    "No TXT record at {d} starts with v=spf1, so receivers cannot tell which servers may send mail for it.\n{mx}"
                ),
                format!(
                    "Publish one TXT record at {d} that starts with v=spf1 and lists every service that sends mail for the domain.\nEnd it with -all (or ~all while you test).\nIf the domain sends no mail, publish v=spf1 -all."
                ),
            )];
        }
        [one] => *one,
        many => {
            let n = many.len();
            return vec![raise(
                "multiple",
                Severity::Medium,
                format!("{d} has {n} SPF records"),
                format!(
                    "Receivers treat more than one SPF record as an error. Records found:\n{}\n{mx}",
                    quote(many)
                ),
                format!(
                    "Merge the {n} records into one TXT record that starts with v=spf1.\nDelete the other records."
                ),
            )];
        }
    };
    let p = parse_spf(rec);
    let quoted = quote(&[rec]);
    // Local or single-label targets were not looked up: every finding says so.
    let skipped = lookups.map(|l| l.skipped.as_slice()).unwrap_or(&[]);
    let mx = if skipped.is_empty() {
        mx.to_string()
    } else {
        format!(
            "Not looked up (local or single-label names are never queried): {}.\n{mx}",
            skipped.join(", ")
        )
    };
    let mut out = Vec::new();
    if p.all == Some('+') {
        let term = all_term(rec);
        out.push(raise(
            "all_pass",
            Severity::High,
            format!("SPF for {d} allows any sender ({term})"),
            format!("SPF record:\n{quoted}\n{term} lets every server on the internet pass SPF for {d}.\n{mx}"),
            format!("Replace {term} at the end of the SPF record with -all (or ~all while you test).\nBefore that, make sure every service that sends mail for {d} is listed."),
        ));
    } else if p.all == Some('?') || (p.all.is_none() && p.redirect.is_none()) {
        let why = if p.all == Some('?') {
            "It ends with ?all (neutral)"
        } else {
            "It has no all term and no redirect"
        };
        out.push(raise(
            "all_weak",
            Severity::Medium,
            format!("SPF for {d} does not reject other senders"),
            format!("SPF record:\n{quoted}\n{why}, so mail from servers it does not list is not marked as failing.\n{mx}"),
            format!("End the SPF record with -all (or ~all while you test).\nBefore that, make sure every service that sends mail for {d} is listed."),
        ));
    }
    if let Some(l) = lookups.filter(|l| l.terms > SPF_TERM_LIMIT) {
        let stop = l
            .stopped
            .map(|s| format!("; counting stopped: {s}"))
            .unwrap_or_default();
        out.push(raise(
            "lookups",
            Severity::Low,
            format!("SPF for {d} needs more than 10 DNS lookups"),
            format!("{} DNS-querying terms counted (include, a, mx, ptr, exists, redirect), following include and redirect{stop}. Receivers stop at 10 and treat the record as an error.\n{mx}", l.terms),
            format!("Remove include: entries for services that no longer send mail for {d}.\nReplace a and mx terms with ip4: and ip6: ranges where the addresses are stable.\nKeep the total at 10 DNS-querying terms or fewer."),
        ));
    }
    if p.ptr {
        out.push(raise(
            "ptr",
            Severity::Low,
            format!("SPF for {d} uses the ptr mechanism"),
            format!("SPF record:\n{quoted}\nThe ptr mechanism is slow, unreliable and discouraged by RFC 7208; some receivers ignore it.\n{mx}"),
            "Remove the ptr term from the SPF record.\nList the sending servers with ip4:, ip6:, a or include: instead.".to_string(),
        ));
    }
    out
}

/// What one DMARC record says. `p` and `sp` are lower-cased.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dmarc {
    pub p: Option<String>,
    pub sp: Option<String>,
    /// 0..=100; anything else is `None`.
    pub pct: Option<u8>,
    /// A non-empty `rua=`.
    pub rua: bool,
}

pub fn parse_dmarc(record: &str) -> Dmarc {
    let mut d = Dmarc::default();
    for tag in head(record, MAX_SPF_BYTES).split(';').take(MAX_SPF_TERMS) {
        let Some((k, v)) = tag.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "p" if d.p.is_none() => d.p = Some(v.to_ascii_lowercase()),
            "sp" if d.sp.is_none() => d.sp = Some(v.to_ascii_lowercase()),
            "pct" if d.pct.is_none() => d.pct = v.parse::<u8>().ok().filter(|n| *n <= 100),
            "rua" => d.rua |= !v.is_empty(),
            _ => {}
        }
    }
    d
}

/// `v=DMARC1` at the start, with optional spaces or tabs around `=` (RFC 7489
/// `dmarc-version`), then the end, `;` or whitespace; case-insensitive.
fn dmarc_version(t: &str) -> bool {
    let wsp: &[char] = &[' ', '\t'];
    let Some(rest) = t.strip_prefix(['v', 'V']) else {
        return false;
    };
    let Some(rest) = rest.trim_start_matches(wsp).strip_prefix('=') else {
        return false;
    };
    tagged(rest.trim_start_matches(wsp), "dmarc1", |b| {
        b == b';' || b.is_ascii_whitespace()
    })
}

fn dmarc_records(txts: &[String]) -> Vec<&str> {
    txts.iter()
        .map(String::as_str)
        .filter(|t| dmarc_version(t))
        .collect()
}

/// Findings for the TXT records at `_dmarc.<domain>`.
pub fn dmarc_findings(
    domain: &str,
    records: &[String],
    has_mx: Option<bool>,
) -> Vec<ExternalFinding> {
    let d = domain;
    let mx = mx_line(has_mx);
    let raise = |cond: &str, sev: Severity, title: String, evidence: String, fix: String| {
        ExternalFinding::raised(CHECK_DMARC, d, d, cond, sev, title, evidence, fix)
    };
    let recs = dmarc_records(records);
    let rec = match recs.as_slice() {
        [] => {
            return vec![raise(
                "missing",
                Severity::Medium,
                format!("No DMARC record for {d}"),
                format!(
                    "No TXT record at _dmarc.{d} starts with v=DMARC1, so receivers get no policy for mail that fails SPF and DKIM.\n{mx}"
                ),
                format!(
                    "Publish a TXT record at _dmarc.{d} that starts with v=DMARC1; p=none and has a rua=mailto: address of a mailbox you read.\nRead the aggregate reports for a few weeks to find every service that sends mail for {d}.\nThen move the policy to p=quarantine and later to p=reject."
                ),
            )];
        }
        [one] => *one,
        many => {
            let n = many.len();
            return vec![raise(
                "multiple",
                Severity::Medium,
                format!("{d} has {n} DMARC records"),
                format!(
                    "Receivers ignore DMARC when there is more than one record. Records found:\n{}\n{mx}",
                    quote(many)
                ),
                format!(
                    "Keep one TXT record at _dmarc.{d} that starts with v=DMARC1.\nDelete the other records."
                ),
            )];
        }
    };
    let m = parse_dmarc(rec);
    let quoted = quote(&[rec]);
    let strict = matches!(m.p.as_deref(), Some("quarantine" | "reject"));
    let mut out = Vec::new();
    match m.p.as_deref() {
        Some("none") => out.push(raise(
            "p_none",
            Severity::Medium,
            format!("DMARC for {d} only monitors (p=none)"),
            format!("DMARC record:\n{quoted}\nWith p=none, mail that fails SPF and DKIM is still delivered.\n{mx}"),
            "Once the aggregate reports show that all legitimate mail passes SPF or DKIM, change p=none to p=quarantine.\nAfter a further period without problems, change it to p=reject.".to_string(),
        )),
        _ if !strict => out.push(raise(
            "p_none",
            Severity::Medium,
            format!("DMARC for {d} has no valid p= policy"),
            format!("DMARC record:\n{quoted}\nThe p= tag is missing or not none, quarantine or reject, so receivers may ignore the record.\n{mx}"),
            "Set the p= tag of the DMARC record to none, quarantine or reject.\nStart with p=none while the senders of the domain are not yet known, then move to quarantine and reject.".to_string(),
        )),
        _ => {}
    }
    if let Some(pct) = m.pct.filter(|n| strict && *n < 100) {
        out.push(raise(
            "pct",
            Severity::Low,
            format!("DMARC for {d} applies its policy to {pct}% of mail"),
            format!("DMARC record:\n{quoted}\nThe rest of the mail that fails is treated as if the policy were one step weaker.\n{mx}"),
            "Raise pct to 100, or remove the pct tag (100 is the default).\nWatch the aggregate reports while you do.".to_string(),
        ));
    }
    if strict && m.sp.as_deref() == Some("none") {
        out.push(raise(
            "sp_none",
            Severity::Low,
            format!("DMARC for {d} does not protect subdomains (sp=none)"),
            format!("DMARC record:\n{quoted}\nMail from any subdomain of {d} that fails SPF and DKIM is still delivered.\n{mx}"),
            format!("Remove sp=none from the DMARC record so subdomains of {d} follow the main policy.\nIf a subdomain needs its own policy, publish a DMARC record for it."),
        ));
    }
    if !m.rua {
        out.push(raise(
            "no_rua",
            Severity::Low,
            format!("DMARC for {d} asks for no aggregate reports"),
            format!("DMARC record:\n{quoted}\nWithout rua=, nobody sees who sends mail as {d} or what fails.\n{mx}"),
            format!("Add rua=mailto: with a mailbox you read to the DMARC record.\nReview the aggregate reports to see who sends mail as {d}."),
        ));
    }
    out
}

/// A DKIM public key, as far as its TXT record shows.
#[derive(Debug, PartialEq, Eq)]
pub enum DkimKey {
    /// `bytes`: the decoded length of `p=` (counted, not decoded).
    Rsa {
        bytes: usize,
    },
    Ed25519,
    /// An empty `p=`.
    Revoked,
    /// No `p=`, or not base64.
    Invalid,
}

pub fn dkim_key(record: &str) -> DkimKey {
    let mut k: Option<String> = None;
    let mut p: Option<String> = None;
    for tag in head(record, MAX_SPF_BYTES).split(';').take(MAX_SPF_TERMS) {
        let Some((name, v)) = tag.split_once('=') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "k" if k.is_none() => k = Some(v.trim().to_ascii_lowercase()),
            "p" if p.is_none() => {
                p = Some(v.chars().filter(|c| !c.is_ascii_whitespace()).collect());
            }
            _ => {}
        }
    }
    let Some(p) = p else {
        return DkimKey::Invalid;
    };
    if p.is_empty() {
        return DkimKey::Revoked;
    }
    let body = p.trim_end_matches('=');
    let padding = p.len() - body.len();
    if padding > 2
        || p.len() % 4 != 0
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return DkimKey::Invalid;
    }
    if k.as_deref() == Some("ed25519") {
        return DkimKey::Ed25519;
    }
    DkimKey::Rsa {
        bytes: p.len() * 3 / 4 - padding,
    }
}

/// Below this decoded length an RSA key is shorter than 1024 bits.
const RSA_1024_MIN: usize = 140;
/// Up to this decoded length an RSA key is about 1024 bits.
const RSA_1024_MAX: usize = 200;

/// Findings for the keys found (`keys`: selector and key, Invalid ones are not
/// keys) among the `tried` selectors.
pub fn dkim_findings(
    domain: &str,
    keys: &[(String, DkimKey)],
    tried: &[String],
) -> Vec<ExternalFinding> {
    let d = domain;
    let found: Vec<&(String, DkimKey)> = keys
        .iter()
        .filter(|(_, k)| *k != DkimKey::Invalid)
        .collect();
    if found.is_empty() {
        let n = tried.len();
        return vec![ExternalFinding::raised(
            CHECK_DKIM,
            d,
            d,
            "not_found",
            Severity::Info,
            format!("No DKIM key for {d} found among {n} common selectors"),
            format!(
                "Tried: {}. A key under another selector cannot be ruled out.",
                tried.join(", ")
            ),
            format!(
                "Ask each service that sends mail for {d} which DKIM selector it signs with, and check that its key is published.\nTurn on DKIM signing where it is off."
            ),
        )];
    }
    let mut out = Vec::new();
    for (sel, key) in found {
        let DkimKey::Rsa { bytes } = key else {
            continue;
        };
        let evidence = format!(
            "The key at {sel}._domainkey.{d} decodes to {bytes} bytes (estimated from the length of p=). A 1024-bit RSA key is about 162 bytes, a 2048-bit one about 294."
        );
        let fix = format!(
            "Create a new 2048-bit DKIM key in the service that signs with selector {sel}.\nPublish it under a new selector and switch signing to it.\nRemove the old record once no mail is signed with it."
        );
        if *bytes < RSA_1024_MIN {
            out.push(ExternalFinding::raised(
                CHECK_DKIM,
                d,
                d,
                &format!("key_short:{sel}"),
                Severity::Medium,
                format!("DKIM key {sel} for {d} is shorter than 1024 bits"),
                evidence,
                fix,
            ));
        } else if *bytes <= RSA_1024_MAX {
            out.push(ExternalFinding::raised(
                CHECK_DKIM,
                d,
                d,
                &format!("key_1024:{sel}"),
                Severity::Low,
                format!("DKIM key {sel} for {d} is 1024 bits"),
                evidence,
                fix,
            ));
        }
    }
    out
}

/// Whether `domain` has MX records (a null MX, `.`, is none).
pub async fn check_mx(r: &dyn Resolver, domain: &str) -> Result<bool, LookupError> {
    Ok(match r.mx(domain).await? {
        Lookup::Records(v) => v.iter().any(|x| !x.is_empty()),
        Lookup::NxDomain | Lookup::NoData => false,
    })
}

fn records_of(l: Lookup) -> Vec<String> {
    match l {
        Lookup::Records(v) => v,
        Lookup::NxDomain | Lookup::NoData => Vec::new(),
    }
}

/// A cancelled include walk is the error `"cancelled"` and raises nothing.
pub async fn check_spf(
    r: &dyn Resolver,
    domain: &str,
    has_mx: Option<bool>,
    cancel: &CancellationToken,
) -> CheckOutcome {
    let txts = match r.txt(domain).await {
        Ok(l) => records_of(l),
        Err(e) => {
            return CheckOutcome {
                findings: Vec::new(),
                error: Some(e.to_string()),
            };
        }
    };
    let mut error = None;
    let mut lookups = None;
    if let [one] = spf_records(&txts).as_slice() {
        match count_spf_lookups(r, domain, &parse_spf(one), cancel).await {
            Ok(l) if l.stopped == Some(SPF_CANCELLED) => {
                return CheckOutcome {
                    findings: Vec::new(),
                    error: Some(SPF_CANCELLED.into()),
                };
            }
            Ok(l) => lookups = Some(l),
            Err(e) => error = Some(e.to_string()),
        }
    }
    CheckOutcome {
        findings: spf_findings(domain, &txts, lookups.as_ref(), has_mx),
        error,
    }
}

pub async fn check_dmarc(r: &dyn Resolver, domain: &str, has_mx: Option<bool>) -> CheckOutcome {
    match r.txt(&format!("_dmarc.{domain}")).await {
        Ok(l) => CheckOutcome {
            findings: dmarc_findings(domain, &records_of(l), has_mx),
            error: None,
        },
        Err(e) => CheckOutcome {
            findings: Vec::new(),
            error: Some(e.to_string()),
        },
    }
}

/// Tries [`DKIM_SELECTORS`] then `extra` (duplicates dropped). Stops at the
/// first failed lookup (nothing is claimed missing then) or when cancelled.
pub async fn check_dkim(
    r: &dyn Resolver,
    domain: &str,
    extra: &[String],
    cancel: &CancellationToken,
) -> CheckOutcome {
    let mut tried: Vec<String> = Vec::new();
    for s in DKIM_SELECTORS
        .iter()
        .map(|s| s.to_string())
        .chain(extra.iter().cloned())
    {
        if !tried.contains(&s) {
            tried.push(s);
        }
    }
    let mut keys: Vec<(String, DkimKey)> = Vec::new();
    for sel in &tried {
        if cancel.is_cancelled() {
            return CheckOutcome {
                findings: Vec::new(),
                error: Some("cancelled".into()),
            };
        }
        match r.txt(&format!("{sel}._domainkey.{domain}")).await {
            Ok(l) => {
                if let Some(k) = records_of(l)
                    .iter()
                    .map(|t| dkim_key(t))
                    .find(|k| *k != DkimKey::Invalid)
                {
                    keys.push((sel.clone(), k));
                }
            }
            Err(e) => {
                let findings = if keys.is_empty() {
                    Vec::new()
                } else {
                    dkim_findings(domain, &keys, &tried)
                };
                return CheckOutcome {
                    findings,
                    error: Some(e.to_string()),
                };
            }
        }
    }
    CheckOutcome {
        findings: dkim_findings(domain, &keys, &tried),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external::testkit::{CannedResolver, records};
    use netsec_proto::v1::Severity::*;

    fn conds(f: &[ExternalFinding]) -> Vec<(String, Severity)> {
        f.iter()
            .map(|x| (x.condition.clone(), x.severity))
            .collect()
    }

    fn c(s: &str, sev: Severity) -> (String, Severity) {
        (s.to_string(), sev)
    }

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    const D: &str = "example.com";

    fn one(n: u32) -> SpfLookups {
        SpfLookups {
            terms: n,
            ..SpfLookups::default()
        }
    }

    fn never() -> CancellationToken {
        CancellationToken::new()
    }

    #[test]
    fn spf_missing_and_multiple_are_medium() {
        assert_eq!(
            conds(&spf_findings(D, &[], None, None)),
            [c("missing", Medium)]
        );
        let f = spf_findings(D, &v(&["v=spf1 -all", "v=spf1 -all"]), None, Some(true));
        assert_eq!(conds(&f), [c("multiple", Medium)]);
        assert_eq!(f[0].title, "example.com has 2 SPF records");
        assert!(
            f[0].evidence.ends_with("MX records: present."),
            "{}",
            f[0].evidence
        );
        let f = spf_findings(D, &[], None, None);
        assert!(
            f[0].evidence
                .ends_with("MX records: unknown (lookup failed).")
        );
        let f = spf_findings(D, &[], None, Some(false));
        assert!(f[0].evidence.ends_with("MX records: none."));
        assert_eq!(f[0].entry, D);
        assert_eq!(f[0].target, D);
        assert_eq!(f[0].check_id, CHECK_SPF);
        assert!(f[0].remediation.lines().count() >= 2);
    }

    #[test]
    fn plus_all_and_bare_all_are_high() {
        for (r, term) in [("v=spf1 +all", "+all"), ("v=spf1 all", "all")] {
            let f = spf_findings(D, &v(&[r]), Some(&one(0)), Some(true));
            assert!(conds(&f).contains(&c("all_pass", High)), "{r}");
            let t = &f.iter().find(|x| x.condition == "all_pass").unwrap().title;
            assert_eq!(
                t,
                &format!("SPF for example.com allows any sender ({term})")
            );
        }
    }

    #[test]
    fn question_all_and_no_all_are_medium() {
        for r in ["v=spf1 ?all", "v=spf1 include:_spf.example.net"] {
            let f = spf_findings(D, &v(&[r]), Some(&one(1)), Some(true));
            assert_eq!(conds(&f), [c("all_weak", Medium)], "{r}");
        }
        let f = spf_findings(
            D,
            &v(&["v=spf1 redirect=_spf.example.net"]),
            Some(&one(1)),
            None,
        );
        assert!(!conds(&f).contains(&c("all_weak", Medium)));
    }

    #[test]
    fn tilde_and_minus_all_raise_nothing() {
        for r in ["v=spf1 mx -all", "v=spf1 ~all"] {
            assert!(
                spf_findings(D, &v(&[r]), Some(&one(1)), Some(true)).is_empty(),
                "{r}"
            );
        }
    }

    #[test]
    fn ptr_is_low() {
        let f = spf_findings(D, &v(&["v=spf1 ptr -all"]), Some(&one(1)), Some(true));
        assert_eq!(conds(&f), [c("ptr", Low)]);
    }

    #[test]
    fn only_spf1_records_count() {
        assert_eq!(
            spf_records(&v(&["v=spf10 -all", "V=SPF1 -all", "other", "v=spf1"])),
            ["V=SPF1 -all", "v=spf1"]
        );
    }

    #[test]
    fn parse_spf_reads_terms() {
        let p = parse_spf(
            "v=spf1 ip4:1.2.3.4 a mx:m.example.com include:x.example.net exists:%{i}.x ptr redirect=r.example.net -all",
        );
        assert_eq!(p.all, Some('-'));
        assert_eq!(p.includes, ["x.example.net"]);
        // With an all term, redirect= is ignored: neither followed nor counted.
        assert_eq!(p.redirect, None);
        assert_eq!(p.dns_terms, 5);
        assert!(p.ptr);
        let p = parse_spf("v=spf1 include:x.example.net redirect=r.example.net");
        assert_eq!(p.redirect.as_deref(), Some("r.example.net"));
        assert_eq!(p.dns_terms, 2);
        // Hostile: a huge record is read only up to its caps, without panic.
        let big = format!("v=spf1 {}", "a ".repeat(10_000));
        assert!(parse_spf(&big).dns_terms <= 128);
        let multi = format!("v=spf1 {}", "é".repeat(3000));
        let _ = parse_spf(&multi);
    }

    #[tokio::test]
    async fn more_than_ten_lookups_is_low() {
        let a: Vec<String> = (0..6).map(|i| format!("a:h{i}.example.net")).collect();
        let b: Vec<String> = (0..4).map(|i| format!("mx:m{i}.example.net")).collect();
        let r = CannedResolver::new()
            .txt(
                D,
                records(&["v=spf1 include:a.example.net include:b.example.net -all"]),
            )
            .txt(
                "a.example.net",
                records(&[&format!("v=spf1 {} -all", a.join(" "))]),
            )
            .txt(
                "b.example.net",
                records(&[&format!("v=spf1 {} -all", b.join(" "))]),
            );
        let p = parse_spf("v=spf1 include:a.example.net include:b.example.net -all");
        let l = count_spf_lookups(&r, D, &p, &never()).await.unwrap();
        assert_eq!(l.terms, 12);
        assert_eq!(l.stopped, None);
        let out = check_spf(&r, D, Some(true), &never()).await;
        assert_eq!(out.error, None);
        assert_eq!(conds(&out.findings), [c("lookups", Low)]);
        assert!(out.findings[0].evidence.contains("12 DNS-querying terms"));
    }

    #[tokio::test]
    async fn redirect_with_all_is_neither_followed_nor_counted() {
        let incs: Vec<String> = (0..9)
            .map(|i| format!("include:i{i}.example.net"))
            .collect();
        let rec = format!("v=spf1 {} redirect=x.example.net -all", incs.join(" "));
        let r = CannedResolver::new()
            .txt(D, records(&[&rec]))
            .txt("x.example.net", records(&["v=spf1 a mx -all"]));
        let out = check_spf(&r, D, Some(true), &never()).await;
        assert_eq!(out.error, None);
        assert!(out.findings.is_empty(), "{:?}", out.findings);
        assert!(!r.asked().contains(&"x.example.net".to_string()));
    }

    #[tokio::test]
    async fn local_and_single_label_targets_are_not_queried() {
        let rec = "v=spf1 include:_spf.corp.local include:mail.lan include:intranet \
include:x.internal include:a.home.arpa include:localhost include:b.example.net redirect=c.localhost";
        let r = CannedResolver::new()
            .txt(D, records(&[rec]))
            .txt("b.example.net", records(&["v=spf1 -all"]));
        let p = parse_spf(rec);
        let l = count_spf_lookups(&r, D, &p, &never()).await.unwrap();
        assert_eq!(r.asked(), ["b.example.net"]);
        assert_eq!(l.terms, 8);
        assert_eq!(
            l.skipped,
            [
                "_spf.corp.local",
                "mail.lan",
                "intranet",
                "x.internal",
                "a.home.arpa"
            ]
        );
        // The skip is noted in the evidence of what is raised.
        let r = CannedResolver::new().txt(D, records(&["v=spf1 include:mail.lan ?all"]));
        let out = check_spf(&r, D, Some(true), &never()).await;
        assert_eq!(r.asked(), [D]);
        assert_eq!(conds(&out.findings), [c("all_weak", Medium)]);
        assert!(
            out.findings[0].evidence.contains(
                "Not looked up (local or single-label names are never queried): mail.lan."
            ),
            "{}",
            out.findings[0].evidence
        );
        assert!(out.findings[0].evidence.ends_with("MX records: present."));
    }

    #[tokio::test]
    async fn include_walk_stops_when_cancelled() {
        let r = CannedResolver::new()
            .txt(D, records(&["v=spf1 include:a.example.net -all"]))
            .txt("a.example.net", records(&["v=spf1 -all"]));
        let t = CancellationToken::new();
        t.cancel();
        let p = parse_spf("v=spf1 include:a.example.net -all");
        let l = count_spf_lookups(&r, D, &p, &t).await.unwrap();
        assert_eq!(l.stopped, Some(SPF_CANCELLED));
        assert!(r.asked().is_empty());
        let out = check_spf(&r, D, Some(true), &t).await;
        assert_eq!(out.error.as_deref(), Some("cancelled"));
        assert!(out.findings.is_empty());
        assert_eq!(r.asked(), [D]);
    }

    #[tokio::test]
    async fn include_loop_is_detected() {
        let r = CannedResolver::new()
            .txt(
                "a.example.net",
                records(&["v=spf1 include:b.example.net -all"]),
            )
            .txt(
                "b.example.net",
                records(&["v=spf1 include:a.example.net -all"]),
            );
        let out = check_spf(&r, "a.example.net", Some(true), &never()).await;
        assert_eq!(out.error, None);
        let p = parse_spf("v=spf1 include:b.example.net -all");
        let l = count_spf_lookups(&r, "a.example.net", &p, &never())
            .await
            .unwrap();
        assert_eq!(l.stopped, Some("an include loop"));
        let asked = r.asked();
        // check_spf: a, b; count_spf_lookups: b.
        assert_eq!(asked, ["a.example.net", "b.example.net", "b.example.net"]);
    }

    #[tokio::test]
    async fn depth_and_budget_cap_recursion() {
        let mut r = CannedResolver::new();
        for i in 0..15 {
            r = r.txt(
                &format!("n{i}.example.net"),
                records(&[&format!("v=spf1 include:n{}.example.net -all", i + 1)]),
            );
        }
        let p = parse_spf("v=spf1 include:n0.example.net -all");
        let l = count_spf_lookups(&r, D, &p, &never()).await.unwrap();
        assert!(r.asked().len() <= 11, "{}", r.asked().len());
        assert_eq!(l.stopped, Some("depth over 10"));

        let r = CannedResolver::new();
        let incs: Vec<String> = (0..40)
            .map(|i| format!("include:i{i}.example.net"))
            .collect();
        let p = parse_spf(&format!("v=spf1 {} -all", incs.join(" ")));
        let l = count_spf_lookups(&r, D, &p, &never()).await.unwrap();
        assert!(r.asked().len() <= 30);
        assert_eq!(l.stopped, Some("more than 30 lookups"));
        assert_eq!(l.terms, 40);
        // Macros and bad names are counted, not followed.
        let r = CannedResolver::new();
        let p = parse_spf("v=spf1 include:%{d}.example.net include:bad_name! -all");
        let l = count_spf_lookups(&r, D, &p, &never()).await.unwrap();
        assert!(r.asked().is_empty());
        assert_eq!(l.terms, 2);
    }

    #[tokio::test]
    async fn lookup_error_of_an_include_is_the_error() {
        let r = CannedResolver::new()
            .txt(D, records(&["v=spf1 include:a.example.net -all"]))
            .txt("a.example.net", Err(LookupError::ServFail));
        let out = check_spf(&r, D, Some(true), &never()).await;
        assert_eq!(
            out.error.as_deref(),
            Some("the DNS server answered SERVFAIL")
        );
    }

    #[test]
    fn dmarc_conditions() {
        type Case<'a> = (&'a [&'a str], &'a [(&'a str, Severity)]);
        let cases: [Case<'_>; 7] = [
            (
                &["v=DMARC1; p=none; rua=mailto:d@example.com"],
                &[("p_none", Medium)],
            ),
            (
                &["v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com"],
                &[("pct", Low)],
            ),
            (
                &["v=DMARC1; p=quarantine; sp=none; rua=mailto:d@example.com"],
                &[("sp_none", Low)],
            ),
            (&["v=DMARC1; p=reject"], &[("no_rua", Low)]),
            (&["v=DMARC1; p=reject; rua=mailto:d@example.com"], &[]),
            (&[], &[("missing", Medium)]),
            (
                &["v=DMARC1; p=reject", "v=DMARC1; p=none"],
                &[("multiple", Medium)],
            ),
        ];
        for (recs, want) in cases {
            let got = conds(&dmarc_findings(D, &v(recs), Some(true)));
            let want: Vec<_> = want.iter().map(|(s, sev)| c(s, *sev)).collect();
            assert_eq!(got, want, "{recs:?}");
        }
        let f = dmarc_findings(
            D,
            &v(&["v=DMARC1; p=bogus; rua=mailto:x@example.com"]),
            None,
        );
        assert_eq!(conds(&f), [c("p_none", Medium)]);
        assert_eq!(f[0].title, "DMARC for example.com has no valid p= policy");
        let f = dmarc_findings(D, &v(&["v=DMARC1; p=none; rua=mailto:x@example.com"]), None);
        assert_eq!(f[0].title, "DMARC for example.com only monitors (p=none)");
        // Other TXT records at _dmarc are not DMARC records.
        let f = dmarc_findings(D, &v(&["something else"]), None);
        assert_eq!(conds(&f), [c("missing", Medium)]);
        // Whitespace around = in the version tag is allowed (RFC 7489).
        for rec in [
            "v = DMARC1; p=reject",
            "v\t=DMARC1;p=reject",
            "V= dmarc1 ; p=reject",
        ] {
            let f = dmarc_findings(D, &v(&[rec]), None);
            assert_eq!(conds(&f), [c("no_rua", Low)], "{rec}");
        }
        for rec in [
            "v=DMARC10; p=reject",
            "x v=DMARC1; p=reject",
            "v == DMARC1; p=reject",
        ] {
            let f = dmarc_findings(D, &v(&[rec]), None);
            assert_eq!(conds(&f), [c("missing", Medium)], "{rec}");
        }
        let d = parse_dmarc("v=DMARC1; P=Reject; pct=200; rua=");
        assert_eq!(d.p.as_deref(), Some("reject"));
        assert_eq!(d.pct, None);
        assert!(!d.rua);
    }

    #[tokio::test]
    async fn dmarc_asks_the_dmarc_name() {
        let r = CannedResolver::new().txt(
            "_dmarc.example.com",
            records(&["v=DMARC1; p=reject; rua=mailto:d@example.com"]),
        );
        let out = check_dmarc(&r, D, Some(true)).await;
        assert_eq!(out.error, None);
        assert!(out.findings.is_empty());
        assert_eq!(r.asked(), ["_dmarc.example.com"]);
    }

    #[test]
    fn dkim_key_sizes() {
        let k = dkim_key(&format!("v=DKIM1; k=rsa; p={}", "A".repeat(216)));
        assert_eq!(k, DkimKey::Rsa { bytes: 162 });
        let f = dkim_findings(D, &[("s1".into(), k)], &v(&["s1"]));
        assert_eq!(conds(&f), [c("key_1024:s1", Low)]);
        assert_eq!(f[0].title, "DKIM key s1 for example.com is 1024 bits");
        let k = dkim_key(&format!("p={}AA==", "A".repeat(124)));
        assert_eq!(k, DkimKey::Rsa { bytes: 94 });
        let f = dkim_findings(D, &[("s1".into(), k)], &v(&["s1"]));
        assert_eq!(conds(&f), [c("key_short:s1", Medium)]);
        let k = dkim_key(&format!("p={}", "A".repeat(392)));
        assert!(dkim_findings(D, &[("s1".into(), k)], &v(&["s1"])).is_empty());
        let k = dkim_key("k=ed25519; p=AAAA");
        assert_eq!(k, DkimKey::Ed25519);
        assert!(dkim_findings(D, &[("s1".into(), k)], &v(&["s1"])).is_empty());
        let k = dkim_key("v=DKIM1; p=");
        assert_eq!(k, DkimKey::Revoked);
        assert!(dkim_findings(D, &[("s1".into(), k)], &v(&["s1"])).is_empty());
        assert_eq!(dkim_key("p=!!"), DkimKey::Invalid);
        assert_eq!(dkim_key("v=DKIM1; k=rsa"), DkimKey::Invalid);
        assert_eq!(dkim_key("p=AB=C"), DkimKey::Invalid);
        // Whitespace inside the key is ignored.
        assert_eq!(dkim_key("p=AAAA AAAA"), DkimKey::Rsa { bytes: 6 });
    }

    #[tokio::test]
    async fn dkim_not_found_is_info_with_the_caveat() {
        let r = CannedResolver::new();
        let never = CancellationToken::new();
        let out = check_dkim(&r, D, &v(&["s1", "custom"]), &never).await;
        assert_eq!(out.error, None);
        assert_eq!(conds(&out.findings), [c("not_found", Info)]);
        assert_eq!(
            out.findings[0].title,
            "No DKIM key for example.com found among 21 common selectors"
        );
        assert!(
            out.findings[0]
                .evidence
                .contains("A key under another selector cannot be ruled out.")
        );
        assert!(out.findings[0].evidence.contains("custom"));
        assert!(
            r.asked()
                .contains(&"custom._domainkey.example.com".to_string())
        );
        assert_eq!(r.asked().len(), 21);
    }

    #[tokio::test]
    async fn dkim_found_key_is_checked() {
        let r = CannedResolver::new().txt(
            "google._domainkey.example.com",
            records(&[&format!("v=DKIM1; k=rsa; p={}", "A".repeat(216))]),
        );
        let out = check_dkim(&r, D, &[], &CancellationToken::new()).await;
        assert_eq!(out.error, None);
        assert_eq!(conds(&out.findings), [c("key_1024:google", Low)]);
    }

    #[tokio::test]
    async fn dkim_stops_when_cancelled() {
        let r = CannedResolver::new();
        let t = CancellationToken::new();
        t.cancel();
        let out = check_dkim(&r, D, &[], &t).await;
        assert!(r.asked().is_empty());
        assert!(out.findings.is_empty());
        assert_eq!(out.error.as_deref(), Some("cancelled"));
    }

    #[tokio::test]
    async fn dkim_lookup_failure_claims_nothing_missing() {
        let r =
            CannedResolver::new().txt("default._domainkey.example.com", Err(LookupError::Timeout));
        let out = check_dkim(&r, D, &[], &CancellationToken::new()).await;
        assert_eq!(out.error.as_deref(), Some("the DNS query timed out"));
        assert!(out.findings.is_empty());
    }

    #[tokio::test]
    async fn lookup_error_is_reported_not_raised() {
        let r = CannedResolver::new().txt(D, Err(LookupError::Timeout));
        let out = check_spf(&r, D, Some(true), &never()).await;
        assert!(out.findings.is_empty());
        assert_eq!(out.error.as_deref(), Some("the DNS query timed out"));
        let r = CannedResolver::new().txt("_dmarc.example.com", Err(LookupError::Timeout));
        let out = check_dmarc(&r, D, Some(true)).await;
        assert!(out.findings.is_empty());
        assert!(out.error.is_some());
    }

    #[tokio::test]
    async fn mx_presence() {
        let r = CannedResolver::new().mx(D, records(&["mx.example.com"]));
        assert_eq!(check_mx(&r, D).await, Ok(true));
        let r = CannedResolver::new();
        assert_eq!(check_mx(&r, D).await, Ok(false));
        // A null MX (".") says the domain takes no mail.
        let r = CannedResolver::new().mx(D, records(&[""]));
        assert_eq!(check_mx(&r, D).await, Ok(false));
        let r = CannedResolver::new().mx(D, Err(LookupError::ServFail));
        assert_eq!(check_mx(&r, D).await, Err(LookupError::ServFail));
    }

    #[tokio::test]
    async fn no_resolver_is_an_error() {
        let r = CannedResolver::new().no_servers();
        let out = check_spf(&r, D, None, &never()).await;
        assert_eq!(
            out.error.as_deref(),
            Some("no DNS resolver left (loopback addresses are not used)")
        );
        assert!(r.asked().is_empty());
    }
}
