//! Bundled Rapid7 Recog fingerprints (BSD-2-clause, see `recog/LICENSE`): XML files of
//! regular expressions that turn a service banner into vendor, product and version.
//!
//! The files are compiled into the binary and never fetched. Each file is parsed once, on
//! first use, and each pattern is compiled once, the first time a lookup reaches it:
//! compiling all 1,400 of them up front takes about 290 MB. Patterns are compiled as ASCII
//! byte regexes (`unicode(false)`): netsec stores banners reduced to printable ASCII, and the
//! Unicode classes are where the memory goes. They run on the `regex` crate only (no
//! backtracking), so matching time is linear in the input.

pub mod recognise;

use regex::bytes::{Regex, RegexBuilder};
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, RwLock};

/// One bundled Recog file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Db {
    SshBanners,
    HttpServers,
    HtmlTitle,
    FtpBanners,
    SmtpBanners,
    PopBanners,
    ImapBanners,
    MysqlBanners,
}

impl Db {
    pub const ALL: [Db; 8] = [
        Db::SshBanners,
        Db::HttpServers,
        Db::HtmlTitle,
        Db::FtpBanners,
        Db::SmtpBanners,
        Db::PopBanners,
        Db::ImapBanners,
        Db::MysqlBanners,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Db::SshBanners => "ssh_banners",
            Db::HttpServers => "http_servers",
            Db::HtmlTitle => "html_title",
            Db::FtpBanners => "ftp_banners",
            Db::SmtpBanners => "smtp_banners",
            Db::PopBanners => "pop_banners",
            Db::ImapBanners => "imap_banners",
            Db::MysqlBanners => "mysql_banners",
        }
    }

    fn xml(self) -> &'static str {
        match self {
            Db::SshBanners => include_str!("../../recog/xml/ssh_banners.xml"),
            Db::HttpServers => include_str!("../../recog/xml/http_servers.xml"),
            Db::HtmlTitle => include_str!("../../recog/xml/html_title.xml"),
            Db::FtpBanners => include_str!("../../recog/xml/ftp_banners.xml"),
            Db::SmtpBanners => include_str!("../../recog/xml/smtp_banners.xml"),
            Db::PopBanners => include_str!("../../recog/xml/pop_banners.xml"),
            Db::ImapBanners => include_str!("../../recog/xml/imap_banners.xml"),
            Db::MysqlBanners => include_str!("../../recog/xml/mysql_banners.xml"),
        }
    }

    fn slot(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecogMatch {
    pub db: Db,
    pub description: String,
    pub params: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadStats {
    /// Fingerprints in the file.
    pub total: usize,
    /// Patterns of the fingerprints that could not be used.
    pub skipped: Vec<String>,
}

/// First fingerprint in file order whose pattern matches. Never panics.
pub fn lookup(db: Db, input: &str) -> Option<RecogMatch> {
    let l = loaded(db);
    l.fps.iter().find_map(|fp| {
        Some(RecogMatch {
            db,
            description: fp.description.clone(),
            params: fp.extract(input)?,
        })
    })
}

/// Compiles every pattern of the file, so it is slow and large; meant for tests and tools.
pub fn stats(db: Db) -> LoadStats {
    let l = loaded(db);
    let mut skipped = l.unusable_flags.clone();
    skipped.extend(
        l.fps
            .iter()
            .filter(|fp| fp.regex().is_none())
            .map(|fp| fp.pattern.clone()),
    );
    LoadStats {
        total: l.total,
        skipped,
    }
}

/// How a param gets its value.
enum Source {
    Literal(String),
    Group(usize),
}

struct ParamDef {
    name: String,
    source: Source,
}

struct Fingerprint {
    /// Position among the file's `<fingerprint>` elements (the tests pair it with the XML).
    #[cfg_attr(not(test), allow(dead_code))]
    index: usize,
    pattern: String,
    /// The pattern with its inline flags.
    full_pattern: String,
    /// Compiled on first use; `None` if `regex` rejected the pattern.
    re: OnceLock<Option<Regex>>,
    description: String,
    params: Vec<ParamDef>,
}

impl Fingerprint {
    fn regex(&self) -> Option<&Regex> {
        self.re
            .get_or_init(|| {
                RegexBuilder::new(&self.full_pattern)
                    .unicode(false)
                    .build()
                    .ok()
            })
            .as_ref()
    }

    fn extract(&self, input: &str) -> Option<BTreeMap<String, String>> {
        let caps = self.regex()?.captures(input.as_bytes())?;
        let mut raw: BTreeMap<String, String> = BTreeMap::new();
        for p in &self.params {
            let value = match &p.source {
                Source::Literal(v) => Some(v.clone()),
                Source::Group(n) => caps
                    .get(*n)
                    .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()),
            };
            if let Some(v) = value {
                raw.insert(p.name.clone(), v);
            }
        }
        let mut out = BTreeMap::new();
        for (name, value) in &raw {
            if let Some(v) = interpolate(value, &raw) {
                out.insert(name.clone(), v);
            }
        }
        Some(out)
    }
}

/// Replace each `{name}` by that param's value; `None` if one has no value. One pass, so a
/// substituted value is never expanded again.
fn interpolate(value: &str, params: &BTreeMap<String, String>) -> Option<String> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        let Some(len) = rest[open..].find('}') else {
            break;
        };
        out.push_str(&rest[..open]);
        out.push_str(params.get(&rest[open + 1..open + len])?);
        rest = &rest[open + len + 1..];
    }
    out.push_str(rest);
    Some(out)
}

struct Loaded {
    total: usize,
    /// Patterns of fingerprints with a `flags` value that is not understood.
    unusable_flags: Vec<String>,
    fps: Vec<Fingerprint>,
}

type Cell = RwLock<Option<Arc<Loaded>>>;
static CELLS: [Cell; 8] = [const { RwLock::new(None) }; 8];

/// The parsed file, built on first use. The caller's `Arc` keeps it alive across a `release`.
fn loaded(db: Db) -> Arc<Loaded> {
    let cell = &CELLS[db.slot()];
    if let Some(l) = cell.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        return Arc::clone(l);
    }
    let mut w = cell.write().unwrap_or_else(|e| e.into_inner());
    Arc::clone(w.get_or_insert_with(|| Arc::new(load(db))))
}

/// Drops everything this module built lazily: the parsed files and their compiled patterns,
/// for every `Db`. A full run that reaches every pattern holds about 66 MB (measured, release,
/// worst case); the assessment run calls this when it ends. The next `lookup` or `stats`
/// rebuilds what it needs (about 44 ms for all eight files). Safe to call at any time and from
/// any thread: a lookup already in progress finishes on the data it holds, and calling it
/// before first use or twice is a no-op.
pub fn release() {
    for cell in &CELLS {
        *cell.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn load(db: Db) -> Loaded {
    let doc = match roxmltree::Document::parse(db.xml()) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(file = db.name(), error = %e, "Recog file does not parse, treated as empty");
            return Loaded {
                total: 0,
                unusable_flags: Vec::new(),
                fps: Vec::new(),
            };
        }
    };
    let mut total = 0;
    let mut unusable_flags = Vec::new();
    let mut fps = Vec::new();
    for (index, node) in doc
        .descendants()
        .filter(|n| n.has_tag_name("fingerprint"))
        .enumerate()
    {
        total += 1;
        let pattern = node.attribute("pattern").unwrap_or("");
        let Some(prefix) = flag_prefix(node.attribute("flags")) else {
            unusable_flags.push(pattern.to_string());
            continue;
        };
        let description = node
            .children()
            .find(|n| n.has_tag_name("description"))
            .and_then(|n| n.text())
            .unwrap_or("")
            .trim()
            .to_string();
        let params = node
            .children()
            .filter(|n| n.has_tag_name("param"))
            .filter_map(|p| {
                let name = p.attribute("name")?.to_string();
                let pos: usize = p.attribute("pos")?.parse().ok()?;
                let source = if pos == 0 {
                    Source::Literal(p.attribute("value")?.to_string())
                } else {
                    Source::Group(pos)
                };
                Some(ParamDef { name, source })
            })
            .collect();
        fps.push(Fingerprint {
            index,
            pattern: pattern.to_string(),
            full_pattern: format!("{prefix}{pattern}"),
            re: OnceLock::new(),
            description,
            params,
        });
    }
    Loaded {
        total,
        unusable_flags,
        fps,
    }
}

/// Regex inline flags for a Recog `flags` attribute (comma separated), or `None` for a flag
/// that is not understood.
fn flag_prefix(flags: Option<&str>) -> Option<String> {
    let mut icase = false;
    let mut dotall = false;
    let mut lines = false;
    for f in flags.unwrap_or("").split(',').map(str::trim) {
        match f {
            "" => {}
            "REG_ICASE" => icase = true,
            "REG_DOT_NEWLINE" => dotall = true,
            // Ruby's `^`/`$` are line anchors and Recog's MULTILINE means dot-all, so both are
            // applied; netsec's inputs are single-line, so this only matters for two ftp examples.
            "REG_MULTILINE" => {
                dotall = true;
                lines = true;
            }
            _ => return None,
        }
    }
    let mut p = String::new();
    if icase {
        p.push_str("(?i)");
    }
    if lines {
        p.push_str("(?m)");
    }
    if dotall {
        p.push_str("(?s)");
    }
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_bundled_file_loads() {
        for db in Db::ALL {
            assert!(stats(db).total > 0, "{}", db.name());
        }
    }

    #[test]
    fn skipped_patterns_within_budget() {
        for db in Db::ALL {
            let s = stats(db);
            eprintln!(
                "{}: {} patterns, {} skipped",
                db.name(),
                s.total,
                s.skipped.len()
            );
            assert!(
                s.skipped.len() * 100 <= s.total * 5,
                "{}: {} of {} skipped:\n{}",
                db.name(),
                s.skipped.len(),
                s.total,
                s.skipped.join("\n")
            );
        }
    }

    /// Recog's own corpus: each <example> matches its own fingerprint, and each attribute on the
    /// example equals the extracted param. Fingerprints whose pattern was skipped are left out, as
    /// are examples with an `_encoding` or `_filename` attribute.
    #[test]
    fn examples_match_their_fingerprints() {
        let mut checked = 0usize;
        let mut left_out = 0usize;
        let mut failures = Vec::new();
        for db in Db::ALL {
            let doc = roxmltree::Document::parse(db.xml()).unwrap();
            let loaded = &loaded(db).fps;
            let elements = doc
                .descendants()
                .filter(|n| n.has_tag_name("fingerprint"))
                .enumerate();
            for (idx, fp_node) in elements {
                let Some(fp) = loaded
                    .iter()
                    .find(|f| f.index == idx && f.regex().is_some())
                else {
                    continue;
                };
                for ex in fp_node.children().filter(|n| n.has_tag_name("example")) {
                    if ex.attribute("_encoding").is_some() || ex.attribute("_filename").is_some() {
                        continue;
                    }
                    let text = ex.text().unwrap_or("");
                    if !text.is_ascii() {
                        left_out += 1;
                        continue;
                    }
                    checked += 1;
                    let Some(params) = fp.extract(text) else {
                        failures.push(format!("{} #{idx}: no match for {text:?}", db.name()));
                        continue;
                    };
                    for a in ex.attributes() {
                        if params.get(a.name()).map(String::as_str) != Some(a.value()) {
                            failures.push(format!(
                                "{} #{idx}: {text:?}: {}={:?}, got {:?}",
                                db.name(),
                                a.name(),
                                a.value(),
                                params.get(a.name())
                            ));
                        }
                    }
                }
            }
        }
        eprintln!("{checked} examples checked, {left_out} non-ASCII left out");
        assert!(checked > 1000, "only {checked} examples checked");
        assert!(
            failures.is_empty(),
            "{} of {checked} examples failed:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn first_match_wins_and_params_are_filled() {
        let m = lookup(Db::SshBanners, "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").unwrap();
        assert_eq!(m.params["service.product"], "OpenSSH");
        assert_eq!(m.params["service.version"], "8.9p1");
        assert!(
            m.params["service.cpe23"].ends_with(":8.9p1"),
            "{}",
            m.params["service.cpe23"]
        );
    }

    #[test]
    fn release_then_lookup_still_matches() {
        let before = lookup(Db::SshBanners, "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").unwrap();
        release();
        release();
        let after = lookup(Db::SshBanners, "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn release_before_first_use_is_noop() {
        // Nothing may have been built for this file, or may have been, depending on test order;
        // either way release must not panic and lookups must still work.
        release();
        release();
        assert!(stats(Db::PopBanners).total > 0);
    }

    #[test]
    fn hostile_input_does_not_match_or_panic() {
        assert!(lookup(Db::SshBanners, "").is_none());
        let _ = lookup(Db::HttpServers, &"A".repeat(1 << 20));
        let _ = lookup(Db::HtmlTitle, "Ελληνικά \u{0}\u{fffd} 日本語");
    }

    fn time_first_lookups(inputs: [&str; 8]) {
        let mut total = std::time::Duration::ZERO;
        for (db, input) in Db::ALL.into_iter().zip(inputs) {
            let t = std::time::Instant::now();
            let hit = lookup(db, input).is_some();
            let d = t.elapsed();
            total += d;
            eprintln!("first lookup {} (match: {hit}): {d:?}", db.name());
        }
        eprintln!("first lookup total: {total:?}");
    }

    /// Prints the first-use cost per file for typical banners. Run with
    /// `cargo test --release -p netsec-assess first_use_typical -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn first_use_typical() {
        time_first_lookups([
            "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1",
            "Apache/2.4.52 (Ubuntu)",
            "Welcome to nginx!",
            "220 ProFTPD 1.3.5 Server ready.",
            "220 mail.example.com ESMTP Postfix",
            "+OK Dovecot ready.",
            "* OK Dovecot ready.",
            "5.7.42-0ubuntu0.18.04.1",
        ]);
    }

    /// The worst case: input no fingerprint matches, so every pattern of the file is compiled.
    #[test]
    #[ignore]
    fn first_use_worst_case() {
        time_first_lookups(["x"; 8]);
        eprintln!("RSS before release: {}", rss());
        release();
        eprintln!("RSS after release: {}", rss());
    }

    /// Resident set size of this process, from `ps`.
    fn rss() -> String {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        format!("{out} KB")
    }
}
