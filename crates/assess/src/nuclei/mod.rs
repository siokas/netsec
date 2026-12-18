//! A safe subset of the ProjectDiscovery Nuclei templates, run by netsec itself.
//!
//! The bundled file (`crates/assess/nuclei/templates.json`, one template per line) is made by
//! `scripts/update-nuclei.sh` from a pinned commit. Its format can only say "GET these fixed
//! paths and look for these words, patterns or status codes": there is no field for a method,
//! a header, a body or a variable. Nothing is downloaded at build time or at run time.

pub mod check;
#[cfg(feature = "nuclei-import")]
pub mod import;
pub mod matcher;

use std::sync::{Arc, RwLock};

use netsec_proto::v1::Severity;
use regex::Regex;
use serde::{Deserialize, Serialize};

pub use check::NucleiHttp;
pub use matcher::{Reply, parse_reply};

const BUNDLE: &str = include_str!("../../nuclei/templates.json");

/// Longest path a template may request.
pub const MAX_PATH_LEN: usize = 200;
/// Most paths one template may request.
pub const MAX_PATHS: usize = 8;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remediation: String,
    pub paths: Vec<String>,
    /// `matchers-condition: or`. Default: every matcher must hold.
    #[serde(default, skip_serializing_if = "is_false")]
    pub any: bool,
    pub matchers: Vec<Matcher>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Matcher {
    Word {
        #[serde(default, skip_serializing_if = "is_body")]
        part: Part,
        values: Vec<String>,
        /// `condition: and`. Default: one value is enough.
        #[serde(default, skip_serializing_if = "is_false")]
        all: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        negative: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        nocase: bool,
    },
    Regex {
        #[serde(default, skip_serializing_if = "is_body")]
        part: Part,
        values: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        all: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        negative: bool,
    },
    Status {
        values: Vec<u16>,
        #[serde(default, skip_serializing_if = "is_false")]
        negative: bool,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Part {
    #[default]
    Body,
    Header,
    All,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_body(p: &Part) -> bool {
    *p == Part::Body
}

/// Parses a bundle: one JSON template per line, empty lines ignored.
pub fn parse_bundle(json_lines: &str) -> Result<Vec<Template>, String> {
    json_lines
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| serde_json::from_str(l).map_err(|e| format!("line {}: {e}", i + 1)))
        .collect()
}

/// A path netsec is willing to request: `/`, or `/` followed by letters, digits and `/ . - _ ~`.
/// No query string, no `%`, no `..`, no `//`, at most [`MAX_PATH_LEN`] characters.
pub fn safe_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= MAX_PATH_LEN
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.-_~".contains(&b))
        && !p.contains("..")
        && !p.contains("//")
}

/// Compiles a template pattern with a bounded program size.
pub fn build_regex(p: &str) -> Result<Regex, regex::Error> {
    regex::RegexBuilder::new(p).size_limit(1 << 20).build()
}

enum Cm {
    Word {
        part: Part,
        values: Vec<String>,
        all: bool,
        negative: bool,
        nocase: bool,
    },
    Regex {
        part: Part,
        res: Vec<Regex>,
        all: bool,
        negative: bool,
    },
    Status {
        values: Vec<u16>,
        negative: bool,
    },
}

/// Templates ready to match, with their patterns compiled.
pub struct Compiled {
    pub templates: Vec<Template>,
    matchers: Vec<Vec<Cm>>,
}

fn compile(t: &Template) -> Option<Vec<Cm>> {
    if t.paths.is_empty()
        || t.paths.len() > MAX_PATHS
        || !t.paths.iter().all(|p| safe_path(p))
        || t.matchers.is_empty()
    {
        return None;
    }
    t.matchers
        .iter()
        .map(|m| {
            Some(match m {
                Matcher::Word {
                    part,
                    values,
                    all,
                    negative,
                    nocase,
                } => Cm::Word {
                    part: *part,
                    values: if *nocase {
                        values.iter().map(|v| v.to_lowercase()).collect()
                    } else {
                        values.clone()
                    },
                    all: *all,
                    negative: *negative,
                    nocase: *nocase,
                },
                Matcher::Regex {
                    part,
                    values,
                    all,
                    negative,
                } => Cm::Regex {
                    part: *part,
                    res: values
                        .iter()
                        .map(|v| build_regex(v).ok())
                        .collect::<Option<_>>()?,
                    all: *all,
                    negative: *negative,
                },
                Matcher::Status { values, negative } => Cm::Status {
                    values: values.clone(),
                    negative: *negative,
                },
            })
        })
        .collect()
}

fn text(r: &Reply, part: Part, lower: bool) -> &str {
    match (part, lower) {
        (Part::Body, false) => &r.body,
        (Part::Body, true) => &r.body_lc,
        (Part::Header, false) => &r.header,
        (Part::Header, true) => &r.header_lc,
        (Part::All, false) => &r.all,
        (Part::All, true) => &r.all_lc,
    }
}

fn holds(m: &Cm, r: &Reply) -> bool {
    fn quant<T>(vs: &[T], all: bool, f: impl Fn(&T) -> bool) -> bool {
        // An empty list never matches, whatever the condition.
        !vs.is_empty()
            && if all {
                vs.iter().all(f)
            } else {
                vs.iter().any(f)
            }
    }
    match m {
        Cm::Word {
            part,
            values,
            all,
            negative,
            nocase,
        } => {
            let hay = text(r, *part, *nocase);
            quant(values, *all, |v| hay.contains(v.as_str())) != *negative
        }
        Cm::Regex {
            part,
            res,
            all,
            negative,
        } => {
            let hay = text(r, *part, false);
            quant(res, *all, |re| re.is_match(hay)) != *negative
        }
        Cm::Status { values, negative } => values.contains(&r.status) != *negative,
    }
}

impl Compiled {
    /// Keeps the templates that are safe to run and whose patterns compile. The importer only
    /// writes such templates; this is the second check, on the file the daemon actually has.
    pub fn new(templates: Vec<Template>) -> Self {
        let (templates, matchers) = templates
            .into_iter()
            .filter_map(|t| compile(&t).map(|m| (t, m)))
            .unzip();
        Self {
            templates,
            matchers,
        }
    }

    /// Does `reply` satisfy template `idx`?
    pub fn matches(&self, idx: usize, reply: &Reply) -> bool {
        let Some(ms) = self.matchers.get(idx) else {
            return false;
        };
        if self.templates[idx].any {
            ms.iter().any(|m| holds(m, reply))
        } else {
            ms.iter().all(|m| holds(m, reply))
        }
    }
}

static CELL: RwLock<Option<Arc<Compiled>>> = RwLock::new(None);

/// The bundled templates, compiled on first use. The caller's `Arc` keeps them alive across a
/// [`release`].
pub fn bundled() -> Arc<Compiled> {
    if let Some(c) = CELL.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        return Arc::clone(c);
    }
    let mut w = CELL.write().unwrap_or_else(|e| e.into_inner());
    Arc::clone(w.get_or_insert_with(|| {
        let templates = parse_bundle(BUNDLE).unwrap_or_else(|e| {
            tracing::error!(error = %e, "bundled Nuclei templates do not parse; none are used");
            Vec::new()
        });
        let total = templates.len();
        let c = Compiled::new(templates);
        if c.templates.len() != total {
            tracing::warn!(
                dropped = total - c.templates.len(),
                "bundled Nuclei templates refused at load"
            );
        }
        Arc::new(c)
    }))
}

/// Drops the compiled templates; the assessment run calls this when it ends. Safe at any time.
pub fn release() {
    *CELL.write().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn word(values: &[&str]) -> Matcher {
        Matcher::Word {
            part: Part::Body,
            values: values.iter().map(|s| s.to_string()).collect(),
            all: false,
            negative: false,
            nocase: false,
        }
    }

    pub fn tpl(id: &str, sev: Severity, paths: &[&str], matchers: Vec<Matcher>) -> Template {
        Template {
            id: id.into(),
            name: format!("{id} name"),
            severity: sev,
            remediation: String::new(),
            paths: paths.iter().map(|s| s.to_string()).collect(),
            any: false,
            matchers,
        }
    }

    fn reply(status: u16, header: &str, body: &str) -> Reply {
        Reply::new(status, header.into(), body.into())
    }

    fn one(any: bool, matchers: Vec<Matcher>, r: &Reply) -> bool {
        let mut t = tpl("t", Severity::Info, &["/"], matchers);
        t.any = any;
        let c = Compiled::new(vec![t]);
        assert_eq!(c.templates.len(), 1, "template must compile");
        c.matches(0, r)
    }

    #[test]
    fn word_any_and_all() {
        let r = reply(200, "HTTP/1.1 200 OK", "alpha beta");
        assert!(one(false, vec![word(&["nope", "beta"])], &r));
        let all = |vs: &[&str]| Matcher::Word {
            part: Part::Body,
            values: vs.iter().map(|s| s.to_string()).collect(),
            all: true,
            negative: false,
            nocase: false,
        };
        assert!(one(false, vec![all(&["alpha", "beta"])], &r));
        assert!(!one(false, vec![all(&["alpha", "nope"])], &r));
        assert!(!one(false, vec![word(&[])], &r));
    }

    #[test]
    fn word_case_and_negative() {
        let r = reply(200, "HTTP/1.1 200 OK", "Alpha");
        assert!(!one(false, vec![word(&["alpha"])], &r));
        let m = |negative, nocase| Matcher::Word {
            part: Part::Body,
            values: vec!["ALPHA".into()],
            all: false,
            negative,
            nocase,
        };
        assert!(one(false, vec![m(false, true)], &r));
        assert!(!one(false, vec![m(true, true)], &r));
        assert!(one(false, vec![m(true, false)], &r));
    }

    #[test]
    fn parts() {
        let r = reply(200, "HTTP/1.1 200 OK\r\nServer: Foo", "bar");
        let m = |part, v: &str| Matcher::Word {
            part,
            values: vec![v.into()],
            all: false,
            negative: false,
            nocase: false,
        };
        assert!(one(false, vec![m(Part::Header, "Foo")], &r));
        assert!(!one(false, vec![m(Part::Body, "Foo")], &r));
        assert!(one(
            false,
            vec![m(Part::All, "Foo"), m(Part::All, "bar")],
            &r
        ));
    }

    #[test]
    fn regex_and_status() {
        let r = reply(200, "HTTP/1.1 200 OK", "version 1.2.3");
        let re = |v: &str, negative| Matcher::Regex {
            part: Part::Body,
            values: vec![v.into()],
            all: false,
            negative,
        };
        let st = |v: u16, negative| Matcher::Status {
            values: vec![v],
            negative,
        };
        assert!(one(
            false,
            vec![re(r"version \d+\.\d+", false), st(200, false)],
            &r
        ));
        assert!(!one(
            false,
            vec![re(r"version \d+\.\d+", false), st(404, false)],
            &r
        ));
        assert!(one(
            false,
            vec![re(r"version \d+\.\d+", false), st(404, true)],
            &r
        ));
        assert!(!one(false, vec![re("nope", false), st(200, false)], &r));
        // matchers-condition: or
        assert!(one(true, vec![re("nope", false), st(200, false)], &r));
    }

    #[test]
    fn safe_paths() {
        for p in ["/", "/.git/config", "/a-b_c~d/e.php"] {
            assert!(safe_path(p), "{p}");
        }
        let long = format!("/{}", "a".repeat(200));
        for p in [
            "", "/a?b=1", "/a%2e", "/../x", "/a//b", "/a b", "a/b", "/a;b", &long,
        ] {
            assert!(!safe_path(p), "{p}");
        }
    }

    #[test]
    fn bundle_refuses_unknown_fields() {
        let ok = r#"{"id":"a","name":"A","severity":"low","paths":["/"],"matchers":[{"kind":"word","values":["x"]}]}"#;
        assert_eq!(parse_bundle(&format!("{ok}\n\n")).unwrap().len(), 1);
        let bad = ok.replace(r#""id":"a""#, r#""id":"a","method":"POST""#);
        assert!(parse_bundle(&bad).unwrap_err().starts_with("line 1"));
        let bad = ok.replace(r#""values":["x"]"#, r#""values":["x"],"body":"y""#);
        assert!(parse_bundle(&bad).is_err());
    }

    #[test]
    fn unsafe_or_broken_templates_are_dropped_at_load() {
        let c = Compiled::new(vec![
            tpl("query", Severity::Info, &["/x?y"], vec![word(&["a"])]),
            tpl(
                "regex",
                Severity::Info,
                &["/"],
                vec![Matcher::Regex {
                    part: Part::Body,
                    values: vec!["(".into()],
                    all: false,
                    negative: false,
                }],
            ),
            tpl("nopaths", Severity::Info, &[], vec![word(&["a"])]),
            tpl("nomatchers", Severity::Info, &["/"], vec![]),
            tpl("good", Severity::Info, &["/"], vec![word(&["a"])]),
        ]);
        let ids: Vec<_> = c.templates.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["good"]);
        assert!(c.matches(0, &reply(200, "", "a")));
        assert!(!c.matches(1, &reply(200, "", "a")));
    }

    /// The file the daemon ships with: it parses, nothing in it is refused at load, and it
    /// names the commit it was made from.
    #[test]
    fn bundle_loads() {
        let ts = parse_bundle(BUNDLE).unwrap();
        assert!(ts.len() > 100, "{}", ts.len());
        let c = Compiled::new(ts.clone());
        assert_eq!(c.templates.len(), ts.len());
        assert!(
            ts.iter()
                .all(|t| !t.paths.is_empty() && t.paths.iter().all(|p| safe_path(p)))
        );
        assert!(
            ts.windows(2).all(|w| w[0].id < w[1].id),
            "sorted, unique ids"
        );
        let commit = include_str!("../../nuclei/COMMIT").trim();
        assert!(commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()));
        // A page that says nothing must match nothing.
        let blank = Reply::new(
            200,
            "HTTP/1.1 200 OK".into(),
            "<html><body>Login</body></html>".into(),
        );
        let hits: Vec<_> = (0..c.templates.len())
            .filter(|&i| c.matches(i, &blank))
            .map(|i| c.templates[i].id.clone())
            .collect();
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn release_is_safe_before_and_after_use() {
        release();
        let _ = bundled();
        release();
        release();
    }
}
