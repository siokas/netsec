//! Converts one upstream Nuclei template (YAML) to the bundled format, or says why not.
//! Built only with the `nuclei-import` feature, for `scripts/update-nuclei.sh`.
//!
//! The rule is an allowlist: a key this file does not name refuses the template.

use netsec_proto::v1::Severity;
use serde_yaml_ng::Value;

use super::{MAX_PATHS, Matcher, Part, Template, build_regex, safe_path};

/// Tags that mark a template as more than a read of a fixed path.
const DENIED_TAGS: [&str; 16] = [
    "intrusive",
    "dos",
    "fuzz",
    "brute-force",
    "bruteforce",
    "default-login",
    "rce",
    "lfi",
    "sqli",
    "xss",
    "ssrf",
    "ssti",
    "xxe",
    "injection",
    "traversal",
    "oast",
];

const MAX_REMEDIATION: usize = 500;

fn strs(v: Option<&Value>) -> Option<Vec<String>> {
    match v? {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Sequence(seq) => seq
            .iter()
            .map(|x| match x {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

fn flag(m: &Value, key: &str) -> Result<bool, &'static str> {
    match m.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err("a matcher option is not true or false"),
    }
}

fn request_key(key: &str) -> Result<(), &'static str> {
    match key {
        "method"
        | "path"
        | "matchers"
        | "matchers-condition"
        | "extractors"
        | "stop-at-first-match"
        | "max-size"
        | "redirects"
        | "host-redirects"
        | "max-redirects" => Ok(()),
        "raw" | "unsafe" | "pipeline" | "race" | "race_count" => Err("raw request"),
        "headers" | "cookie-reuse" | "disable-cookie" => Err("custom headers or cookies"),
        "body" => Err("request body"),
        "payloads" | "attack" | "fuzzing" | "threads" | "iterate-all" => Err("payloads or fuzzing"),
        _ => Err("other request option"),
    }
}

fn matcher(m: &Value) -> Result<Matcher, &'static str> {
    let map = m.as_mapping().ok_or("matcher is not a mapping")?;
    for k in map.keys() {
        match k.as_str() {
            Some(
                "type" | "part" | "words" | "regex" | "status" | "condition" | "negative"
                | "case-insensitive" | "name",
            ) => {}
            Some("dsl" | "binary" | "xpath" | "size" | "encoding" | "internal")
            | Some(_)
            | None => {
                return Err("matcher kind or option not supported");
            }
        }
    }
    let part = match m.get("part").map(|p| p.as_str()) {
        None | Some(Some("body")) => Part::Body,
        Some(Some("header")) => Part::Header,
        Some(Some("all")) => Part::All,
        _ => return Err("matcher part not supported"),
    };
    let all = match m.get("condition").map(|c| c.as_str()) {
        None | Some(Some("or")) => false,
        Some(Some("and")) => true,
        _ => return Err("matcher kind or option not supported"),
    };
    let negative = flag(m, "negative")?;
    let nocase = flag(m, "case-insensitive")?;
    let plain =
        |vs: &[String]| !vs.is_empty() && vs.iter().all(|v| !v.is_empty() && !v.contains("{{"));
    match m.get("type").and_then(Value::as_str) {
        Some("word") => {
            let values = strs(m.get("words")).ok_or("matcher has no values")?;
            if !plain(&values) {
                return Err("matcher uses a variable or an empty value");
            }
            Ok(Matcher::Word {
                part,
                values,
                all,
                negative,
                nocase,
            })
        }
        Some("regex") => {
            let values = strs(m.get("regex")).ok_or("matcher has no values")?;
            if !plain(&values) {
                return Err("matcher uses a variable or an empty value");
            }
            if nocase {
                return Err("matcher kind or option not supported");
            }
            if values.iter().any(|v| build_regex(v).is_err()) {
                return Err("regex does not compile");
            }
            Ok(Matcher::Regex {
                part,
                values,
                all,
                negative,
            })
        }
        Some("status") => {
            let seq = m
                .get("status")
                .and_then(Value::as_sequence)
                .ok_or("matcher has no values")?;
            let values: Vec<u16> = seq
                .iter()
                .map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                .collect::<Option<_>>()
                .ok_or("matcher has no values")?;
            if values.is_empty() || m.get("part").is_some() {
                return Err("matcher has no values");
            }
            Ok(Matcher::Status { values, negative })
        }
        _ => Err("matcher kind or option not supported"),
    }
}

fn path(p: &str) -> Result<String, &'static str> {
    let rest = p
        .strip_prefix("{{BaseURL}}")
        .or_else(|| p.strip_prefix("{{RootURL}}"))
        .ok_or("path does not start at the site root")?;
    let rest = if rest.is_empty() { "/" } else { rest };
    if rest.contains("{{") {
        return Err("path uses a variable");
    }
    if rest.contains('?') {
        return Err("path has a query string");
    }
    safe_path(rest)
        .then(|| rest.to_string())
        .ok_or("path has characters outside the plain set")
}

/// The bundled form of `yaml`, or the reason it is left out.
pub fn convert(yaml: &str) -> Result<Template, &'static str> {
    let doc: Value = serde_yaml_ng::from_str(yaml).map_err(|_| "not valid YAML")?;
    let top = doc.as_mapping().ok_or("not valid YAML")?;
    for k in top.keys() {
        match k.as_str() {
            Some("id" | "info" | "http" | "requests") => {}
            Some("flow" | "variables" | "constants") => return Err("flow or variables"),
            _ => return Err("other protocol or top-level option"),
        }
    }
    let id = doc.get("id").and_then(Value::as_str).ok_or("no id")?;
    if id.is_empty()
        || id.len() > 100
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("id has unexpected characters");
    }
    let info = doc.get("info").ok_or("no info")?;
    let name = info
        .get("name")
        .and_then(Value::as_str)
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .ok_or("no name")?;
    let severity = match info.get("severity").and_then(Value::as_str) {
        Some("info") => Severity::Info,
        Some("low") => Severity::Low,
        Some("medium") => Severity::Medium,
        Some("high") => Severity::High,
        Some("critical") => Severity::Critical,
        _ => return Err("severity missing or unknown"),
    };
    let tags = strs(info.get("tags")).unwrap_or_default();
    if tags
        .iter()
        .flat_map(|t| t.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .any(|t| DENIED_TAGS.contains(&t.as_str()) || t == "cve" || t.starts_with("cve-"))
    {
        return Err("tagged as intrusive, an attack class or a CVE");
    }
    let remediation: String = info
        .get("remediation")
        .and_then(Value::as_str)
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    let remediation = if remediation.chars().count() > MAX_REMEDIATION {
        String::new()
    } else {
        remediation
    };

    let blocks = match (doc.get("http"), doc.get("requests")) {
        (Some(b), None) | (None, Some(b)) => b.as_sequence().ok_or("no http request")?,
        _ => return Err("no http request"),
    };
    let [req] = blocks.as_slice() else {
        return Err("more than one request block");
    };
    let map = req.as_mapping().ok_or("no http request")?;
    for k in map.keys() {
        request_key(k.as_str().ok_or("other request option")?)?;
    }
    match req.get("method").map(|m| m.as_str()) {
        None | Some(Some("GET")) => {}
        _ => return Err("method is not GET"),
    }
    for k in ["redirects", "host-redirects"] {
        if flag(req, k).map_err(|_| "uses redirects")? {
            return Err("uses redirects");
        }
    }
    let raw_paths = strs(req.get("path")).ok_or("no path")?;
    if raw_paths.is_empty() {
        return Err("no path");
    }
    if raw_paths.len() > MAX_PATHS {
        return Err("more than 8 paths");
    }
    let mut paths = Vec::new();
    for p in &raw_paths {
        let p = path(p)?;
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    let any = match req.get("matchers-condition").map(|c| c.as_str()) {
        None | Some(Some("or")) => true,
        Some(Some("and")) => false,
        _ => return Err("matcher kind or option not supported"),
    };
    let matchers: Vec<Matcher> = req
        .get("matchers")
        .and_then(Value::as_sequence)
        .ok_or("no matchers")?
        .iter()
        .map(matcher)
        .collect::<Result<_, _>>()?;
    if matchers.is_empty() {
        return Err("no matchers");
    }
    // Something in the reply's text must be required. A status code alone, or the absence of a
    // word, is true of almost every device.
    let positive_text = |m: &Matcher| {
        matches!(
            m,
            Matcher::Word {
                negative: false,
                ..
            } | Matcher::Regex {
                negative: false,
                ..
            }
        )
    };
    let any = any && matchers.len() > 1;
    let anchored = if any {
        matchers.iter().all(positive_text)
    } else {
        matchers.iter().any(positive_text)
    };
    if !anchored {
        return Err("would match without any text from the reply");
    }
    Ok(Template {
        id: id.to_string(),
        name,
        severity,
        remediation,
        paths,
        any,
        matchers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIT: &str = r#"
id: git-config
info:
  name: Git Configuration - Detect
  author: someone
  severity: medium
  description: Git configuration was detected.
  remediation: |
    Block access to
    the .git folder.
  tags: config,git,exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"
    matchers-condition: and
    matchers:
      - type: word
        words:
          - "[core]"
      - type: status
        status:
          - 200
    extractors:
      - type: regex
        regex: ["url = (.*)"]
# digest: abc
"#;

    #[test]
    fn accepted_template() {
        let t = convert(GIT).unwrap();
        assert_eq!(
            t,
            Template {
                id: "git-config".into(),
                name: "Git Configuration - Detect".into(),
                severity: Severity::Medium,
                remediation: "Block access to the .git folder.".into(),
                paths: vec!["/.git/config".into()],
                any: false,
                matchers: vec![
                    Matcher::Word {
                        part: Part::Body,
                        values: vec!["[core]".into()],
                        all: false,
                        negative: false,
                        nocase: false
                    },
                    Matcher::Status {
                        values: vec![200],
                        negative: false
                    },
                ],
            }
        );
        // The bundled line round-trips and carries no extractor.
        let line = serde_json::to_string(&t).unwrap();
        assert!(!line.contains("url ="));
        assert_eq!(super::super::parse_bundle(&line).unwrap(), vec![t]);
    }

    fn refuse(from: &str, to: &str) -> &'static str {
        assert!(GIT.contains(from), "fixture lacks {from:?}");
        convert(&GIT.replacen(from, to, 1)).unwrap_err()
    }

    #[test]
    fn root_path_and_or_condition() {
        let y = GIT
            .replace("/.git/config", "")
            .replace("    matchers-condition: and\n", "")
            .replace("      - type: status\n        status:\n          - 200\n", "      - type: regex\n        part: header\n        regex:\n          - \"(?i)server. x\"\n");
        let t = convert(&y).unwrap();
        assert_eq!(t.paths, ["/"]);
        assert!(t.any);
    }

    #[test]
    fn refusals() {
        let m = "  - method: GET\n";
        assert_eq!(refuse(m, "  - method: POST\n"), "method is not GET");
        assert_eq!(
            refuse(m, "  - raw:\n      - |\n        GET / HTTP/1.1\n"),
            "raw request"
        );
        assert_eq!(
            refuse(m, "  - headers:\n      X-A: b\n"),
            "custom headers or cookies"
        );
        assert_eq!(refuse(m, "  - body: x\n"), "request body");
        assert_eq!(
            refuse(m, "  - payloads:\n      a: [b]\n"),
            "payloads or fuzzing"
        );
        assert_eq!(refuse(m, "  - redirects: true\n"), "uses redirects");
        assert_eq!(refuse(m, "  - host-redirects: true\n"), "uses redirects");
        assert_eq!(
            refuse(m, "  - digest-username: a\n"),
            "other request option"
        );
        assert_eq!(refuse("/.git/config", "/a?b=1"), "path has a query string");
        assert_eq!(
            refuse("/.git/config", "/{{Hostname}}"),
            "path uses a variable"
        );
        assert_eq!(
            refuse("/.git/config", "/a/../b"),
            "path has characters outside the plain set"
        );
        assert_eq!(
            refuse("/.git/config", "/a%2e"),
            "path has characters outside the plain set"
        );
        assert_eq!(
            refuse("{{BaseURL}}", "{{Scheme}}://x"),
            "path does not start at the site root"
        );
        assert_eq!(
            refuse(
                "      - \"{{BaseURL}}/.git/config\"\n",
                &"      - \"{{BaseURL}}/a\"\n".repeat(9)
            ),
            "more than 8 paths"
        );
        assert_eq!(
            refuse(
                "type: word\n        words:\n          - \"[core]\"",
                "type: dsl\n        dsl:\n          - \"len(body) > 1\""
            ),
            "matcher kind or option not supported"
        );
        assert_eq!(
            refuse(
                "type: word\n",
                "type: word\n        part: interactsh_protocol\n"
            ),
            "matcher part not supported"
        );
        assert_eq!(
            refuse("type: word\n", "type: word\n        encoding: hex\n"),
            "matcher kind or option not supported"
        );
        assert_eq!(
            refuse("\"[core]\"", "\"{{md5(1)}}\""),
            "matcher uses a variable or an empty value"
        );
        assert_eq!(
            refuse(
                "type: word\n        words:\n          - \"[core]\"",
                "type: regex\n        regex:\n          - \"(\""
            ),
            "regex does not compile"
        );
        assert_eq!(
            refuse(
                "type: word\n        words:\n          - \"[core]\"",
                "type: status\n        status: [401]"
            ),
            "would match without any text from the reply"
        );
        assert_eq!(
            refuse("type: word\n", "type: word\n        negative: true\n"),
            "would match without any text from the reply"
        );
        assert_eq!(
            refuse("matchers-condition: and", "matchers-condition: or"),
            "would match without any text from the reply"
        );
        assert_eq!(
            refuse("config,git,exposure", "config,rce"),
            "tagged as intrusive, an attack class or a CVE"
        );
        assert_eq!(
            refuse("config,git,exposure", "cve,cve2021"),
            "tagged as intrusive, an attack class or a CVE"
        );
        assert_eq!(
            refuse("severity: medium", "severity: unknown"),
            "severity missing or unknown"
        );
        assert_eq!(
            refuse("\nhttp:", "\nflow: http(1)\nhttp:"),
            "flow or variables"
        );
        assert_eq!(
            refuse("\nhttp:", "\ndns:\n  - name: x\nhttp:"),
            "other protocol or top-level option"
        );
        assert_eq!(
            refuse(
                "\nhttp:",
                "\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/a']\n    matchers:\n      - type: word\n        words: [a]"
            ),
            "more than one request block"
        );
        assert_eq!(
            refuse("id: git-config", "id: git/config"),
            "id has unexpected characters"
        );
        assert_eq!(convert(": : :").unwrap_err(), "not valid YAML");
    }
}
