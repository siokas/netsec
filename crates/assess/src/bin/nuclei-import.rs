//! `nuclei-import <templates-root> <out-dir>`: converts the safe subset of an unpacked
//! nuclei-templates checkout to `templates.json` (one template per line, sorted by id) and
//! writes `SKIPPED` (one line per reason). Run by `scripts/update-nuclei.sh`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use netsec_assess::nuclei::{Compiled, Template, import::convert};

/// The folders that are read. `cves`, `default-logins`, `technologies` and the rest are not.
const FOLDERS: [&str; 3] = [
    "http/exposures",
    "http/misconfiguration",
    "http/exposed-panels",
];

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let (p, t) = (e.path(), e.file_type()?);
        if t.is_dir() {
            yaml_files(&p, out)?;
        } else if t.is_file() && p.extension().is_some_and(|x| x == "yaml") {
            out.push(p);
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let [_, root, out] = args.as_slice() else {
        return Err("usage: nuclei-import <templates-root> <out-dir>".into());
    };
    let mut files = Vec::new();
    for f in FOLDERS {
        yaml_files(&Path::new(root).join(f), &mut files)?;
    }
    files.sort();
    let mut accepted: BTreeMap<String, Template> = BTreeMap::new();
    let mut skipped: BTreeMap<&'static str, usize> = BTreeMap::new();
    for f in &files {
        let text = String::from_utf8_lossy(&std::fs::read(f)?).into_owned();
        match convert(&text) {
            Ok(t) if accepted.contains_key(&t.id) => {
                *skipped.entry("duplicate id").or_default() += 1
            }
            Ok(t) => {
                accepted.insert(t.id.clone(), t);
            }
            Err(why) => *skipped.entry(why).or_default() += 1,
        }
    }
    let templates: Vec<Template> = accepted.into_values().collect();
    // The daemon's own load-time check must agree with the importer on every template.
    let kept = Compiled::new(templates.clone()).templates.len();
    if kept != templates.len() {
        return Err(format!(
            "{} accepted templates fail the load check",
            templates.len() - kept
        )
        .into());
    }
    let mut json = String::new();
    for t in &templates {
        json.push_str(&serde_json::to_string(t)?);
        json.push('\n');
    }
    let paths: std::collections::BTreeSet<&str> = templates
        .iter()
        .flat_map(|t| t.paths.iter().map(String::as_str))
        .collect();
    let mut reasons: Vec<_> = skipped.into_iter().collect();
    reasons.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let total_skipped: usize = reasons.iter().map(|r| r.1).sum();
    let mut report = format!(
        "read: {}\naccepted: {}\ndistinct paths: {}\nskipped: {}\n",
        files.len(),
        templates.len(),
        paths.len(),
        total_skipped
    );
    for (why, n) in &reasons {
        report.push_str(&format!("  {why}: {n}\n"));
    }
    std::fs::write(Path::new(out).join("templates.json"), json)?;
    std::fs::write(Path::new(out).join("SKIPPED"), &report)?;
    print!("{report}");
    Ok(())
}
