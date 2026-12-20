//! The NIS2 control catalogue: the Article 21(2) measures and the controls asked about in a
//! workshop. Shipped as data and marked `draft` until it has had legal review.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// The evidence rules automatic controls may name.
pub const RULES: [&str; 8] = [
    "assets.inventory",
    "vuln.kev",
    "vuln.high",
    "access.default_creds",
    "comms.insecure",
    "email.spoofing",
    "crypto.certs",
    "exposure.public",
];

/// How a control is filled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    /// Computed from netsec's stored results by the named rule.
    Auto,
    /// Answered by the consultant in a workshop.
    Manual,
}

/// One of the ten measures listed in Article 21(2), (a) to (j).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Measure {
    /// Letter, `a` to `j`.
    pub id: String,
    /// Article reference, for example `21(2)(a)`.
    pub article: String,
    /// Short title following the Directive's wording.
    pub title: String,
}

/// One control: a question for the workshop or an automatic check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// Stable id, `<measure>.<slug>`.
    pub id: String,
    /// Id of the measure this control belongs to.
    pub measure: String,
    /// Automatic or manual.
    pub kind: ControlKind,
    /// Evidence rule name; set only for automatic controls.
    #[serde(default)]
    pub rule: Option<String>,
    /// Short title.
    pub title: String,
    /// The question asked in the workshop.
    pub question: String,
    /// What evidence to ask the client for.
    #[serde(default)]
    pub guidance: Option<String>,
}

/// The whole catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalogue {
    /// Catalogue version, for example `2026.1`.
    pub version: String,
    /// `draft` until legal review.
    pub status: String,
    /// The ten measures.
    pub measures: Vec<Measure>,
    /// All controls.
    pub controls: Vec<Control>,
}

impl Catalogue {
    /// Looks a control up by id.
    pub fn control(&self, id: &str) -> Option<&Control> {
        self.controls.iter().find(|c| c.id == id)
    }

    /// True while the catalogue has not had legal review.
    pub fn is_draft(&self) -> bool {
        self.status == "draft"
    }
}

/// The shipped catalogue, parsed once. Panics only on a malformed shipped file, which the tests
/// catch.
pub fn catalogue() -> &'static Catalogue {
    static CATALOGUE: OnceLock<Catalogue> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        serde_json::from_str(include_str!("catalogue.json")).expect("shipped NIS2 catalogue parses")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_ten_measures_a_to_j() {
        let ids: Vec<_> = catalogue().measures.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]);
        assert!(
            catalogue()
                .measures
                .iter()
                .all(|m| m.article == format!("21(2)({})", m.id))
        );
    }

    #[test]
    fn control_ids_unique_and_prefixed() {
        let mut seen = std::collections::HashSet::new();
        for c in &catalogue().controls {
            assert!(seen.insert(&c.id), "duplicate {}", c.id);
            assert!(c.id.starts_with(&format!("{}.", c.measure)));
            assert!(catalogue().measures.iter().any(|m| m.id == c.measure));
            assert!(!c.title.is_empty() && !c.question.is_empty());
        }
    }

    #[test]
    fn every_measure_has_three_to_six_controls() {
        for m in &catalogue().measures {
            let n = catalogue()
                .controls
                .iter()
                .filter(|c| c.measure == m.id)
                .count();
            assert!((3..=6).contains(&n), "measure {} has {n} controls", m.id);
        }
    }

    #[test]
    fn auto_controls_name_known_rules_and_every_rule_is_used() {
        for c in &catalogue().controls {
            match c.kind {
                ControlKind::Auto => assert!(RULES.contains(&c.rule.as_deref().unwrap())),
                ControlKind::Manual => assert!(c.rule.is_none()),
            }
        }
        for r in RULES {
            assert!(
                catalogue()
                    .controls
                    .iter()
                    .any(|c| c.rule.as_deref() == Some(r)),
                "{r}"
            );
        }
    }

    #[test]
    fn shipped_catalogue_is_draft() {
        assert!(catalogue().is_draft());
    }

    #[test]
    fn control_lookup() {
        assert!(catalogue().control("i.assets").is_some());
        assert!(catalogue().control("zz.nope").is_none());
    }
}
