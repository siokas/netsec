//! The NIS2 view: catalogue, automatic results and workshop answers merged per control, plus
//! the gap register.

use std::collections::BTreeMap;

use serde::Serialize;

use super::Status;
use super::answers::{Answer, Priority};
use super::catalogue::{Control, ControlKind, Measure, catalogue};
use super::evidence::{AutoResult, Snapshot, evaluate};

/// One control with everything known about it.
#[derive(Debug, Clone, Serialize)]
pub struct ControlView {
    pub control: Control,
    /// The rule's result; `None` for manual controls.
    pub auto: Option<AutoResult>,
    pub answer: Option<Answer>,
    /// The answer's status if any; else the automatic status; else `NotAnswered`.
    pub effective: Status,
}

/// The whole readiness picture for one engagement.
#[derive(Debug, Clone, Serialize)]
pub struct Nis2View {
    pub catalogue_version: String,
    pub draft: bool,
    pub measures: Vec<Measure>,
    pub controls: Vec<ControlView>,
}

/// Merge the catalogue, automatic results and answers. Controls stay in catalogue order;
/// answers for ids the catalogue does not have are ignored.
pub fn build_view(snapshot: &Snapshot, answers: Option<&BTreeMap<String, Answer>>) -> Nis2View {
    let cat = catalogue();
    let controls = cat
        .controls
        .iter()
        .map(|c| {
            let auto = match (c.kind, c.rule.as_deref()) {
                (ControlKind::Auto, Some(rule)) => Some(evaluate(rule, snapshot)),
                _ => None,
            };
            let answer = answers.and_then(|m| m.get(&c.id)).cloned();
            let effective = match (&answer, &auto) {
                (Some(a), _) => a.status,
                (None, Some(r)) => r.status,
                (None, None) => Status::NotAnswered,
            };
            ControlView {
                control: c.clone(),
                auto,
                answer,
                effective,
            }
        })
        .collect();
    Nis2View {
        catalogue_version: cat.version.clone(),
        draft: cat.is_draft(),
        measures: cat.measures.clone(),
        controls,
    }
}

fn priority_rank(p: Option<Priority>) -> u8 {
    match p {
        Some(Priority::High) => 0,
        Some(Priority::Medium) => 1,
        Some(Priority::Low) => 2,
        None => 3,
    }
}

impl Nis2View {
    /// How many controls sit in each effective status.
    pub fn counts(&self) -> BTreeMap<Status, usize> {
        let mut m = BTreeMap::new();
        for c in &self.controls {
            *m.entry(c.effective).or_insert(0) += 1;
        }
        m
    }

    /// Controls that need work, most urgent first: priority (High, Medium, Low, none), then
    /// target date ascending (none last), then catalogue order.
    pub fn gaps(&self) -> Vec<&ControlView> {
        let mut gaps: Vec<&ControlView> = self
            .controls
            .iter()
            .filter(|c| {
                matches!(
                    c.effective,
                    Status::NotMet | Status::PartlyMet | Status::NotAnswered | Status::NotAssessed
                )
            })
            .collect();
        // Stable sort keeps catalogue order for ties.
        gaps.sort_by_key(|c| {
            let ans = c.answer.as_ref();
            let date = ans.and_then(|x| x.target_date.clone());
            (priority_rank(ans.map(|x| x.priority)), date.is_none(), date)
        });
        gaps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap() -> Snapshot<'static> {
        Snapshot {
            now_ms: 1_800_000_000_000,
            networks: vec![],
            assessment_ms: None,
            findings: &[],
            has_domains: false,
            has_public_addresses: false,
            external: None,
        }
    }

    fn ans(status: Status, priority: Priority, date: Option<&str>) -> Answer {
        Answer {
            status,
            note: String::new(),
            owner: String::new(),
            priority,
            target_date: date.map(str::to_string),
            override_reason: None,
            updated_ms: 1,
        }
    }

    fn find<'a>(v: &'a Nis2View, id: &str) -> &'a ControlView {
        v.controls.iter().find(|c| c.control.id == id).unwrap()
    }

    #[test]
    fn manual_unanswered_is_not_answered() {
        let v = build_view(&snap(), None);
        let c = find(&v, "a.policy");
        assert_eq!(c.effective, Status::NotAnswered);
        assert!(c.auto.is_none() && c.answer.is_none());
        assert_eq!(v.controls.len(), catalogue().controls.len());
    }

    #[test]
    fn auto_without_answer_uses_auto_status() {
        let v = build_view(&snap(), None);
        let c = find(&v, "e.kev");
        assert_eq!(c.effective, Status::NotAssessed);
        assert!(c.auto.is_some());
    }

    #[test]
    fn override_wins_and_clearing_restores_computed() {
        let mut m = BTreeMap::new();
        let mut a = ans(Status::Met, Priority::Low, None);
        a.override_reason = Some("compensating control".into());
        m.insert("e.kev".to_string(), a);
        m.insert(
            "a.policy".to_string(),
            ans(Status::Met, Priority::Low, None),
        );
        let v = build_view(&snap(), Some(&m));
        assert_eq!(find(&v, "e.kev").effective, Status::Met);
        assert_eq!(find(&v, "a.policy").effective, Status::Met);
        m.clear(); // answer: null removes the entries
        let v = build_view(&snap(), Some(&m));
        assert_eq!(find(&v, "e.kev").effective, Status::NotAssessed);
        assert_eq!(find(&v, "a.policy").effective, Status::NotAnswered);
    }

    #[test]
    fn unknown_ids_are_ignored() {
        let mut m = BTreeMap::new();
        m.insert(
            "zz.gone".to_string(),
            ans(Status::Met, Priority::High, None),
        );
        let v = build_view(&snap(), Some(&m));
        assert!(v.controls.iter().all(|c| c.answer.is_none()));
    }

    #[test]
    fn gaps_sorted_by_priority_date_then_catalogue_order() {
        let mut m = BTreeMap::new();
        // Catalogue order: a.policy, a.risk_assessment, a.management_approval, a.roles, b.process.
        // The later date comes first in the catalogue, so only the date key can reorder them.
        m.insert(
            "a.policy".into(),
            ans(Status::NotMet, Priority::High, Some("2027-01-01")),
        );
        m.insert(
            "a.roles".into(),
            ans(Status::NotMet, Priority::High, Some("2026-12-31")),
        );
        // High without a date sorts after High with a date, even though it comes earlier in
        // the catalogue than a.roles.
        m.insert(
            "a.risk_assessment".into(),
            ans(Status::NotMet, Priority::High, None),
        );
        m.insert(
            "b.process".into(),
            ans(Status::PartlyMet, Priority::Low, None),
        );
        let v = build_view(&snap(), Some(&m));
        let g: Vec<&str> = v.gaps().iter().map(|c| c.control.id.as_str()).collect();
        assert_eq!(
            &g[..4],
            ["a.roles", "a.policy", "a.risk_assessment", "b.process"]
        );
        // Unanswered and not-assessed controls follow, in catalogue order.
        assert_eq!(g[4], "a.management_approval");
        assert_eq!(g.len(), v.controls.len());
    }

    #[test]
    fn met_and_not_applicable_are_not_gaps() {
        let mut m = BTreeMap::new();
        m.insert("a.policy".into(), ans(Status::Met, Priority::High, None));
        m.insert(
            "a.roles".into(),
            ans(Status::NotApplicable, Priority::High, None),
        );
        let mut o = ans(Status::Met, Priority::High, None);
        o.override_reason = Some("why".into());
        m.insert("e.kev".into(), o);
        let v = build_view(&snap(), Some(&m));
        let g: Vec<&str> = v.gaps().iter().map(|c| c.control.id.as_str()).collect();
        assert!(!g.contains(&"a.policy") && !g.contains(&"a.roles") && !g.contains(&"e.kev"));
    }

    #[test]
    fn counts_sum_to_control_count() {
        let mut m = BTreeMap::new();
        m.insert("a.policy".into(), ans(Status::Met, Priority::High, None));
        let v = build_view(&snap(), Some(&m));
        let c = v.counts();
        assert_eq!(c.values().sum::<usize>(), v.controls.len());
        assert_eq!(c[&Status::Met], 1);
    }
}
