//! Workshop answers for NIS2 controls, and the `nis2.json` file that keeps them.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::Status;
use super::catalogue::{ControlKind, catalogue};
use crate::error::AssessError;

const MAX_NOTE: usize = 2000;
const MAX_OWNER: usize = 120;
const MAX_REASON: usize = 500;

/// How soon a gap should be closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    High,
    Medium,
    Low,
}

/// One recorded answer for a control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub status: Status,
    pub note: String,
    pub owner: String,
    pub priority: Priority,
    pub target_date: Option<String>,
    pub override_reason: Option<String>,
    pub updated_ms: i64,
}

/// Checks `YYYY-MM-DD` and that the day exists.
fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if !(digits(0..4) && digits(5..7) && digits(8..10)) {
        return false;
    }
    let y: u32 = s[0..4].parse().unwrap_or(0);
    let m: u32 = s[5..7].parse().unwrap_or(0);
    let d: u32 = s[8..10].parse().unwrap_or(0);
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=dim).contains(&d)
}

/// Checks an answer against the catalogue and the field limits. The error is a plain sentence
/// for the app.
pub fn validate(control_id: &str, a: &Answer) -> Result<(), String> {
    let Some(control) = catalogue().control(control_id) else {
        return Err(format!("unknown control {control_id}"));
    };
    if matches!(a.status, Status::NotAssessed | Status::NotAnswered) {
        return Err("status must be met, partly_met, not_met or not_applicable".into());
    }
    if a.note.chars().count() > MAX_NOTE {
        return Err(format!("note must be at most {MAX_NOTE} characters"));
    }
    if a.owner.chars().count() > MAX_OWNER {
        return Err(format!("owner must be at most {MAX_OWNER} characters"));
    }
    if let Some(r) = &a.override_reason
        && r.chars().count() > MAX_REASON
    {
        return Err(format!(
            "override_reason must be at most {MAX_REASON} characters"
        ));
    }
    if let Some(d) = &a.target_date
        && !valid_date(d)
    {
        return Err("target_date must be a real date as YYYY-MM-DD".into());
    }
    if control.kind == ControlKind::Auto
        && a.override_reason
            .as_deref()
            .is_none_or(|r| r.trim().is_empty())
    {
        return Err("override_reason is required to override an automatic control".into());
    }
    Ok(())
}

/// `nis2.json`: answers per engagement, per control id. Answers for ids the catalogue no longer
/// has are kept and written back.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Nis2Store {
    engagements: BTreeMap<String, BTreeMap<String, Answer>>,
}

impl Nis2Store {
    /// A missing file is an empty store; a damaged one is `Err(Parse)`.
    pub fn load(path: &Path) -> Result<Self, AssessError> {
        match std::fs::read(path) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| AssessError::Parse(format!("nis2: {e}")))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomic write (temp file + rename, mode 0600). A stale temp file is removed first.
    pub fn save(&self, path: &Path) -> Result<(), AssessError> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|e| AssessError::Parse(format!("nis2: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn answers(&self, engagement_id: &str) -> Option<&BTreeMap<String, Answer>> {
        self.engagements.get(engagement_id)
    }

    /// Sets or (with `None`) clears one answer. An engagement left with none is dropped.
    pub fn set(&mut self, engagement_id: &str, control_id: &str, answer: Option<Answer>) {
        match answer {
            Some(a) => {
                self.engagements
                    .entry(engagement_id.to_string())
                    .or_default()
                    .insert(control_id.to_string(), a);
            }
            None => {
                if let Some(m) = self.engagements.get_mut(engagement_id) {
                    m.remove(control_id);
                    if m.is_empty() {
                        self.engagements.remove(engagement_id);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn ans() -> Answer {
        Answer {
            status: Status::Met,
            note: "ok".into(),
            owner: "IT".into(),
            priority: Priority::Medium,
            target_date: None,
            override_reason: None,
            updated_ms: 1,
        }
    }

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nis2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn valid_manual_answer_ok() {
        assert_eq!(validate("a.policy", &ans()), Ok(()));
    }

    #[test]
    fn unknown_control_refused() {
        assert_eq!(
            validate("zz.unknown", &ans()),
            Err("unknown control zz.unknown".into())
        );
    }

    #[test]
    fn unanswered_status_refused() {
        for s in [Status::NotAnswered, Status::NotAssessed] {
            let mut a = ans();
            a.status = s;
            assert!(
                validate("a.policy", &a)
                    .unwrap_err()
                    .contains("status must be")
            );
        }
    }

    #[test]
    fn length_limits() {
        let mut a = ans();
        a.note = "x".repeat(2000);
        assert!(validate("a.policy", &a).is_ok());
        a.note = "x".repeat(2001);
        assert!(validate("a.policy", &a).unwrap_err().contains("note"));
        let mut a = ans();
        a.owner = "x".repeat(120);
        assert!(validate("a.policy", &a).is_ok());
        a.owner = "x".repeat(121);
        assert!(validate("a.policy", &a).unwrap_err().contains("owner"));
        let mut a = ans();
        a.override_reason = Some("x".repeat(501));
        assert!(
            validate("a.policy", &a)
                .unwrap_err()
                .contains("override_reason")
        );
    }

    #[test]
    fn target_dates() {
        for bad in [
            "2026-02-30",
            "20-12-2026",
            "2026-13-01",
            "2026-12-00",
            "2026-1-123",
        ] {
            let mut a = ans();
            a.target_date = Some(bad.into());
            assert!(
                validate("a.policy", &a)
                    .unwrap_err()
                    .contains("target_date"),
                "{bad}"
            );
        }
        for good in ["2026-12-31", "2028-02-29"] {
            let mut a = ans();
            a.target_date = Some(good.into());
            assert!(validate("a.policy", &a).is_ok(), "{good}");
        }
        let mut a = ans();
        a.target_date = Some("2027-02-29".into());
        assert!(validate("a.policy", &a).is_err());
    }

    #[test]
    fn auto_override_needs_reason() {
        let mut a = ans();
        assert_eq!(
            validate("e.kev", &a),
            Err("override_reason is required to override an automatic control".into())
        );
        a.override_reason = Some("  ".into());
        assert!(validate("e.kev", &a).is_err());
        a.override_reason = Some("Verified by hand".into());
        assert!(validate("e.kev", &a).is_ok());
    }

    #[test]
    fn store_round_trip_keeps_unknown_and_mode() {
        let d = tmpdir("rt");
        let p = d.join("nis2.json");
        let mut s = Nis2Store::default();
        s.set("e1", "zz.unknown", Some(ans()));
        s.set("e1", "a.policy", Some(ans()));
        s.save(&p).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let back = Nis2Store::load(&p).unwrap();
        assert_eq!(back, s);
        assert!(back.answers("e1").unwrap().contains_key("zz.unknown"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_file_is_empty_damaged_is_err() {
        let d = tmpdir("dmg");
        let p = d.join("nis2.json");
        assert_eq!(Nis2Store::load(&p).unwrap(), Nis2Store::default());
        std::fs::write(&p, b"{not json").unwrap();
        assert!(
            matches!(Nis2Store::load(&p), Err(AssessError::Parse(m)) if m.starts_with("nis2:"))
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn set_none_removes() {
        let mut s = Nis2Store::default();
        s.set("e1", "a.policy", Some(ans()));
        s.set("e1", "a.policy", None);
        assert!(s.answers("e1").is_none());
        s.set("e1", "nope", None);
    }
}
