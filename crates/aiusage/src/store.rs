//! `ai-usage.json`: the samples and the client's approved AI services, per engagement.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::sampler::{Row, Totals};

/// The most samples one engagement keeps. Only Delete makes room.
pub const MAX_SAMPLES: usize = 20;

/// Why a sample is or is not still counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleState {
    Running,
    /// Ran for its whole duration.
    Done,
    /// Ended early on request.
    Stopped,
    /// Cut short by a failure or a restart.
    Interrupted,
}

/// One saved sample with its counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleRecord {
    pub id: String,
    pub interface: String,
    pub started_ms: i64,
    #[serde(default)]
    pub ended_ms: Option<i64>,
    pub planned_end_ms: i64,
    pub state: SampleState,
    pub catalogue_version: String,
    #[serde(default)]
    pub by_address_only: bool,
    pub totals: Totals,
    pub rows: Vec<Row>,
    /// Device key to inventory name, filled when the sample is saved.
    #[serde(default)]
    pub names: BTreeMap<String, String>,
}

/// Why the store could not be read or changed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("ai-usage: {0}")]
    Io(#[from] std::io::Error),
    #[error("ai-usage: {0}")]
    Parse(String),
    #[error("ai-usage: an engagement keeps at most {MAX_SAMPLES} samples")]
    Full,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct EngagementUsage {
    samples: Vec<SampleRecord>,
    /// Catalogue id to approved or not approved. An id that is absent is not set.
    approved: BTreeMap<String, bool>,
}

/// The contents of `ai-usage.json`.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiUsageStore {
    engagements: BTreeMap<String, EngagementUsage>,
}

impl AiUsageStore {
    /// A missing file is an empty store; a damaged one is `Err(Parse)`. The file is only read, so
    /// after an error the caller must not save over it.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| StoreError::Parse(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomic write (temp file + rename, mode 0600). A stale temp file is removed first.
    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        let body = serde_json::to_vec_pretty(self).map_err(|e| StoreError::Parse(e.to_string()))?;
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

    /// The engagement's samples, in the order they were first saved.
    pub fn samples(&self, eng: &str) -> &[SampleRecord] {
        self.engagements.get(eng).map_or(&[], |e| &e.samples)
    }

    /// The services the client has answered for; `true` is approved.
    pub fn approved(&self, eng: &str) -> &BTreeMap<String, bool> {
        static NONE: BTreeMap<String, bool> = BTreeMap::new();
        self.engagements.get(eng).map_or(&NONE, |e| &e.approved)
    }

    /// Adds a sample, or replaces the one with the same id. A new sample beyond [`MAX_SAMPLES`]
    /// is refused.
    pub fn upsert_sample(&mut self, eng: &str, rec: SampleRecord) -> Result<(), StoreError> {
        let samples = &mut self.engagements.entry(eng.to_string()).or_default().samples;
        match samples.iter().position(|s| s.id == rec.id) {
            Some(i) => samples[i] = rec,
            None if samples.len() >= MAX_SAMPLES => return Err(StoreError::Full),
            None => samples.push(rec),
        }
        Ok(())
    }

    /// Removes one sample. `false` if the engagement has no sample with that id.
    pub fn delete_sample(&mut self, eng: &str, id: &str) -> bool {
        let Some(e) = self.engagements.get_mut(eng) else {
            return false;
        };
        let before = e.samples.len();
        e.samples.retain(|s| s.id != id);
        let removed = e.samples.len() < before;
        self.drop_if_empty(eng);
        removed
    }

    /// Records the client's answer for a service, or (with `None`) clears it.
    pub fn set_approved(&mut self, eng: &str, service_id: &str, approved: Option<bool>) {
        match approved {
            Some(a) => {
                self.engagements
                    .entry(eng.to_string())
                    .or_default()
                    .approved
                    .insert(service_id.to_string(), a);
            }
            None => {
                if let Some(e) = self.engagements.get_mut(eng) {
                    e.approved.remove(service_id);
                    self.drop_if_empty(eng);
                }
            }
        }
    }

    /// Ends every sample still marked running, which after a restart none is. Returns how many.
    pub fn mark_interrupted(&mut self, now_ms: i64) -> usize {
        let mut n = 0;
        for s in self.engagements.values_mut().flat_map(|e| &mut e.samples) {
            if s.state == SampleState::Running {
                s.state = SampleState::Interrupted;
                s.ended_ms = Some(now_ms);
                n += 1;
            }
        }
        n
    }

    fn drop_if_empty(&mut self, eng: &str) {
        if self
            .engagements
            .get(eng)
            .is_some_and(|e| e.samples.is_empty() && e.approved.is_empty())
        {
            self.engagements.remove(eng);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const ENG: &str = "eng-1766000000000";

    fn rec(id: &str, state: SampleState) -> SampleRecord {
        SampleRecord {
            id: id.into(),
            interface: "en5".into(),
            started_ms: 1_000,
            ended_ms: None,
            planned_end_ms: 901_000,
            state,
            catalogue_version: "2026.1".into(),
            by_address_only: false,
            totals: Totals {
                devices: 1,
                connections_seen: 3,
                connections_matched: 2,
                ..Totals::default()
            },
            rows: vec![Row {
                device: "02:00:00:00:00:01".into(),
                mac: Some("02:00:00:00:00:01".into()),
                ip: "192.0.2.10".into(),
                service_id: "example-chat".into(),
                connections: 2,
                lookups: 1,
                bytes_up: 100,
                bytes_down: 200,
                first_ms: 1_500,
                last_ms: 2_500,
            }],
            names: BTreeMap::from([("02:00:00:00:00:01".into(), "Laptop".into())]),
        }
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aiusage-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn round_trip_keeps_samples_and_approvals() {
        let d = tmpdir("rt");
        let p = d.join("ai-usage.json");
        let mut s = AiUsageStore::default();
        s.upsert_sample(ENG, rec("s1", SampleState::Done)).unwrap();
        s.set_approved(ENG, "example-chat", Some(true));
        s.set_approved(ENG, "example-api", Some(false));
        s.save(&p).unwrap();
        let back = AiUsageStore::load(&p).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.samples(ENG), [rec("s1", SampleState::Done)]);
        assert_eq!(back.approved(ENG).get("example-chat"), Some(&true));
        assert_eq!(back.approved(ENG).get("example-api"), Some(&false));
        assert!(back.samples("eng-other").is_empty());
        assert!(back.approved("eng-other").is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn state_is_written_in_snake_case() {
        assert_eq!(
            serde_json::to_string(&SampleState::Interrupted).unwrap(),
            "\"interrupted\""
        );
    }

    #[test]
    fn missing_file_is_empty() {
        let d = tmpdir("missing");
        let s = AiUsageStore::load(&d.join("ai-usage.json")).unwrap();
        assert_eq!(s, AiUsageStore::default());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn damaged_file_is_an_error_and_left_untouched() {
        let d = tmpdir("dmg");
        let p = d.join("ai-usage.json");
        std::fs::write(&p, b"{not json").unwrap();
        assert!(matches!(AiUsageStore::load(&p), Err(StoreError::Parse(_))));
        assert_eq!(std::fs::read(&p).unwrap(), b"{not json");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn files_of_other_versions_load() {
        let d = tmpdir("versions");
        let p = d.join("ai-usage.json");
        let mut s = AiUsageStore::default();
        s.upsert_sample(ENG, rec("s1", SampleState::Done)).unwrap();
        let body = serde_json::to_value(&s).unwrap();
        let load = |v: &serde_json::Value| {
            std::fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
            AiUsageStore::load(&p)
        };
        let engagement = format!("/engagements/{ENG}");
        let sample = format!("{engagement}/samples/0");

        // Written by a later version.
        let mut later = body.clone();
        for at in [
            String::new(),
            engagement.clone(),
            sample.clone(),
            format!("{sample}/totals"),
            format!("{sample}/rows/0"),
        ] {
            later.pointer_mut(&at).unwrap()["added_later"] = serde_json::json!({"x": 1});
        }
        assert_eq!(load(&later).unwrap(), s);

        // Written before these fields existed.
        let mut earlier = body.clone();
        for (at, field) in [
            (&engagement, "approved"),
            (&sample, "names"),
            (&sample, "by_address_only"),
            (&sample, "ended_ms"),
            (&format!("{sample}/totals"), "shared_address"),
            (&format!("{sample}/rows/0"), "mac"),
        ] {
            let o = earlier.pointer_mut(at).unwrap().as_object_mut().unwrap();
            assert!(o.remove(field).is_some(), "{field}");
        }
        let back = load(&earlier).unwrap();
        let got = &back.samples(ENG)[0];
        assert!(got.names.is_empty() && !got.by_address_only);
        assert_eq!(
            (got.rows[0].mac.as_ref(), got.rows[0].connections),
            (None, 2)
        );
        assert_eq!(got.totals, rec("s1", SampleState::Done).totals);

        // Without its counts a sample would read as an empty one, and without its engagements the
        // file as an empty store: that is damage.
        for (at, field) in [
            (&sample, "rows"),
            (&sample, "totals"),
            (&String::new(), "engagements"),
        ] {
            let mut cut = body.clone();
            cut.pointer_mut(at)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(matches!(load(&cut), Err(StoreError::Parse(_))), "{field}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn twenty_first_sample_is_refused() {
        let mut s = AiUsageStore::default();
        for i in 0..MAX_SAMPLES {
            s.upsert_sample(ENG, rec(&format!("s{i}"), SampleState::Done))
                .unwrap();
        }
        assert!(matches!(
            s.upsert_sample(ENG, rec("extra", SampleState::Running)),
            Err(StoreError::Full)
        ));
        assert_eq!(s.samples(ENG).len(), 20);
        // A full engagement can still save progress, and other engagements are not affected.
        s.upsert_sample(ENG, rec("s0", SampleState::Stopped))
            .unwrap();
        s.upsert_sample("eng-other", rec("extra", SampleState::Done))
            .unwrap();
    }

    #[test]
    fn upsert_replaces_same_id() {
        let mut s = AiUsageStore::default();
        s.upsert_sample(ENG, rec("s1", SampleState::Running))
            .unwrap();
        s.upsert_sample(ENG, rec("s2", SampleState::Done)).unwrap();
        s.upsert_sample(ENG, rec("s1", SampleState::Done)).unwrap();
        assert_eq!(
            s.samples(ENG),
            [rec("s1", SampleState::Done), rec("s2", SampleState::Done)]
        );
    }

    #[test]
    fn delete_sample_removes_only_that_sample() {
        let mut s = AiUsageStore::default();
        s.upsert_sample(ENG, rec("s1", SampleState::Done)).unwrap();
        s.upsert_sample(ENG, rec("s2", SampleState::Done)).unwrap();
        assert!(!s.delete_sample(ENG, "nope"));
        assert!(!s.delete_sample("eng-other", "s1"));
        assert!(s.delete_sample(ENG, "s1"));
        assert_eq!(s.samples(ENG), [rec("s2", SampleState::Done)]);
        assert!(s.delete_sample(ENG, "s2"));
        assert_eq!(s, AiUsageStore::default());
    }

    #[test]
    fn mark_interrupted_ends_running_samples() {
        let mut s = AiUsageStore::default();
        s.upsert_sample(ENG, rec("s1", SampleState::Running))
            .unwrap();
        s.upsert_sample(ENG, rec("s2", SampleState::Done)).unwrap();
        s.upsert_sample("eng-other", rec("s3", SampleState::Running))
            .unwrap();
        assert_eq!(s.mark_interrupted(5_000), 2);
        let first = &s.samples(ENG)[0];
        assert_eq!(first.state, SampleState::Interrupted);
        assert_eq!(first.ended_ms, Some(5_000));
        assert_eq!(s.samples(ENG)[1], rec("s2", SampleState::Done));
        assert_eq!(s.samples("eng-other")[0].state, SampleState::Interrupted);
        assert_eq!(s.mark_interrupted(6_000), 0);
    }

    #[test]
    fn saved_file_is_mode_0600() {
        let d = tmpdir("mode");
        let p = d.join("ai-usage.json");
        // A temp file left by an interrupted save must not lend its mode to the new file.
        let tmp = d.join("ai-usage.json.tmp");
        std::fs::write(&tmp, b"stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        AiUsageStore::default().save(&p).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!tmp.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn set_approved_none_removes_the_entry() {
        let mut s = AiUsageStore::default();
        s.set_approved(ENG, "example-chat", Some(true));
        s.set_approved(ENG, "example-chat", None);
        assert!(s.approved(ENG).is_empty());
        assert_eq!(s, AiUsageStore::default());
        s.set_approved(ENG, "example-chat", None);
        assert_eq!(s, AiUsageStore::default());
    }
}
