//! The engagement record: the authorisation envelope for active checks.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use netsec_scan::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::error::AssessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngagementState {
    Active,
    Closed,
}

/// Serialises `Ipv4Net` lists as `"a.b.c.d/p"` strings.
mod cidr_list {
    use super::Ipv4Net;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[Ipv4Net], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|n| n.to_string()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Ipv4Net>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| s.parse().map_err(serde::de::Error::custom))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engagement {
    pub id: String,
    pub client: String,
    #[serde(with = "cidr_list")]
    pub scope: Vec<Ipv4Net>,
    pub authorised_by: String,
    pub authorisation_note: Option<String>,
    pub starts_ms: i64,
    pub ends_ms: i64,
    pub intrusive: Vec<String>,
    pub created_ms: i64,
    pub state: EngagementState,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engagements {
    engagements: Vec<Engagement>,
}

impl Engagements {
    /// Loads the file; a missing file yields an empty set.
    pub fn load(path: &Path) -> Result<Self, AssessError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| AssessError::Parse(format!("engagements: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes atomically (temp file + rename, mode 0600).
    pub fn save(&self, path: &Path) -> Result<(), AssessError> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|e| AssessError::Parse(format!("engagements: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Adds an engagement (state `Active`) and returns it, or `None` if the
    /// id is already taken (ids must be unique so close/update hit one record).
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &mut self,
        id: String,
        client: String,
        scope: Vec<Ipv4Net>,
        authorised_by: String,
        authorisation_note: Option<String>,
        starts_ms: i64,
        ends_ms: i64,
        created_ms: i64,
    ) -> Option<&Engagement> {
        if self.get(&id).is_some() {
            return None;
        }
        self.engagements.push(Engagement {
            id,
            client,
            scope,
            authorised_by,
            authorisation_note,
            starts_ms,
            ends_ms,
            intrusive: Vec::new(),
            created_ms,
            state: EngagementState::Active,
        });
        self.engagements.last()
    }

    pub fn get(&self, id: &str) -> Option<&Engagement> {
        self.engagements.iter().find(|e| e.id == id)
    }

    pub fn list(&self) -> &[Engagement] {
        &self.engagements
    }

    /// Edits an engagement in place. Returns false if the id is unknown.
    pub fn update(&mut self, id: &str, f: impl FnOnce(&mut Engagement)) -> bool {
        match self.engagements.iter_mut().find(|e| e.id == id) {
            Some(e) => {
                f(e);
                true
            }
            None => false,
        }
    }

    pub fn close(&mut self, id: &str) -> bool {
        self.update(id, |e| e.state = EngagementState::Closed)
    }

    /// Replaces the opted-in intrusive check list.
    pub fn set_intrusive(&mut self, id: &str, checks: Vec<String>) -> bool {
        self.update(id, |e| e.intrusive = checks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample() -> Engagements {
        let mut s = Engagements::default();
        s.create(
            "e1".into(),
            "Acme Ltd".into(),
            vec!["192.168.1.0/24".parse().unwrap()],
            "J. Doe".into(),
            Some("SOW-12".into()),
            100,
            200,
            50,
        )
        .unwrap();
        s
    }

    #[test]
    fn save_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("netsec-eng-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagements.json");
        let s = sample();
        s.save(&path).unwrap();
        assert_eq!(Engagements::load(&path).unwrap(), s);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn duplicate_id_rejected() {
        let mut s = sample();
        let dup = s.create(
            "e1".into(),
            "Other".into(),
            vec![],
            "x".into(),
            None,
            1,
            2,
            3,
        );
        assert!(dup.is_none());
        assert_eq!(s.list().len(), 1);
        assert_eq!(s.get("e1").unwrap().client, "Acme Ltd");
    }

    #[test]
    fn missing_file_is_empty() {
        let p = std::env::temp_dir().join("netsec-eng-does-not-exist.json");
        assert!(Engagements::load(&p).unwrap().list().is_empty());
    }

    #[test]
    fn set_intrusive_replaces_and_close_works() {
        let mut s = sample();
        assert!(s.set_intrusive("e1", vec!["a".into(), "b".into()]));
        assert!(s.set_intrusive("e1", vec!["c".into()]));
        assert_eq!(s.get("e1").unwrap().intrusive, vec!["c".to_string()]);
        assert!(s.close("e1"));
        assert_eq!(s.get("e1").unwrap().state, EngagementState::Closed);
        assert!(!s.close("nope"));
    }
}
