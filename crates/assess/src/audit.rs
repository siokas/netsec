//! Append-only audit log of what each check inspected or sent. One JSON object per line.
//! `sent` is a short description of the traffic, never a credential value.

use crate::error::AssessError;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_ms: i64,
    pub engagement_id: String,
    pub target: String,
    pub check_id: String,
    pub intrusive: bool,
    pub sent: String,
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    pub path: PathBuf,
}

impl AuditLog {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Append one entry as a single line (created with mode 0600, never truncated).
    pub fn append(&self, e: &AuditEntry) -> Result<(), AssessError> {
        let mut line = serde_json::to_string(e).map_err(|x| AssessError::Parse(x.to_string()))?;
        line.push('\n');
        let mut opts = std::fs::OpenOptions::new();
        opts.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&self.path)?.write_all(line.as_bytes())?;
        Ok(())
    }
}

/// Every entry in the log, oldest first. A missing file is an empty log.
pub fn read_all(path: &Path) -> Result<Vec<AuditEntry>, AssessError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|x| AssessError::Parse(x.to_string())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: i64, sent: &str) -> AuditEntry {
        AuditEntry {
            ts_ms: n,
            engagement_id: "e1".into(),
            target: "10.0.0.5".into(),
            check_id: "verify.banner".into(),
            intrusive: true,
            sent: sent.into(),
        }
    }

    #[test]
    fn audit_appends() {
        let dir = std::env::temp_dir().join(format!("netsec-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let _ = std::fs::remove_file(&path);
        let log = AuditLog::new(path.clone());
        let secret = "PASSWORD_PLACEHOLDER_TOKEN";
        log.append(&entry(1, "banner read")).unwrap();
        log.append(&entry(2, "GET / (no payload)")).unwrap();
        let all = read_all(&path).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].ts_ms, 1);
        assert_eq!(all[1].sent, "GET / (no payload)");
        assert!(all.iter().all(|e| !e.sent.contains(secret)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_log_is_empty() {
        assert!(
            read_all(Path::new("/nonexistent/netsec-audit"))
                .unwrap()
                .is_empty()
        );
    }
}
