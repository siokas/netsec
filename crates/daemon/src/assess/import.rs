//! Import of Nmap and Nessus results (the actor's side): one session at a time, owned by
//! the IPC connection that began it, staged in memory and written only at commit.
//!
//! The daemon never reads the file: the app sends bounded records, which are scope-checked
//! when staged and again at commit. Commit, rematch and removal run inline in the actor
//! (the CVE store is opened and dropped synchronously, never held across an await) and are
//! refused while a job holds the slot; nothing else can start while they run.
//!
//! Order of a commit: audit entry (on failure nothing is stored), then `imports.json`, then
//! `assessments.json`. If the second file cannot be written the first is put back, so the
//! actor's memory always equals what is on disk.

use super::{Actor, BUSY_ANY, db_counts, error, to_u32};
use crate::convert;
use netsec_assess::cvedb::CveStore;
use netsec_assess::gate::import_in_scope;
use netsec_assess::import::apply::{Outcome, apply_import, rematch, remove_tool};
use netsec_assess::import::stage::{StageError, Staging};
use netsec_assess::import::{
    Counts, EngagementImports, FileLabel, ImportRecord, ImportStore, MAX_FILE_NAME, MAX_SCANNER,
    MAX_STORED_HOSTS, MAX_STORED_PORTS, Tool, printable, printable_label,
};
use netsec_assess::{Assessment, AuditEntry, EngagementState};
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage};
use std::path::Path;
use std::time::Duration;
use tokio::time::Instant;

/// A session that sees no request for this long gives way (checked on the next request).
const IDLE: Duration = Duration::from_secs(10 * 60);
const NO_SESSION: &str = "no import session with that id";
const TOO_MANY: &str = "the file has more than 5,000 findings (or 4096 hosts) in scope: raise the minimum severity or import a narrower file";
const TOO_MANY_PORTS: &str = "the file holds more than 65,536 open ports; split it";
const TOO_MANY_STORED: &str =
    "this would store more than 4,096 hosts for this tool; remove the earlier import first";
const TOO_MANY_STORED_PORTS: &str =
    "this would store more than 262,144 open ports for this tool; remove the earlier import first";
const MATCH_SKIPPED: &str = "The vulnerability database could not be read, so known-vulnerability matching was skipped. Use Match Again later.";
const OUTSIDE_WINDOW: &str = "The scan was taken outside the engagement's time window.";
const IMPORTED_BEFORE: &str = "This file was imported before.";
const CVE_EMPTY: &str = "The CVE database is empty: Nmap hosts will be matched after you update it and press Match Again.";

/// The one open import session.
pub(super) struct Session {
    id: u64,
    conn: u64,
    staging: Staging,
    touched: Instant,
}

/// `imports.json`, or why it cannot be used (a damaged file is never overwritten).
pub(super) fn load(path: &Path) -> (ImportStore, Option<String>) {
    match ImportStore::load(path) {
        Ok(s) => (s, None),
        Err(e) => {
            tracing::error!(error = %e, path = %path.display(), "cannot read imports.json; imports are off");
            (
                ImportStore::default(),
                Some(format!(
                    "imports.json is damaged ({e}); imports are off until it is moved aside"
                )),
            )
        }
    }
}

fn open_findings(a: &Assessment) -> u32 {
    to_u32(a.findings.iter().filter(|f| f.state != "resolved").count())
}

impl Actor {
    /// Every import request. The checks common to all of them come first.
    pub(super) fn import_call(&mut self, conn: u64, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        if let Some(e) = self.refused(id) {
            return e;
        }
        if !self.import_allowed {
            return error(
                id,
                ErrorCode::Unavailable,
                "imports are off (import.enabled = false)",
            );
        }
        if let Some(m) = &self.imports_damaged {
            return error(id, ErrorCode::Unavailable, m.clone());
        }
        self.expire_idle();
        match msg {
            ClientMessage::ImportBegin(b) => self.import_begin(conn, id, b),
            ClientMessage::ImportBatch(b) => self.import_batch(conn, id, b),
            ClientMessage::ImportFinish(f) => self.import_finish(conn, id, &f),
            ClientMessage::ImportCommit(r) => self.import_commit(conn, id, &r),
            ClientMessage::ImportCancel(r) => self.import_cancel(conn, id, &r),
            ClientMessage::RematchImports(r) => self.rematch_imports(id, &r.engagement_id),
            ClientMessage::RemoveImport(r) => self.remove_import(id, &r),
            ClientMessage::GetImports(r) => self.get_imports(id, &r.engagement_id),
            _ => error(id, ErrorCode::Internal, "not an import request"),
        }
    }

    /// The connection that owned the session is gone.
    pub(super) fn connection_closed(&mut self, conn: u64) {
        if self.imp.as_ref().is_some_and(|s| s.conn == conn) {
            tracing::info!(conn, "connection closed; its import session is dropped");
            self.imp = None;
        }
    }

    /// A closed engagement authorises nothing: its session ends.
    pub(super) fn drop_import_of(&mut self, eid: &str) {
        if self
            .imp
            .as_ref()
            .is_some_and(|s| s.staging.engagement_id == eid)
        {
            tracing::info!(engagement = %eid, "engagement closed; its import session is dropped");
            self.imp = None;
        }
    }

    fn expire_idle(&mut self) {
        if self
            .imp
            .as_ref()
            .is_some_and(|s| s.touched.elapsed() >= IDLE)
        {
            tracing::info!("import session idle for 10 minutes; dropped");
            self.imp = None;
        }
    }

    /// The session `import_id` if `conn` owns it; touched.
    fn session(&mut self, conn: u64, import_id: u64) -> Option<&mut Session> {
        let s = self
            .imp
            .as_mut()
            .filter(|s| s.id == import_id && s.conn == conn)?;
        s.touched = Instant::now();
        Some(s)
    }

    fn import_begin(&mut self, conn: u64, id: Option<u64>, b: p::ImportBegin) -> ServerMessage {
        let Some(eng) = self.engs.get(&b.engagement_id) else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        if eng.state != EngagementState::Active {
            return error(id, ErrorCode::NotAuthorised, "the engagement is closed");
        }
        if self.imp.is_some() {
            return error(
                id,
                ErrorCode::Busy,
                "another import is open: finish or cancel it first",
            );
        }
        let label = FileLabel {
            tool: Tool::from(b.tool),
            file_name: printable_label(&b.file_name, MAX_FILE_NAME),
            file_sha256: printable(&b.file_sha256, 64),
            scanner: b
                .scanner
                .as_deref()
                .map(|s| printable(s, MAX_SCANNER))
                .filter(|s| !s.is_empty()),
            scan_started_ms: b.scan_started_ms,
            scan_ended_ms: b.scan_ended_ms,
        };
        let import_id = self.next_import_id;
        self.next_import_id = self.next_import_id.saturating_add(1);
        self.imp = Some(Session {
            id: import_id,
            conn,
            staging: Staging::new(&b.engagement_id, label, b.min_severity),
            touched: Instant::now(),
        });
        tracing::info!(engagement = %b.engagement_id, import_id, "import session opened");
        ServerMessage::ImportSession(p::ImportSession { id, import_id })
    }

    fn import_batch(&mut self, conn: u64, id: Option<u64>, b: p::ImportBatch) -> ServerMessage {
        let Some(s) = self.session(conn, b.import_id) else {
            return error(id, ErrorCode::NotFound, NO_SESSION);
        };
        if s.staging.finished() {
            return error(
                id,
                ErrorCode::InvalidRequest,
                "the import was already finished",
            );
        }
        let eid = s.staging.engagement_id.clone();
        let Some(eng) = self.engs.get(&eid).cloned() else {
            self.imp = None;
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        let Some(s) = self.imp.as_mut() else {
            return error(id, ErrorCode::NotFound, NO_SESSION);
        };
        match s.staging.push(&eng, b.hosts) {
            Ok(()) => ServerMessage::Ok(p::Simple { id }),
            Err(e) => {
                // A partial batch must not stay staged: the whole session goes.
                self.imp = None;
                tracing::info!(engagement = %eid, error = ?e, "import session over its caps; dropped");
                let m = match e {
                    StageError::TooManyHosts | StageError::TooManyFindings => TOO_MANY,
                    StageError::TooManyPorts => TOO_MANY_PORTS,
                };
                error(id, ErrorCode::InvalidRequest, m)
            }
        }
    }

    fn import_finish(&mut self, conn: u64, id: Option<u64>, f: &p::ImportFinish) -> ServerMessage {
        let Some(s) = self.session(conn, f.import_id) else {
            return error(id, ErrorCode::NotFound, NO_SESSION);
        };
        s.staging.finish(f.hosts_ipv6);
        // The full pass knows more than the header `import_begin` was sent from.
        if let Some(sc) = f.scanner.as_deref() {
            s.staging.label.scanner = Some(printable(sc, MAX_SCANNER)).filter(|x| !x.is_empty());
        }
        if f.scan_started_ms.is_some() {
            s.staging.label.scan_started_ms = f.scan_started_ms;
        }
        if f.scan_ended_ms.is_some() {
            s.staging.label.scan_ended_ms = f.scan_ended_ms;
        }
        let eid = s.staging.engagement_id.clone();
        let label = s.staging.label.clone();
        let counts = s.staging.counts();
        let by_severity = s.staging.by_severity();
        let dropped_sample = s.staging.dropped_sample().to_vec();
        let Some(eng) = self.engs.get(&eid) else {
            self.imp = None;
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        let mut warnings = Vec::new();
        let outside = [label.scan_started_ms, label.scan_ended_ms]
            .into_iter()
            .flatten()
            .any(|t| t < eng.starts_ms || t > eng.ends_ms);
        if outside {
            warnings.push(OUTSIDE_WINDOW.to_string());
        }
        let before = self.imports.get(&eid).is_some_and(|e| {
            e.records
                .iter()
                .any(|r| r.label.file_sha256 == label.file_sha256)
        });
        if before {
            warnings.push(IMPORTED_BEFORE.to_string());
        }
        if label.tool == Tool::Nmap && db_counts(&self.cve_path).cves == 0 {
            warnings.push(CVE_EMPTY.to_string());
        }
        ServerMessage::ImportPreview(p::ImportPreview {
            id,
            import_id: f.import_id,
            counts: convert::import_counts(counts),
            by_severity,
            dropped_sample,
            warnings,
        })
    }

    fn import_cancel(&mut self, conn: u64, id: Option<u64>, r: &p::ImportRef) -> ServerMessage {
        if self.session(conn, r.import_id).is_none() {
            return error(id, ErrorCode::NotFound, NO_SESSION);
        }
        self.imp = None;
        tracing::info!(import_id = r.import_id, "import cancelled by client");
        ServerMessage::Ok(p::Simple { id })
    }

    /// The CVE store for matching, opened here and dropped by the caller before any await.
    /// `(None, false)`: there is no database; `(None, true)`: it could not be opened.
    fn open_cve_store(&self) -> (Option<CveStore>, bool) {
        if !self.cve_path.exists() {
            return (None, false);
        }
        match CveStore::open(&self.cve_path) {
            Ok(s) => (Some(s), false),
            Err(e) => {
                tracing::warn!(error = %e, "cannot open the CVE database for imported results");
                (None, true)
            }
        }
    }

    /// The error to reply with when the audit entry cannot be written.
    fn audit_import(&self, id: Option<u64>, entry: &AuditEntry) -> Option<ServerMessage> {
        self.audit.append(entry).err().map(|e| {
            tracing::error!(error = %e, "cannot write the audit log; nothing was stored");
            error(
                id,
                ErrorCode::Internal,
                "cannot write the audit log; nothing was stored",
            )
        })
    }

    /// Writes `imports.json` (when given), then `assessments.json` (when given), and only
    /// then takes both into memory. If the second write fails the first is put back.
    /// Returns the error to reply with, if any.
    fn store_both(
        &mut self,
        id: Option<u64>,
        imports: Option<ImportStore>,
        asm: Option<Assessment>,
    ) -> Option<ServerMessage> {
        let internal = |m: &str| error(id, ErrorCode::Internal, m.to_string());
        if let Some(i) = &imports
            && let Err(e) = i.save(&self.imports_path)
        {
            tracing::error!(error = %e, "cannot save imports.json; nothing was stored");
            return Some(internal("cannot save imports.json; nothing was stored"));
        }
        if let Some(a) = asm {
            let mut all = self.assessments.clone();
            all.upsert_run(a);
            if let Err(e) = all.save(&self.assessments_path) {
                tracing::error!(error = %e, "cannot save assessments.json");
                if let Some(i) = imports {
                    match self.imports.save(&self.imports_path) {
                        Ok(()) => {}
                        Err(e) => {
                            // Disk keeps the new imports: memory follows it.
                            tracing::error!(error = %e, "cannot put imports.json back");
                            self.imports = i;
                        }
                    }
                }
                return Some(internal("cannot save assessments.json; nothing was stored"));
            }
            self.assessments = all;
        }
        if let Some(i) = imports {
            self.imports = i;
        }
        None
    }

    fn import_commit(&mut self, conn: u64, id: Option<u64>, r: &p::ImportRef) -> ServerMessage {
        let Some(s) = self.session(conn, r.import_id) else {
            return error(id, ErrorCode::NotFound, NO_SESSION);
        };
        if !s.staging.finished() {
            return error(id, ErrorCode::InvalidRequest, "finish the import first");
        }
        let eid = s.staging.engagement_id.clone();
        if self.busy() {
            return error(id, ErrorCode::Busy, BUSY_ANY);
        }
        // The scope is read again now: a host that left it is dropped.
        let Some(eng) = self
            .engs
            .get(&eid)
            .filter(|e| e.state == EngagementState::Active)
            .cloned()
        else {
            self.imp = None;
            return error(id, ErrorCode::NotAuthorised, "the engagement is closed");
        };
        // Checked before the session is consumed: after removing the earlier import the
        // same session can be committed again.
        if let Some(m) = self.over_stored_cap(&eng) {
            return error(id, ErrorCode::InvalidRequest, m);
        }
        let Some(s) = self.imp.take() else {
            return error(id, ErrorCode::NotFound, NO_SESSION);
        };
        let label = s.staging.label.clone();
        let min = s.staging.min_severity;
        let tool = label.tool;
        let (hosts, counts) = s.staging.take(&eng);
        let now = (self.seams.now)();
        let entry = AuditEntry {
            ts_ms: now,
            engagement_id: eid.clone(),
            target: format!(
                "{} ({})",
                label.file_name,
                label.file_sha256.get(..16).unwrap_or(&label.file_sha256)
            ),
            check_id: tool.party().into(),
            intrusive: false,
            sent: format!(
                "nothing (imported {} hosts and {} findings from a file; {} hosts outside the scope were dropped)",
                counts.hosts_kept, counts.findings_kept, counts.hosts_out_of_scope
            ),
        };
        if let Some(e) = self.audit_import(id, &entry) {
            return e;
        }
        let out = {
            let (store, store_failed) = self.open_cve_store();
            let mut out = apply_import(
                &eid,
                self.assessments.get(&eid),
                tool,
                &hosts,
                &label,
                min,
                store.as_ref(),
                now,
            );
            out.match_failed |= store_failed && tool == Tool::Nmap;
            out
        };
        let mut imports = self.imports.clone();
        imports.entry(&eid).absorb(
            tool,
            &hosts,
            ImportRecord {
                label,
                imported_ms: now,
                min_severity: min,
                counts,
            },
        );
        let Outcome {
            assessment,
            added,
            updated,
            resolved,
            removed,
            match_failed,
        } = out;
        let finding_count = open_findings(&assessment);
        let stored = self.store_both(id, Some(imports), Some(assessment));
        netsec_assess::recog::release();
        if let Some(e) = stored {
            self.audit_not_stored(&entry, "nothing (the import was not stored)");
            return e;
        }
        let mut warnings = Vec::new();
        if match_failed {
            tracing::warn!(engagement = %eid, "{MATCH_SKIPPED}");
            warnings.push(MATCH_SKIPPED.to_string());
        }
        tracing::info!(engagement = %eid, tool = tool.label(), hosts = counts.hosts_kept, added, updated, resolved, removed, "import committed");
        self.publish_done(&eid, finding_count);
        ServerMessage::ImportResult(p::ImportResult {
            id,
            engagement_id: eid,
            counts: convert::import_counts(counts),
            added,
            updated,
            resolved,
            removed,
            warnings,
        })
    }

    /// Why committing the open session would leave too much stored for its tool: more than
    /// 4,096 hosts or more than 262,144 open ports. `None` when it fits.
    fn over_stored_cap(&self, eng: &netsec_assess::Engagement) -> Option<&'static str> {
        let s = self.imp.as_ref()?;
        let tool = s.staging.label.tool;
        let none = EngagementImports::default();
        let stored = self.imports.get(&eng.id).unwrap_or(&none);
        let incoming = s
            .staging
            .hosts()
            .iter()
            .filter(|h| import_in_scope(eng, h.ip));
        let (hosts, ports) = stored.stored_after(tool, incoming);
        if hosts > MAX_STORED_HOSTS {
            Some(TOO_MANY_STORED)
        } else if ports > MAX_STORED_PORTS {
            Some(TOO_MANY_STORED_PORTS)
        } else {
            None
        }
    }

    /// After a failed store the audit log says so (best effort: the first entry was written).
    fn audit_not_stored(&self, first: &AuditEntry, sent: &str) {
        let entry = AuditEntry {
            ts_ms: (self.seams.now)(),
            sent: sent.into(),
            ..first.clone()
        };
        if let Err(e) = self.audit.append(&entry) {
            tracing::warn!(error = %e, "cannot write the audit entry for a failed store");
        }
    }

    /// The `assessment_status` push after imported results changed the findings.
    fn publish_done(&self, eid: &str, finding_count: u32) {
        self.publish(&ServerMessage::AssessmentStatus(p::AssessmentStatus {
            id: None,
            engagement_id: eid.into(),
            state: "done".into(),
            device_done: 0,
            device_total: 0,
            finding_count,
        }));
    }

    fn rematch_imports(&mut self, id: Option<u64>, eid: &str) -> ServerMessage {
        let Some(eng) = self.engs.get(eid).cloned() else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        if eng.state != EngagementState::Active {
            return error(id, ErrorCode::NotAuthorised, "the engagement is closed");
        }
        if self.busy() {
            return error(id, ErrorCode::Busy, BUSY_ANY);
        }
        if db_counts(&self.cve_path).cves == 0 {
            return error(
                id,
                ErrorCode::Unavailable,
                "Update the CVE database before matching again.",
            );
        }
        let mut counts = (0, 0, 0, 0);
        let mut warnings = Vec::new();
        if let Some(existing) = self.assessments.get(eid) {
            let out = {
                let store = match CveStore::open(&self.cve_path) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(error = %e, "cannot open the CVE database");
                        return error(id, ErrorCode::Internal, "cannot open the CVE database");
                    }
                };
                let none = EngagementImports::default();
                let imports = self.imports.get(eid).unwrap_or(&none);
                rematch(existing, imports, &eng, &store, (self.seams.now)())
            };
            let finding_count = open_findings(&out.assessment);
            let stored = self.store_both(id, None, Some(out.assessment));
            netsec_assess::recog::release();
            if let Some(e) = stored {
                return e;
            }
            if out.match_failed {
                tracing::warn!(engagement = %eid, "{MATCH_SKIPPED}");
                warnings.push(MATCH_SKIPPED.to_string());
            }
            self.publish_done(eid, finding_count);
            tracing::info!(engagement = %eid, added = out.added, updated = out.updated, resolved = out.resolved, removed = out.removed, "imported results matched again");
            counts = (out.added, out.updated, out.resolved, out.removed);
        }
        let (added, updated, resolved, removed) = counts;
        ServerMessage::ImportResult(p::ImportResult {
            id,
            engagement_id: eid.into(),
            counts: convert::import_counts(Counts::default()),
            added,
            updated,
            resolved,
            removed,
            warnings,
        })
    }

    /// Allowed on a closed engagement: the way out of a wrong import.
    fn remove_import(&mut self, id: Option<u64>, r: &p::ImportToolRef) -> ServerMessage {
        let eid = r.engagement_id.as_str();
        if self.engs.get(eid).is_none() {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        }
        if self.busy() {
            return error(id, ErrorCode::Busy, BUSY_ANY);
        }
        let tool = Tool::from(r.tool);
        let entry = AuditEntry {
            ts_ms: (self.seams.now)(),
            engagement_id: eid.into(),
            target: "removed".into(),
            check_id: tool.party().into(),
            intrusive: false,
            sent: format!("nothing (removed the imported {} results)", tool.label()),
        };
        if let Some(e) = self.audit_import(id, &entry) {
            return e;
        }
        let out = self.assessments.get(eid).map(|a| remove_tool(a, tool));
        let imports = self.imports.get(eid).is_some().then(|| {
            let mut i = self.imports.clone();
            i.entry(eid).remove_tool(tool);
            i
        });
        let (updated, resolved, removed) = out
            .as_ref()
            .map_or((0, 0, 0), |o| (o.updated, o.resolved, o.removed));
        let finding_count = out.as_ref().map(|o| open_findings(&o.assessment));
        if let Some(e) = self.store_both(id, imports, out.map(|o| o.assessment)) {
            self.audit_not_stored(&entry, "nothing (the removal was not stored)");
            return e;
        }
        tracing::info!(engagement = %eid, tool = tool.label(), removed, "imported results removed");
        if let Some(n) = finding_count {
            self.publish_done(eid, n);
        }
        ServerMessage::ImportResult(p::ImportResult {
            id,
            engagement_id: eid.into(),
            counts: convert::import_counts(Counts::default()),
            added: 0,
            updated,
            resolved,
            removed,
            warnings: Vec::new(),
        })
    }

    fn get_imports(&self, id: Option<u64>, eid: &str) -> ServerMessage {
        if self.engs.get(eid).is_none() {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        }
        self.imports_reply(id, eid)
    }

    fn imports_reply(&self, id: Option<u64>, eid: &str) -> ServerMessage {
        let e = self.imports.get(eid);
        let hosts = |t: Tool| to_u32(e.map_or(0, |e| e.hosts(t).len()));
        ServerMessage::Imports(p::Imports {
            id,
            engagement_id: eid.into(),
            records: e
                .map(|e| e.records.iter().map(convert::import_record).collect())
                .unwrap_or_default(),
            nmap_hosts: hosts(Tool::Nmap),
            nessus_hosts: hosts(Tool::Nessus),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        FakeEnv, IN_SCOPE, NET, NOW, Rig, code, create, findings, get_findings, push, rig,
        rig_full, start_msg, two_devices, wait_done,
    };
    use super::super::*;
    use netsec_proto::v1::{Confidence, Severity};
    use std::collections::BTreeSet;
    use tokio::sync::Semaphore;

    const SCOPE: &str = "10.0.0.0/24";
    const SHA: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn rig_files(files: impl FnOnce(&Path, &mut AssessConfig, &mut ImportConfig)) -> Rig {
        rig_full(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
            |_| {},
            None,
            files,
        )
    }

    fn ids(m: ServerMessage) -> Vec<String> {
        match m {
            ServerMessage::Engagements(e) => e.items.into_iter().map(|e| e.id).collect(),
            other => panic!("expected engagements, got {other:?}"),
        }
    }

    /// Another engagement (`create` names the first one when they share a creation time).
    async fn create_another(r: &Rig, scope: &str) -> String {
        let list = || ClientMessage::ListEngagements(p::Simple { id: None });
        let before = ids(r.handle.call(list()).await);
        create(r, scope, &[]).await;
        ids(r.handle.call(list()).await)
            .into_iter()
            .find(|e| !before.contains(e))
            .expect("a new engagement")
    }

    fn begin(eid: &str, tool: p::ImportTool) -> ClientMessage {
        ClientMessage::ImportBegin(p::ImportBegin {
            id: Some(1),
            engagement_id: eid.into(),
            tool,
            file_name: "scan\u{1b}[31m.nessus".into(),
            file_sha256: SHA.into(),
            min_severity: Severity::Info,
            scanner: Some("Nessus 10.7".into()),
            scan_started_ms: None,
            scan_ended_ms: None,
        })
    }

    fn finding(reference: &str, sev: Severity) -> p::ImportFinding {
        p::ImportFinding {
            port: Some(443),
            proto: Some(p::ImportProto::Tcp),
            reference: reference.into(),
            title: format!("Finding {reference}"),
            severity: sev,
            confidence: Confidence::Likely,
            cvss: None,
            cves: vec![],
            synopsis: Some("synopsis".into()),
            solution: Some("update it".into()),
        }
    }

    fn host(ip: &str, findings: Vec<p::ImportFinding>) -> p::ImportHost {
        p::ImportHost {
            ip: ip.into(),
            mac: None,
            names: vec![],
            ports: vec![],
            findings,
        }
    }

    fn batch(import_id: u64, hosts: Vec<p::ImportHost>) -> ClientMessage {
        ClientMessage::ImportBatch(p::ImportBatch {
            id: Some(2),
            import_id,
            hosts,
        })
    }

    fn finish(import_id: u64) -> ClientMessage {
        ClientMessage::ImportFinish(p::ImportFinish {
            id: Some(3),
            import_id,
            hosts_ipv6: 2,
            scanner: None,
            scan_started_ms: None,
            scan_ended_ms: None,
        })
    }

    fn commit(import_id: u64) -> ClientMessage {
        ClientMessage::ImportCommit(p::ImportRef {
            id: Some(4),
            import_id,
        })
    }

    fn cancel(import_id: u64) -> ClientMessage {
        ClientMessage::ImportCancel(p::ImportRef {
            id: Some(5),
            import_id,
        })
    }

    fn eref(eid: &str) -> p::EngagementRef {
        p::EngagementRef {
            id: Some(6),
            engagement_id: eid.into(),
        }
    }

    fn remove(eid: &str, tool: p::ImportTool) -> ClientMessage {
        ClientMessage::RemoveImport(p::ImportToolRef {
            id: Some(7),
            engagement_id: eid.into(),
            tool,
        })
    }

    fn session(m: ServerMessage) -> u64 {
        match m {
            ServerMessage::ImportSession(s) => s.import_id,
            other => panic!("expected import_session, got {other:?}"),
        }
    }

    fn preview(m: ServerMessage) -> p::ImportPreview {
        match m {
            ServerMessage::ImportPreview(p) => p,
            other => panic!("expected import_preview, got {other:?}"),
        }
    }

    fn result(m: ServerMessage) -> p::ImportResult {
        match m {
            ServerMessage::ImportResult(r) => r,
            other => panic!("expected import_result, got {other:?}"),
        }
    }

    fn imports(m: ServerMessage) -> p::Imports {
        match m {
            ServerMessage::Imports(i) => i,
            other => panic!("expected imports, got {other:?}"),
        }
    }

    fn is_ok(m: &ServerMessage) -> bool {
        matches!(m, ServerMessage::Ok(_))
    }

    fn page(eid: &str, offset: Option<u32>, limit: Option<u32>) -> ClientMessage {
        ClientMessage::GetAssessFindings(p::GetAssessFindings {
            id: Some(8),
            engagement_id: eid.into(),
            offset,
            limit,
        })
    }

    fn reply(m: ServerMessage) -> p::AssessFindings {
        match m {
            ServerMessage::Findings(f) => f,
            other => panic!("expected findings, got {other:?}"),
        }
    }

    fn read(r: &Rig, f: &str) -> String {
        std::fs::read_to_string(r.path(f)).unwrap_or_default()
    }

    /// Begin, one batch, finish and commit on connection 1; the commit's reply.
    async fn import(r: &Rig, eid: &str, hosts: Vec<p::ImportHost>) -> ServerMessage {
        let h = &r.handle;
        let id = session(h.call_from(1, begin(eid, p::ImportTool::Nessus)).await);
        assert!(is_ok(&h.call_from(1, batch(id, hosts)).await));
        preview(h.call_from(1, finish(id)).await);
        h.call_from(1, commit(id)).await
    }

    #[tokio::test]
    async fn import_round_trip_stores_and_reports() {
        let mut r = rig();
        assert!(r.handle.import_enabled);
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
        let m = h
            .call_from(
                1,
                batch(
                    id,
                    vec![
                        host("10.0.0.5", vec![finding("10001", Severity::High)]),
                        host("192.168.9.9", vec![finding("10002", Severity::High)]),
                    ],
                ),
            )
            .await;
        assert!(is_ok(&m), "{m:?}");
        let pv = preview(h.call_from(1, finish(id)).await);
        assert_eq!(pv.import_id, id);
        assert_eq!(pv.counts.hosts_kept, 1);
        assert_eq!(pv.counts.hosts_out_of_scope, 1);
        assert_eq!(pv.counts.hosts_ipv6, 2);
        assert_eq!(pv.by_severity, [0, 0, 0, 1, 0]);
        assert_eq!(pv.dropped_sample, vec!["192.168.9.9".to_string()]);
        assert!(pv.warnings.is_empty(), "{:?}", pv.warnings);
        let res = result(h.call_from(1, commit(id)).await);
        assert_eq!(res.engagement_id, eid);
        assert_eq!(res.added, 1);
        assert_eq!(res.counts.hosts_kept, 1);
        assert!(res.warnings.is_empty());
        let status = push(&mut r.events, |m| match m {
            ServerMessage::AssessmentStatus(s) => Some(s.clone()),
            _ => None,
        })
        .await;
        assert_eq!(
            (
                status.state.as_str(),
                status.finding_count,
                status.device_total
            ),
            ("done", 1, 0)
        );
        let items = findings(r.handle.call(get_findings(&eid)).await);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].sources, vec!["import.nessus".to_string()]);
        assert_eq!(items[0].device_ip, "10.0.0.5");
        for f in ["imports.json", "assessments.json", "audit.log"] {
            let text = read(&r, f);
            assert!(!text.is_empty(), "{f} written");
            assert!(!text.contains("192.168.9.9"), "{f} names the dropped host");
        }
        let audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].check_id, "import.nessus");
        assert_eq!(audit[0].target, "scan[31m.nessus (abcdef0123456789)");
        assert!(!audit[0].intrusive);
        assert!(
            audit[0].sent.contains("1 hosts outside the scope"),
            "{audit:?}"
        );
        assert!(audit[0].sent.contains("imported 1 hosts and 1 findings"));
        // The session is over.
        assert_eq!(
            code(&r.handle.call_from(1, commit(id)).await),
            ErrorCode::NotFound
        );
        let list = imports(r.handle.call(ClientMessage::GetImports(eref(&eid))).await);
        assert_eq!(list.records.len(), 1);
        assert_eq!(list.records[0].file_name, "scan[31m.nessus");
        assert_eq!(list.records[0].scanner.as_deref(), Some("Nessus 10.7"));
        assert_eq!((list.nessus_hosts, list.nmap_hosts), (1, 0));
        // The same file again is flagged.
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
        let pv = preview(h.call_from(1, finish(id)).await);
        assert_eq!(
            pv.warnings,
            vec!["This file was imported before.".to_string()]
        );
    }

    #[tokio::test]
    async fn finish_warns_about_window_and_empty_cve_database() {
        let r = rig_files(|d, a, _| a.cve_db_path = d.join("none.db"));
        let eid = create(&r, SCOPE, &[]).await;
        let mut b = begin(&eid, p::ImportTool::Nmap);
        if let ClientMessage::ImportBegin(x) = &mut b {
            x.scan_started_ms = Some(NOW - 10_000);
        }
        let id = session(r.handle.call_from(1, b).await);
        let pv = preview(r.handle.call_from(1, finish(id)).await);
        assert_eq!(
            pv.warnings,
            vec![
                "The scan was taken outside the engagement's time window.".to_string(),
                "The CVE database is empty: Nmap hosts will be matched after you update it and press Match Again.".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn times_and_scanner_sent_with_finish_replace_the_begin_values() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let id = session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        assert!(is_ok(
            &r.handle
                .call_from(
                    1,
                    batch(
                        id,
                        vec![host("192.168.1.5", vec![finding("1", Severity::High)])]
                    )
                )
                .await
        ));
        let mut f = finish(id);
        if let ClientMessage::ImportFinish(x) = &mut f {
            x.scanner = Some("Nessus 10.8\u{1b}[0m".into());
            x.scan_started_ms = Some(NOW - 10_000);
            x.scan_ended_ms = Some(NOW - 5_000);
        }
        let pv = preview(r.handle.call_from(1, f).await);
        assert_eq!(
            pv.warnings,
            vec!["The scan was taken outside the engagement's time window.".to_string()]
        );
        result(r.handle.call_from(1, commit(id)).await);
        let rec = &imports(r.handle.call(ClientMessage::GetImports(eref(&eid))).await).records[0];
        assert_eq!(rec.scan_started_ms, Some(NOW - 10_000));
        assert_eq!(rec.scanner.as_deref(), Some("Nessus 10.8[0m"));
        // Absent fields leave the begin values.
        let stored = read(&r, "imports.json");
        assert!(stored.contains(&(NOW - 5_000).to_string()));
    }

    #[tokio::test]
    async fn second_session_is_busy() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        for conn in [1, 2] {
            let m = r
                .handle
                .call_from(conn, begin(&eid, p::ImportTool::Nmap))
                .await;
            assert_eq!(code(&m), ErrorCode::Busy);
        }
    }

    #[tokio::test]
    async fn batch_after_finish_is_refused() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let id = session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        // Commit before finish is refused too.
        assert_eq!(
            code(&r.handle.call_from(1, commit(id)).await),
            ErrorCode::InvalidRequest
        );
        preview(r.handle.call_from(1, finish(id)).await);
        let m = r
            .handle
            .call_from(1, batch(id, vec![host("10.0.0.5", vec![])]))
            .await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
    }

    #[tokio::test]
    async fn unknown_import_id_is_not_found() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let id = session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        let other = id + 100;
        for m in [
            batch(other, vec![]),
            finish(other),
            commit(other),
            cancel(other),
        ] {
            assert_eq!(code(&r.handle.call_from(1, m).await), ErrorCode::NotFound);
        }
        let m = r
            .handle
            .call(ClientMessage::GetImports(eref("eng-none")))
            .await;
        assert_eq!(code(&m), ErrorCode::NotFound);
        let m = r
            .handle
            .call(ClientMessage::RematchImports(eref("eng-none")))
            .await;
        assert_eq!(code(&m), ErrorCode::NotFound);
        let m = r.handle.call(remove("eng-none", p::ImportTool::Nmap)).await;
        assert_eq!(code(&m), ErrorCode::NotFound);
        assert!(is_ok(&r.handle.call_from(1, cancel(id)).await));
        let m = r
            .handle
            .call_from(1, begin("eng-none", p::ImportTool::Nmap))
            .await;
        assert_eq!(code(&m), ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn session_of_another_connection_is_not_found() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let id = session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        for m in [batch(id, vec![]), finish(id), commit(id), cancel(id)] {
            assert_eq!(code(&r.handle.call_from(2, m).await), ErrorCode::NotFound);
        }
        assert!(is_ok(&r.handle.call_from(1, batch(id, vec![])).await));
    }

    #[tokio::test]
    async fn closed_connection_drops_the_session() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let id = session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        // Another connection closing changes nothing.
        r.handle.connection_closed(2);
        assert_eq!(
            code(
                &r.handle
                    .call_from(2, begin(&eid, p::ImportTool::Nessus))
                    .await
            ),
            ErrorCode::Busy
        );
        r.handle.connection_closed(1);
        session(
            r.handle
                .call_from(2, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        assert_eq!(
            code(&r.handle.call_from(1, finish(id)).await),
            ErrorCode::NotFound
        );
    }

    #[tokio::test]
    async fn idle_session_gives_way_after_ten_minutes() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        tokio::time::pause();
        let id = session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        tokio::time::advance(Duration::from_secs(9 * 60)).await;
        // A request keeps it alive.
        assert!(is_ok(&r.handle.call_from(1, batch(id, vec![])).await));
        tokio::time::advance(Duration::from_secs(9 * 60)).await;
        assert_eq!(
            code(
                &r.handle
                    .call_from(2, begin(&eid, p::ImportTool::Nessus))
                    .await
            ),
            ErrorCode::Busy
        );
        tokio::time::advance(Duration::from_secs(61)).await;
        let next = session(
            r.handle
                .call_from(2, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        assert_ne!(next, id);
        assert_eq!(
            code(&r.handle.call_from(1, finish(id)).await),
            ErrorCode::NotFound
        );
    }

    #[tokio::test]
    async fn commit_is_busy_during_a_run() {
        let hold = Arc::new(Semaphore::new(0));
        let mut r = rig_full(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            Some(hold.clone()),
            "",
            |_| {},
            None,
            |_, _, _| {},
        );
        let eid = create(&r, NET, &["verify"]).await;
        assert!(matches!(
            r.handle.call(start_msg(&eid, &[])).await,
            ServerMessage::AssessmentStatus(_)
        ));
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
        let hosts = vec![host(IN_SCOPE, vec![finding("10001", Severity::High)])];
        assert!(is_ok(&h.call_from(1, batch(id, hosts)).await));
        preview(h.call_from(1, finish(id)).await);
        assert_eq!(code(&h.call_from(1, commit(id)).await), ErrorCode::Busy);
        for m in [
            ClientMessage::RematchImports(eref(&eid)),
            remove(&eid, p::ImportTool::Nessus),
        ] {
            assert_eq!(code(&h.call(m).await), ErrorCode::Busy);
        }
        hold.add_permits(100);
        wait_done(&mut r.events).await;
        // The session survived the refusal.
        let res = result(r.handle.call_from(1, commit(id)).await);
        assert_eq!(res.counts.hosts_kept, 1);
        let items = findings(r.handle.call(get_findings(&eid)).await);
        assert!(items.iter().any(|f| f.sources == ["import.nessus"]));
        assert!(
            items
                .iter()
                .any(|f| f.sources.iter().all(|s| s != "import.nessus"))
        );
    }

    #[tokio::test]
    async fn scope_is_checked_again_at_commit() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
        let hosts = vec![host("10.0.0.5", vec![finding("10001", Severity::High)])];
        assert!(is_ok(&h.call_from(1, batch(id, hosts)).await));
        assert_eq!(
            preview(h.call_from(1, finish(id)).await).counts.hosts_kept,
            1
        );
        let u: p::UpdateEngagement = serde_json::from_value(serde_json::json!({
            "engagement_id": eid, "scope": ["10.0.1.0/24"]
        }))
        .unwrap();
        assert!(matches!(
            h.call(ClientMessage::UpdateEngagement(u)).await,
            ServerMessage::Engagements(_)
        ));
        let res = result(h.call_from(1, commit(id)).await);
        assert_eq!(res.counts.hosts_kept, 0);
        assert_eq!(res.counts.hosts_out_of_scope, 1);
        assert_eq!(res.added, 0);
        assert!(findings(h.call(get_findings(&eid)).await).is_empty());
        for f in ["imports.json", "assessments.json", "audit.log"] {
            assert!(!read(&r, f).contains("10.0.0.5"), "{f}");
        }
    }

    #[tokio::test]
    async fn import_refused_for_closed_engagement() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        r.handle
            .call(ClientMessage::CloseEngagement(eref(&eid)))
            .await;
        let m = r
            .handle
            .call_from(1, begin(&eid, p::ImportTool::Nessus))
            .await;
        assert_eq!(code(&m), ErrorCode::NotAuthorised);
        let m = r
            .handle
            .call(ClientMessage::RematchImports(eref(&eid)))
            .await;
        assert_eq!(code(&m), ErrorCode::NotAuthorised);
        // The way out of a wrong import stays open.
        let res = result(r.handle.call(remove(&eid, p::ImportTool::Nessus)).await);
        assert_eq!(res.removed, 0);
    }

    #[tokio::test]
    async fn import_refused_when_not_allowed() {
        let all = |eid: &str| {
            vec![
                begin(eid, p::ImportTool::Nessus),
                batch(1, vec![]),
                finish(1),
                commit(1),
                cancel(1),
                ClientMessage::RematchImports(eref(eid)),
                remove(eid, p::ImportTool::Nessus),
                ClientMessage::GetImports(eref(eid)),
            ]
        };
        let r = rig_full(
            Err("replay mode".into()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
            |_| {},
            None,
            |_, _, _| {},
        );
        assert!(!r.handle.import_enabled);
        for m in all("eng-1") {
            assert_eq!(
                code(&r.handle.call_from(1, m).await),
                ErrorCode::Unavailable
            );
        }
        let r = rig_files(|_, _, i| i.enabled = false);
        assert!(!r.handle.import_enabled);
        let eid = create(&r, SCOPE, &[]).await;
        for m in all(&eid) {
            let m = r.handle.call_from(1, m).await;
            assert_eq!(code(&m), ErrorCode::Unavailable);
            assert!(format!("{m:?}").contains("import.enabled = false"), "{m:?}");
        }
    }

    #[tokio::test]
    async fn nothing_stored_when_audit_fails() {
        let r = rig_files(|d, a, _| {
            let dir = d.join("audit-dir");
            std::fs::create_dir(&dir).unwrap();
            a.audit_path = dir;
        });
        let eid = create(&r, SCOPE, &[]).await;
        let m = import(
            &r,
            &eid,
            vec![host("10.0.0.5", vec![finding("10001", Severity::High)])],
        )
        .await;
        assert_eq!(code(&m), ErrorCode::Internal);
        assert!(!r.path("imports.json").exists());
        assert!(findings(r.handle.call(get_findings(&eid)).await).is_empty());
        assert!(!read(&r, "assessments.json").contains("10.0.0.5"));
        let list = imports(r.handle.call(ClientMessage::GetImports(eref(&eid))).await);
        assert!(list.records.is_empty());
        // Removing writes an audit entry first, so it stores nothing either.
        let m = r.handle.call(remove(&eid, p::ImportTool::Nessus)).await;
        assert_eq!(code(&m), ErrorCode::Internal);
    }

    #[tokio::test]
    async fn damaged_imports_json_refuses_and_is_not_overwritten() {
        let r = rig_files(|_, _, i| std::fs::write(&i.path, b"{damaged").unwrap());
        assert!(!r.handle.import_enabled);
        let eid = create(&r, SCOPE, &[]).await;
        for m in [
            begin(&eid, p::ImportTool::Nessus),
            ClientMessage::RematchImports(eref(&eid)),
            remove(&eid, p::ImportTool::Nessus),
            ClientMessage::GetImports(eref(&eid)),
        ] {
            let m = r.handle.call_from(1, m).await;
            assert_eq!(code(&m), ErrorCode::Unavailable);
            assert!(format!("{m:?}").contains("imports.json"), "{m:?}");
        }
        assert_eq!(read(&r, "imports.json"), "{damaged");
        // Findings still load.
        findings(r.handle.call(get_findings(&eid)).await);
    }

    #[tokio::test]
    async fn remove_import_deletes_findings_and_hosts() {
        let mut r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let m = import(
            &r,
            &eid,
            vec![host(
                "10.0.0.5",
                vec![
                    finding("10001", Severity::High),
                    finding("10002", Severity::Low),
                ],
            )],
        )
        .await;
        assert_eq!(result(m).added, 2);
        // Removing the other tool changes nothing.
        let res = result(r.handle.call(remove(&eid, p::ImportTool::Nmap)).await);
        assert_eq!(res.removed, 0);
        assert_eq!(findings(r.handle.call(get_findings(&eid)).await).len(), 2);
        let res = result(r.handle.call(remove(&eid, p::ImportTool::Nessus)).await);
        assert_eq!((res.engagement_id.as_str(), res.removed), (eid.as_str(), 2));
        assert!(res.warnings.is_empty());
        // Open views learn of the change like after a commit.
        let status = push(&mut r.events, |m| match m {
            ServerMessage::AssessmentStatus(s) if s.finding_count == 0 => Some(s.clone()),
            _ => None,
        })
        .await;
        assert_eq!(
            (status.engagement_id.as_str(), status.state.as_str()),
            (eid.as_str(), "done")
        );
        assert!(findings(r.handle.call(get_findings(&eid)).await).is_empty());
        let list = imports(r.handle.call(ClientMessage::GetImports(eref(&eid))).await);
        assert!(list.records.is_empty());
        assert_eq!(list.nessus_hosts, 0);
        let stored = read(&r, "imports.json");
        assert!(!stored.contains("10.0.0.5") && !stored.contains("scan"));
        assert!(!read(&r, "assessments.json").contains("10.0.0.5"));
        let audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        let last = audit.last().unwrap();
        assert_eq!(last.check_id, "import.nessus");
        assert_eq!(last.target, "removed");
        assert_eq!(last.sent, "nothing (removed the imported Nessus results)");
    }

    #[tokio::test]
    async fn rematch_needs_a_cve_database() {
        let r = rig_files(|d, a, _| a.cve_db_path = d.join("none.db"));
        let eid = create(&r, SCOPE, &[]).await;
        let m = r
            .handle
            .call(ClientMessage::RematchImports(eref(&eid)))
            .await;
        assert_eq!(code(&m), ErrorCode::Unavailable);

        // With data: an imported Nmap service is matched at commit and again on rematch.
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nmap)).await);
        let mut web = host("10.0.0.5", vec![]);
        web.ports.push(p::ImportPort {
            port: 80,
            proto: p::ImportProto::Tcp,
            service: "http".into(),
            product: Some("Apache httpd".into()),
            version: Some("2.4.49".into()),
            cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
            banner: None,
            http_server: None,
            http_title: None,
        });
        assert!(is_ok(&h.call_from(1, batch(id, vec![web])).await));
        assert!(
            preview(h.call_from(1, finish(id)).await)
                .warnings
                .is_empty()
        );
        let res = result(h.call_from(1, commit(id)).await);
        assert_eq!(res.added, 1);
        let items = findings(h.call(get_findings(&eid)).await);
        assert_eq!(items[0].cve_id.as_deref(), Some("CVE-2021-41773"));
        assert_eq!(items[0].sources, vec!["import.nmap".to_string()]);
        let res = result(h.call(ClientMessage::RematchImports(eref(&eid))).await);
        assert_eq!(res.engagement_id, eid);
        assert_eq!(
            (res.added, res.updated, res.resolved, res.removed),
            (0, 1, 0, 0)
        );
        assert!(res.warnings.is_empty());
        let after = findings(h.call(get_findings(&eid)).await);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].state, "open");
    }

    #[tokio::test]
    async fn rematch_replies_import_result_and_publishes_status() {
        let mut r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nmap)).await);
        let mut web = host("10.0.0.5", vec![]);
        web.ports.push(p::ImportPort {
            port: 80,
            proto: p::ImportProto::Tcp,
            service: "http".into(),
            product: Some("Apache httpd".into()),
            version: Some("2.4.49".into()),
            cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
            banner: None,
            http_server: None,
            http_title: None,
        });
        assert!(is_ok(&h.call_from(1, batch(id, vec![web])).await));
        preview(h.call_from(1, finish(id)).await);
        result(h.call_from(1, commit(id)).await);
        // The commit's push first.
        push(&mut r.events, |m| match m {
            ServerMessage::AssessmentStatus(s) => Some(s.clone()),
            _ => None,
        })
        .await;
        let m = r
            .handle
            .call(ClientMessage::RematchImports(p::EngagementRef {
                id: Some(42),
                engagement_id: eid.clone(),
            }))
            .await;
        let res = result(m);
        assert_eq!(res.id, Some(42));
        assert_eq!(res.counts.hosts_kept, 0);
        let status = push(&mut r.events, |m| match m {
            ServerMessage::AssessmentStatus(s) => Some(s.clone()),
            _ => None,
        })
        .await;
        assert_eq!(
            (
                status.engagement_id.as_str(),
                status.state.as_str(),
                status.finding_count
            ),
            (eid.as_str(), "done", 1)
        );
        // An engagement without an assessment answers the same way, with nothing counted.
        let other = create_another(&r, "10.0.1.0/24").await;
        let res = result(
            r.handle
                .call(ClientMessage::RematchImports(eref(&other)))
                .await,
        );
        assert_eq!(
            (res.added, res.updated, res.resolved, res.removed),
            (0, 0, 0, 0)
        );
    }

    #[tokio::test]
    async fn unicode_file_name_is_stored_as_sent() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let mut b = begin(&eid, p::ImportTool::Nessus);
        if let ClientMessage::ImportBegin(x) = &mut b {
            x.file_name = "σάρωση-πελάτη.nessus".into();
        }
        let id = session(h.call_from(1, b).await);
        let hosts = vec![host("10.0.0.5", vec![finding("10001", Severity::High)])];
        assert!(is_ok(&h.call_from(1, batch(id, hosts)).await));
        preview(h.call_from(1, finish(id)).await);
        result(h.call_from(1, commit(id)).await);
        let list = imports(h.call(ClientMessage::GetImports(eref(&eid))).await);
        assert_eq!(list.records[0].file_name, "σάρωση-πελάτη.nessus");
        let back = netsec_assess::import::ImportStore::load(&r.path("imports.json")).unwrap();
        assert_eq!(
            back.get(&eid).unwrap().records[0].label.file_name,
            "σάρωση-πελάτη.nessus"
        );
        let items = findings(h.call(get_findings(&eid)).await);
        assert!(
            items[0].evidence.contains("σάρωση-πελάτη.nessus"),
            "{items:?}"
        );
        let audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        assert!(audit[0].target.starts_with("σάρωση-πελάτη.nessus ("));
    }

    #[tokio::test]
    async fn staging_cap_drops_the_session() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
        let many = |ip: &str| {
            host(
                ip,
                (0..2000)
                    .map(|n| finding(&n.to_string(), Severity::Low))
                    .collect(),
            )
        };
        let m = h
            .call_from(
                1,
                batch(
                    id,
                    vec![many("10.0.0.1"), many("10.0.0.2"), many("10.0.0.3")],
                ),
            )
            .await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        assert!(format!("{m:?}").contains(
            "the file has more than 5,000 findings (or 4096 hosts) in scope: raise the minimum severity or import a narrower file"
        ));
        assert_eq!(code(&h.call_from(1, finish(id)).await), ErrorCode::NotFound);
        // A new session may start at once.
        session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
    }

    #[tokio::test]
    async fn stored_host_cap_refuses_commit() {
        let r = rig();
        let eid = create(&r, "10.0.0.0/16", &[]).await;
        let hosts = |from: u32, n: u32| {
            (from..from + n)
                .map(|i| host(&format!("10.0.{}.{}", i / 256, i % 256), vec![]))
                .collect::<Vec<_>>()
        };
        let res = result(import(&r, &eid, hosts(0, 4096)).await);
        assert_eq!(res.counts.hosts_kept, 4096);
        // The same hosts again stay within the cap; one more host does not.
        result(import(&r, &eid, hosts(0, 10)).await);
        let before_audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        let before = read(&r, "imports.json");
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
        assert!(is_ok(&h.call_from(1, batch(id, hosts(4096, 1))).await));
        preview(h.call_from(1, finish(id)).await);
        let m = h.call_from(1, commit(id)).await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        assert!(format!("{m:?}").contains(
            "this would store more than 4,096 hosts for this tool; remove the earlier import first"
        ));
        assert_eq!(
            netsec_assess::audit::read_all(&r.path("audit.log")).unwrap(),
            before_audit
        );
        assert_eq!(read(&r, "imports.json"), before);
        // The session is kept: remove the earlier import, then commit the same session.
        result(h.call(remove(&eid, p::ImportTool::Nessus)).await);
        let res = result(h.call_from(1, commit(id)).await);
        assert_eq!(res.counts.hosts_kept, 1);
        let list = imports(h.call(ClientMessage::GetImports(eref(&eid))).await);
        assert_eq!((list.nessus_hosts, list.records.len()), (1, 1));
        assert!(read(&r, "imports.json").contains("10.0.16.0"));
    }

    #[tokio::test]
    async fn failed_store_is_audited_and_put_back() {
        use std::os::unix::fs::PermissionsExt;
        // assessments.json cannot be written (its directory is read-only); it loads empty.
        let r = rig_files(|d, a, _| {
            let ro = d.join("ro");
            std::fs::create_dir(&ro).unwrap();
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
            a.assessments_path = ro.join("assessments.json");
        });
        let eid = create(&r, SCOPE, &[]).await;
        let m = import(
            &r,
            &eid,
            vec![host("10.0.0.5", vec![finding("10001", Severity::High)])],
        )
        .await;
        assert_eq!(code(&m), ErrorCode::Internal);
        // imports.json was written, then put back to what it was (an empty store).
        assert!(!read(&r, "imports.json").contains("10.0.0.5"));
        let list = imports(r.handle.call(ClientMessage::GetImports(eref(&eid))).await);
        assert!(list.records.is_empty());
        assert_eq!(list.nessus_hosts, 0);
        assert!(findings(r.handle.call(get_findings(&eid)).await).is_empty());
        let audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        assert_eq!(audit.len(), 2, "{audit:?}");
        assert_eq!(audit[1].check_id, audit[0].check_id);
        assert_eq!(audit[1].target, audit[0].target);
        assert_eq!(audit[1].sent, "nothing (the import was not stored)");
        std::fs::set_permissions(r.path("ro"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[tokio::test]
    async fn commit_warns_when_the_cve_store_cannot_be_read() {
        // A directory where the database should be: it exists but cannot be opened.
        let r = rig_files(|d, a, _| {
            let db = d.join("cve-dir");
            std::fs::create_dir(&db).unwrap();
            a.cve_db_path = db;
        });
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nmap)).await);
        let mut web = host("10.0.0.5", vec![]);
        web.ports.push(p::ImportPort {
            port: 80,
            proto: p::ImportProto::Tcp,
            service: "http".into(),
            product: Some("Apache httpd".into()),
            version: Some("2.4.49".into()),
            cpes: vec![],
            banner: None,
            http_server: None,
            http_title: None,
        });
        assert!(is_ok(&h.call_from(1, batch(id, vec![web])).await));
        preview(h.call_from(1, finish(id)).await);
        let res = result(h.call_from(1, commit(id)).await);
        assert_eq!(res.counts.hosts_kept, 1);
        assert_eq!(
            res.warnings,
            vec!["The vulnerability database could not be read, so known-vulnerability matching was skipped. Use Match Again later.".to_string()]
        );
    }

    #[tokio::test]
    async fn findings_without_paging_are_as_before() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let hosts = vec![host(
            "10.0.0.5",
            vec![
                finding("1", Severity::High),
                finding("2", Severity::Low),
                finding("3", Severity::Critical),
            ],
        )];
        result(import(&r, &eid, hosts).await);
        let stored = Assessments::load(&r.path("assessments.json")).unwrap();
        let expected: Vec<p::ProtoFinding> = stored
            .get(&eid)
            .unwrap()
            .findings
            .iter()
            .map(convert::assess_finding)
            .collect();
        let whole = reply(r.handle.call(page(&eid, None, None)).await);
        assert_eq!(whole.total, None);
        assert_eq!(whole.id, Some(8));
        assert_eq!(whole.items, expected);
        let first = reply(r.handle.call(page(&eid, None, Some(2))).await);
        assert_eq!(first.total, Some(3));
        assert_eq!(first.items, expected[..2]);
        let rest = reply(r.handle.call(page(&eid, Some(2), None)).await);
        assert_eq!(
            (rest.total, rest.items.as_slice()),
            (Some(3), &expected[2..])
        );
        let past = reply(r.handle.call(page(&eid, Some(u32::MAX), Some(200))).await);
        assert_eq!((past.total, past.items.len()), (Some(3), 0));
        // An engagement without findings pages to nothing.
        let other = create_another(&r, "10.0.1.0/24").await;
        let none = reply(r.handle.call(page(&other, Some(0), Some(10))).await);
        assert_eq!((none.total, none.items.len()), (Some(0), 0));
        assert_eq!(
            code(&r.handle.call(page("eng-none", Some(0), None)).await),
            ErrorCode::NotFound
        );
    }

    #[tokio::test]
    async fn paged_findings_cover_everything() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let h = &r.handle;
        let id = session(h.call_from(1, begin(&eid, p::ImportTool::Nessus)).await);
        for chunk in 0..3 {
            let fs = (0..150)
                .map(|n| {
                    let mut f = finding(&format!("{}", chunk * 150 + n), Severity::Medium);
                    f.solution = Some("x".repeat(1024));
                    f
                })
                .collect();
            let ip = format!("10.0.0.{}", chunk + 1);
            assert!(is_ok(&h.call_from(1, batch(id, vec![host(&ip, fs)])).await));
        }
        preview(h.call_from(1, finish(id)).await);
        assert_eq!(result(h.call_from(1, commit(id)).await).added, 450);
        let mut keys = Vec::new();
        let mut offset = 0u32;
        loop {
            let pg = reply(h.call(page(&eid, Some(offset), Some(200))).await);
            let total = pg.total.unwrap();
            assert_eq!(total, 450);
            assert!(!pg.items.is_empty() || offset >= total);
            offset += u32::try_from(pg.items.len()).unwrap();
            keys.extend(pg.items.iter().map(p::ProtoFinding::key));
            if offset >= total {
                break;
            }
        }
        let unique: BTreeSet<&String> = keys.iter().collect();
        assert_eq!(keys.len(), 450);
        assert_eq!(unique.len(), 450);
    }

    #[tokio::test]
    async fn closing_an_engagement_drops_its_session() {
        let r = rig();
        let eid = create(&r, SCOPE, &[]).await;
        let other = create_another(&r, "10.0.1.0/24").await;
        let id = session(
            r.handle
                .call_from(1, begin(&eid, p::ImportTool::Nessus))
                .await,
        );
        // Closing another engagement leaves it.
        r.handle
            .call(ClientMessage::CloseEngagement(eref(&other)))
            .await;
        assert!(is_ok(&r.handle.call_from(1, batch(id, vec![])).await));
        r.handle
            .call(ClientMessage::CloseEngagement(eref(&eid)))
            .await;
        assert_eq!(
            code(&r.handle.call_from(1, batch(id, vec![])).await),
            ErrorCode::NotFound
        );
        let third = create_another(&r, "10.0.2.0/24").await;
        session(
            r.handle
                .call_from(1, begin(&third, p::ImportTool::Nessus))
                .await,
        );
    }
}
