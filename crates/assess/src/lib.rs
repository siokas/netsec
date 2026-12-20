//! Vulnerability assessment: the local CVE store, version matching and reports.

#![deny(unsafe_code)]

pub mod audit;
pub mod checks;
pub mod cvedb;
pub mod engagement;
pub mod error;
pub mod external;
pub mod gate;
pub mod import;
pub mod nis2;
pub mod nuclei;
pub mod recog;
pub mod remediation;
pub mod report;
pub mod run;

pub use audit::{AuditEntry, AuditLog};
pub use checks::{AssessFinding, Check, CheckCtx, Connector, builtin_checks, builtin_checks_with};
pub use engagement::{Engagement, EngagementState, Engagements};
pub use error::AssessError;
pub use external::{ExternalFinding, ExternalRecord, ExternalSettings, ExternalStore, StepState};
pub use gate::{DenyReason, ExternalTarget, GateDecision, NetworkContext, external_gate, gate};
pub use nis2::report::render_nis2_report;
pub use report::render_report;
pub use run::{
    Assessment, Assessments, RanSet, RunProgress, RunSummary, StoredFinding, finding_key, merge,
    run_assessment, run_assessment_detailed,
};
