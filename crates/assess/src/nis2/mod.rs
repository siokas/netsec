//! NIS2 readiness: the Article 21(2) control catalogue and, in later modules, evidence rules,
//! workshop answers and the readiness report.

use serde::{Deserialize, Serialize};

pub mod answers;
pub mod catalogue;
pub mod evidence;
pub mod report;
pub mod view;

/// Where a control stands. Absent data is `NotAssessed` (automatic controls) or `NotAnswered`
/// (manual controls), never `Met`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The control is in place.
    Met,
    /// The control is partly in place.
    PartlyMet,
    /// The control is not in place.
    NotMet,
    /// The control does not apply to this client.
    NotApplicable,
    /// An automatic control with no data to judge from.
    NotAssessed,
    /// A manual control nobody has answered yet.
    NotAnswered,
}
