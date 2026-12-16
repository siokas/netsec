//! Error type shared by the scan phases.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScanError {
    #[error("cancelled")]
    Cancelled,
    #[error("network changed")]
    NetworkChanged,
    #[error("{0}")]
    Io(String),
}
