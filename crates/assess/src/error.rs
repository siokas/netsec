//! Error type for the assessment crate.

#[derive(Debug, thiserror::Error)]
pub enum AssessError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse: {0}")]
    Parse(String),
    #[error("http: {0}")]
    Http(String),
    #[error("cancelled")]
    Cancelled,
}
