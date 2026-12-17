use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsiError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate: {0}")]
    Cert(String),
    #[error("tls: {0}")]
    Tls(String),
    #[error("parse: {0}")]
    Parse(String),
    #[error("busy")]
    Busy,
}
