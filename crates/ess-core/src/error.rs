use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    /// Deliberately vague: wrong password and tampered file are indistinguishable.
    #[error("wrong password or corrupted vault")]
    Decrypt,
    #[error("invalid recovery key")]
    InvalidRecoveryKey,
    #[error("unsupported vault version {0}")]
    UnsupportedVersion(u32),
    #[error("invalid vault file: {0}")]
    Format(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("ssh key error: {0}")]
    SshKey(String),
    #[error("remote error: {0}")]
    Remote(String),
    /// The server's host key is unknown or does not match the pinned fingerprint.
    #[error("host key problem: {0}")]
    HostKey(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
