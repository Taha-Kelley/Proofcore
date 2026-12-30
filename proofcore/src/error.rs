#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed data: {0}")]
    Format(String),
    #[error("cryptographic check failed: {0}")]
    Crypto(String),
    #[error("wrong passphrase / recovery words, or damaged data")]
    Unlock,
    #[error("invalid input: {0}")]
    Input(String),
    #[error("registration is suspended: the timestamp network is halted")]
    Suspended,
    #[error("network: {0}")]
    Network(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("zip: {0}")]
    Zip(#[from] zip::result::ZipError),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn bad(msg: impl Into<String>) -> Error {
    Error::Format(msg.into())
}
