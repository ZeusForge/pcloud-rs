//! Error types. No variant ever carries secret material: API errors carry the
//! server's numeric code and message only, crypto errors are fixed strings or
//! name a path or passphrase source (never its contents).

use crate::proto::DecodeError;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("protocol decode error: {0}")]
    Decode(#[from] DecodeError),
    #[error("request encode error: {0}")]
    Encode(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("pCloud API error {code}: {message}")]
    Api { code: u64, message: String },
    #[error("unexpected server response: {0}")]
    Protocol(String),
    #[error("refusing API command `{0}`: not on the read-only allowlist (not a read-only command)")]
    ReadOnly(String),
    #[error("refusing API command `{0}`: not on the write allowlist for this call")]
    NotAllowed(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("two-factor authentication required")]
    TwoFactorRequired,
    #[error("not logged in: run `pcloud-rs login` first")]
    NotLoggedIn,
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    #[error("state directory: {0}")]
    State(String),
}

impl Error {
    /// True for errors where reconnecting and retrying an idempotent read may help.
    pub fn is_transient(&self) -> bool {
        matches!(self, Error::Io(_) | Error::Tls(_) | Error::Decode(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("Crypto Folder is locked")]
    Locked,
    #[error("wrong crypto passphrase")]
    WrongPassphrase,
    #[error("crypto keys do not match (public/private key pair check failed)")]
    KeysDontMatch,
    #[error("unknown key format (type {0})")]
    UnknownKeyFormat(u32),
    #[error("invalid key: {0}")]
    InvalidKey(&'static str),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("invalid encrypted name: {0}")]
    BadName(&'static str),
    #[error("crypto is not set up for this account")]
    NotSetUp,
    #[error("passphrase file: {0}")]
    PassFile(String),
    /// The selected passphrase source (prompt, keyring, systemd credential)
    /// cannot provide the passphrase; the message says why and what to do.
    #[error("{0}")]
    PassSource(String),
    /// The OS keyring could not be reached or used right now (no session bus,
    /// no keyring service, locked, access denied); retrying later may work.
    #[error("{0}")]
    KeyringUnavailable(String),
    #[error("RSA operation failed")]
    Rsa,
}
