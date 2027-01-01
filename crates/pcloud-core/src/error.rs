//! Error types. No variant ever carries secret material: API errors carry the
//! server's numeric code and message only, crypto errors are fixed strings or
//! name a path or passphrase source (never its contents), and connection
//! errors carry the host name and the operating system's error text.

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
    /// TLS set-up problems that are not tied to one connection attempt (no
    /// usable trust store, an invalid server name).
    #[error("TLS error: {0}")]
    Tls(String),
    /// A new connection could not be set up (name lookup, TCP connect or TLS
    /// handshake). No request was sent on it, so repeating the attempt on a
    /// new connection is always safe, even for a mutation.
    #[error("{0}")]
    Connect(ConnectError),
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
        match self {
            Error::Io(_) | Error::Decode(_) => true,
            Error::Connect(c) => c.kind.is_retryable(),
            _ => false,
        }
    }
}

/// What went wrong while setting up a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectKind {
    /// The host name could not be resolved.
    Resolve,
    /// The server refused the TCP connection. pCloud's API front end does
    /// this above roughly 30 to 50 new connections per second.
    Refused,
    /// The connection was reset or closed while connecting or during the
    /// TLS handshake (seen with about 110 connections open to pCloud).
    Reset,
    /// No answer within the connect timeout: the TCP connect, or a TLS
    /// handshake that the server accepted and then never answered.
    TimedOut,
    /// Another network error (network or host unreachable, ...).
    Io,
    /// The TLS handshake itself was rejected (certificate, protocol
    /// version, alert): a new attempt cannot fix this.
    Tls,
}

impl ConnectKind {
    /// Whether a new attempt on a new connection may succeed.
    pub fn is_retryable(self) -> bool {
        !matches!(self, ConnectKind::Tls)
    }
}

/// How far a connection attempt got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectStage {
    Resolve,
    Tcp,
    Tls,
}

/// A failed connection attempt; see [`Error::Connect`]. `detail` is the
/// operating system's or the TLS library's error text, never request data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectError {
    pub host: String,
    pub stage: ConnectStage,
    pub kind: ConnectKind,
    pub detail: String,
    /// Attempts the API call had made when it gave up (1: not retried).
    pub attempts: u32,
}

impl ConnectError {
    pub fn new(host: &str, stage: ConnectStage, kind: ConnectKind, detail: impl Into<String>) -> Self {
        ConnectError { host: host.to_string(), stage, kind, detail: detail.into(), attempts: 1 }
    }
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = &self.host;
        match (self.stage, self.kind) {
            (ConnectStage::Resolve, _) => write!(f, "cannot resolve {host}: {}", self.detail)?,
            (ConnectStage::Tcp, _) => write!(f, "cannot connect to {host}: {}", self.detail)?,
            (ConnectStage::Tls, ConnectKind::TimedOut) => write!(f, "TLS handshake with {host} timed out: {}", self.detail)?,
            (ConnectStage::Tls, _) => write!(f, "TLS handshake with {host} failed: {}", self.detail)?,
        }
        if self.attempts > 1 {
            write!(f, " (gave up after {} attempts)", self.attempts)?;
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use ConnectKind::{Refused, Reset, TimedOut};
    use ConnectStage::{Tcp, Tls};

    const HOST: &str = "binapi.pcloud.com";

    #[test]
    fn connection_errors_say_what_failed_and_at_which_stage() {
        let show = |stage, kind, detail: &str| Error::Connect(ConnectError::new(HOST, stage, kind, detail)).to_string();
        assert_eq!(
            show(ConnectStage::Resolve, ConnectKind::Resolve, "Name or service not known"),
            "cannot resolve binapi.pcloud.com: Name or service not known"
        );
        assert_eq!(
            show(Tcp, Refused, "Connection refused (os error 111)"),
            "cannot connect to binapi.pcloud.com: Connection refused (os error 111)"
        );
        assert_eq!(show(Tcp, TimedOut, "no answer within 20 s"), "cannot connect to binapi.pcloud.com: no answer within 20 s");
        assert_eq!(
            show(Tls, Reset, "Connection reset by peer (os error 104)"),
            "TLS handshake with binapi.pcloud.com failed: Connection reset by peer (os error 104)"
        );
        assert_eq!(
            show(Tls, TimedOut, "not completed within 20 s"),
            "TLS handshake with binapi.pcloud.com timed out: not completed within 20 s"
        );
        let mut gave_up = ConnectError::new(HOST, Tcp, Refused, "Connection refused (os error 111)");
        assert_eq!(gave_up.attempts, 1);
        gave_up.attempts = 6;
        assert_eq!(
            Error::Connect(gave_up).to_string(),
            "cannot connect to binapi.pcloud.com: Connection refused (os error 111) (gave up after 6 attempts)"
        );
    }

    #[test]
    fn only_a_rejected_handshake_is_not_worth_a_new_connection() {
        for kind in [ConnectKind::Resolve, Refused, Reset, TimedOut, ConnectKind::Io] {
            assert!(kind.is_retryable(), "{kind:?}");
            assert!(Error::Connect(ConnectError::new(HOST, Tcp, kind, "x")).is_transient(), "{kind:?}");
        }
        assert!(!ConnectKind::Tls.is_retryable());
        assert!(!Error::Connect(ConnectError::new(HOST, Tls, ConnectKind::Tls, "x")).is_transient());
        // other errors: as before, apart from set-up errors that no retry can fix
        assert!(Error::Io(std::io::Error::other("x")).is_transient());
        assert!(!Error::Tls("x".into()).is_transient());
        assert!(!Error::Api { code: 2000, message: "x".into() }.is_transient());
        assert!(!Error::NotLoggedIn.is_transient());
    }
}
