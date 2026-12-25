//! The OS keyring entry holding the Crypto Folder passphrase: service
//! `pcloud-rs`, user `crypto-passphrase`.
//!
//! * Linux: the Secret Service (GNOME Keyring, KeePassXC, KWallet) on the
//!   session D-Bus, through zbus (pure Rust, no libdbus).
//! * Windows: Credential Manager (a generic credential).
//! * macOS: the login Keychain.
//!
//! Values read from the keyring are returned in zeroizing buffers and never
//! appear in errors or logs. Every call gives up after [`TIMEOUT`]: a locked
//! keyring may wait for an unlock dialog that a headless session never shows.

use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

/// Keyring service name.
pub const SERVICE: &str = "pcloud-rs";
/// Keyring user (account) name.
pub const USER: &str = "crypto-passphrase";
/// This build has an OS keyring backend.
pub const SUPPORTED: bool = cfg!(any(target_os = "linux", windows, target_os = "macos"));
/// How long a keyring call may take (including an unlock dialog).
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// Name of the OS keyring backend.
#[cfg(target_os = "linux")]
pub const BACKEND: &str = "Secret Service";
#[cfg(windows)]
pub const BACKEND: &str = "Windows Credential Manager";
#[cfg(target_os = "macos")]
pub const BACKEND: &str = "macOS Keychain";
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub const BACKEND: &str = "no OS keyring";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyringError {
    #[error("there is no OS keyring on this platform; use --crypto-pass-source prompt or --crypto-pass-file FILE")]
    Unsupported,
    /// The keyring cannot be used right now (no session bus or keyring
    /// service, locked, access denied); this may be temporary.
    #[error("{0}")]
    Unavailable(String),
    /// The keyring refused the operation or holds an unusable entry.
    #[error("{0}")]
    Failed(String),
}

/// Storage for the passphrase: the OS keyring ([`OsKeyring`]), or a fake in tests.
pub trait SecretStore: Send + Sync {
    /// Human-readable backend name.
    fn backend(&self) -> &str;
    /// The stored passphrase, or `None` if there is no entry.
    fn get(&self) -> Result<Option<Zeroizing<String>>, KeyringError>;
    /// Store the passphrase, replacing an existing entry.
    fn set(&self, secret: &str) -> Result<(), KeyringError>;
    /// Remove the entry; `false` if there was none.
    fn delete(&self) -> Result<bool, KeyringError>;
}

/// The OS keyring entry `pcloud-rs` / `crypto-passphrase`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsKeyring;

impl OsKeyring {
    pub fn new() -> Self {
        OsKeyring
    }
}

impl SecretStore for OsKeyring {
    fn backend(&self) -> &str {
        BACKEND
    }
    fn get(&self) -> Result<Option<Zeroizing<String>>, KeyringError> {
        with_timeout("reading", os::get)
    }
    fn set(&self, secret: &str) -> Result<(), KeyringError> {
        let secret = Zeroizing::new(secret.to_string());
        with_timeout("storing", move || os::set(&secret))
    }
    fn delete(&self) -> Result<bool, KeyringError> {
        with_timeout("deleting", os::delete)
    }
}

/// Run a keyring call on its own thread and wait at most [`TIMEOUT`]. A call
/// that times out keeps running in the background; whatever it returns
/// later is dropped (and zeroized).
fn with_timeout<T: Send + 'static>(
    what: &'static str,
    call: impl FnOnce() -> Result<T, KeyringError> + Send + 'static,
) -> Result<T, KeyringError> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("keyring".into())
        .spawn(move || {
            let _ = tx.send(call());
        })
        .map_err(|e| KeyringError::Unavailable(format!("{BACKEND}: cannot start a thread: {e}")))?;
    match rx.recv_timeout(TIMEOUT) {
        Ok(r) => r,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(KeyringError::Unavailable(format!(
            "{BACKEND} did not answer within {} s while {what} the passphrase (locked, waiting for an unlock dialog?)",
            TIMEOUT.as_secs()
        ))),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(KeyringError::Failed(format!("{BACKEND}: the call failed"))),
    }
}

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
mod os {
    use super::{KeyringError, BACKEND, SERVICE, USER};
    use ::keyring::{Entry, Error as E};
    use zeroize::Zeroizing;

    fn entry() -> Result<Entry, KeyringError> {
        Entry::new(SERVICE, USER).map_err(map_err)
    }

    pub(super) fn get() -> Result<Option<Zeroizing<String>>, KeyringError> {
        match entry()?.get_password() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(E::NoEntry) => Ok(None),
            Err(e) => Err(map_err(e)),
        }
    }

    pub(super) fn set(secret: &str) -> Result<(), KeyringError> {
        entry()?.set_password(secret).map_err(map_err)
    }

    pub(super) fn delete() -> Result<bool, KeyringError> {
        match entry()?.delete_credential() {
            Ok(()) => Ok(true),
            Err(E::NoEntry) => Ok(false),
            Err(e) => Err(map_err(e)),
        }
    }

    /// Never formats the error with `Debug`: `BadEncoding` carries the stored bytes.
    fn map_err(e: E) -> KeyringError {
        match e {
            E::PlatformFailure(err) => KeyringError::Unavailable(format!("{BACKEND} is not available: {err}")),
            E::NoStorageAccess(err) => KeyringError::Unavailable(format!("{BACKEND} refused access (locked?): {err}")),
            E::NoEntry => KeyringError::Failed(format!("no {BACKEND} entry")),
            E::BadEncoding(bytes) => {
                drop(Zeroizing::new(bytes));
                KeyringError::Failed(format!("the {BACKEND} entry is not valid UTF-8"))
            }
            E::TooLong(name, limit) => KeyringError::Failed(format!("the {name} is longer than the {BACKEND} limit of {limit}")),
            E::Invalid(name, reason) => KeyringError::Failed(format!("invalid {name} for {BACKEND}: {reason}")),
            E::Ambiguous(items) => KeyringError::Failed(format!(
                "{} {BACKEND} entries match service {SERVICE:?}, user {USER:?}; remove the extra ones with your keyring manager",
                items.len()
            )),
            other => KeyringError::Failed(format!("{BACKEND}: {other}")),
        }
    }
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
mod os {
    use super::KeyringError;
    use zeroize::Zeroizing;

    pub(super) fn get() -> Result<Option<Zeroizing<String>>, KeyringError> {
        Err(KeyringError::Unsupported)
    }
    pub(super) fn set(_: &str) -> Result<(), KeyringError> {
        Err(KeyringError::Unsupported)
    }
    pub(super) fn delete() -> Result<bool, KeyringError> {
        Err(KeyringError::Unsupported)
    }
}

/// An in-memory [`SecretStore`] for tests and dry runs: never touches the OS keyring.
#[derive(Default)]
pub struct MemoryKeyring {
    secret: Mutex<Option<Zeroizing<String>>>,
    unavailable: Option<String>,
}

impl MemoryKeyring {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
    /// A store holding `secret`.
    pub fn with_secret(secret: &str) -> Self {
        MemoryKeyring { secret: Mutex::new(Some(Zeroizing::new(secret.to_string()))), unavailable: None }
    }
    /// A store that fails every operation with [`KeyringError::Unavailable`].
    pub fn unavailable(reason: &str) -> Self {
        MemoryKeyring { secret: Mutex::new(None), unavailable: Some(reason.to_string()) }
    }
    /// Whether a secret is stored.
    pub fn is_stored(&self) -> bool {
        self.lock().is_some()
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Zeroizing<String>>> {
        self.secret.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn check(&self) -> Result<(), KeyringError> {
        match &self.unavailable {
            Some(r) => Err(KeyringError::Unavailable(r.clone())),
            None => Ok(()),
        }
    }
}

impl SecretStore for MemoryKeyring {
    fn backend(&self) -> &str {
        "memory"
    }
    fn get(&self) -> Result<Option<Zeroizing<String>>, KeyringError> {
        self.check()?;
        Ok(self.lock().as_ref().map(|s| Zeroizing::new(s.to_string())))
    }
    fn set(&self, secret: &str) -> Result<(), KeyringError> {
        self.check()?;
        *self.lock() = Some(Zeroizing::new(secret.to_string()));
        Ok(())
    }
    fn delete(&self) -> Result<bool, KeyringError> {
        self.check()?;
        Ok(self.lock().take().is_some())
    }
}
