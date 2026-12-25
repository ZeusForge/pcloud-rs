//! Secret wrappers and the passphrase file and credential loaders.
//!
//! Secret types zeroize on drop, implement neither `Display` nor `Clone`, and
//! their `Debug` output is always `[REDACTED]`.

use crate::error::CryptoError;
use std::fmt;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use zeroize::Zeroizing;

/// Secret byte string (password, passphrase, raw key bytes).
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(v: Vec<u8>) -> Self {
        SecretBytes(Zeroizing::new(v))
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Secret UTF-8 string (auth token, 2FA token).
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(s: String) -> Self {
        SecretString(Zeroizing::new(s))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub type AuthToken = SecretString;
pub type Password = SecretBytes;
pub type Passphrase = SecretBytes;

/// Maximum accepted passphrase size in bytes (passphrase files, new keyring entries).
pub const MAX_PASSPHRASE: usize = 4096;
/// Maximum accepted passphrase file size.
const MAX_PASSFILE: u64 = MAX_PASSPHRASE as u64;

/// Load the Crypto Folder passphrase from `path`.
///
/// Only one trailing `\n` (or `\r\n`) is stripped. Returns warnings (never
/// containing secret material) for insecure permissions or a foreign owner.
pub fn load_passphrase_file(path: &Path) -> Result<(Passphrase, Vec<String>), CryptoError> {
    read_passphrase(path, true).map_err(CryptoError::PassFile)
}

/// Load a passphrase from a systemd credential file (`$CREDENTIALS_DIRECTORY/...`).
///
/// Same rules as [`load_passphrase_file`], without the owner and mode
/// warnings: systemd creates these files read-only, owned by root, and grants
/// the service's user access itself.
pub fn load_credential_file(path: &Path) -> Result<Passphrase, CryptoError> {
    read_passphrase(path, false)
        .map(|(p, _)| p)
        .map_err(|e| CryptoError::PassSource(format!("systemd credential: {e}")))
}

fn read_passphrase(path: &Path, check_access: bool) -> Result<(Passphrase, Vec<String>), String> {
    // Only the Unix permission and owner checks below add warnings.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut warnings = Vec::new();
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    if check_access && meta.mode() & 0o077 != 0 {
        warnings.push(format!(
            "passphrase file {} has mode {:o}; it should be 0600",
            path.display(),
            meta.mode() & 0o7777
        ));
    }
    #[cfg(unix)]
    if check_access {
        if let Ok(me) = std::fs::metadata("/proc/self") {
            if me.uid() != meta.uid() {
                warnings.push(format!("passphrase file {} is not owned by the current user", path.display()));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = check_access;
    if meta.len() > MAX_PASSFILE {
        return Err(format!("{} is too large", path.display()));
    }
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE + 1));
    (&mut f)
        .take(MAX_PASSFILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
    let pass = normalize_passphrase(&buf).map_err(str::to_string)?;
    Ok((pass, warnings))
}

/// Apply the passphrase normalisation rules (strip one trailing newline,
/// reject empty / NUL-containing input) to raw bytes.
pub fn passphrase_from_bytes(raw: &[u8]) -> Result<Passphrase, CryptoError> {
    normalize_passphrase(raw).map_err(|e| CryptoError::PassFile(e.into()))
}

/// [`passphrase_from_bytes`] for any source: the error is a fixed message.
pub(crate) fn normalize_passphrase(raw: &[u8]) -> Result<Passphrase, &'static str> {
    let mut end = raw.len();
    if end > 0 && raw[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && raw[end - 1] == b'\r' {
            end -= 1;
        }
    }
    let p = &raw[..end];
    if p.is_empty() {
        return Err("passphrase is empty");
    }
    if p.contains(&0) {
        // The C client passes strlen(passphrase) to PBKDF2, so a NUL can never match.
        return Err("passphrase contains a NUL byte");
    }
    Ok(SecretBytes::new(p.to_vec()))
}
