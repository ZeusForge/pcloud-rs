//! Where the Crypto Folder passphrase comes from: `--crypto-pass-source
//! auto|prompt|keyring|systemd|file`.
//!
//! | Source    | Where the passphrase is                                             |
//! |-----------|---------------------------------------------------------------------|
//! | `prompt`  | typed at `Crypto Passphrase: ` on the terminal; kept in RAM only     |
//! | `keyring` | the OS keyring, service `pcloud-rs`, user `crypto-passphrase`        |
//! | `systemd` | `$CREDENTIALS_DIRECTORY/pcloud_crypto_pass`, a systemd credential    |
//! |           | (`LoadCredentialEncrypted=`, sealed with `systemd-creds`, ideally TPM2) |
//! | `file`    | a plaintext file: `--crypto-pass-file`, default `~/.pcloud_crypto_pass` |
//!
//! `auto` (the default) uses an explicit `--crypto-pass-file`; otherwise the
//! first of systemd → keyring → file → prompt that can provide the
//! passphrase ([`PassSource::AUTO_ORDER`]): the systemd credential if it
//! exists, the keyring entry if there is one, the default file if it exists,
//! and a prompt if stdin is a terminal.
//!
//! The passphrase is fetched only when the Crypto Folder is unlocked
//! ([`crate::ops::Client::ensure_unlocked`]), lives in zeroizing buffers and
//! is never logged; only the name of the source is.

pub mod keyring;
pub mod tpm2;

use self::keyring::{KeyringError, OsKeyring, SecretStore};
use self::tpm2::Tpm2Report;
use crate::error::{CryptoError, Result};
use crate::secret::{load_credential_file, load_passphrase_file, normalize_passphrase, Passphrase, MAX_PASSPHRASE};
use serde::Serialize;
use std::fmt;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Prompt for the passphrase.
pub const PROMPT: &str = "Crypto Passphrase: ";
/// Prompt to confirm a new passphrase.
pub const CONFIRM_PROMPT: &str = "Confirm Crypto Passphrase: ";
/// Name of the systemd credential (`LoadCredentialEncrypted=pcloud_crypto_pass`).
pub const CREDENTIAL: &str = "pcloud_crypto_pass";
/// Name of the default passphrase file in the home directory.
pub const DEFAULT_FILE: &str = ".pcloud_crypto_pass";
/// systemd credentials exist on this platform (Linux).
pub const SYSTEMD_SUPPORTED: bool = cfg!(target_os = "linux");

/// A value of `--crypto-pass-source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PassSource {
    Auto,
    Prompt,
    Keyring,
    Systemd,
    File,
}

impl PassSource {
    /// Every value, in `--help` order.
    pub const ALL: [PassSource; 5] =
        [PassSource::Auto, PassSource::Prompt, PassSource::Keyring, PassSource::Systemd, PassSource::File];
    /// The order in which `auto` tries the sources (after an explicit `--crypto-pass-file`).
    pub const AUTO_ORDER: [PassSource; 4] = [PassSource::Systemd, PassSource::Keyring, PassSource::File, PassSource::Prompt];

    pub fn as_str(self) -> &'static str {
        match self {
            PassSource::Auto => "auto",
            PassSource::Prompt => "prompt",
            PassSource::Keyring => "keyring",
            PassSource::Systemd => "systemd",
            PassSource::File => "file",
        }
    }

    /// One line for `--help`.
    pub fn help(self) -> &'static str {
        match self {
            PassSource::Auto => "systemd, then keyring, then file, then prompt; an explicit --crypto-pass-file wins",
            PassSource::Prompt => "ask \"Crypto Passphrase: \" on the terminal; kept in RAM only",
            PassSource::Keyring => "OS keyring entry pcloud-rs/crypto-passphrase (`pcloud-rs crypto keyring set`)",
            PassSource::Systemd => "systemd credential $CREDENTIALS_DIRECTORY/pcloud_crypto_pass (systemd-creds, TPM2; Linux)",
            PassSource::File => "plaintext file: --crypto-pass-file, default ~/.pcloud_crypto_pass",
        }
    }
}

impl fmt::Display for PassSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PassSource {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        PassSource::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| format!("unknown passphrase source {s:?} (expected auto, prompt, keyring, systemd or file)"))
    }
}

/// The home directory: `$HOME`, or `%USERPROFILE%` on Windows when HOME is unset.
pub fn home_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()));
    home.map(PathBuf::from)
}

/// `~/.pcloud_crypto_pass` (`.pcloud_crypto_pass` in the current directory without a home).
pub fn default_pass_file() -> PathBuf {
    home_dir().map_or_else(|| PathBuf::from(DEFAULT_FILE), |h| h.join(DEFAULT_FILE))
}

/// Asks a person for secrets.
pub trait Prompter: Send + Sync {
    /// Someone can answer: stdin is a terminal.
    fn interactive(&self) -> bool;
    /// Ask for a secret without echoing it.
    fn ask(&self, prompt: &str) -> std::io::Result<Zeroizing<String>>;
    /// Why nobody can be asked, when [`interactive`](Prompter::interactive) is false.
    fn why_not(&self) -> &str {
        "stdin is not a terminal"
    }
}

/// The terminal: interactive when stdin is a TTY; reads without echo with rpassword.
#[derive(Debug, Clone, Copy, Default)]
pub struct Terminal;

impl Prompter for Terminal {
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal()
    }
    fn ask(&self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
        rpassword::prompt_password(prompt).map(Zeroizing::new)
    }
}

/// Never asks, for the given reason (for example a daemon after startup).
#[derive(Debug, Clone, Copy)]
pub struct NoTerminal(pub &'static str);

impl Default for NoTerminal {
    fn default() -> Self {
        NoTerminal("stdin is not a terminal")
    }
}

impl Prompter for NoTerminal {
    fn interactive(&self) -> bool {
        false
    }
    fn ask(&self, _: &str) -> std::io::Result<Zeroizing<String>> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, self.0))
    }
    fn why_not(&self) -> &str {
        self.0
    }
}

/// Supplies the passphrase each time the Crypto Folder is unlocked.
pub trait PassphraseSource: Send + Sync {
    fn passphrase(&self) -> Result<Passphrase>;
}

/// A passphrase file, read at every unlock.
#[derive(Debug, Clone)]
pub struct PassFile(pub PathBuf);

impl PassphraseSource for PassFile {
    fn passphrase(&self) -> Result<Passphrase> {
        Ok(read_file(&self.0)?)
    }
}

fn read_file(path: &Path) -> std::result::Result<Passphrase, CryptoError> {
    let (pass, warnings) = load_passphrase_file(path)?;
    for w in warnings {
        tracing::warn!("{w}");
    }
    Ok(pass)
}

/// A passphrase obtained up front (pcloud-rs-fuse asks at startup, while it
/// can still use the terminal): handed to the first unlock and then dropped.
/// Later unlocks use `then`, if any.
pub struct Primed {
    first: Mutex<Option<Passphrase>>,
    then: Option<Box<dyn PassphraseSource>>,
}

impl Primed {
    pub fn new(pass: Passphrase, then: Option<Box<dyn PassphraseSource>>) -> Self {
        Primed { first: Mutex::new(Some(pass)), then }
    }
}

impl PassphraseSource for Primed {
    fn passphrase(&self) -> Result<Passphrase> {
        if let Some(p) = self.first.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Ok(p);
        }
        match &self.then {
            Some(s) => s.passphrase(),
            None => Err(CryptoError::PassSource(
                "the Crypto Folder passphrase entered at startup was already used; restart to enter it again".into(),
            )
            .into()),
        }
    }
}

/// What to do without a terminal.
fn non_interactive_hint() -> &'static str {
    if SYSTEMD_SUPPORTED {
        "Without a terminal, use --crypto-pass-source keyring (store it once with `pcloud-rs crypto keyring set`), \
         --crypto-pass-source systemd (a systemd credential, see `pcloud-rs crypto sources`) or --crypto-pass-file FILE"
    } else {
        "Without a terminal, use --crypto-pass-source keyring (store it once with `pcloud-rs crypto keyring set`) \
         or --crypto-pass-file FILE"
    }
}

fn no_terminal(why: &str) -> CryptoError {
    CryptoError::PassSource(format!("cannot ask for the Crypto Folder passphrase: {why}. {}", non_interactive_hint()))
}

fn read_error(e: std::io::Error) -> CryptoError {
    CryptoError::PassSource(format!("cannot read the Crypto Folder passphrase from the terminal: {e}"))
}

fn to_passphrase(raw: &[u8], what: &str) -> std::result::Result<Passphrase, CryptoError> {
    normalize_passphrase(raw).map_err(|e| CryptoError::PassSource(format!("{what}: {e}")))
}

/// Ask for a new passphrase to store, and unless `!confirm`, for it again.
/// Never echoes; refuses to run without a terminal.
pub fn ask_new_passphrase(prompter: &dyn Prompter, confirm: bool) -> Result<Zeroizing<String>> {
    if !prompter.interactive() {
        return Err(CryptoError::PassSource(format!(
            "cannot ask for the Crypto Folder passphrase: {} (run this in a terminal)",
            prompter.why_not()
        ))
        .into());
    }
    let pass = prompter.ask(PROMPT).map_err(read_error)?;
    drop(to_passphrase(pass.as_bytes(), "the Crypto Folder passphrase")?);
    if pass.len() > MAX_PASSPHRASE {
        return Err(CryptoError::PassSource(format!("the Crypto Folder passphrase is longer than {MAX_PASSPHRASE} bytes")).into());
    }
    if confirm {
        let again = prompter.ask(CONFIRM_PROMPT).map_err(read_error)?;
        if !bool::from(pass.as_bytes().ct_eq(again.as_bytes())) {
            return Err(CryptoError::PassSource("the passphrases do not match".into()).into());
        }
    }
    Ok(pass)
}

/// The passphrase source chosen with `--crypto-pass-source` and
/// `--crypto-pass-file`, and the environment it is looked up in.
#[derive(Clone)]
pub struct Resolver {
    source: PassSource,
    file: Option<PathBuf>,
    default_file: PathBuf,
    credentials_dir: Option<PathBuf>,
    keyring: Arc<dyn SecretStore>,
    prompter: Arc<dyn Prompter>,
    tpm2: Arc<dyn tpm2::Probe>,
    /// The prompt was shown; it is shown at most once.
    asked: Arc<AtomicBool>,
    /// The source of the last passphrase handed out.
    used: Arc<Mutex<Option<PassSource>>>,
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("source", &self.source)
            .field("file", &self.file)
            .field("default_file", &self.default_file)
            .field("credentials_dir", &self.credentials_dir)
            .finish_non_exhaustive()
    }
}

impl Resolver {
    /// The real environment: `$CREDENTIALS_DIRECTORY`, the OS keyring, the
    /// terminal and `~/.pcloud_crypto_pass`.
    pub fn new(source: PassSource, file: Option<PathBuf>) -> Self {
        Resolver {
            source,
            file,
            default_file: default_pass_file(),
            credentials_dir: std::env::var_os("CREDENTIALS_DIRECTORY").filter(|d| !d.is_empty()).map(PathBuf::from),
            keyring: Arc::new(OsKeyring::new()),
            prompter: Arc::new(Terminal),
            tpm2: Arc::new(tpm2::System),
            asked: Arc::new(AtomicBool::new(false)),
            used: Arc::default(),
        }
    }

    /// Use another default passphrase file.
    pub fn with_default_file(mut self, path: PathBuf) -> Self {
        self.default_file = path;
        self
    }
    /// Use another `$CREDENTIALS_DIRECTORY`.
    pub fn with_credentials_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.credentials_dir = dir;
        self
    }
    /// Use another keyring.
    pub fn with_keyring(mut self, keyring: Arc<dyn SecretStore>) -> Self {
        self.keyring = keyring;
        self
    }
    /// Use another prompter.
    pub fn with_prompter(mut self, prompter: Arc<dyn Prompter>) -> Self {
        self.prompter = prompter;
        self
    }
    /// Use another view of the machine for the TPM2 check.
    pub fn with_tpm2_probe(mut self, probe: Arc<dyn tpm2::Probe>) -> Self {
        self.tpm2 = probe;
        self
    }

    pub fn source(&self) -> PassSource {
        self.source
    }

    /// The same environment, restricted to `source`.
    pub fn pinned(&self, source: PassSource) -> Resolver {
        Resolver { source, ..self.clone() }
    }

    /// The same lookup, but never prompting; `why` says why (in errors).
    pub fn without_prompt(&self, why: &'static str) -> Resolver {
        Resolver { prompter: Arc::new(NoTerminal(why)), ..self.clone() }
    }

    /// The source of the last passphrase this lookup (or a copy of it) handed out.
    pub fn last_source(&self) -> Option<PassSource> {
        *self.used.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `--crypto-pass-file` goes with `--crypto-pass-source file` or `auto` only.
    pub fn check_flags(&self) -> std::result::Result<(), String> {
        match (self.source, &self.file) {
            (PassSource::Auto | PassSource::File, _) | (_, None) => Ok(()),
            (s, Some(_)) => Err(format!(
                "--crypto-pass-file cannot be used with --crypto-pass-source {s}; use --crypto-pass-source file (or auto)"
            )),
        }
    }

    /// The passphrase file: `--crypto-pass-file`, or the default.
    pub fn pass_file(&self) -> &Path {
        self.file.as_deref().unwrap_or(&self.default_file)
    }

    /// `$CREDENTIALS_DIRECTORY/pcloud_crypto_pass` (Linux, inside a systemd service).
    pub fn credential_path(&self) -> Option<PathBuf> {
        if !SYSTEMD_SUPPORTED {
            return None;
        }
        self.credentials_dir.as_ref().map(|d| d.join(CREDENTIAL))
    }

    /// Get the passphrase, and the source it came from (never `Auto`).
    /// Prompts only if the selected (or, for `auto`, the first available)
    /// source is the prompt.
    pub fn fetch(&self) -> Result<(PassSource, Passphrase)> {
        let pass = match self.source {
            PassSource::Auto => return self.fetch_auto(),
            PassSource::Prompt => self.read_prompt()?,
            PassSource::Keyring => self.read_keyring()?,
            PassSource::Systemd => self.read_systemd()?,
            PassSource::File => read_file(self.pass_file())?,
        };
        Ok((self.source, pass))
    }

    fn fetch_auto(&self) -> Result<(PassSource, Passphrase)> {
        if let Some(f) = &self.file {
            return Ok((PassSource::File, read_file(f)?));
        }
        let mut tried = Vec::new();
        match self.credential_path() {
            Some(c) if c.exists() => return Ok((PassSource::Systemd, load_credential_file(&c)?)),
            Some(_) => tried.push(format!("systemd: no {CREDENTIAL} in $CREDENTIALS_DIRECTORY")),
            None if SYSTEMD_SUPPORTED => tried.push("systemd: $CREDENTIALS_DIRECTORY is not set".to_string()),
            None => {}
        }
        // An unreachable keyring (no D-Bus session yet, locked) may work later.
        let mut keyring_down = false;
        match self.keyring.get() {
            Ok(Some(s)) => return Ok((PassSource::Keyring, to_passphrase(s.as_bytes(), "the OS keyring entry")?)),
            Ok(None) => tried.push("keyring: no entry".to_string()),
            Err(e) => {
                tracing::info!("OS keyring skipped: {e}");
                keyring_down = matches!(e, KeyringError::Unavailable(_));
                tried.push(format!("keyring: {e}"));
            }
        }
        if self.default_file.exists() {
            return Ok((PassSource::File, read_file(&self.default_file)?));
        }
        tried.push(format!("file: no {}", self.default_file.display()));
        if self.prompter.interactive() {
            return Ok((PassSource::Prompt, self.read_prompt()?));
        }
        tried.push(format!("prompt: {}", self.prompter.why_not()));
        let msg = format!("no Crypto Folder passphrase found ({}). {}", tried.join("; "), non_interactive_hint());
        Err(if keyring_down { CryptoError::KeyringUnavailable(msg) } else { CryptoError::PassSource(msg) }.into())
    }

    fn read_prompt(&self) -> std::result::Result<Passphrase, CryptoError> {
        if !self.prompter.interactive() {
            return Err(no_terminal(self.prompter.why_not()));
        }
        if self.asked.swap(true, Ordering::SeqCst) {
            return Err(CryptoError::PassSource(
                "the Crypto Folder passphrase was already asked for once; run the command again".into(),
            ));
        }
        let typed = self.prompter.ask(PROMPT).map_err(read_error)?;
        to_passphrase(typed.as_bytes(), "the Crypto Folder passphrase")
    }

    fn read_keyring(&self) -> std::result::Result<Passphrase, CryptoError> {
        match self.keyring.get() {
            Ok(Some(s)) => to_passphrase(s.as_bytes(), "the OS keyring entry"),
            Ok(None) => Err(CryptoError::PassSource(format!(
                "no Crypto Folder passphrase in the OS keyring ({}, service {:?}, user {:?}); \
                 store it with `pcloud-rs crypto keyring set`",
                self.keyring.backend(),
                keyring::SERVICE,
                keyring::USER
            ))),
            Err(KeyringError::Unavailable(m)) => Err(CryptoError::KeyringUnavailable(m)),
            Err(e) => Err(CryptoError::PassSource(e.to_string())),
        }
    }

    fn read_systemd(&self) -> std::result::Result<Passphrase, CryptoError> {
        if !SYSTEMD_SUPPORTED {
            return Err(CryptoError::PassSource(format!("--crypto-pass-source systemd: {}", tpm2::unsupported_os().summary)));
        }
        let why = match self.credential_path() {
            Some(c) if c.exists() => return load_credential_file(&c),
            Some(_) => format!("$CREDENTIALS_DIRECTORY has no credential {CREDENTIAL}"),
            None => "$CREDENTIALS_DIRECTORY is not set (systemd sets it only for services with LoadCredentialEncrypted=)"
                .to_string(),
        };
        let t = tpm2::check_with(&*self.tpm2);
        Err(CryptoError::PassSource(format!(
            "--crypto-pass-source systemd: {why}. Seal the passphrase with `systemd-creds encrypt --with-key=tpm2` \
             and add LoadCredentialEncrypted={CREDENTIAL} to the unit (see pcloud-rs.service). TPM2: {} ({}). \
             Or use --crypto-pass-source keyring or --crypto-pass-source prompt instead",
            t.status, t.summary
        )))
    }

    /// The `crypto sources` report: every source, whether it is supported and
    /// available here, what this lookup would use, and TPM2 support. Never
    /// contains a passphrase.
    pub fn report(&self) -> SourcesReport {
        let sources = vec![self.prompt_info(), self.keyring_info(), self.systemd_info(), self.file_info()];
        let available = |s: PassSource| sources.iter().any(|i| i.source == s && i.available);
        let would_use = match self.source {
            PassSource::Auto if self.file.is_some() => available(PassSource::File).then_some(PassSource::File),
            PassSource::Auto => PassSource::AUTO_ORDER.into_iter().find(|s| available(*s)),
            s => available(s).then_some(s),
        };
        let tpm2 = if SYSTEMD_SUPPORTED { tpm2::check_with(&*self.tpm2) } else { tpm2::unsupported_os() };
        SourcesReport { selected: self.source, auto_order: PassSource::AUTO_ORDER, would_use, sources, tpm2 }
    }

    fn prompt_info(&self) -> SourceInfo {
        let ready = self.prompter.interactive();
        SourceInfo {
            source: PassSource::Prompt,
            supported: true,
            available: ready,
            state: if ready { "ready" } else { "no terminal" },
            location: None,
            detail: if ready {
                format!("asks {PROMPT:?} when unlocking; kept in RAM only, never stored")
            } else {
                format!("{}, so nobody can be asked here", self.prompter.why_not())
            },
        }
    }

    fn keyring_info(&self) -> SourceInfo {
        let location = Some(format!("{}: service {:?}, user {:?}", self.keyring.backend(), keyring::SERVICE, keyring::USER));
        let (supported, available, state, detail) = match self.keyring.get() {
            Ok(Some(secret)) => {
                drop(secret);
                (true, true, "stored", "a passphrase is stored (remove it with `pcloud-rs crypto keyring delete`)".to_string())
            }
            Ok(None) => (true, false, "not stored", "store it with `pcloud-rs crypto keyring set`".to_string()),
            Err(KeyringError::Unsupported) => (false, false, "unsupported", KeyringError::Unsupported.to_string()),
            Err(e) => (true, false, "unavailable", e.to_string()),
        };
        SourceInfo { source: PassSource::Keyring, supported, available, state, location, detail }
    }

    fn systemd_info(&self) -> SourceInfo {
        let mut info = SourceInfo {
            source: PassSource::Systemd,
            supported: SYSTEMD_SUPPORTED,
            available: false,
            state: "missing",
            location: Some(format!("$CREDENTIALS_DIRECTORY/{CREDENTIAL}")),
            detail: String::new(),
        };
        if !SYSTEMD_SUPPORTED {
            info.state = "unsupported";
            info.location = None;
            info.detail = "systemd credentials are Linux-only".to_string();
            return info;
        }
        match self.credential_path() {
            Some(c) => {
                info.location = Some(c.display().to_string());
                if c.is_file() {
                    info.available = true;
                    info.state = "present";
                    info.detail = format!("passed by systemd (LoadCredentialEncrypted={CREDENTIAL})");
                } else {
                    info.detail = format!("this service has no credential {CREDENTIAL}");
                }
            }
            None => {
                info.detail = format!(
                    "only set inside a systemd service with LoadCredentialEncrypted={CREDENTIAL}; \
                     seal it with `systemd-creds encrypt --with-key=tpm2` (TPM2 support below)"
                );
            }
        }
        info
    }

    fn file_info(&self) -> SourceInfo {
        let path = self.pass_file();
        let mut info = SourceInfo {
            source: PassSource::File,
            supported: true,
            available: false,
            state: "missing",
            location: Some(path.display().to_string()),
            detail: "plaintext on disk, opt-in: prefer prompt, keyring or systemd".to_string(),
        };
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() => {
                info.available = true;
                info.state = "present";
                info.detail = "plaintext passphrase file".to_string();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if m.mode() & 0o077 != 0 {
                        info.detail = format!("plaintext passphrase file with mode {:o}; it should be 0600", m.mode() & 0o7777);
                    }
                }
            }
            Ok(_) => {
                info.state = "invalid";
                info.detail = "not a regular file".to_string();
            }
            Err(_) => {}
        }
        info
    }
}

impl PassphraseSource for Resolver {
    fn passphrase(&self) -> Result<Passphrase> {
        let (source, pass) = self.fetch()?;
        tracing::info!(source = source.as_str(), "Crypto Folder passphrase source");
        *self.used.lock().unwrap_or_else(|e| e.into_inner()) = Some(source);
        Ok(pass)
    }
}

/// One passphrase source in [`SourcesReport`].
#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    pub source: PassSource,
    /// Works on this platform and build.
    pub supported: bool,
    /// Can provide the passphrase right now.
    pub available: bool,
    /// Short state: `ready`, `no terminal`, `stored`, `not stored`,
    /// `present`, `missing`, `invalid`, `unavailable` or `unsupported`.
    pub state: &'static str,
    /// Where it is looked up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Explanation or next step.
    pub detail: String,
}

/// Output of `pcloud-rs crypto sources`.
#[derive(Debug, Clone, Serialize)]
pub struct SourcesReport {
    /// The `--crypto-pass-source` in effect.
    pub selected: PassSource,
    /// The order `auto` tries.
    pub auto_order: [PassSource; 4],
    /// The source an unlock would use now (`None`: none is available).
    pub would_use: Option<PassSource>,
    pub sources: Vec<SourceInfo>,
    pub tpm2: Tpm2Report,
}
