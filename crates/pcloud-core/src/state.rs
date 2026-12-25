//! Local state: `$XDG_STATE_HOME/pcloudcc-rs` (default `~/.local/state/pcloudcc-rs`),
//! directory mode 0700, files 0600, atomic writes. Holds `token`, `deviceid`,
//! `apiserver`. Never reads pcloudcc's `~/.pcloud/data.db`.

use crate::error::{Error, Result};
use crate::secret::AuthToken;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct StateDir {
    dir: PathBuf,
}

impl StateDir {
    pub fn default_path() -> Result<PathBuf> {
        if let Some(x) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(x).join("pcloudcc-rs"));
        }
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
        // Windows normally sets USERPROFILE rather than HOME.
        #[cfg(windows)]
        let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()));
        let home = home.ok_or_else(|| Error::State("HOME is not set".into()))?;
        Ok(PathBuf::from(home).join(".local/state/pcloudcc-rs"))
    }

    pub fn open(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(d) => d,
            None => Self::default_path()?,
        };
        Ok(StateDir { dir })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    fn ensure(&self) -> Result<()> {
        fs::create_dir_all(&self.dir).map_err(|e| Error::State(format!("{}: {e}", self.dir.display())))?;
        #[cfg(unix)]
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::State(format!("{}: {e}", self.dir.display())))?;
        Ok(())
    }

    fn read(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        let p = self.dir.join(name);
        match fs::read(&p) {
            Ok(b) => {
                let s = String::from_utf8(b).map_err(|_| Error::State(format!("{name}: not UTF-8")))?;
                Ok(Some(Zeroizing::new(s.trim().to_string())))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::State(format!("{}: {e}", p.display()))),
        }
    }

    fn write(&self, name: &str, value: &str) -> Result<()> {
        self.ensure()?;
        let tmp = self.dir.join(format!(".{name}.tmp"));
        let dst = self.dir.join(name);
        let _ = fs::remove_file(&tmp);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&tmp)
            .map_err(|e| Error::State(format!("{}: {e}", tmp.display())))?;
        f.write_all(value.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &dst).map_err(|e| Error::State(format!("{}: {e}", dst.display())))?;
        Ok(())
    }

    pub fn token(&self) -> Result<Option<AuthToken>> {
        Ok(self.read("token")?.filter(|s| !s.is_empty()).map(|s| AuthToken::new(s.to_string())))
    }
    pub fn save_token(&self, t: &AuthToken) -> Result<()> {
        self.write("token", t.expose())
    }
    pub fn has_token(&self) -> bool {
        self.dir.join("token").exists()
    }

    /// The device id, created on first use.
    pub fn device_id(&self) -> Result<String> {
        if let Some(d) = self.read("deviceid")? {
            if d.len() == 32 && d.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Ok(d.to_string());
            }
        }
        let d = crate::auth::new_device_id();
        self.write("deviceid", &d)?;
        Ok(d)
    }

    pub fn api_server(&self) -> Result<Option<String>> {
        Ok(self.read("apiserver")?.map(|s| s.to_string()).filter(|s| valid_host(s)))
    }
    pub fn save_api_server(&self, host: &str) -> Result<()> {
        if !valid_host(host) {
            return Err(Error::State(format!("refusing to save invalid API host {host:?}")));
        }
        self.write("apiserver", host)
    }
}

/// Hostname sanity check for server-provided API hosts.
pub fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
        && !h.starts_with('.')
        && !h.starts_with('-')
}
