//! TPM2 support for sealing the passphrase with `systemd-creds encrypt
//! --with-key=tpm2` (the `systemd` passphrase source).
//!
//! On Linux [`check`] looks at `/dev/tpmrm0` and `/dev/tpm0`, looks for
//! `systemd-creds` on `PATH`, and asks systemd itself: `systemd-analyze
//! has-tpm2` (systemd 257 and newer), or `systemd-creds has-tpm2` on older
//! systemd. The result is `yes` (fully usable), `partial` or `no`, with
//! human-readable reasons. Elsewhere it reports that systemd-creds is
//! Linux-only. Nothing here reads or writes secrets.

use serde::Serialize;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// TPM2 device nodes: the resource manager (TPM 2.0 only) and the raw device.
pub const DEVICES: [&str; 2] = ["/dev/tpmrm0", "/dev/tpm0"];
/// How long a `has-tpm2` query may take.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Overall TPM2 support, as `systemd-analyze has-tpm2` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tpm2Status {
    /// Fully usable: firmware, kernel driver, systemd and libraries.
    Yes,
    /// Some parts are present, others are missing.
    Partial,
    /// No usable TPM2 (or not Linux).
    No,
}

impl Tpm2Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Tpm2Status::Yes => "yes",
            Tpm2Status::Partial => "partial",
            Tpm2Status::No => "no",
        }
    }
}

impl fmt::Display for Tpm2Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One `+name` / `-name` line of the `has-tpm2` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Component {
    pub name: String,
    pub ok: bool,
    /// The line was indented below another one (the libraries under `libraries`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sub: bool,
}

/// Result of `systemd-analyze has-tpm2` or `systemd-creds has-tpm2`.
#[derive(Debug, Clone, Serialize)]
pub struct HasTpm2 {
    pub command: String,
    pub result: Tpm2Status,
    pub components: Vec<Component>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Device {
    pub path: String,
    pub present: bool,
}

/// What this machine offers for TPM2-sealed systemd credentials.
#[derive(Debug, Clone, Serialize)]
pub struct Tpm2Report {
    pub status: Tpm2Status,
    /// systemd-creds exists on this OS at all (Linux).
    pub linux: bool,
    pub devices: Vec<Device>,
    /// Where `systemd-creds` was found on `PATH`.
    pub systemd_creds: Option<String>,
    /// systemd's own verdict, if a `has-tpm2` query worked.
    pub has_tpm2: Option<HasTpm2>,
    /// One line: what the status means for the passphrase.
    pub summary: String,
    /// Reasons for missing parts, and hints.
    pub details: Vec<String>,
}

/// Access to the machine, so that the logic can be tested with fakes.
pub trait Probe: Send + Sync {
    /// The path exists (device node, file).
    fn exists(&self, path: &Path) -> bool;
    /// An executable named `program` in an absolute `PATH` directory.
    fn which(&self, program: &str) -> Option<PathBuf>;
    /// Standard output of `program args...`, or `None` if it could not run or timed out.
    fn run(&self, program: &Path, args: &[&str]) -> Option<String>;
}

/// The real machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Probe for System {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn which(&self, program: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        // Relative PATH entries are skipped: never run a program from the current directory.
        std::env::split_paths(&path).filter(|d| d.is_absolute()).map(|d| d.join(program)).find(|p| is_executable(p))
    }

    fn run(&self, program: &Path, args: &[&str]) -> Option<String> {
        let mut child = Command::new(program)
            .args(args)
            .env("SYSTEMD_COLORS", "0")
            .env("SYSTEMD_PAGER", "")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let deadline = Instant::now() + QUERY_TIMEOUT;
        // The output is a few lines, far below the pipe buffer: read it after exit.
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
        let mut out = String::new();
        child.stdout.take()?.take(64 * 1024).read_to_string(&mut out).ok()?;
        Some(out)
    }
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// TPM2 support of this machine.
pub fn check() -> Tpm2Report {
    if cfg!(target_os = "linux") {
        check_with(&System)
    } else {
        unsupported_os()
    }
}

/// The report for operating systems without systemd-creds.
pub fn unsupported_os() -> Tpm2Report {
    let summary = if cfg!(windows) {
        "systemd-creds TPM2 sealing is Linux-only. On Windows use Windows Credential Manager \
         (--crypto-pass-source keyring, set it with `pcloud-rs crypto keyring set`) or the \
         interactive prompt (--crypto-pass-source prompt)"
    } else {
        "systemd-creds TPM2 sealing is Linux-only. Use the OS keyring (--crypto-pass-source keyring, \
         set it with `pcloud-rs crypto keyring set`) or the interactive prompt (--crypto-pass-source prompt)"
    };
    Tpm2Report {
        status: Tpm2Status::No,
        linux: false,
        devices: Vec::new(),
        systemd_creds: None,
        has_tpm2: None,
        summary: summary.into(),
        details: Vec::new(),
    }
}

/// The Linux check against `probe`.
pub fn check_with(probe: &dyn Probe) -> Tpm2Report {
    let devices: Vec<Device> =
        DEVICES.iter().map(|d| Device { path: (*d).to_string(), present: probe.exists(Path::new(d)) }).collect();
    let creds = probe.which("systemd-creds");
    let mut has_tpm2 = None;
    // systemd 257 moved the query to systemd-analyze; older versions have it in systemd-creds.
    for (program, found) in [("systemd-analyze", probe.which("systemd-analyze")), ("systemd-creds", creds.clone())] {
        let Some(path) = found else { continue };
        if let Some((result, components)) = probe.run(&path, &["has-tpm2"]).as_deref().and_then(parse_has_tpm2) {
            has_tpm2 = Some(HasTpm2 { command: format!("{program} has-tpm2"), result, components });
            break;
        }
    }

    let rm = devices[0].present;
    let raw = devices[1].present;
    let mut details = Vec::new();
    if !rm && !raw {
        details.push(
            "no TPM device (/dev/tpmrm0, /dev/tpm0): there is no TPM, it is disabled in the firmware \
             settings, or its kernel driver is not loaded"
                .to_string(),
        );
    } else if !rm {
        details.push(
            "only /dev/tpm0, no /dev/tpmrm0: this is probably a TPM 1.2, which systemd-creds cannot use".to_string(),
        );
    }
    if creds.is_none() {
        details.push("systemd-creds is not installed (it is part of systemd 250 and newer)".to_string());
    }
    match &has_tpm2 {
        Some(h) => {
            for c in h.components.iter().filter(|c| !c.ok) {
                details.push(component_hint(c));
            }
        }
        None if creds.is_some() => details.push(
            "neither `systemd-analyze has-tpm2` (systemd 257+) nor `systemd-creds has-tpm2` gave an answer".to_string(),
        ),
        None => {}
    }

    let status = match &has_tpm2 {
        Some(h) if h.result == Tpm2Status::Yes && creds.is_none() => Tpm2Status::Partial,
        Some(h) => h.result,
        None if rm || raw => Tpm2Status::Partial,
        None => Tpm2Status::No,
    };
    let summary = match status {
        Tpm2Status::Yes => "TPM2 is usable: seal the passphrase with `systemd-creds encrypt --with-key=tpm2`".to_string(),
        Tpm2Status::Partial => "TPM2 is only partly usable for systemd-creds (see the details); \
                                `--with-key=host` works without it, or use --crypto-pass-source keyring or prompt"
            .to_string(),
        Tpm2Status::No => "no usable TPM2: use --crypto-pass-source keyring or --crypto-pass-source prompt \
                           (systemd-creds `--with-key=host` works without a TPM)"
            .to_string(),
    };
    Tpm2Report {
        status,
        linux: true,
        devices,
        systemd_creds: creds.map(|p| p.display().to_string()),
        has_tpm2,
        summary,
        details,
    }
}

fn component_hint(c: &Component) -> String {
    if c.sub {
        return format!("missing library: {}", c.name);
    }
    match c.name.as_str() {
        "firmware" => "firmware: no TPM2 reported by the firmware (enable TPM 2.0, fTPM or PTT in its settings)".into(),
        "driver" => "driver: no TPM2 kernel driver in use".into(),
        "system" => "system: this systemd was built without TPM2 support".into(),
        "subsystem" => "subsystem: the kernel's TPM2 subsystem (tpmrm) is missing".into(),
        "libraries" => "libraries: tpm2-tss libraries are missing (install the tpm2-tss / libtss2 packages)".into(),
        other => format!("{other}: not available"),
    }
}

/// Parse `has-tpm2` output: `yes`, `no` or `partial`, then `+name` / `-name`
/// lines (indented ones belong to the line above). `None` if the output is
/// not in that format (for example an older systemd without the verb).
pub fn parse_has_tpm2(out: &str) -> Option<(Tpm2Status, Vec<Component>)> {
    let text = strip_ansi(out);
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let result = match lines.next()?.trim() {
        "yes" => Tpm2Status::Yes,
        "partial" => Tpm2Status::Partial,
        "no" => Tpm2Status::No,
        _ => return None,
    };
    let components = lines
        .filter_map(|l| {
            let t = l.trim();
            let ok = match t.chars().next()? {
                '+' => true,
                '-' => false,
                _ => return None,
            };
            let name = t[1..].trim();
            (!name.is_empty()).then(|| Component { name: name.to_string(), ok, sub: l.starts_with(char::is_whitespace) })
        })
        .collect();
    Some((result, components))
}

/// Remove ANSI escape sequences (colours), in case systemd emits them anyway.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // CSI: parameters, then one final byte in '@'..='~'
            Some('[') => {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            // OSC: up to BEL or ESC '\'
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\u{7}' || (c == '\u{1b}' && chars.next_if_eq(&'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_colours() {
        assert_eq!(strip_ansi("\u{1b}[0;1;32myes\u{1b}[0m\n\u{1b}[32m+\u{1b}[0mfirmware"), "yes\n+firmware");
        assert_eq!(strip_ansi("\u{1b}]8;;file:///x\u{7}link\u{1b}]8;;\u{1b}\\ok"), "linkok");
    }
}
