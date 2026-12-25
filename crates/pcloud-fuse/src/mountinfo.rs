//! `/proc/self/mountinfo` parsing (proc(5)) for the refuse-to-start check:
//! never mount over a live mount (e.g. the C `pcloudcc` on ~/pCloudDrive) or
//! a stale FUSE mount ("Transport endpoint is not connected").

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

/// One line of mountinfo (the fields we use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub source: String,
}

/// Undo the octal escapes the kernel writes for space, tab, newline and
/// backslash (`\040`, `\011`, `\012`, `\134`) in mountinfo fields.
pub fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' && i + 4 <= field.len() && field[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = field[i + 1..i + 4].iter().fold(0u32, |acc, c| acc * 8 + u32::from(c - b'0'));
            if let Ok(b) = u8::try_from(v) {
                out.push(b);
                i += 4;
                continue;
            }
        }
        out.push(field[i]);
        i += 1;
    }
    out
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(&unescape(b)).into_owned()
}

/// Parse one mountinfo line: `id parent major:minor root mountpoint opts [optional...] - fstype source superopts`.
pub fn parse_line(line: &[u8]) -> Option<MountEntry> {
    let fields: Vec<&[u8]> = line.split(|&c| c == b' ').filter(|f| !f.is_empty()).collect();
    if fields.len() < 9 {
        return None;
    }
    let sep = fields.iter().skip(6).position(|f| *f == b"-")? + 6;
    let fs_type = fields.get(sep + 1)?;
    let source = fields.get(sep + 2)?;
    Some(MountEntry {
        mount_point: PathBuf::from(OsString::from_vec(unescape(fields[4]))),
        fs_type: lossy(fs_type),
        source: lossy(source),
    })
}

/// Parse a whole mountinfo file; malformed lines are skipped.
pub fn parse(text: &[u8]) -> Vec<MountEntry> {
    text.split(|&c| c == b'\n').filter_map(parse_line).collect()
}

/// The (top-most) mount whose mount point is exactly `path`.
pub fn find_mount<'a>(mounts: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    mounts.iter().rev().find(|m| m.mount_point == path)
}

#[derive(Debug)]
pub enum MountCheckError {
    NotFound(PathBuf),
    NotADirectory(PathBuf),
    /// A dead FUSE mount: stat fails with ENOTCONN.
    Stale(PathBuf),
    AlreadyMounted(MountEntry),
    Io(PathBuf, io::Error),
}

impl fmt::Display for MountCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MountCheckError::NotFound(p) => write!(f, "mount point {} does not exist", p.display()),
            MountCheckError::NotADirectory(p) => write!(f, "mount point {} is not a directory", p.display()),
            MountCheckError::Stale(p) => write!(
                f,
                "{} is a stale FUSE mount (transport endpoint is not connected); clean it up with `fusermount3 -u {}`",
                p.display(),
                p.display()
            ),
            MountCheckError::AlreadyMounted(m) => write!(
                f,
                "{} is already mounted ({} from {}); refusing to mount over it",
                m.mount_point.display(),
                m.fs_type,
                m.source
            ),
            MountCheckError::Io(p, e) => write!(f, "cannot check mount point {}: {e}", p.display()),
        }
    }
}

impl std::error::Error for MountCheckError {}

/// Check `path` against the current `/proc/self/mountinfo`; see [`check_mountpoint_with`].
pub fn check_mountpoint(path: &Path) -> Result<PathBuf, MountCheckError> {
    let text = std::fs::read("/proc/self/mountinfo").map_err(|e| MountCheckError::Io(PathBuf::from("/proc/self/mountinfo"), e))?;
    check_mountpoint_with(path, &text)
}

/// `path` must be an existing directory that is not itself a mount point.
/// Returns its canonical form. Mounting elsewhere (e.g. a test directory
/// while the C client owns ~/pCloudDrive) is fine.
pub fn check_mountpoint_with(path: &Path, mountinfo: &[u8]) -> Result<PathBuf, MountCheckError> {
    let mounts = parse(mountinfo);
    let abs = std::path::absolute(path).map_err(|e| MountCheckError::Io(path.to_path_buf(), e))?;
    // the literal path first: a dead FUSE mount cannot be canonicalized
    if let Some(m) = find_mount(&mounts, &abs) {
        return Err(MountCheckError::AlreadyMounted(m.clone()));
    }
    match std::fs::metadata(&abs) {
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => return Err(MountCheckError::Stale(abs)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(MountCheckError::NotFound(abs)),
        Err(e) => return Err(MountCheckError::Io(abs, e)),
        Ok(m) if !m.is_dir() => return Err(MountCheckError::NotADirectory(abs)),
        Ok(_) => {}
    }
    let canon = std::fs::canonicalize(&abs).map_err(|e| MountCheckError::Io(abs.clone(), e))?;
    if let Some(m) = find_mount(&mounts, &canon) {
        return Err(MountCheckError::AlreadyMounted(m.clone()));
    }
    Ok(canon)
}

/// Whether `path` (canonical) is currently a mount point.
pub fn is_mounted(path: &Path) -> bool {
    std::fs::read("/proc/self/mountinfo").map(|t| find_mount(&parse(&t), path).is_some()).unwrap_or(false)
}
