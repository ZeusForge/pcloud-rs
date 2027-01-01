//! The pCloud FUSE filesystem.
//!
//! [`PcloudFs`] implements every operation as a `do_*` method returning
//! `Result<_, Errno>`; the [`fuser::Filesystem`] impl at the bottom only
//! converts arguments, replies, and turns a panic into `EIO`.
//!
//! * Reads: verified range reads ([`Client::read_range`]) in 512 KiB blocks,
//!   cached in the bounded [`ReadCache`], with per-handle sequential readahead.
//! * Writes: a file's content is buffered locally ([`WriteBuf`]) and uploaded
//!   (plain, or encrypted inside the Crypto Folder) on flush/fsync/close.
//!   `O_TRUNC` arrives as `setattr(size = 0)`; new files are uploaded on close,
//!   so `touch` creates an empty file.
//! * Policy follows the C client (pfs.c): `EXDEV` across the Crypto Folder
//!   boundary, `EACCES` for backup folders, `EPERM` for the Crypto Folder root
//!   and special folders, `ENOTEMPTY` for non-empty folders.
//! * With the Crypto Folder locked (or `--no-crypto`), anything inside it is
//!   `EACCES` and nothing in it is listed or decrypted.
//!
//! Locking order: `files` → a file's `w` → `refs` / `table` / `handles` /
//! `cache` / `quota` / `gate`. Only a file's own `w` (and `fetch`) lock is
//! held across network I/O, which serialises that file's loads and uploads.

use crate::inodes::{InodeTable, LocalAttr, Node, Remote, ROOT_INO};
use crate::readcache::{Block, BlockKey, ReadCache, BLOCK};
use crate::writebuf::WriteBuf;
use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Forget, Generation, INodeNo, KernelConfig, LockOwner,
    Mode, OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen,
    ReplyStatfs, ReplyWrite, ReplyXattr, Request, SecurityContext, SetAttr, TimeOrNow, WriteFlags,
};
use pcloud_core::api::DeleteGuard;
use pcloud_core::meta::{flags, Entry};
use pcloud_core::ops::write::check_name;
use pcloud_core::ops::{find_by_name, Client, MovePlan, RangeReader};
use pcloud_core::{CryptoError, Error, FileId, FolderId};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Longest name statfs reports (C client: f_namemax = 1024).
pub const NAME_MAX: u32 = 1024;
/// Block size reported by stat/statfs.
pub const FS_BLOCK: u32 = 4096;
const QUOTA_TTL: Duration = Duration::from_secs(60);
/// After a transient unlock failure, wait this long before trying again.
const UNLOCK_RETRY: Duration = Duration::from_secs(30);
/// Readahead cap, in blocks (8 × 512 KiB = 4 MiB).
const MAX_READAHEAD: u64 = 8;
/// Partial loads (truncate to a smaller size) read this much per request.
const LOAD_CHUNK: u64 = 4 << 20;

#[derive(Clone, Debug)]
pub struct FsConfig {
    pub read_only: bool,
    /// False with `--no-crypto`: the Crypto Folder stays locked (`EACCES`).
    pub crypto: bool,
    /// Kernel entry/attribute TTL, and the directory listing TTL.
    pub ttl: Duration,
    /// Read cache capacity in bytes (0 disables the cache and readahead).
    pub cache_bytes: usize,
    /// Private (0700) directory for write buffers that outgrow `mem_limit`.
    pub spool_dir: PathBuf,
    /// Dirty bytes kept in memory per file before spilling to `spool_dir`.
    pub mem_limit: usize,
    pub uid: u32,
    pub gid: u32,
}

impl FsConfig {
    pub fn new(spool_dir: PathBuf) -> Self {
        let (uid, gid) = current_ids();
        FsConfig {
            read_only: false,
            crypto: true,
            ttl: Duration::from_secs(5),
            cache_bytes: 64 << 20,
            spool_dir,
            mem_limit: 8 << 20,
            uid,
            gid,
        }
    }
}

/// Effective uid/gid of this process (owner of `/proc/self`), without libc calls.
pub fn current_ids() -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| (m.uid(), m.gid())).unwrap_or((0, 0))
}

/// statfs values (C client parity: 4096-byte blocks from the account quota).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirItem {
    pub ino: u64,
    pub kind: FileType,
    pub name: String,
}

enum Gate {
    Open,
    Failed { permanent: bool, at: Instant },
}

/// Per-file state of files in use, by inode.
type FileMap = Mutex<HashMap<u64, Arc<FileState>>>;

/// Watches files being written. It stays usable after the filesystem has
/// moved into the FUSE session: shutdown waits while [`pending`](Self::pending)
/// is non-zero and reports [`unsaved`](Self::unsaved) files when it gives up.
#[derive(Clone)]
pub struct DirtyWatch(Arc<FileMap>);

impl DirtyWatch {
    /// Files with changes not uploaded yet (one being written or uploaded right now counts).
    pub fn unsaved(&self) -> usize {
        dirty_in(&self.0).len()
    }

    /// Files open for writing or with unsaved changes: closing them may still upload.
    pub fn pending(&self) -> usize {
        snapshot(&self.0).iter().filter(|(_, f)| f.pending()).count()
    }
}

fn snapshot(files: &FileMap) -> Vec<(u64, Arc<FileState>)> {
    lock(files).iter().map(|(&i, f)| (i, f.clone())).collect()
}

/// Inodes with dirty content.
fn dirty_in(files: &FileMap) -> Vec<u64> {
    let mut v: Vec<u64> = snapshot(files).into_iter().filter(|(_, f)| f.dirty()).map(|(i, _)| i).collect();
    v.sort_unstable();
    v
}

#[derive(Default)]
struct FileState {
    /// Serialises remote block fetches of this file (readers then hit the cache).
    fetch: Mutex<()>,
    w: Mutex<WriteState>,
    refs: Mutex<Refs>,
}

impl FileState {
    /// Without waiting: `Some(f(state))`, or `None` while a thread holds it
    /// (writing, loading or uploading the file).
    fn peek<R>(&self, f: impl FnOnce(&WriteState) -> R) -> Option<R> {
        match self.w.try_lock() {
            Ok(w) => Some(f(&w)),
            Err(TryLockError::Poisoned(p)) => Some(f(p.get_ref())),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// Changes not uploaded yet; a file in use right now counts.
    fn dirty(&self) -> bool {
        self.peek(|w| w.dirty && !w.unlinked).unwrap_or(true)
    }

    /// Open for writing or dirty (and not deleted).
    fn pending(&self) -> bool {
        let writers = lock(&self.refs).writers;
        self.peek(|w| !w.unlinked && (w.dirty || writers > 0)).unwrap_or(true)
    }
}

#[derive(Default)]
struct Refs {
    handles: u32,
    writers: u32,
}

#[derive(Default)]
struct WriteState {
    /// The file's full content while it is loaded for writing.
    buf: Option<WriteBuf>,
    /// Content differs from the server.
    dirty: bool,
    /// mtime to upload with (set via utimens/setattr on a modified file).
    pending_mtime: Option<u64>,
    /// Deleted or replaced: never upload.
    unlinked: bool,
}

enum HandleKind {
    File { write: bool },
    Dir { items: Arc<Vec<DirItem>> },
}

struct Handle {
    ino: u64,
    kind: HandleKind,
    read: Mutex<ReadState>,
}

impl Handle {
    fn is_write(&self) -> bool {
        matches!(self.kind, HandleKind::File { write: true })
    }
}

#[derive(Default)]
struct ReadState {
    /// The revision this handle reads (snapshot taken at open).
    entry: Option<Entry>,
    reader: Option<Arc<RangeReader>>,
    next_off: u64,
    window: u64,
}

pub struct PcloudFs {
    client: Arc<Client>,
    cfg: FsConfig,
    table: Mutex<InodeTable>,
    /// Shared with [`DirtyWatch`], which outlives the move into the FUSE session.
    files: Arc<FileMap>,
    handles: Mutex<HashMap<u64, Arc<Handle>>>,
    next_fh: AtomicU64,
    cache: ReadCache,
    max_readahead: u64,
    quota: Mutex<Option<(Instant, u64, u64)>>,
    gate: Mutex<Gate>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn to_time(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn time_secs(t: TimeOrNow) -> u64 {
    match t {
        TimeOrNow::SpecificTime(st) => st.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        TimeOrNow::Now => now_secs(),
    }
}

fn io_errno(e: &std::io::Error) -> Errno {
    match e.raw_os_error() {
        Some(c) if c == libc::ENOSPC || c == libc::EDQUOT || c == libc::EFBIG => Errno::from_i32(c),
        _ => Errno::EIO,
    }
}

/// Map a pcloud-core error to an errno (pCloud API codes per the binapi docs).
pub fn errno_of(e: &Error) -> Errno {
    match e {
        Error::NotFound(_) => Errno::ENOENT,
        Error::AlreadyExists(_) => Errno::EEXIST,
        Error::Refused(_) | Error::NotAllowed(_) | Error::ReadOnly(_) => Errno::EPERM,
        Error::Crypto(CryptoError::Integrity(_)) => Errno::EIO,
        Error::Crypto(_) => Errno::EACCES,
        Error::Invalid(_) => Errno::EINVAL,
        Error::Auth(_) | Error::NotLoggedIn | Error::TwoFactorRequired => Errno::EACCES,
        Error::Api { code, .. } => match code {
            1000 | 2000 | 2003 => Errno::EACCES,
            2001 | 2010 | 2043 => Errno::EINVAL,
            2002 | 2005 | 2009 => Errno::ENOENT,
            2004 => Errno::EEXIST,
            2006 => Errno::ENOTEMPTY,
            2007 | 2042 => Errno::EPERM,
            2008 => Errno::ENOSPC,
            _ => Errno::EIO,
        },
        _ => Errno::EIO,
    }
}

/// A short, name-free description of an error for logs at warn level.
fn error_kind(e: &Error) -> String {
    match e {
        Error::Api { code, .. } => format!("pCloud API error {code}"),
        Error::Io(io) => format!("i/o error ({:?})", io.kind()),
        Error::Tls(_) => "TLS error".into(),
        Error::Connect(c) => format!("cannot connect ({:?})", c.kind),
        Error::Decode(_) => "protocol decode error".into(),
        Error::Protocol(_) => "unexpected server response".into(),
        Error::Crypto(CryptoError::Integrity(_)) => "integrity check failed".into(),
        Error::Crypto(c) => format!("crypto: {c}"),
        Error::Encode(_) => "request encode error".into(),
        Error::State(_) => "state directory error".into(),
        Error::NotFound(_) => "not found".into(),
        Error::AlreadyExists(_) => "already exists".into(),
        Error::Refused(_) => "refused".into(),
        Error::ReadOnly(_) | Error::NotAllowed(_) => "command not allowed".into(),
        Error::Auth(_) | Error::NotLoggedIn | Error::TwoFactorRequired => "not authenticated".into(),
        Error::Invalid(_) => "invalid request".into(),
    }
}

/// Unlock failures that retrying cannot fix (wrong passphrase, key mismatch,
/// unreadable passphrase file, missing passphrase source, crypto not set up,
/// API refusal). Network errors and an OS keyring that cannot be reached yet
/// (no D-Bus session, locked) are retried.
pub fn unlock_failure_is_permanent(e: &Error) -> bool {
    !matches!(
        e,
        Error::Io(_)
            | Error::Tls(_)
            | Error::Connect(_)
            | Error::Decode(_)
            | Error::Protocol(_)
            | Error::Crypto(CryptoError::KeyringUnavailable(_))
    )
}

/// Errors after which the server state is unknown (the request may have been
/// executed). [`Error::Connect`] is not one of them: no request was sent on a
/// connection that could not be set up.
fn ambiguous(e: &Error) -> bool {
    matches!(e, Error::Io(_) | Error::Tls(_) | Error::Decode(_) | Error::Protocol(_))
}

fn guard<T>(f: impl FnOnce() -> Result<T, Errno>) -> Result<T, Errno> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(Errno::EIO))
}

impl PcloudFs {
    /// Build the filesystem and list the root folder (checks the connection).
    pub fn new(client: Arc<Client>, cfg: FsConfig) -> Result<Self, Error> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&cfg.spool_dir)?;
        std::fs::set_permissions(&cfg.spool_dir, std::fs::Permissions::from_mode(0o700))?;
        let blocks = (cfg.cache_bytes as u64) / BLOCK;
        let fs = PcloudFs {
            client,
            table: Mutex::new(InodeTable::new(cfg.ttl)),
            files: Arc::default(),
            handles: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            cache: ReadCache::new(cfg.cache_bytes),
            max_readahead: MAX_READAHEAD.min(blocks / 4),
            quota: Mutex::new(None),
            gate: Mutex::new(Gate::Open),
            cfg,
        };
        let l = fs.client.list_folder(FolderId::ROOT)?;
        lock(&fs.table).store_listing(ROOT_INO, 0, l.folder, Arc::new(l.entries), Instant::now());
        Ok(fs)
    }

    pub fn config(&self) -> &FsConfig {
        &self.cfg
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn read_cache(&self) -> &ReadCache {
        &self.cache
    }

    /// Record that the Crypto Folder could not be unlocked at startup.
    pub fn set_crypto_unavailable(&self, permanent: bool) {
        *lock(&self.gate) = Gate::Failed { permanent, at: Instant::now() };
    }

    /// Inode of the entry at `path` (components looked up from the root,
    /// counting kernel references like real lookups).
    pub fn resolve_path(&self, path: &str) -> Result<u64, Errno> {
        let mut ino = ROOT_INO;
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            ino = self.do_lookup(ino, OsStr::new(comp))?.ino.0;
        }
        Ok(ino)
    }

    /// Snapshot of a node (for tests and diagnostics).
    pub fn node(&self, ino: u64) -> Result<Node, Errno> {
        lock(&self.table).get(ino).cloned().ok_or(Errno::ENOENT)
    }

    /// Number of inodes in the table.
    pub fn inode_count(&self) -> usize {
        lock(&self.table).len()
    }

    /// Open handles.
    pub fn open_handles(&self) -> usize {
        lock(&self.handles).len()
    }

    /// Inodes with dirty (not uploaded) content.
    pub fn dirty_inodes(&self) -> Vec<u64> {
        dirty_in(&self.files)
    }

    /// A counter of files with unsaved changes that keeps working after `self`
    /// has moved into the FUSE session.
    pub fn dirty_watch(&self) -> DirtyWatch {
        DirtyWatch(self.files.clone())
    }

    // ---- helpers --------------------------------------------------------

    fn attr_of(&self, n: &Node, subdirs: Option<u32>) -> FileAttr {
        let e = n.entry.as_ref();
        let modified = e.and_then(|e| e.modified).unwrap_or(0);
        let (size, mtime) = match (n.is_dir, n.local) {
            (true, _) => (u64::from(FS_BLOCK), modified),
            (false, Some(l)) => (l.size, l.mtime),
            (false, None) => (e.and_then(|e| e.size).unwrap_or(0), modified),
        };
        let crtime = e.and_then(|e| e.created).unwrap_or(mtime);
        let t = to_time(mtime);
        FileAttr {
            ino: INodeNo(n.ino),
            size,
            blocks: if n.is_dir { 1 } else { size.div_ceil(512) },
            atime: t,
            mtime: t,
            ctime: t,
            crtime: to_time(crtime),
            kind: if n.is_dir { FileType::Directory } else { FileType::RegularFile },
            perm: if n.is_dir { 0o755 } else { 0o644 },
            nlink: if n.is_dir { subdirs.map_or(1, |s| s.saturating_add(2)) } else { 1 },
            uid: self.cfg.uid,
            gid: self.cfg.gid,
            rdev: 0,
            blksize: FS_BLOCK,
            flags: 0,
        }
    }

    fn attr_locked(&self, t: &InodeTable, ino: u64) -> Result<FileAttr, Errno> {
        let n = t.get(ino).ok_or(Errno::ENOENT)?;
        let sub = if n.is_dir { t.any_listing(ino).map(|l| l.subdirs()) } else { None };
        Ok(self.attr_of(n, sub))
    }

    fn attr(&self, ino: u64) -> Result<FileAttr, Errno> {
        let t = lock(&self.table);
        self.attr_locked(&t, ino)
    }

    fn remote_err(&self, op: &'static str, e: &Error) -> Errno {
        let errno = errno_of(e);
        if errno == Errno::EIO {
            tracing::warn!(op, "{}", error_kind(e));
        }
        tracing::debug!(op, errno = errno.code(), "{e}");
        errno
    }

    /// The Crypto Folder is usable (unlocking it now if needed).
    fn crypto_ok(&self) -> Result<(), Errno> {
        if !self.cfg.crypto {
            return Err(Errno::EACCES);
        }
        if self.client.is_unlocked() {
            return Ok(());
        }
        match *lock(&self.gate) {
            Gate::Failed { permanent: true, .. } => return Err(Errno::EACCES),
            Gate::Failed { at, .. } if at.elapsed() < UNLOCK_RETRY => return Err(Errno::EACCES),
            _ => {}
        }
        match self.client.ensure_unlocked() {
            Ok(_) => {
                *lock(&self.gate) = Gate::Open;
                Ok(())
            }
            Err(e) => {
                let permanent = unlock_failure_is_permanent(&e);
                tracing::warn!(permanent, "Crypto Folder unlock failed: {}", error_kind(&e));
                *lock(&self.gate) = Gate::Failed { permanent, at: Instant::now() };
                Err(Errno::EACCES)
            }
        }
    }

    fn dir_node(&self, ino: u64) -> Result<Node, Errno> {
        let n = self.node(ino)?;
        if !n.is_dir {
            return Err(Errno::ENOTDIR);
        }
        if n.detached {
            return Err(Errno::ENOENT);
        }
        if n.encrypted {
            self.crypto_ok()?;
        }
        Ok(n)
    }

    /// Children of directory `dir` (cached for the TTL).
    fn listing(&self, dir: u64) -> Result<Arc<Vec<Entry>>, Errno> {
        let mut last = None;
        for _ in 0..2 {
            let (folder, encrypted, gen) = {
                let t = lock(&self.table);
                if let Some(l) = t.fresh_listing(dir, Instant::now()) {
                    return Ok(l.entries.clone());
                }
                let n = t.get(dir).ok_or(Errno::ENOENT)?;
                if !n.is_dir {
                    return Err(Errno::ENOTDIR);
                }
                if n.detached {
                    return Err(Errno::ENOENT);
                }
                let f = n.remote.and_then(Remote::folder).ok_or(Errno::ENOENT)?;
                (f, n.encrypted, t.dir_gen(dir))
            };
            if encrypted {
                self.crypto_ok()?;
            }
            let l = self.client.list_folder(folder).map_err(|e| self.remote_err("listfolder", &e))?;
            let entries = Arc::new(l.entries);
            if lock(&self.table).store_listing(dir, gen, l.folder, entries.clone(), Instant::now()) {
                return Ok(entries);
            }
            // a local change raced with the fetch: fetch again
            last = Some(entries);
        }
        Ok(last.unwrap_or_default())
    }

    /// Server metadata of directory `ino` (id, encryption, flags).
    fn dir_entry(&self, ino: u64) -> Result<Entry, Errno> {
        let n = self.dir_node(ino)?;
        if let Some(e) = n.entry {
            return Ok(e);
        }
        self.listing(ino)?;
        self.node(ino)?.entry.ok_or(Errno::EIO)
    }

    /// Current metadata of a file node (`stat` when older than the TTL).
    fn fresh_file_entry(&self, n: &Node, f: FileId) -> Result<Entry, Errno> {
        if let (Some(e), Some(at)) = (&n.entry, n.fetched) {
            if at.elapsed() < self.cfg.ttl {
                return Ok(e.clone());
            }
        }
        let mut e = self.client.stat_file(f).map_err(|err| self.remote_err("stat", &err))?;
        e.name = n.name.clone();
        let mut t = lock(&self.table);
        if let Some(node) = t.get_mut(n.ino) {
            if node.local.is_none() && node.remote == Some(Remote::File(f)) {
                node.entry = Some(e.clone());
                node.fetched = Some(Instant::now());
            }
        }
        Ok(e)
    }

    fn existing_state(&self, ino: u64) -> Option<Arc<FileState>> {
        lock(&self.files).get(&ino).cloned()
    }

    fn state(&self, ino: u64) -> Arc<FileState> {
        lock(&self.files).entry(ino).or_default().clone()
    }

    /// Register an open handle on `ino`.
    fn attach(&self, ino: u64, write: bool) -> Arc<FileState> {
        let fs = {
            let mut files = lock(&self.files);
            let fs = files.entry(ino).or_default().clone();
            let mut r = lock(&fs.refs);
            r.handles += 1;
            if write {
                r.writers += 1;
            }
            drop(r);
            fs
        };
        if let Some(n) = lock(&self.table).get_mut(ino) {
            n.open += 1;
        }
        fs
    }

    /// Drop the per-file state once nothing uses it.
    fn release_state_if_idle(&self, ino: u64) {
        let mut files = lock(&self.files);
        let Some(fs) = files.get(&ino).cloned() else { return };
        if lock(&fs.refs).handles > 0 {
            return;
        }
        let w = match fs.w.try_lock() {
            Ok(w) => w,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            // busy: whoever holds it calls this again when done
            Err(TryLockError::WouldBlock) => return,
        };
        if w.dirty && !w.unlinked {
            return;
        }
        drop(w);
        files.remove(&ino);
    }

    fn new_handle(&self, h: Handle) -> u64 {
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        lock(&self.handles).insert(fh, Arc::new(h));
        fh
    }

    fn handle(&self, fh: u64) -> Result<Arc<Handle>, Errno> {
        lock(&self.handles).get(&fh).cloned().ok_or(Errno::EBADF)
    }

    fn set_local(&self, ino: u64, size: u64, mtime: u64) {
        if let Some(n) = lock(&self.table).get_mut(ino) {
            n.local = Some(LocalAttr { size, mtime });
        }
    }

    fn new_buf(&self) -> WriteBuf {
        WriteBuf::new(&self.cfg.spool_dir, self.cfg.mem_limit)
    }

    /// Make sure `w.buf` holds the file content (the first `limit` bytes are
    /// enough when truncating to `limit`).
    fn ensure_loaded(&self, ino: u64, w: &mut WriteState, limit: Option<u64>) -> Result<(), Errno> {
        if w.buf.is_some() {
            return Ok(());
        }
        let n = self.node(ino)?;
        let mut buf = self.new_buf();
        match n.remote {
            None => {}
            Some(Remote::Folder(_)) => return Err(Errno::EISDIR),
            Some(Remote::File(_)) if w.unlinked => {}
            Some(Remote::File(f)) => {
                if n.encrypted {
                    self.crypto_ok()?;
                }
                let e = self.fresh_file_entry(&n, f)?;
                let size = e.size.unwrap_or(0);
                let want = limit.map_or(size, |l| l.min(size));
                if want == size && size > 0 {
                    // whole file: verified end to end (checksum or auth tree)
                    self.client.read_file(&e, |d| buf.append(d).map_err(Error::Io)).map_err(|err| self.remote_err("download", &err))?;
                } else if want > 0 {
                    let r = self.client.range_reader(&e).map_err(|err| self.remote_err("download", &err))?;
                    let mut off = 0;
                    while off < want {
                        let d = Zeroizing::new(
                            self.client.read_range(&r, off, LOAD_CHUNK.min(want - off)).map_err(|err| self.remote_err("download", &err))?,
                        );
                        if d.is_empty() {
                            return Err(Errno::EIO);
                        }
                        buf.append(&d).map_err(|e| io_errno(&e))?;
                        off += d.len() as u64;
                    }
                }
                if buf.len() != want {
                    return Err(Errno::EIO);
                }
            }
        }
        w.buf = Some(buf);
        Ok(())
    }

    /// Upload the buffered content of `ino` (lock on its `w` held by the caller).
    fn upload_locked(&self, ino: u64, w: &mut WriteState) -> Result<(), Errno> {
        let n = self.node(ino)?;
        if n.detached || w.unlinked {
            w.dirty = false;
            return Ok(());
        }
        let Some(buf) = w.buf.as_ref() else {
            w.dirty = false;
            return Ok(());
        };
        let parent = self.dir_entry(n.parent)?;
        if parent.encrypted {
            self.crypto_ok()?;
        }
        let len = buf.len();
        let mut rd = buf.reader();
        let out = match self.client.upload_reader(&parent, &n.name, len, &mut rd, true, w.pending_mtime) {
            Ok(o) => o,
            Err(e) => {
                if ambiguous(&e) {
                    lock(&self.table).invalidate_dir(n.parent);
                }
                return Err(self.remote_err("upload", &e));
            }
        };
        w.dirty = false;
        w.pending_mtime = None;
        let mut entry = out.entry;
        entry.name = n.name.clone();
        {
            let mut t = lock(&self.table);
            t.set_entry(ino, &entry, Instant::now());
            if let Some(node) = t.get_mut(ino) {
                node.local = None;
            }
            t.dir_upsert_entry(n.parent, &entry);
        }
        if let Some(Remote::File(f)) = n.remote {
            self.cache.invalidate_file(f.0);
        }
        if let Some(f) = entry.file_id() {
            self.cache.invalidate_file(f.0);
        }
        *lock(&self.quota) = None;
        tracing::debug!(ino, fileid = ?entry.file_id(), size = len, "uploaded");
        Ok(())
    }

    // ---- metadata -------------------------------------------------------

    pub fn do_lookup(&self, parent: u64, name: &OsStr) -> Result<FileAttr, Errno> {
        let name = name.to_str().ok_or(Errno::ENOENT)?;
        self.dir_node(parent)?;
        {
            let mut t = lock(&self.table);
            if let Some(ino) = t.pending_child(parent, name) {
                t.lookup_inc(ino);
                return self.attr_locked(&t, ino);
            }
        }
        let entries = self.listing(parent)?;
        let e = find_by_name(&entries, name).ok_or(Errno::ENOENT)?;
        let mut t = lock(&self.table);
        t.sweep();
        let ino = t.upsert(parent, e, Instant::now());
        t.lookup_inc(ino);
        self.attr_locked(&t, ino)
    }

    pub fn do_forget(&self, ino: u64, nlookup: u64) {
        lock(&self.table).forget(ino, nlookup);
    }

    pub fn do_getattr(&self, ino: u64) -> Result<FileAttr, Errno> {
        let n = self.node(ino)?;
        let stale = n.fetched.is_none_or(|f| f.elapsed() >= self.cfg.ttl);
        if stale && n.local.is_none() && !n.detached {
            match n.remote {
                Some(Remote::File(f)) => {
                    if !n.encrypted || self.crypto_ok().is_ok() {
                        match self.fresh_file_entry(&n, f) {
                            Ok(_) => {}
                            Err(e) if e == Errno::ENOENT => return Err(e),
                            Err(_) => {} // keep the cached attributes
                        }
                    }
                }
                // a folder's own metadata comes with its parent's listing
                Some(Remote::Folder(_)) => {
                    let dir = if ino == ROOT_INO { ROOT_INO } else { n.parent };
                    let _ = self.listing(dir);
                }
                None => {}
            }
        }
        self.attr(ino)
    }

    pub fn do_setattr(&self, ino: u64, size: Option<u64>, mtime: Option<TimeOrNow>, fh: Option<u64>) -> Result<FileAttr, Errno> {
        let n = self.node(ino)?;
        if size.is_none() && mtime.is_none() {
            // chmod/chown/atime: accepted, nothing to store (pfs.c chmod/chown return 0)
            return self.attr(ino);
        }
        if self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        if n.is_dir {
            if size.is_some() {
                return Err(Errno::EISDIR);
            }
            // folder times are not settable on pCloud
            return self.attr(ino);
        }
        if n.encrypted {
            self.crypto_ok()?;
        }
        if let Some(fh) = fh {
            let h = self.handle(fh)?;
            if h.ino != ino {
                return Err(Errno::EBADF);
            }
        }
        if let Some(size) = size {
            self.truncate(ino, size)?;
        }
        if let Some(t) = mtime {
            self.set_mtime(ino, time_secs(t))?;
        }
        self.attr(ino)
    }

    fn truncate(&self, ino: u64, size: u64) -> Result<(), Errno> {
        let fs = self.state(ino);
        let r = self.truncate_in(&fs, ino, size);
        self.release_state_if_idle(ino);
        r
    }

    fn truncate_in(&self, fs: &FileState, ino: u64, size: u64) -> Result<(), Errno> {
        let mut w = lock(&fs.w);
        let current = match &w.buf {
            Some(b) => Some(b.len()),
            None => {
                let n = self.node(ino)?;
                match (n.local, n.remote) {
                    (Some(l), _) => Some(l.size),
                    (None, Some(Remote::File(_))) => n.entry.as_ref().and_then(|e| e.size),
                    _ => None,
                }
            }
        };
        if current == Some(size) && (w.buf.is_some() || !w.dirty) {
            return Ok(());
        }
        self.ensure_loaded(ino, &mut w, Some(size))?;
        let buf = w.buf.as_mut().ok_or(Errno::EIO)?;
        buf.truncate(size).map_err(|e| io_errno(&e))?;
        let len = buf.len();
        w.dirty = true;
        w.pending_mtime = None;
        self.set_local(ino, len, now_secs());
        if lock(&fs.refs).writers == 0 && !w.unlinked {
            // truncate(2) by path: nobody will flush this
            let res = self.upload_locked(ino, &mut w);
            if lock(&fs.refs).handles == 0 {
                w.buf = None;
                w.dirty = false;
                if let Some(n) = lock(&self.table).get_mut(ino) {
                    n.local = None;
                }
            }
            res?;
        }
        Ok(())
    }

    fn set_mtime(&self, ino: u64, secs: u64) -> Result<(), Errno> {
        let fs = self.state(ino);
        let r = self.set_mtime_in(&fs, ino, secs);
        self.release_state_if_idle(ino);
        r
    }

    fn set_mtime_in(&self, fs: &FileState, ino: u64, secs: u64) -> Result<(), Errno> {
        let mut w = lock(&fs.w);
        let n = self.node(ino)?;
        if w.dirty || n.is_pending() {
            // applied with the upload
            w.pending_mtime = Some(secs);
            let size = w.buf.as_ref().map_or(0, WriteBuf::len);
            self.set_local(ino, size, secs);
            return Ok(());
        }
        let Some(Remote::File(f)) = n.remote else { return Ok(()) };
        let old = n.entry.as_ref().and_then(|e| e.modified).unwrap_or(0);
        if old == secs {
            return Ok(());
        }
        let e = match self.client.set_file_mtime(f, old, secs) {
            Ok(e) => e,
            Err(Error::Api { code, .. }) if code != 2009 => {
                // our idea of the current mtime may be stale
                let cur = self.client.stat_file(f).map_err(|err| self.remote_err("stat", &err))?;
                self.client.set_file_mtime(f, cur.modified.unwrap_or(0), secs).map_err(|err| self.remote_err("setfilemtime", &err))?
            }
            Err(err) => return Err(self.remote_err("setfilemtime", &err)),
        };
        drop(w);
        let mut e = e;
        e.name = n.name.clone();
        let mut t = lock(&self.table);
        t.set_entry(ino, &e, Instant::now());
        t.dir_upsert_entry(n.parent, &e);
        Ok(())
    }

    pub fn do_statfs(&self) -> Result<StatFs, Errno> {
        let cached = *lock(&self.quota);
        let (q, used) = match cached {
            Some((at, q, u)) if at.elapsed() < QUOTA_TTL => (q, u),
            _ => match self.client.quota() {
                Ok((q, u)) => {
                    *lock(&self.quota) = Some((Instant::now(), q, u));
                    (q, u)
                }
                Err(e) => {
                    self.remote_err("userinfo", &e);
                    cached.map_or((0, 0), |(_, q, u)| (q, u))
                }
            },
        };
        let bs = u64::from(FS_BLOCK);
        let blocks = q / bs;
        let bfree = blocks.saturating_sub(used.min(q) / bs);
        Ok(StatFs { blocks, bfree, bavail: bfree, files: 0, ffree: 0, bsize: FS_BLOCK, namelen: NAME_MAX, frsize: FS_BLOCK })
    }

    pub fn do_access(&self, ino: u64, mask: i32) -> Result<(), Errno> {
        let n = self.node(ino)?;
        if mask & libc::W_OK != 0 && self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        if n.encrypted {
            self.crypto_ok()?;
        }
        if mask & libc::X_OK != 0 && !n.is_dir {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    // ---- directories ----------------------------------------------------

    pub fn do_opendir(&self, ino: u64) -> Result<u64, Errno> {
        let n = self.dir_node(ino)?;
        let entries = self.listing(ino)?;
        let now = Instant::now();
        let items = {
            let mut t = lock(&self.table);
            let parent = if ino == ROOT_INO { ROOT_INO } else { n.parent };
            let mut items = vec![
                DirItem { ino, kind: FileType::Directory, name: ".".into() },
                DirItem { ino: parent, kind: FileType::Directory, name: "..".into() },
            ];
            let mut names = HashSet::new();
            for e in entries.iter() {
                if e.name_error.is_some() || e.name.is_empty() || e.name.contains('/') || !names.insert(e.name.clone()) {
                    continue;
                }
                let ci = t.upsert(ino, e, now);
                let kind = if e.is_folder { FileType::Directory } else { FileType::RegularFile };
                items.push(DirItem { ino: ci, kind, name: e.name.clone() });
            }
            for pi in t.pending_children(ino) {
                if let Some(p) = t.get(pi) {
                    if names.insert(p.name.clone()) {
                        items.push(DirItem { ino: pi, kind: FileType::RegularFile, name: p.name.clone() });
                    }
                }
            }
            items
        };
        Ok(self.new_handle(Handle { ino, kind: HandleKind::Dir { items: Arc::new(items) }, read: Mutex::default() }))
    }

    /// The entries of an open directory handle ("." and ".." first).
    pub fn dir_items(&self, fh: u64) -> Result<Arc<Vec<DirItem>>, Errno> {
        match &self.handle(fh)?.kind {
            HandleKind::Dir { items } => Ok(items.clone()),
            HandleKind::File { .. } => Err(Errno::ENOTDIR),
        }
    }

    pub fn do_releasedir(&self, fh: u64) {
        lock(&self.handles).remove(&fh);
    }

    pub fn do_mkdir(&self, parent: u64, name: &OsStr) -> Result<FileAttr, Errno> {
        if self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        let name = name.to_str().ok_or(Errno::EINVAL)?;
        check_name(name).map_err(|_| Errno::EINVAL)?;
        self.dir_node(parent)?;
        let pe = self.dir_entry(parent)?;
        if pe.has_flag(flags::BACKUP_DEVICE_LIST | flags::BACKUP_DEVICE) {
            return Err(Errno::EACCES);
        }
        let pending = lock(&self.table).pending_child(parent, name).is_some();
        if pending || find_by_name(&self.listing(parent)?, name).is_some() {
            return Err(Errno::EEXIST);
        }
        let (e, _) = self.client.create_folder(&pe, name, false).map_err(|err| {
            if ambiguous(&err) {
                lock(&self.table).invalidate_dir(parent);
            }
            self.remote_err("createfolder", &err)
        })?;
        let now = Instant::now();
        let mut t = lock(&self.table);
        t.dir_upsert_entry(parent, &e);
        let ino = t.upsert(parent, &e, now);
        t.lookup_inc(ino);
        t.store_empty_listing(ino, e, now);
        self.attr_locked(&t, ino)
    }

    pub fn do_rmdir(&self, parent: u64, name: &OsStr) -> Result<(), Errno> {
        if self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        let name = name.to_str().ok_or(Errno::ENOENT)?;
        self.dir_node(parent)?;
        if lock(&self.table).pending_child(parent, name).is_some() {
            return Err(Errno::ENOTDIR);
        }
        let e = find_by_name(&self.listing(parent)?, name).cloned().ok_or(Errno::ENOENT)?;
        if !e.is_folder {
            return Err(Errno::ENOTDIR);
        }
        let pe = self.dir_entry(parent)?;
        self.check_removable_dir(&pe, &e)?;
        let child = lock(&self.table).ino_of(Remote::of(&e));
        if child.is_some_and(|c| !lock(&self.table).pending_children(c).is_empty()) {
            return Err(Errno::ENOTEMPTY);
        }
        self.remove_dir(parent, &pe, &e, child)
    }

    /// pfs.c / pfstasks.c: the Crypto Folder root and special (public root,
    /// backup) folders are never removed.
    fn check_removable_dir(&self, parent: &Entry, e: &Entry) -> Result<(), Errno> {
        if e.encrypted && !parent.encrypted {
            return Err(Errno::EPERM);
        }
        if e.has_flag(flags::UNMOVABLE | flags::ANY_BACKUP) || parent.has_flag(flags::ANY_BACKUP) {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    fn remove_dir(&self, parent: u64, pe: &Entry, e: &Entry, child: Option<u64>) -> Result<(), Errno> {
        match self.client.delete_folder_entry(pe, e, &DeleteGuard::confirmed()) {
            Ok(_) => {}
            // the policy checks above passed, so this is "not empty"
            Err(Error::Refused(_)) => return Err(Errno::ENOTEMPTY),
            Err(err) => {
                if ambiguous(&err) {
                    lock(&self.table).invalidate_dir(parent);
                }
                return Err(self.remote_err("deletefolder", &err));
            }
        }
        let mut t = lock(&self.table);
        t.dir_remove_entry(parent, Remote::of(e));
        if let Some(c) = child {
            t.detach(c);
        }
        Ok(())
    }

    // ---- files ----------------------------------------------------------

    pub fn do_open(&self, ino: u64, flags: i32) -> Result<u64, Errno> {
        let write = flags & libc::O_ACCMODE != libc::O_RDONLY;
        let n = self.node(ino)?;
        if n.is_dir {
            return Err(Errno::EISDIR);
        }
        if write && self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        if n.encrypted {
            self.crypto_ok()?;
        }
        let entry = match (n.local, n.remote) {
            (None, Some(Remote::File(f))) => Some(self.fresh_file_entry(&n, f)?),
            _ => n.entry.clone(),
        };
        self.attach(ino, write);
        let fh = self.new_handle(Handle {
            ino,
            kind: HandleKind::File { write },
            read: Mutex::new(ReadState { entry, ..ReadState::default() }),
        });
        if write && flags & libc::O_TRUNC != 0 {
            if let Err(e) = self.truncate(ino, 0) {
                self.do_release(ino, fh);
                return Err(e);
            }
        }
        Ok(fh)
    }

    pub fn do_create(&self, parent: u64, name: &OsStr, flags: i32) -> Result<(FileAttr, u64), Errno> {
        if self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        let name = name.to_str().ok_or(Errno::EINVAL)?;
        check_name(name).map_err(|_| Errno::EINVAL)?;
        let p = self.dir_node(parent)?;
        let pe = self.dir_entry(parent)?;
        if pe.has_flag(flags::BACKUP_DEVICE_LIST | flags::BACKUP_DEVICE) {
            return Err(Errno::EACCES);
        }
        let write = flags & libc::O_ACCMODE != libc::O_RDONLY;
        let pending = lock(&self.table).pending_child(parent, name);
        let existing = match pending {
            Some(ino) => Some(ino),
            None => match find_by_name(&self.listing(parent)?, name) {
                Some(e) if e.is_folder => return Err(Errno::EISDIR),
                Some(e) => Some(lock(&self.table).upsert(parent, e, Instant::now())),
                None => None,
            },
        };
        if let Some(ino) = existing {
            if flags & libc::O_EXCL != 0 {
                return Err(Errno::EEXIST);
            }
            let fh = self.do_open(ino, flags)?;
            let mut t = lock(&self.table);
            t.lookup_inc(ino);
            return Ok((self.attr_locked(&t, ino)?, fh));
        }
        let ino = {
            let mut t = lock(&self.table);
            let ino = t.add_pending(parent, name, p.encrypted, now_secs());
            t.lookup_inc(ino);
            ino
        };
        let fs = self.attach(ino, write);
        {
            let mut w = lock(&fs.w);
            w.buf = Some(self.new_buf());
            w.dirty = true;
        }
        let fh = self.new_handle(Handle { ino, kind: HandleKind::File { write }, read: Mutex::default() });
        Ok((self.attr(ino)?, fh))
    }

    pub fn do_read(&self, ino: u64, fh: u64, off: u64, size: u32) -> Result<Vec<u8>, Errno> {
        let h = self.handle(fh)?;
        if h.ino != ino || !matches!(h.kind, HandleKind::File { .. }) {
            return Err(Errno::EBADF);
        }
        let fs = self.existing_state(ino).ok_or(Errno::EBADF)?;
        {
            let w = lock(&fs.w);
            if let Some(buf) = &w.buf {
                return buf.read_at(off, size as usize).map_err(|e| io_errno(&e));
            }
        }
        let entry = lock(&h.read).entry.clone().ok_or(Errno::EIO)?;
        self.read_remote(&h, &fs, &entry, off, u64::from(size))
    }

    fn range_reader(&self, h: &Handle, e: &Entry) -> Result<Arc<RangeReader>, Errno> {
        if let Some(r) = lock(&h.read).reader.clone() {
            return Ok(r);
        }
        let r = Arc::new(self.client.range_reader(e).map_err(|err| self.remote_err("open", &err))?);
        lock(&h.read).reader = Some(r.clone());
        Ok(r)
    }

    fn read_remote(&self, h: &Handle, fs: &FileState, e: &Entry, off: u64, size: u64) -> Result<Vec<u8>, Errno> {
        let fsize = e.size.unwrap_or(0);
        if off >= fsize || size == 0 {
            return Ok(Vec::new());
        }
        if e.encrypted {
            self.crypto_ok()?;
        }
        let end = off.saturating_add(size).min(fsize);
        let file = e.file_id().ok_or(Errno::EIO)?.0;
        let hash = e.hash.ok_or(Errno::EIO)?;
        let (b0, b1) = (off / BLOCK, (end - 1) / BLOCK);
        let last_block = (fsize - 1) / BLOCK;
        let window = {
            let mut rs = lock(&h.read);
            rs.window = if off == rs.next_off { (rs.window * 2).clamp(1, self.max_readahead.max(1)) } else { 0 };
            rs.next_off = end;
            if self.max_readahead == 0 {
                0
            } else {
                rs.window
            }
        };
        let key = |block| BlockKey { file, hash, block };
        let mut blocks: HashMap<u64, Block> = HashMap::new();
        for b in b0..=b1 {
            if let Some(v) = self.cache.get(&key(b)) {
                blocks.insert(b, v);
            }
        }
        if blocks.len() as u64 != b1 - b0 + 1 {
            let _fetching = lock(&fs.fetch);
            let mut missing = Vec::new();
            for b in b0..=b1 {
                if blocks.contains_key(&b) {
                    continue;
                }
                match self.cache.get(&key(b)) {
                    Some(v) => {
                        blocks.insert(b, v);
                    }
                    None => missing.push(b),
                }
            }
            if let (Some(&first), Some(&last)) = (missing.first(), missing.last()) {
                let last = last.max((b1 + window).min(last_block));
                let reader = self.range_reader(h, e)?;
                let data = Zeroizing::new(
                    self.client.read_range(&reader, first * BLOCK, (last - first + 1) * BLOCK).map_err(|err| self.remote_err("readfile", &err))?,
                );
                let mut pos = 0usize;
                for b in first..=last {
                    let blen = BLOCK.min(fsize - b * BLOCK) as usize;
                    let chunk = data.get(pos..pos + blen).ok_or(Errno::EIO)?;
                    pos += blen;
                    let blk: Block = Arc::new(Zeroizing::new(chunk.to_vec()));
                    self.cache.insert(key(b), blk.clone());
                    if (b0..=b1).contains(&b) {
                        blocks.insert(b, blk);
                    }
                }
            }
        }
        let mut out = Vec::with_capacity((end - off) as usize);
        for b in b0..=b1 {
            let blk = blocks.get(&b).ok_or(Errno::EIO)?;
            let bs = b * BLOCK;
            let a = (off.max(bs) - bs) as usize;
            let z = (end.min(bs + blk.len() as u64) - bs) as usize;
            out.extend_from_slice(blk.get(a..z).ok_or(Errno::EIO)?);
        }
        Ok(out)
    }

    pub fn do_write(&self, ino: u64, fh: u64, off: u64, data: &[u8]) -> Result<u32, Errno> {
        if self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        let h = self.handle(fh)?;
        if h.ino != ino || !h.is_write() {
            return Err(Errno::EBADF);
        }
        let fs = self.existing_state(ino).ok_or(Errno::EBADF)?;
        let mut w = lock(&fs.w);
        self.ensure_loaded(ino, &mut w, None)?;
        let buf = w.buf.as_mut().ok_or(Errno::EIO)?;
        buf.write_at(off, data).map_err(|e| io_errno(&e))?;
        let len = buf.len();
        w.dirty = true;
        w.pending_mtime = None;
        self.set_local(ino, len, now_secs());
        u32::try_from(data.len()).map_err(|_| Errno::EINVAL)
    }

    /// close(2): upload a modified file; the result is what close() returns.
    pub fn do_flush(&self, ino: u64, fh: u64) -> Result<(), Errno> {
        let h = self.handle(fh)?;
        if !h.is_write() {
            return Ok(());
        }
        self.sync(ino)
    }

    pub fn do_fsync(&self, ino: u64, _fh: u64) -> Result<(), Errno> {
        self.sync(ino)
    }

    fn sync(&self, ino: u64) -> Result<(), Errno> {
        let Some(fs) = self.existing_state(ino) else { return Ok(()) };
        let mut w = lock(&fs.w);
        if w.dirty && !w.unlinked {
            self.upload_locked(ino, &mut w)?;
        }
        Ok(())
    }

    pub fn do_release(&self, ino: u64, fh: u64) {
        let h = lock(&self.handles).remove(&fh);
        let write = h.as_ref().is_some_and(|h| h.is_write());
        let Some(fs) = self.existing_state(ino) else { return };
        let remaining = {
            let mut r = lock(&fs.refs);
            r.handles = r.handles.saturating_sub(1);
            if write {
                r.writers = r.writers.saturating_sub(1);
            }
            r.handles
        };
        if let Some(n) = lock(&self.table).get_mut(ino) {
            n.open = n.open.saturating_sub(1);
        }
        if remaining == 0 {
            let mut w = lock(&fs.w);
            if w.dirty && !w.unlinked {
                if let Err(e) = self.upload_locked(ino, &mut w) {
                    tracing::error!(ino, errno = e.code(), "upload failed when the file was closed; its changes are lost");
                }
            }
            w.dirty = false;
            w.buf = None;
            w.pending_mtime = None;
            drop(w);
            let mut t = lock(&self.table);
            let pending = t.get_mut(ino).map(|n| {
                n.local = None;
                n.is_pending()
            });
            if pending == Some(true) {
                t.detach(ino);
            }
        }
        self.release_state_if_idle(ino);
    }

    pub fn do_unlink(&self, parent: u64, name: &OsStr) -> Result<(), Errno> {
        if self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        let name = name.to_str().ok_or(Errno::ENOENT)?;
        self.dir_node(parent)?;
        let pending = lock(&self.table).pending_child(parent, name);
        if let Some(ino) = pending {
            // never uploaded: forget it
            if let Some(fs) = self.existing_state(ino) {
                let mut w = lock(&fs.w);
                w.unlinked = true;
                w.dirty = false;
            }
            lock(&self.table).detach(ino);
            return Ok(());
        }
        let e = find_by_name(&self.listing(parent)?, name).cloned().ok_or(Errno::ENOENT)?;
        if e.is_folder {
            return Err(Errno::EISDIR);
        }
        let pe = self.dir_entry(parent)?;
        if pe.has_flag(flags::ANY_BACKUP) {
            return Err(Errno::EACCES);
        }
        let ino = lock(&self.table).ino_of(Remote::of(&e));
        let fs = ino.and_then(|i| self.existing_state(i));
        // hold the file's lock so a concurrent upload cannot recreate it
        let mut w = fs.as_ref().map(|f| lock(&f.w));
        match self.client.delete_file_entry(Some(&pe), &e, &DeleteGuard::confirmed()) {
            Ok(_) => {}
            Err(Error::Refused(_)) => return Err(Errno::EACCES),
            Err(err) => {
                if ambiguous(&err) {
                    lock(&self.table).invalidate_dir(parent);
                }
                return Err(self.remote_err("deletefile", &err));
            }
        }
        if let Some(w) = w.as_mut() {
            w.unlinked = true;
            w.dirty = false;
        }
        drop(w);
        {
            let mut t = lock(&self.table);
            t.dir_remove_entry(parent, Remote::of(&e));
            if let Some(i) = ino {
                t.detach(i);
            }
        }
        if let Some(f) = e.file_id() {
            self.cache.invalidate_file(f.0);
        }
        *lock(&self.quota) = None;
        Ok(())
    }

    /// Mark a file that is being replaced or removed so it is never uploaded.
    fn discard_local(&self, ino: u64) {
        if let Some(fs) = self.existing_state(ino) {
            let mut w = lock(&fs.w);
            w.unlinked = true;
            w.dirty = false;
        }
    }

    pub fn do_rename(&self, parent: u64, name: &OsStr, newparent: u64, newname: &OsStr, rflags: u32) -> Result<(), Errno> {
        if self.cfg.read_only {
            return Err(Errno::EROFS);
        }
        if rflags & (libc::RENAME_EXCHANGE | libc::RENAME_WHITEOUT) != 0 {
            return Err(Errno::EINVAL);
        }
        let noreplace = rflags & libc::RENAME_NOREPLACE != 0;
        let name = name.to_str().ok_or(Errno::ENOENT)?;
        let newname = newname.to_str().ok_or(Errno::EINVAL)?;
        check_name(newname).map_err(|_| Errno::EINVAL)?;
        self.dir_node(parent)?;
        self.dir_node(newparent)?;
        let spe = self.dir_entry(parent)?;
        let dpe = self.dir_entry(newparent)?;

        // policy (pfs.c:2660-2760, plus pcloud-core's stricter checks)
        if spe.encrypted != dpe.encrypted {
            return Err(Errno::EXDEV);
        }
        let same_parent = parent == newparent;
        if !same_parent && (spe.has_flag(flags::ANY_BACKUP) || dpe.has_flag(flags::ANY_BACKUP)) {
            return Err(Errno::EACCES);
        }

        // source
        let now = Instant::now();
        let src_pending = lock(&self.table).pending_child(parent, name);
        let (src_ino, src_entry) = match src_pending {
            Some(ino) => (ino, None),
            None => {
                let e = find_by_name(&self.listing(parent)?, name).cloned().ok_or(Errno::ENOENT)?;
                let ino = lock(&self.table).upsert(parent, &e, now);
                (ino, Some(e))
            }
        };
        if let Some(e) = &src_entry {
            if e.is_folder && e.encrypted && !spe.encrypted {
                return Err(Errno::EPERM); // the Crypto Folder root
            }
            if e.has_flag(flags::UNMOVABLE | flags::ANY_BACKUP) {
                return Err(Errno::EPERM);
            }
            if e.is_folder && lock(&self.table).is_ancestor(src_ino, newparent) {
                return Err(Errno::EINVAL);
            }
        }
        if same_parent && name == newname {
            return Ok(());
        }
        let src_is_dir = src_entry.as_ref().is_some_and(|e| e.is_folder);

        // target
        let tgt_pending = lock(&self.table).pending_child(newparent, newname);
        let tgt_entry = match tgt_pending {
            Some(_) => None,
            None => find_by_name(&self.listing(newparent)?, newname).cloned(),
        };
        if let (Some(t), Some(s)) = (&tgt_entry, &src_entry) {
            if t.id == s.id {
                return Ok(());
            }
        }
        if tgt_pending.is_some() || tgt_entry.is_some() {
            if noreplace {
                return Err(Errno::EEXIST);
            }
            if tgt_pending.is_some() && src_is_dir {
                return Err(Errno::ENOTDIR);
            }
        }
        let mut replaces = None;
        if let Some(t) = &tgt_entry {
            match (src_is_dir, t.is_folder) {
                (true, false) => return Err(Errno::ENOTDIR),
                (false, true) => return Err(Errno::EISDIR),
                (true, true) => {
                    // an empty folder may be replaced
                    self.check_removable_dir(&dpe, t)?;
                    let tino = lock(&self.table).ino_of(Remote::of(t));
                    if tino.is_some_and(|c| !lock(&self.table).pending_children(c).is_empty()) {
                        return Err(Errno::ENOTEMPTY);
                    }
                    self.remove_dir(newparent, &dpe, t, tino)?;
                }
                (false, false) => {
                    let tino = lock(&self.table).ino_of(Remote::of(t));
                    if let Some(tino) = tino {
                        self.discard_local(tino);
                    }
                    replaces = Some(t.clone());
                }
            }
        }
        if let Some(tp) = tgt_pending {
            self.discard_local(tp);
            lock(&self.table).detach(tp);
        }

        // hold the source's lock: no upload under the old name meanwhile
        let src_state = self.existing_state(src_ino);
        let mut w = src_state.as_ref().map(|f| lock(&f.w));
        let src_entry = match src_entry {
            Some(e) => e,
            None => {
                // created locally: upload it first, then move it on the server
                let w = w.as_mut().ok_or(Errno::EIO)?;
                w.dirty = true;
                self.upload_locked(src_ino, w)?;
                self.node(src_ino)?.entry.ok_or(Errno::EIO)?
            }
        };
        let plan = MovePlan {
            src: name.to_string(),
            dst: newname.to_string(),
            entry: src_entry.clone(),
            target_parent: dpe.clone(),
            target_name: newname.to_string(),
            noop: false,
            replaces: replaces.clone(),
            encrypted: dpe.encrypted,
        };
        let outcome = match self.client.execute_move(&plan) {
            Ok(o) => o,
            Err(Error::Api { code: 2004, .. }) if replaces.is_some() => {
                // the server would not overwrite: remove the target, move again
                let t = replaces.as_ref().ok_or(Errno::EIO)?;
                self.client.delete_file_entry(Some(&dpe), t, &DeleteGuard::confirmed()).map_err(|err| self.remote_err("deletefile", &err))?;
                self.client.execute_move(&plan).map_err(|err| self.remote_err("rename", &err))?
            }
            Err(err) => {
                if ambiguous(&err) {
                    let mut t = lock(&self.table);
                    t.invalidate_dir(parent);
                    t.invalidate_dir(newparent);
                }
                return Err(self.remote_err("rename", &err));
            }
        };
        drop(w);
        let mut e = outcome.entry;
        e.name = newname.to_string();
        {
            let mut t = lock(&self.table);
            if let Some(r) = &replaces {
                if let Some(tino) = t.ino_of(Remote::of(r)).filter(|&i| i != src_ino) {
                    t.detach(tino);
                }
            }
            t.rename(src_ino, newparent, newname);
            t.set_entry(src_ino, &e, Instant::now());
            t.dir_remove_entry(parent, Remote::of(&e));
            t.dir_upsert_entry(newparent, &e);
        }
        if let Some(f) = replaces.as_ref().and_then(Entry::file_id) {
            self.cache.invalidate_file(f.0);
        }
        Ok(())
    }

    /// FUSE_DESTROY / unmount: report anything that could not be uploaded.
    pub fn on_destroy(&self) {
        let dirty = self.dirty_inodes();
        if dirty.is_empty() {
            tracing::info!("filesystem unmounted cleanly");
        } else {
            tracing::error!(count = dirty.len(), "unmounted with unsaved changes in open files");
        }
    }
}

impl Filesystem for PcloudFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> std::io::Result<()> {
        let _ = config.set_max_readahead(1 << 20);
        let _ = config.set_time_granularity(Duration::from_secs(1));
        tracing::info!("FUSE session started");
        Ok(())
    }

    fn destroy(&self) {
        self.on_destroy();
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        match guard(|| self.do_lookup(parent.0, name)) {
            Ok(a) => reply.entry(&self.cfg.ttl, &a, Generation(0)),
            Err(e) => reply.error(e),
        }
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        self.do_forget(ino.0, nlookup);
    }

    fn batch_forget(&self, _req: &Request, nodes: &[Forget]) {
        for n in nodes {
            self.do_forget(n.ino().0, n.nlookup());
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match guard(|| self.do_getattr(ino.0)) {
            Ok(a) => reply.attr(&self.cfg.ttl, &a),
            Err(e) => reply.error(e),
        }
    }

    fn setattr(&self, _req: &Request, ino: INodeNo, changes: SetAttr, fh: Option<FileHandle>, _kill_suid_gid: bool, reply: ReplyAttr) {
        match guard(|| self.do_setattr(ino.0, changes.size, changes.mtime, fh.map(|f| f.0))) {
            Ok(a) => reply.attr(&self.cfg.ttl, &a),
            Err(e) => reply.error(e),
        }
    }

    fn mknod(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _name: &OsStr,
        _kind: FileType,
        _mode: Mode,
        _umask: Mode,
        _rdev: u32,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        reply.error(if self.cfg.read_only { Errno::EROFS } else { Errno::EPERM });
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        match guard(|| self.do_mkdir(parent.0, name)) {
            Ok(a) => reply.entry(&self.cfg.ttl, &a, Generation(0)),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        match guard(|| self.do_unlink(parent.0, name)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        match guard(|| self.do_rmdir(parent.0, name)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        match guard(|| self.do_rename(parent.0, name, newparent.0, newname, flags.bits())) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, _kill_suid_gid: bool, reply: ReplyOpen) {
        match guard(|| self.do_open(ino.0, flags.0)) {
            Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match guard(|| self.do_read(ino.0, fh.0, offset, size)) {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        match guard(|| self.do_write(ino.0, fh.0, offset, data)) {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        }
    }

    fn flush(&self, _req: &Request, ino: INodeNo, fh: FileHandle, _lock_owner: LockOwner, reply: ReplyEmpty) {
        match guard(|| self.do_flush(ino.0, fh.0)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let _ = guard(|| {
            self.do_release(ino.0, fh.0);
            Ok(())
        });
        reply.ok();
    }

    fn fsync(&self, _req: &Request, ino: INodeNo, fh: FileHandle, _datasync: bool, reply: ReplyEmpty) {
        match guard(|| self.do_fsync(ino.0, fh.0)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        match guard(|| self.do_opendir(ino.0)) {
            Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectory) {
        match self.dir_items(fh.0) {
            Ok(items) => {
                for (i, it) in items.iter().enumerate().skip(offset as usize) {
                    if reply.add(INodeNo(it.ino), (i + 1) as u64, it.kind, &it.name) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(e) => reply.error(e),
        }
    }

    fn releasedir(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, _flags: OpenFlags, reply: ReplyEmpty) {
        self.do_releasedir(fh.0);
        reply.ok();
    }

    fn fsyncdir(&self, _req: &Request, _ino: INodeNo, _fh: FileHandle, _datasync: bool, reply: ReplyEmpty) {
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        match guard(|| self.do_statfs()) {
            Ok(s) => reply.statfs(s.blocks, s.bfree, s.bavail, s.files, s.ffree, s.bsize, s.namelen, s.frsize),
            Err(e) => reply.error(e),
        }
    }

    fn getxattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, _size: u32, reply: ReplyXattr) {
        reply.error(Errno::ENOSYS);
    }

    fn listxattr(&self, _req: &Request, _ino: INodeNo, _size: u32, reply: ReplyXattr) {
        reply.error(Errno::ENOSYS);
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        match guard(|| self.do_access(ino.0, mask.bits())) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        match guard(|| self.do_create(parent.0, name, flags.0)) {
            Ok((a, fh)) => reply.created(&self.cfg.ttl, &a, Generation(0), FileHandle(fh), FopenFlags::empty()),
            Err(e) => reply.error(e),
        }
    }
}
