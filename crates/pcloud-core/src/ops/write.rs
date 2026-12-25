//! Mutating operations: mkdir, mv, put/upload, file mtime, rm, rmdir.
//!
//! Safety rules (see the C client, pfs.c:2660-2770, pfstasks.c:425-440):
//! * moves across the Crypto Folder boundary (plain <-> encrypted parent) are refused;
//! * the root, the Crypto Folder root (an encrypted folder in a plain parent),
//!   public roots and backup folders are never moved, renamed or deleted, and
//!   nothing is moved into or out of a backup folder;
//! * an existing destination is never overwritten unless the caller asked for it
//!   (`replace` / `force`), and folders are never replaced;
//! * inside the Crypto Folder, names are re-encrypted with the *destination*
//!   parent's key; folder and file keys themselves never change on a move;
//! * deletes need an explicit [`DeleteGuard`] and `rmdir` only removes empty folders.

use super::{find_by_name, split_path, Client};
use crate::api::DeleteGuard;
use crate::codec::hex_encode;
use crate::crypto::layout;
use crate::crypto::name::encode_name;
use crate::crypto::writer::encrypt_stream;
use crate::crypto::KeyCipher;
use crate::error::{Error, Result};
use crate::ids::{FileId, FolderId};
use crate::meta::{flags, Entry, EntryId};
use crate::proto::{Request, Value};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Encrypted/plain objects up to this size go in one `uploadfile` request;
/// larger ones use upload_create / upload_write / upload_save (pfsupload.c).
pub const DIRECT_UPLOAD_LIMIT: u64 = 8 << 20;
/// Payload size of one `upload_write`.
pub const UPLOAD_CHUNK: usize = 4 << 20;

/// Result of `mkdir`.
#[derive(Debug, Clone, Serialize)]
pub struct Created {
    pub path: String,
    pub entry: Entry,
    /// False when the folder already existed (`mkdir -p`).
    pub created: bool,
}

/// A validated move, before anything is sent.
#[derive(Debug, Clone, Serialize)]
pub struct MovePlan {
    pub src: String,
    /// Final destination path (after "move into folder" resolution).
    pub dst: String,
    pub entry: Entry,
    #[serde(skip)]
    pub target_parent: Entry,
    #[serde(skip)]
    pub target_name: String,
    /// Source and destination are the same entry: nothing to do.
    pub noop: bool,
    /// An existing destination file will be replaced (`--replace`).
    pub replaces: Option<Entry>,
    pub encrypted: bool,
}

/// Result of `mv`.
#[derive(Debug, Clone, Serialize)]
pub struct MoveOutcome {
    pub src: String,
    pub dst: String,
    pub entry: Entry,
    pub noop: bool,
    pub replaced: bool,
}

/// Result of `put` / `write_file_bytes`.
#[derive(Debug, Clone, Serialize)]
pub struct PutOutcome {
    pub path: String,
    pub entry: Entry,
    /// SHA-256 of the uploaded plaintext.
    pub sha256: String,
    pub size: u64,
    pub replaced: bool,
}

/// Validate one name component for create/rename.
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(Error::Invalid(format!("invalid name {name:?}")));
    }
    if name.contains('/') || name.contains('\0') {
        return Err(Error::Invalid(format!("name must not contain '/' or NUL: {name:?}")));
    }
    Ok(())
}

fn join(parent: &[String], name: &str) -> String {
    let mut s = String::new();
    for c in parent {
        s.push('/');
        s.push_str(c);
    }
    s.push('/');
    s.push_str(name);
    s
}

/// The Crypto Folder root: an encrypted folder whose parent is not encrypted.
fn is_crypto_root(e: &Entry, parent: Option<&Entry>) -> bool {
    e.is_folder && e.encrypted && parent.is_some_and(|p| !p.encrypted)
}

fn first_meta(v: &Value) -> Result<&Value> {
    match v.get("metadata") {
        Some(Value::Array(a)) => a.first().ok_or_else(|| Error::Protocol("empty metadata array".into())),
        Some(m @ Value::Hash(_)) => Ok(m),
        _ => Err(Error::Protocol("response without metadata".into())),
    }
}

impl Client {
    fn folder_of(e: &Entry) -> Result<FolderId> {
        e.folder_id().ok_or_else(|| Error::Invalid(format!("{} is not a folder", e.name)))
    }

    /// Name as stored on the server for a child of `parent`: plaintext, or the
    /// name encrypted with the parent folder's key.
    pub fn wire_name(&self, parent: &Entry, name: &str) -> Result<String> {
        check_name(name)?;
        if parent.encrypted {
            let key = self.folder_key(Self::folder_of(parent)?)?;
            Ok(encode_name(&key, name)?)
        } else {
            Ok(name.to_string())
        }
    }

    /// Look up `name` in `parent`. Inside the Crypto Folder the deterministic
    /// encrypted name is compared as well, so collisions are found even if a
    /// listing shows the plaintext differently.
    pub fn lookup_child(&self, parent: &Entry, name: &str) -> Result<Option<Entry>> {
        let listing = self.list_folder(Self::folder_of(parent)?)?;
        if let Some(e) = find_by_name(&listing.entries, name) {
            return Ok(Some(e.clone()));
        }
        if parent.encrypted {
            let wire = self.wire_name(parent, name)?;
            return Ok(listing.entries.into_iter().find(|e| e.raw_name == wire));
        }
        Ok(None)
    }

    fn resolve_folder(&self, path: &str) -> Result<Entry> {
        let e = self.resolve(path)?;
        if !e.is_folder {
            return Err(Error::Invalid(format!("{path} is not a folder")));
        }
        Ok(e)
    }

    // ---- mkdir ----------------------------------------------------------

    /// Create a folder. With `parents`, missing intermediate folders are created
    /// and an existing folder at `path` is not an error (uses
    /// `createfolderifnotexists`, like the C FUSE layer). Inside the Crypto
    /// Folder each new folder gets a fresh `ISDIR` key and an encrypted name.
    pub fn mkdir(&self, path: &str, parents: bool) -> Result<Created> {
        let comps = split_path(path)?;
        if comps.is_empty() {
            return Err(Error::AlreadyExists("/".into()));
        }
        let mut cur = self.list_folder(FolderId::ROOT)?.folder;
        let mut created = false;
        for (i, comp) in comps.iter().enumerate() {
            check_name(comp)?;
            let last = i + 1 == comps.len();
            match self.lookup_child(&cur, comp)? {
                Some(e) if e.is_folder => {
                    if last && !parents {
                        return Err(Error::AlreadyExists(join(&comps[..i], comp)));
                    }
                    cur = e;
                }
                Some(_) => return Err(Error::AlreadyExists(format!("{} (a file)", join(&comps[..i], comp)))),
                None => {
                    if !last && !parents {
                        return Err(Error::NotFound(join(&comps[..i], comp)));
                    }
                    let (e, c) = self.create_folder(&cur, comp, parents)?;
                    created |= c;
                    cur = e;
                }
            }
        }
        cur.name = comps.last().cloned().unwrap_or_default();
        Ok(Created { path: join(&comps[..comps.len() - 1], &cur.name), entry: cur, created })
    }

    /// Create one folder `name` inside `parent`. Returns the entry and whether
    /// the server actually created it.
    pub fn create_folder(&self, parent: &Entry, name: &str, if_not_exists: bool) -> Result<(Entry, bool)> {
        let pid = Self::folder_of(parent)?;
        if parent.has_flag(flags::BACKUP_DEVICE_LIST | flags::BACKUP_DEVICE) {
            return Err(Error::Refused("cannot create folders in a backup device folder".into()));
        }
        let cmd = if if_not_exists { "createfolderifnotexists" } else { "createfolder" };
        let wire = self.wire_name(parent, name)?;
        let mut req = self.req(cmd).num("folderid", pid.0).str("name", &wire).str("timeformat", "timestamp");
        let new_key = if parent.encrypted {
            let k = self.ensure_unlocked()?.new_folder_key()?;
            req = req.bool("encrypted", true).str("key", &k.key_b64);
            Some(k)
        } else {
            None
        };
        let v = self.api.call_write(&req)?;
        let mut e = Entry::from_meta(v.hash_field("metadata")?)?;
        // createfolderifnotexists says whether it created; only then is our key the folder's key (pfsupload.c:145)
        let created = if if_not_exists { v.bool_or("created", true) } else { true };
        if e.raw_name != wire || !e.is_folder {
            return Err(Error::Protocol("created folder metadata does not match the request".into()));
        }
        if e.encrypted != parent.encrypted {
            return Err(Error::Protocol("created folder's encryption does not match its parent".into()));
        }
        e.name = name.to_string();
        if let (Some(k), true, Some(id)) = (new_key, created, e.folder_id()) {
            self.ensure_unlocked()?.put_folder_key(id.0, k.cipher);
        }
        tracing::info!(folderid = ?e.folder_id(), created, encrypted = e.encrypted, "folder ready");
        Ok((e, created))
    }

    // ---- mv -------------------------------------------------------------

    /// Validate a move without sending anything. `dst` is the final path, or an
    /// existing folder (or a path ending in `/`) to move `src` into.
    pub fn plan_move(&self, src: &str, dst: &str, replace: bool) -> Result<MovePlan> {
        let src_comps = split_path(src)?;
        if src_comps.is_empty() {
            return Err(Error::Refused("cannot move the root folder".into()));
        }
        let (src_parent, entry) = self.resolve_with_parent(src)?;
        let src_parent = src_parent.ok_or_else(|| Error::Refused("cannot move the root folder".into()))?;
        if entry.name_error.is_some() {
            return Err(Error::Refused(format!("{src}: name cannot be decrypted")));
        }
        let src_name = src_comps.last().cloned().unwrap_or_default();

        // destination: existing folder (move into) or parent + new name
        let mut dst_comps = split_path(dst)?;
        let into = if dst.ends_with('/') || dst_comps.is_empty() {
            Some(self.resolve_folder(dst)?)
        } else {
            match self.resolve(dst) {
                Ok(e) if e.is_folder && e.id != entry.id => Some(e),
                Ok(_) => None,
                Err(Error::NotFound(_)) => None,
                Err(e) => return Err(e),
            }
        };
        let (target_parent, target_name) = match into {
            Some(folder) => {
                dst_comps.push(src_name.clone());
                (folder, src_name.clone())
            }
            None => {
                let name = dst_comps.last().cloned().unwrap_or_default();
                let parent_path = join(&dst_comps[..dst_comps.len() - 1], "");
                (self.resolve_folder(&parent_path)?, name)
            }
        };
        check_name(&target_name)?;
        let final_dst = join(&dst_comps[..dst_comps.len() - 1], &target_name);
        let tpid = Self::folder_of(&target_parent)?;
        let same_parent = src_parent.folder_id() == Some(tpid);

        // policy checks
        if is_crypto_root(&entry, Some(&src_parent)) {
            return Err(Error::Refused(format!("{src} is the Crypto Folder root")));
        }
        if entry.has_flag(flags::UNMOVABLE | flags::ANY_BACKUP) {
            return Err(Error::Refused(format!("{src} is a public root or backup folder")));
        }
        if !same_parent && (src_parent.has_flag(flags::ANY_BACKUP) || target_parent.has_flag(flags::ANY_BACKUP)) {
            return Err(Error::Refused("cannot move into or out of a backup folder".into()));
        }
        if src_parent.encrypted != target_parent.encrypted {
            return Err(Error::Refused(format!(
                "cross-crypto move refused: {src} is {} and {final_dst} would be {}",
                if src_parent.encrypted { "inside the Crypto Folder" } else { "outside the Crypto Folder" },
                if target_parent.encrypted { "inside" } else { "outside" }
            )));
        }
        if entry.is_folder && dst_comps.len() > src_comps.len() && dst_comps.starts_with(&src_comps) {
            return Err(Error::Refused(format!("cannot move {src} into itself")));
        }
        let mut plan = MovePlan {
            src: join(&src_comps[..src_comps.len() - 1], &src_name),
            dst: final_dst.clone(),
            entry: entry.clone(),
            target_parent: target_parent.clone(),
            target_name: target_name.clone(),
            noop: false,
            replaces: None,
            encrypted: target_parent.encrypted,
        };
        if same_parent && target_name == src_name {
            plan.noop = true;
            return Ok(plan);
        }
        match self.lookup_child(&target_parent, &target_name)? {
            None => {}
            Some(existing) if existing.id == entry.id => {
                plan.noop = true;
            }
            Some(existing) => {
                if !replace {
                    return Err(Error::AlreadyExists(final_dst));
                }
                if existing.is_folder || entry.is_folder {
                    return Err(Error::Refused(format!("--replace only replaces a file with a file: {final_dst}")));
                }
                plan.replaces = Some(existing);
            }
        }
        Ok(plan)
    }

    /// Execute a validated move (`renamefile` / `renamefolder`).
    pub fn execute_move(&self, plan: &MovePlan) -> Result<MoveOutcome> {
        if plan.noop {
            return Ok(MoveOutcome { src: plan.src.clone(), dst: plan.dst.clone(), entry: plan.entry.clone(), noop: true, replaced: false });
        }
        let tpid = Self::folder_of(&plan.target_parent)?;
        let wire = self.wire_name(&plan.target_parent, &plan.target_name)?;
        let req = match plan.entry.id {
            EntryId::File(f) => self.req("renamefile").num("fileid", f.0),
            EntryId::Folder(f) => self.req("renamefolder").num("folderid", f.0),
        }
        .num("tofolderid", tpid.0)
        .str("toname", &wire)
        .str("timeformat", "timestamp");
        let v = self.api.call_write(&req)?;
        let mut e = Entry::from_meta(v.hash_field("metadata")?)?;
        if e.id != plan.entry.id || e.parent != Some(tpid) || e.raw_name != wire {
            return Err(Error::Protocol(format!("server metadata after moving {} does not match the request", plan.src)));
        }
        e.name = plan.target_name.clone();
        Ok(MoveOutcome { src: plan.src.clone(), dst: plan.dst.clone(), entry: e, noop: false, replaced: plan.replaces.is_some() })
    }

    /// Move or rename a file or folder.
    pub fn mv(&self, src: &str, dst: &str, replace: bool) -> Result<MoveOutcome> {
        let plan = self.plan_move(src, dst, replace)?;
        self.execute_move(&plan)
    }

    // ---- put ------------------------------------------------------------

    /// Destination folder and name for an upload to `remote` of a local file
    /// called `local_name` (an existing folder or trailing `/` means "into").
    fn upload_target(&self, remote: &str, local_name: Option<&str>) -> Result<(Entry, String, String)> {
        let comps = split_path(remote)?;
        let into = if remote.ends_with('/') || comps.is_empty() {
            Some(self.resolve_folder(remote)?)
        } else {
            match self.resolve(remote) {
                Ok(e) if e.is_folder => Some(e),
                Ok(_) | Err(Error::NotFound(_)) => None,
                Err(e) => return Err(e),
            }
        };
        match into {
            Some(folder) => {
                let name = local_name.ok_or_else(|| Error::Invalid(format!("{remote} is a folder")))?.to_string();
                let path = join(&comps, &name);
                Ok((folder, name, path))
            }
            None => {
                let name = comps.last().cloned().unwrap_or_default();
                let parent = self.resolve_folder(&join(&comps[..comps.len() - 1], ""))?;
                Ok((parent, name.clone(), join(&comps[..comps.len() - 1], &name)))
            }
        }
    }

    /// Upload a local file. Refuses to overwrite an existing remote file unless `force`.
    pub fn put(&self, local: &Path, remote: &str, force: bool) -> Result<PutOutcome> {
        let meta = std::fs::metadata(local)?;
        if !meta.is_file() {
            return Err(Error::Invalid(format!("{} is not a regular file", local.display())));
        }
        let local_name = local.file_name().and_then(|n| n.to_str());
        let (parent, name, path) = self.upload_target(remote, local_name)?;
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
        let mut f = std::fs::File::open(local)?;
        let mut o = self.upload_reader(&parent, &name, meta.len(), &mut f, force, mtime)?;
        o.path = path;
        Ok(o)
    }

    /// Upload `data` as `name` in folder `parent` (plain or encrypted). Shared
    /// with pcloud-fuse. Refuses to overwrite an existing file unless `force`.
    pub fn write_file_bytes(&self, parent: &Entry, name: &str, data: &[u8], force: bool) -> Result<PutOutcome> {
        let mut cur = std::io::Cursor::new(data);
        self.upload_reader(parent, name, data.len() as u64, &mut cur, force, None)
    }

    /// Upload exactly `size` bytes from `src` as `name` in `parent`.
    pub fn upload_reader(
        &self,
        parent: &Entry,
        name: &str,
        size: u64,
        src: &mut dyn Read,
        force: bool,
        mtime: Option<u64>,
    ) -> Result<PutOutcome> {
        let pid = Self::folder_of(parent)?;
        if parent.has_flag(flags::BACKUP_DEVICE_LIST | flags::BACKUP_DEVICE) {
            return Err(Error::Refused("cannot upload into a backup device folder".into()));
        }
        let existing = self.lookup_child(parent, name)?;
        let replaced = match &existing {
            Some(e) if e.is_folder => return Err(Error::AlreadyExists(format!("{name} (a folder)"))),
            Some(_) if !force => return Err(Error::AlreadyExists(name.to_string())),
            Some(_) => true,
            None => false,
        };
        let wire = self.wire_name(parent, name)?;
        // key: reuse the existing file's key on overwrite (pfs.c:1365-1378), else a fresh one
        let key: Option<(Arc<KeyCipher>, String)> = if parent.encrypted {
            match existing.as_ref().and_then(Entry::file_id) {
                Some(fid) if existing.as_ref().is_some_and(|e| e.encrypted) => Some(self.fetch_file_key(fid)?),
                _ => {
                    let k = self.ensure_unlocked()?.new_file_key()?;
                    Some((k.cipher, k.key_b64))
                }
            }
        } else {
            None
        };
        let remote_size = if key.is_some() { layout::crypto_size(size)? } else { size };
        let mut plain_sha = Sha256::new();
        let mut hashing = HashingReader { inner: src, sha: &mut plain_sha, n: 0 };
        let mut remote_sha1 = sha1::Sha1::new();
        let mut remote_sha256 = Sha256::new();
        let direct = remote_size <= DIRECT_UPLOAD_LIMIT;
        let mut up = Uploader::new(self, direct, remote_size)?;
        {
            let mut sink = |b: &[u8]| -> Result<()> {
                remote_sha1.update(b);
                remote_sha256.update(b);
                up.push(b)
            };
            match &key {
                Some((k, _)) => {
                    encrypt_stream(k, size, &mut hashing, &mut rand::rngs::OsRng, &mut sink)?;
                }
                None => copy_exact(&mut hashing, size, &mut sink)?,
            }
        }
        if hashing.n != size {
            return Err(Error::Invalid("local file changed size during upload".into()));
        }
        let mut req = if direct {
            self.req("uploadfile").num("folderid", pid.0).str("filename", &wire).bool("nopartial", true)
        } else {
            self.req("upload_save").num("folderid", pid.0).str("name", &wire).num("uploadid", up.uploadid)
        }
        .str("timeformat", "timestamp");
        if let Some(t) = mtime {
            req = req.num("mtime", t);
        }
        if let Some((_, b64)) = &key {
            req = req.bool("encrypted", true).str("key", b64);
        }
        let v = up.finish(req)?;
        let mut e = Entry::from_meta(first_meta(&v)?)?;
        if e.is_folder || e.raw_name != wire || e.remote_size != Some(remote_size) || e.parent != Some(pid) || e.encrypted != key.is_some()
        {
            return Err(Error::Protocol(format!("upload metadata for {name} does not match the request")));
        }
        e.name = name.to_string();
        let file = e.file_id().ok_or_else(|| Error::Protocol("upload returned no fileid".into()))?;
        if let Some((k, _)) = key {
            self.ensure_unlocked()?.put_file_key(file.0, k);
        }
        // server-side confirmation of what was stored (checksumfile: sha256 on US, sha1 on EU)
        let c = match self.checksum(file) {
            Ok(c) => c,
            Err(Error::Api { code, .. }) if e.encrypted => {
                tracing::warn!(code, "checksumfile not available for the uploaded encrypted file; size and metadata were verified");
                return Ok(PutOutcome { path: name.to_string(), entry: e, sha256: hex_encode(&plain_sha.finalize()), size, replaced });
            }
            Err(err) => return Err(err),
        };
        let want256 = hex_encode(&remote_sha256.finalize());
        let want1 = hex_encode(&remote_sha1.finalize());
        let ok = match (c.opt_string("sha256"), c.opt_string("sha1")) {
            (Some(s), _) => s.eq_ignore_ascii_case(&want256),
            (None, Some(s)) => s.eq_ignore_ascii_case(&want1),
            (None, None) => return Err(Error::Protocol("checksumfile returned no checksum".into())),
        };
        if !ok {
            return Err(Error::Protocol(format!("server checksum of uploaded {name} does not match what was sent")));
        }
        tracing::info!(fileid = file.0, size, encrypted = e.encrypted, replaced, "upload complete");
        Ok(PutOutcome { path: name.to_string(), entry: e, sha256: hex_encode(&plain_sha.finalize()), size, replaced })
    }

    // ---- mtime ----------------------------------------------------------

    /// Set a file's modification time (`setfilemtime`, sent like
    /// pfsupload.c:1237-1247; `old` is the mtime the caller knows). Returns
    /// the file's new metadata (reply handling: pfsupload.c:1290-1303).
    pub fn set_file_mtime(&self, file: FileId, old: u64, new: u64) -> Result<Entry> {
        let req = self
            .req("setfilemtime")
            .num("fileid", file.0)
            .str("timeformat", "timestamp")
            .num("oldtm", old)
            .num("newtm", new)
            .bool("isctime", false);
        let v = self.api.call_write(&req)?;
        let mut e = Entry::from_meta(v.hash_field("metadata")?)?;
        if e.file_id() != Some(file) {
            return Err(Error::Protocol("setfilemtime returned metadata of another file".into()));
        }
        self.decrypt_file_name(&mut e)?;
        Ok(e)
    }

    // ---- rm / rmdir -----------------------------------------------------

    /// Delete a file (`deletefile`). Needs an explicit [`DeleteGuard`].
    pub fn rm(&self, path: &str, guard: &DeleteGuard) -> Result<Entry> {
        let (parent, e) = self.resolve_with_parent(path)?;
        self.delete_file_checked(path, parent.as_ref(), e, guard)
    }

    /// Delete file `e`, a child of `parent` (`None`: the root), with the same
    /// checks as [`Client::rm`]. For callers that already hold the entries
    /// (pcloud-fuse).
    pub fn delete_file_entry(&self, parent: Option<&Entry>, e: &Entry, guard: &DeleteGuard) -> Result<Entry> {
        self.delete_file_checked(&e.name, parent, e.clone(), guard)
    }

    fn delete_file_checked(&self, label: &str, parent: Option<&Entry>, e: Entry, guard: &DeleteGuard) -> Result<Entry> {
        let file = e.file_id().ok_or_else(|| Error::Invalid(format!("{label} is a folder (use rmdir)")))?;
        if parent.is_some_and(|p| p.has_flag(flags::ANY_BACKUP)) {
            return Err(Error::Refused("refusing to delete inside a backup folder".into()));
        }
        let v = self.api.call_delete(&self.req("deletefile").num("fileid", file.0).str("timeformat", "timestamp"), guard)?;
        if e.encrypted && self.is_unlocked() {
            if let Ok(ctx) = self.ensure_unlocked() {
                ctx.forget_file_key(file.0);
            }
        }
        Ok(deleted_entry(&v, e))
    }

    /// Delete an **empty** folder (`deletefolder`, never recursive).
    pub fn rmdir(&self, path: &str, guard: &DeleteGuard) -> Result<Entry> {
        let (parent, e) = self.resolve_with_parent(path)?;
        let Some(parent) = parent else { return Err(Error::Refused("cannot delete the root folder".into())) };
        self.delete_folder_checked(path, &parent, e, guard)
    }

    /// Delete the **empty** folder `e`, a child of `parent`, with the same
    /// checks as [`Client::rmdir`] (emptiness is checked with a fresh listing).
    pub fn delete_folder_entry(&self, parent: &Entry, e: &Entry, guard: &DeleteGuard) -> Result<Entry> {
        self.delete_folder_checked(&e.name, parent, e.clone(), guard)
    }

    fn delete_folder_checked(&self, label: &str, parent: &Entry, e: Entry, guard: &DeleteGuard) -> Result<Entry> {
        let folder = e.folder_id().ok_or_else(|| Error::Invalid(format!("{label} is a file (use rm)")))?;
        if folder == FolderId::ROOT {
            return Err(Error::Refused("cannot delete the root folder".into()));
        }
        if is_crypto_root(&e, Some(parent)) {
            // pfstasks.c:428-434 rejects this too
            return Err(Error::Refused(format!("{label} is the Crypto Folder root")));
        }
        if e.has_flag(flags::UNMOVABLE | flags::ANY_BACKUP) || parent.has_flag(flags::ANY_BACKUP) {
            return Err(Error::Refused(format!("{label} is a public root or backup folder")));
        }
        let l = self.list_folder(folder)?;
        if !l.entries.is_empty() {
            return Err(Error::Refused(format!("{label} is not empty ({} entries)", l.entries.len())));
        }
        let v = self.api.call_delete(&self.req("deletefolder").num("folderid", folder.0).str("timeformat", "timestamp"), guard)?;
        Ok(deleted_entry(&v, e))
    }
}

/// Metadata of a deleted entry (falls back to what we resolved: the delete already happened).
fn deleted_entry(v: &Value, resolved: Entry) -> Entry {
    let mut d = v.get("metadata").and_then(|m| Entry::from_meta(m).ok()).unwrap_or_else(|| resolved.clone());
    d.name = resolved.name;
    d
}

struct HashingReader<'a> {
    inner: &'a mut dyn Read,
    sha: &'a mut Sha256,
    n: u64,
}

impl Read for HashingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.sha.update(&buf[..n]);
        self.n += n as u64;
        Ok(n)
    }
}

fn copy_exact(src: &mut impl Read, size: u64, sink: &mut impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut buf = Zeroizing::new(vec![0u8; 1 << 16]);
    let mut left = size;
    while left > 0 {
        let n = (buf.len() as u64).min(left) as usize;
        src.read_exact(&mut buf[..n])?;
        sink(&buf[..n])?;
        left -= n as u64;
    }
    let mut extra = [0u8; 1];
    if src.read(&mut extra)? != 0 {
        return Err(Error::Invalid("local file grew during upload".into()));
    }
    Ok(())
}

/// Collects the outgoing object and sends it either as one `uploadfile`
/// payload or as `upload_write` chunks of an `upload_create` session.
struct Uploader<'c> {
    client: &'c Client,
    direct: bool,
    buf: Vec<u8>,
    uploadid: u64,
    offset: u64,
    total: u64,
}

impl<'c> Uploader<'c> {
    fn new(client: &'c Client, direct: bool, total: u64) -> Result<Self> {
        let mut u = Uploader { client, direct, buf: Vec::new(), uploadid: 0, offset: 0, total };
        if direct {
            u.buf.reserve_exact(total as usize);
        } else {
            let v = client.api.call_write(&client.req("upload_create").num("filesize", total))?;
            u.uploadid = v.num("uploadid")?;
            u.buf.reserve_exact(UPLOAD_CHUNK);
        }
        Ok(u)
    }

    fn push(&mut self, mut b: &[u8]) -> Result<()> {
        if self.offset + (self.buf.len() + b.len()) as u64 > self.total {
            return Err(Error::Invalid("upload larger than declared".into()));
        }
        if self.direct {
            self.buf.extend_from_slice(b);
            return Ok(());
        }
        while !b.is_empty() {
            let take = (UPLOAD_CHUNK - self.buf.len()).min(b.len());
            self.buf.extend_from_slice(&b[..take]);
            b = &b[take..];
            if self.buf.len() == UPLOAD_CHUNK {
                self.write_chunk()?;
            }
        }
        Ok(())
    }

    fn write_chunk(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let req = self
            .client
            .req("upload_write")
            .num("uploadoffset", self.offset)
            .num("uploadid", self.uploadid)
            .with_data(self.buf.len() as u64);
        self.client.api.call_write_with_data(&req, &self.buf)?;
        self.offset += self.buf.len() as u64;
        self.buf.clear();
        Ok(())
    }

    /// Send the final request (`uploadfile` with the payload, or `upload_save`).
    fn finish(mut self, req: Request) -> Result<Value> {
        if self.direct {
            if self.buf.len() as u64 != self.total {
                return Err(Error::Invalid("upload shorter than declared".into()));
            }
            let req = req.with_data(self.buf.len() as u64);
            return self.client.api.call_write_with_data(&req, &self.buf);
        }
        self.write_chunk()?;
        if self.offset != self.total {
            return Err(Error::Invalid("upload shorter than declared".into()));
        }
        self.client.api.call_write(&req)
    }
}
