//! High-level operations. This module: list, stat, path resolution, Crypto
//! Folder unlock, file reads (whole-file and verified random access) and
//! hashing (read-only). [`write`]: mkdir, mv, put/upload, mtime, rm/rmdir.
//! [`verify`]: manifest verification.

pub mod verify;
pub mod write;

pub use verify::{parse_manifest, HashResult, ManifestEntry, VerifyResult};
pub use write::{Created, MoveOutcome, MovePlan, PutOutcome};

use crate::api::{ApiClient, MAX_READ_CHUNK};
use crate::crypto::layout::{data_offset, Offsets, SECTOR, TREE};
use crate::crypto::name::decrypt_name;
use crate::crypto::reader::{CryptoReader, CryptoSource};
use crate::crypto::userkeys::{parse_user_keys, unlock};
use crate::crypto::{CryptoContext, KeyCipher};
use crate::error::{CryptoError, Error, Result};
use crate::ids::{FileId, FolderId};
use crate::meta::Entry;
use crate::proto::{Request, Value};
use crate::passphrase::{PassFile, PassphraseSource};
use crate::secret::AuthToken;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Plain-file download chunk.
pub const PLAIN_CHUNK: u64 = 4 << 20;

pub struct Client {
    api: ApiClient,
    auth: AuthToken,
    passphrase: Box<dyn PassphraseSource>,
    crypto: Mutex<Option<Arc<CryptoContext>>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Listing {
    pub folder: Entry,
    pub entries: Vec<Entry>,
}

impl Client {
    /// A client that reads the Crypto Folder passphrase from `pass_file` when unlocking.
    pub fn new(api: ApiClient, auth: AuthToken, pass_file: PathBuf) -> Self {
        Self::with_passphrase(api, auth, Box::new(PassFile(pass_file)))
    }

    /// A client that asks `source` for the Crypto Folder passphrase when unlocking.
    pub fn with_passphrase(api: ApiClient, auth: AuthToken, source: Box<dyn PassphraseSource>) -> Self {
        Client { api, auth, passphrase: source, crypto: Mutex::new(None) }
    }

    /// Replace the passphrase source; it is used from the next unlock on.
    pub fn set_passphrase_source(&mut self, source: Box<dyn PassphraseSource>) {
        self.passphrase = source;
    }

    pub fn api(&self) -> &ApiClient {
        &self.api
    }

    pub(crate) fn req(&self, cmd: &'static str) -> Request {
        Request::new(cmd).str("auth", self.auth.expose())
    }

    // ---- crypto ---------------------------------------------------------

    pub fn is_unlocked(&self) -> bool {
        self.crypto.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Unlock the Crypto Folder: download user keys (Q7: every unlock), get the
    /// passphrase from its source *now*, derive, decrypt and check the key pair.
    pub fn ensure_unlocked(&self) -> Result<Arc<CryptoContext>> {
        let mut g = self.crypto.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.as_ref() {
            return Ok(c.clone());
        }
        let v = self.api.call_raw(&self.req("crypto_getuserkeys"))?;
        match v.result_code()? {
            0 => {}
            2111 => return Err(CryptoError::NotSetUp.into()),
            code => return Err(Error::Api { code, message: v.opt_string("error").unwrap_or("").to_string() }),
        }
        let keys = parse_user_keys(v.raw("privatekey")?, v.raw("publickey")?)?;
        let pass = self.passphrase.passphrase()?;
        let private = unlock(&keys, &pass)?;
        drop(pass);
        let ctx = Arc::new(CryptoContext::new(private));
        *g = Some(ctx.clone());
        tracing::info!("Crypto Folder unlocked");
        Ok(ctx)
    }

    /// Drop all key material.
    pub fn lock(&self) {
        *self.crypto.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn folder_key(&self, folder: FolderId) -> Result<Arc<KeyCipher>> {
        let ctx = self.ensure_unlocked()?;
        if let Some(k) = ctx.cached_folder_key(folder.0) {
            return Ok(k);
        }
        let v = self.api.call(&self.req("crypto_getfolderkey").num("folderid", folder.0))?;
        Ok(ctx.install_folder_key(folder.0, v.raw("key")?)?)
    }

    pub fn file_key(&self, file: FileId) -> Result<Arc<KeyCipher>> {
        let ctx = self.ensure_unlocked()?;
        if let Some(k) = ctx.cached_file_key(file.0) {
            return Ok(k);
        }
        Ok(self.fetch_file_key(file)?.0)
    }

    /// Download a file key; also returns the server's base64 encrypted key
    /// blob so it can be re-sent when overwriting the file (pfs.c:1365-1378).
    pub(crate) fn fetch_file_key(&self, file: FileId) -> Result<(Arc<KeyCipher>, String)> {
        let ctx = self.ensure_unlocked()?;
        let v = self.api.call(&self.req("crypto_getfilekey").num("fileid", file.0))?;
        let raw = v.raw("key")?;
        let k = ctx.install_file_key(file.0, raw)?;
        let b64 = std::str::from_utf8(raw).map_err(|_| Error::Protocol("file key is not text".into()))?.to_string();
        Ok((k, b64))
    }

    // ---- metadata -------------------------------------------------------

    /// List a folder. Children of an encrypted folder get their names decrypted.
    pub fn list_folder(&self, folder: FolderId) -> Result<Listing> {
        let v = self.api.call(&self.req("listfolder").num("folderid", folder.0).str("timeformat", "timestamp"))?;
        let meta = v.hash_field("metadata")?;
        let entry = Entry::from_meta(meta)?;
        let contents: &[Value] = match meta.get("contents") {
            Some(c) => c.as_array().ok_or_else(|| Error::Protocol("contents is not an array".into()))?,
            None => &[],
        };
        let mut entries = contents.iter().map(Entry::from_meta).collect::<Result<Vec<_>>>()?;
        if entry.encrypted {
            let key = self.folder_key(folder)?;
            for e in &mut entries {
                match decrypt_name(&key, &e.raw_name) {
                    Ok(n) => e.name = n,
                    Err(err) => {
                        tracing::warn!(id = ?e.id, "cannot decrypt name: {err}");
                        e.name_error = Some(err.to_string());
                    }
                }
            }
        }
        Ok(Listing { folder: entry, entries })
    }

    /// Resolve an absolute path ("/", "/a/b"). Matching is on decrypted names.
    pub fn resolve(&self, path: &str) -> Result<Entry> {
        let comps = split_path(path)?;
        let mut cur = self.list_folder(FolderId::ROOT)?;
        let mut entry = cur.folder.clone();
        if comps.is_empty() {
            entry.name = "/".into();
        }
        for (i, comp) in comps.iter().enumerate() {
            let found = cur
                .entries
                .iter()
                .find(|e| e.name_error.is_none() && e.name == *comp)
                .cloned()
                .ok_or_else(|| Error::NotFound(path.to_string()))?;
            entry = found;
            if i + 1 < comps.len() {
                let f = entry.folder_id().ok_or_else(|| Error::NotFound(format!("{path} (not a folder)")))?;
                cur = self.list_folder(f)?;
            }
        }
        Ok(entry)
    }

    /// Resolve `path` and also return the folder that contains it (`None` for "/").
    /// The parent is the folder's own listing entry (flags, encryption, id).
    pub fn resolve_with_parent(&self, path: &str) -> Result<(Option<Entry>, Entry)> {
        let comps = split_path(path)?;
        let mut cur = self.list_folder(FolderId::ROOT)?;
        if comps.is_empty() {
            let mut root = cur.folder;
            root.name = "/".into();
            return Ok((None, root));
        }
        for (i, comp) in comps.iter().enumerate() {
            let found = find_by_name(&cur.entries, comp).cloned().ok_or_else(|| Error::NotFound(path.to_string()))?;
            if i + 1 == comps.len() {
                return Ok((Some(cur.folder), found));
            }
            let f = found.folder_id().ok_or_else(|| Error::NotFound(format!("{path} (not a folder)")))?;
            cur = self.list_folder(f)?;
        }
        Err(Error::NotFound(path.to_string()))
    }

    /// List the folder at `path`, or return a single-entry listing for a file.
    pub fn list_path(&self, path: &str) -> Result<Listing> {
        let e = self.resolve(path)?;
        match e.folder_id() {
            Some(f) => {
                let mut l = self.list_folder(f)?;
                l.folder.name = e.name;
                Ok(l)
            }
            None => Ok(Listing { folder: e.clone(), entries: vec![e] }),
        }
    }

    /// Server-side checksums of a plain (non-encrypted) file.
    pub fn checksum(&self, file: FileId) -> Result<Value> {
        self.api.call(&self.req("checksumfile").num("fileid", file.0))
    }

    // ---- content --------------------------------------------------------

    fn readfile(&self, file: FileId, hash: u64, off: u64, count: u64) -> Result<Vec<u8>> {
        let req = self.req("readfile").num("fileid", file.0).num("hash", hash).num("offset", off).num("count", count);
        let (_, data) = self.api.call_with_data(&req)?;
        Ok(data)
    }

    /// Stream a file's plaintext to `sink`. Encrypted files are decrypted and
    /// fully authenticated; plain files are cross-checked against `checksumfile`.
    pub fn read_file(&self, e: &Entry, mut sink: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let file = e.file_id().ok_or_else(|| Error::Invalid("not a file".into()))?;
        let hash = e.hash.ok_or_else(|| Error::Protocol("file metadata without hash".into()))?;
        let remote = e.remote_size.ok_or_else(|| Error::Protocol("file metadata without size".into()))?;
        if e.encrypted {
            let key = self.file_key(file)?;
            let src = RemoteSource { client: self, file, hash, size: remote };
            let mut r = CryptoReader::new(&key, src, remote)?;
            return r.read_all(sink);
        }
        let mut sha1 = sha1::Sha1::new();
        let mut sha256 = Sha256::new();
        let mut off = 0;
        while off < remote {
            let n = PLAIN_CHUNK.min(remote - off);
            let d = self.readfile(file, hash, off, n)?;
            if d.len() as u64 != n {
                return Err(Error::Protocol(format!("short read at offset {off}")));
            }
            sha1.update(&d);
            sha256.update(&d);
            sink(&d)?;
            off += n;
        }
        let c = self.checksum(file)?;
        let got256 = crate::codec::hex_encode(&sha256.finalize());
        let got1 = crate::codec::hex_encode(&sha1.finalize());
        if let Some(s) = c.opt_string("sha256") {
            if !s.eq_ignore_ascii_case(&got256) {
                return Err(Error::Protocol("downloaded data does not match server sha256".into()));
            }
        } else if let Some(s) = c.opt_string("sha1") {
            if !s.eq_ignore_ascii_case(&got1) {
                return Err(Error::Protocol("downloaded data does not match server sha1".into()));
            }
        }
        Ok(())
    }

    /// SHA-256 (hex) of a file's plaintext.
    pub fn hash_file(&self, e: &Entry) -> Result<String> {
        let mut h = Sha256::new();
        self.read_file(e, |d| {
            h.update(d);
            Ok(())
        })?;
        Ok(crate::codec::hex_encode(&h.finalize()))
    }

    // ---- random access (FUSE) -------------------------------------------

    /// Prepare random-access reads of one revision of file `e` (fetches the
    /// file key for an encrypted file).
    pub fn range_reader(&self, e: &Entry) -> Result<RangeReader> {
        let file = e.file_id().ok_or_else(|| Error::Invalid("not a file".into()))?;
        let hash = e.hash.ok_or_else(|| Error::Protocol("file metadata without hash".into()))?;
        let remote_size = e.remote_size.ok_or_else(|| Error::Protocol("file metadata without size".into()))?;
        let (key, plain_size) = if e.encrypted {
            let offs = Offsets::by_cryptosize(remote_size)?;
            (Some(self.file_key(file)?), offs.plainsize)
        } else {
            (None, remote_size)
        };
        Ok(RangeReader { file, hash, remote_size, plain_size, key, aux: Mutex::new(HashMap::new()) })
    }

    /// Read plaintext bytes `[off, off + len)`, clamped to the file size.
    ///
    /// Encrypted files: the data and level-0 auth sectors of every touched
    /// 512 KiB group come from one `readfile`, and every returned byte is
    /// authenticated up to the master record ([`CryptoReader`]). Plain files
    /// are returned as read (a partial read cannot be checked against
    /// `checksumfile`; the transport is TLS).
    pub fn read_range(&self, r: &RangeReader, off: u64, len: u64) -> Result<Vec<u8>> {
        if off >= r.plain_size || len == 0 {
            return Ok(Vec::new());
        }
        let end = off.saturating_add(len).min(r.plain_size);
        let Some(key) = &r.key else {
            return self.read_span(r.file, r.hash, r.remote_size, off, end - off);
        };
        let offs = Offsets::by_cryptosize(r.remote_size)?;
        let (g0, g1) = (off / CRYPTO_GROUP, (end - 1) / CRYPTO_GROUP);
        let start = data_offset(g0 * TREE);
        let (aoff, asize, _) = offs.auth_sector_off(g1 * TREE, 0)?;
        let region_end = aoff + u64::from(asize);
        let region = self.read_span(r.file, r.hash, r.remote_size, start, region_end - start)?;
        let src = PrefetchSource { client: self, reader: r, start, region: &region };
        CryptoReader::new(key, src, r.remote_size)?.read_at(off, end - off)
    }

    /// Exactly `len` remote bytes at `off` of a file of remote size `size`.
    fn read_span(&self, file: FileId, hash: u64, size: u64, off: u64, len: u64) -> Result<Vec<u8>> {
        let end = off.checked_add(len).filter(|&e| e <= size).ok_or_else(|| Error::Protocol("read past end of file".into()))?;
        let mut out = Vec::with_capacity(len as usize);
        let mut o = off;
        while o < end {
            let n = MAX_READ_CHUNK.min(end - o);
            let d = self.readfile(file, hash, o, n)?;
            if d.len() as u64 != n {
                return Err(Error::Protocol(format!("short read at offset {o}")));
            }
            out.extend_from_slice(&d);
            o += n;
        }
        Ok(out)
    }

    // ---- single-entry metadata (FUSE) -----------------------------------

    /// Fresh metadata of one file (`stat`). An encrypted file's name is
    /// decrypted with its parent folder's key (`name_error` if that fails).
    pub fn stat_file(&self, file: FileId) -> Result<Entry> {
        let v = self.api.call(&self.req("stat").num("fileid", file.0).str("timeformat", "timestamp"))?;
        let mut e = Entry::from_meta(v.hash_field("metadata")?)?;
        self.decrypt_file_name(&mut e)?;
        Ok(e)
    }

    /// Account quota and used bytes (`userinfo`).
    pub fn quota(&self) -> Result<(u64, u64)> {
        let v = self.api.call(&self.req("userinfo").str("timeformat", "timestamp"))?;
        Ok((v.opt_num("quota").unwrap_or(0), v.opt_num("usedquota").unwrap_or(0)))
    }

    fn decrypt_file_name(&self, e: &mut Entry) -> Result<()> {
        if let (true, false, Some(parent)) = (e.encrypted, e.is_folder, e.parent) {
            let key = self.folder_key(parent)?;
            match decrypt_name(&key, &e.raw_name) {
                Ok(n) => e.name = n,
                Err(err) => e.name_error = Some(err.to_string()),
            }
        }
        Ok(())
    }
}

/// Plaintext bytes covered by one level-0 auth sector (128 data sectors).
pub const CRYPTO_GROUP: u64 = SECTOR * TREE;
/// Upper bound on cached auth-tree reads per [`RangeReader`].
const AUX_CACHE_MAX: usize = 512;

/// Random access to one revision (`hash`) of a file; see [`Client::read_range`].
/// Keeps the file key and the raw bytes of the few higher-level auth sectors
/// and the master record, which are re-verified on every read.
pub struct RangeReader {
    file: FileId,
    hash: u64,
    remote_size: u64,
    plain_size: u64,
    key: Option<Arc<KeyCipher>>,
    aux: Mutex<HashMap<(u64, usize), Vec<u8>>>,
}

impl RangeReader {
    pub fn file(&self) -> FileId {
        self.file
    }
    pub fn hash(&self) -> u64 {
        self.hash
    }
    pub fn plain_size(&self) -> u64 {
        self.plain_size
    }
    pub fn encrypted(&self) -> bool {
        self.key.is_some()
    }
}

/// Serves one prefetched contiguous region; other (small, auth-tree) reads
/// go to the server once per [`RangeReader`].
struct PrefetchSource<'a> {
    client: &'a Client,
    reader: &'a RangeReader,
    start: u64,
    region: &'a [u8],
}

impl CryptoSource for PrefetchSource<'_> {
    fn read_at(&mut self, off: u64, len: usize) -> Result<Vec<u8>> {
        let end = off.checked_add(len as u64).ok_or_else(|| Error::Protocol("range overflow".into()))?;
        if off >= self.start && end <= self.start + self.region.len() as u64 {
            let a = (off - self.start) as usize;
            return Ok(self.region[a..a + len].to_vec());
        }
        let r = self.reader;
        if let Some(v) = r.aux.lock().unwrap_or_else(|e| e.into_inner()).get(&(off, len)) {
            return Ok(v.clone());
        }
        let v = self.client.read_span(r.file, r.hash, r.remote_size, off, len as u64)?;
        if len as u64 <= SECTOR {
            let mut aux = r.aux.lock().unwrap_or_else(|e| e.into_inner());
            if aux.len() >= AUX_CACHE_MAX {
                aux.clear();
            }
            aux.insert((off, len), v.clone());
        }
        Ok(v)
    }
}

struct RemoteSource<'a> {
    client: &'a Client,
    file: FileId,
    hash: u64,
    size: u64,
}

impl CryptoSource for RemoteSource<'_> {
    fn read_at(&mut self, off: u64, len: usize) -> Result<Vec<u8>> {
        let end = off.checked_add(len as u64).filter(|&e| e <= self.size).ok_or_else(|| Error::Protocol("read past end of encrypted file".into()))?;
        let mut out = Vec::with_capacity(len);
        let mut o = off;
        while o < end {
            let n = MAX_READ_CHUNK.min(end - o);
            let d = self.client.readfile(self.file, self.hash, o, n)?;
            if d.len() as u64 != n {
                return Err(Error::Protocol(format!("short read at offset {o}")));
            }
            out.extend_from_slice(&d);
            o += n;
        }
        Ok(out)
    }
}

/// Entry with exactly this (decrypted) name; undecryptable names never match.
pub fn find_by_name<'a>(entries: &'a [Entry], name: &str) -> Option<&'a Entry> {
    entries.iter().find(|e| e.name_error.is_none() && e.name == name)
}

/// Split an absolute remote path into components. Rejects relative paths, "..", NUL.
pub fn split_path(path: &str) -> Result<Vec<String>> {
    if !path.starts_with('/') {
        return Err(Error::Invalid(format!("remote path must be absolute: {path:?}")));
    }
    let mut v = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(Error::Invalid("`..` is not supported in remote paths".into())),
            c if c.contains('\0') => return Err(Error::Invalid("NUL in path".into())),
            c => v.push(c.to_string()),
        }
    }
    Ok(v)
}
