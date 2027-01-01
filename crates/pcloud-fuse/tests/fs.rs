//! The FUSE filesystem logic (`PcloudFs::do_*`) against the in-process fake
//! binapi server: plain and Crypto Folder lookups, listings and reads, the
//! write path (create/write/flush/release, O_TRUNC, truncate, utimens), mkdir,
//! rename (re-encrypted names, overwrite, EXDEV, special folders), unlink,
//! rmdir, read-only mounts, statfs, the read cache and concurrency.

#[path = "../../pcloud-core/tests/common/mod.rs"]
mod common;

use common::*;
use fuser::{Errno, FileType, TimeOrNow};
use pcloud_core::api::ApiClient;
use pcloud_core::crypto::name::decrypt_name;
use pcloud_core::crypto::symkey::{parse_sym_key, SymKey};
use pcloud_core::crypto::userkeys::rsa_decrypt;
use pcloud_core::ops::Client;
use pcloud_core::proto::{DecodedRequest, Value};
use pcloud_core::secret::AuthToken;
use pcloud_core::{ConnectError, ConnectKind, ConnectStage, CryptoError, Error};
use pcloud_fuse::fs::{errno_of, unlock_failure_is_permanent, FsConfig, PcloudFs, NAME_MAX};
use pcloud_fuse::inodes::{Remote, ROOT_INO};
use rsa::pkcs1::DecodeRsaPrivateKey;
use std::ffi::OsStr;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

// ---- harness ------------------------------------------------------------

struct T {
    srv: Arc<FakeServer>,
    fs: PcloudFs,
    dir: tempfile::TempDir,
}

fn client(srv: &Arc<FakeServer>, dir: &tempfile::TempDir) -> Client {
    let api = ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()));
    Client::new(api, AuthToken::new(TOKEN.into()), pass_file(dir.path(), &format!("{PASSPHRASE}\n")))
}

fn setup() -> T {
    setup_with(Behaviour::default(), |_| {})
}

fn setup_with(b: Behaviour, tweak: impl FnOnce(&mut FsConfig)) -> T {
    let srv = FakeServer::with(b);
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = FsConfig::new(dir.path().join("spool"));
    tweak(&mut cfg);
    let fs = PcloudFs::new(Arc::new(client(&srv, &dir)), cfg).unwrap();
    T { srv, fs, dir }
}

fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

const WRITE_NEW: i32 = libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC;

impl T {
    fn ino(&self, path: &str) -> u64 {
        self.fs.resolve_path(path).unwrap_or_else(|e| panic!("{path}: {e:?}"))
    }

    /// Names in a directory, sorted, without "." and "..".
    fn names(&self, path: &str) -> Vec<String> {
        let ino = self.ino(path);
        let fh = self.fs.do_opendir(ino).unwrap();
        let items = self.fs.dir_items(fh).unwrap();
        self.fs.do_releasedir(fh);
        assert_eq!((items[0].name.as_str(), items[1].name.as_str()), (".", ".."));
        let mut v: Vec<String> = items[2..].iter().map(|i| i.name.clone()).collect();
        v.sort();
        v
    }

    fn read(&self, path: &str) -> Vec<u8> {
        read_ino(&self.fs, self.ino(path))
    }

    /// create + write + flush + release; returns the inode.
    fn write_new(&self, dir: &str, name: &str, data: &[u8]) -> u64 {
        let (attr, fh) = self.fs.do_create(self.ino(dir), os(name), WRITE_NEW).unwrap();
        let ino = attr.ino.0;
        write_all(&self.fs, ino, fh, data);
        self.fs.do_flush(ino, fh).unwrap();
        self.fs.do_release(ino, fh);
        ino
    }

    /// What the server holds at `path`, read (and verified) by a fresh client.
    fn server_read(&self, path: &str) -> Vec<u8> {
        let c = client(&self.srv, &self.dir);
        let e = c.resolve(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut v = Vec::new();
        c.read_file(&e, |d| {
            v.extend_from_slice(d);
            Ok(())
        })
        .unwrap();
        v
    }

    fn server_has(&self, path: &str) -> bool {
        client(&self.srv, &self.dir).resolve(path).is_ok()
    }

    fn count(&self, cmd: &str) -> usize {
        self.srv.commands().iter().filter(|c| *c == cmd).count()
    }

    fn plain_of(&self, fileid: u64) -> Vec<u8> {
        self.srv.state.lock().unwrap().files[&fileid].plain.clone()
    }
}

fn read_ino(fs: &PcloudFs, ino: u64) -> Vec<u8> {
    let fh = fs.do_open(ino, libc::O_RDONLY).unwrap();
    let mut out = Vec::new();
    loop {
        let d = fs.do_read(ino, fh, out.len() as u64, 128 << 10).unwrap();
        if d.is_empty() {
            break;
        }
        out.extend_from_slice(&d);
    }
    fs.do_release(ino, fh);
    out
}

fn write_all(fs: &PcloudFs, ino: u64, fh: u64, data: &[u8]) {
    let mut off = 0;
    for c in data.chunks(100_000) {
        assert_eq!(fs.do_write(ino, fh, off, c).unwrap() as usize, c.len());
        off += c.len() as u64;
    }
}

fn ps<'a>(r: &'a DecodedRequest, n: &str) -> Option<&'a str> {
    r.param(n).and_then(|v| v.as_str())
}

fn pn(r: &DecodedRequest, n: &str) -> Option<u64> {
    r.param(n).and_then(Value::as_num)
}

/// Decrypt a `key` param as the server would hand it back, with the test private key.
fn sym_from_b64(b64: &str) -> SymKey {
    let private = rsa::RsaPrivateKey::from_pkcs1_der(PKCS1_DER).unwrap();
    let enc = pcloud_core::codec::base64_decode(b64.as_bytes()).unwrap();
    parse_sym_key(&rsa_decrypt(&private, &enc).unwrap()).unwrap()
}

fn time(secs: u64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

// ---- metadata and listings ----------------------------------------------

#[test]
fn root_listing_and_attributes() {
    let t = setup();
    assert_eq!(t.names("/"), ["Crypto Folder", "Documents", "My Backups", "Public Folder"]);
    let root = t.fs.do_getattr(ROOT_INO).unwrap();
    assert_eq!((root.kind, root.perm, root.size, root.blocks), (FileType::Directory, 0o755, 4096, 1));
    assert_eq!(root.nlink, 2 + 4, "nlink = 2 + subfolders, like the C client");
    let cfg = t.fs.config();
    assert_eq!((root.uid, root.gid), (cfg.uid, cfg.gid));

    let docs = t.fs.do_lookup(ROOT_INO, os("Documents")).unwrap();
    assert_eq!(docs.kind, FileType::Directory);
    let hello = t.fs.do_lookup(docs.ino.0, os("hello.txt")).unwrap();
    assert_eq!(hello.kind, FileType::RegularFile);
    assert_eq!((hello.size, hello.perm, hello.nlink, hello.blocks, hello.blksize), (19, 0o644, 1, 1, 4096));
    assert_eq!(hello.mtime, time(1_700_000_250));
    assert_eq!((hello.atime, hello.ctime), (hello.mtime, hello.mtime));
    assert_eq!(hello.crtime, time(1_700_000_000));
    assert_eq!(t.fs.do_lookup(docs.ino.0, os("missing")).unwrap_err(), Errno::ENOENT);
    assert_eq!(t.fs.do_lookup(hello.ino.0, os("x")).unwrap_err(), Errno::ENOTDIR);

    let fh = t.fs.do_opendir(docs.ino.0).unwrap();
    let items = t.fs.dir_items(fh).unwrap();
    assert_eq!((items[0].ino, items[1].ino), (docs.ino.0, ROOT_INO));
    let f = items.iter().find(|i| i.name == "hello.txt").unwrap();
    assert_eq!((f.ino, f.kind), (hello.ino.0, FileType::RegularFile));
    t.fs.do_releasedir(fh);
    assert_eq!(t.fs.open_handles(), 0);
    assert_eq!(t.fs.dir_items(fh).unwrap_err(), Errno::EBADF);
}

#[test]
fn inodes_are_stable_until_forgotten() {
    let t = setup();
    let a = t.fs.do_lookup(ROOT_INO, os("Documents")).unwrap().ino.0;
    assert_eq!(t.fs.do_lookup(ROOT_INO, os("Documents")).unwrap().ino.0, a);
    assert_eq!(t.fs.node(a).unwrap().nlookup, 2);
    let n = t.fs.inode_count();
    t.fs.do_forget(a, 1);
    assert!(t.fs.node(a).is_ok(), "still referenced");
    t.fs.do_forget(a, 1);
    assert_eq!(t.fs.node(a).unwrap_err(), Errno::ENOENT);
    assert_eq!(t.fs.inode_count(), n - 1);
    assert_eq!(t.fs.do_getattr(a).unwrap_err(), Errno::ENOENT);
    let b = t.fs.do_lookup(ROOT_INO, os("Documents")).unwrap().ino.0;
    assert_ne!(b, a, "inode numbers are not reused");
    assert_eq!(t.names("/Documents"), ["hello.txt", "plain big.bin"]);
    t.fs.do_forget(ROOT_INO, 1000);
    assert!(t.fs.do_getattr(ROOT_INO).is_ok(), "the root is never forgotten");
}

#[test]
fn listings_are_cached_for_the_ttl() {
    let t = setup();
    t.names("/Documents");
    let n = t.count("listfolder");
    t.names("/Documents");
    t.fs.do_lookup(t.ino("/Documents"), os("hello.txt")).unwrap();
    assert_eq!(t.count("listfolder"), n, "served from the cached listing");

    // with a zero TTL every listing is fetched again and sees remote changes
    let t = setup_with(Behaviour::default(), |c| c.ttl = Duration::ZERO);
    assert_eq!(t.names("/Documents"), ["hello.txt", "plain big.bin"]);
    t.srv.state.lock().unwrap().files.insert(
        60,
        File { name: "external.txt".into(), parent: DOCS, encrypted: false, remote: b"ext".to_vec(), plain: b"ext".to_vec(), hash: 6060, key_b64: None },
    );
    assert_eq!(t.names("/Documents"), ["external.txt", "hello.txt", "plain big.bin"]);
    assert_eq!(t.read("/Documents/external.txt"), b"ext");
}

#[test]
fn a_new_remote_revision_is_never_served_from_the_cache() {
    let t = setup_with(Behaviour::default(), |c| c.ttl = Duration::ZERO);
    let hello = t.ino("/Documents/hello.txt");
    assert_eq!(read_ino(&t.fs, hello), b"hello, plain world\n");
    {
        let mut st = t.srv.state.lock().unwrap();
        let f = st.files.get_mut(&50).unwrap();
        f.remote = b"changed by another client".to_vec();
        f.hash = 5052;
    }
    assert_eq!(t.fs.do_getattr(hello).unwrap().size, 25);
    assert_eq!(read_ino(&t.fs, hello), b"changed by another client");
    t.srv.state.lock().unwrap().files.remove(&50);
    assert_eq!(t.fs.do_getattr(hello).unwrap_err(), Errno::ENOENT);
}

// ---- reads --------------------------------------------------------------

#[test]
fn plain_reads_are_cached_in_blocks() {
    let t = setup();
    assert_eq!(t.read("/Documents/hello.txt"), b"hello, plain world\n");
    let want = t.plain_of(51);
    let big = t.ino("/Documents/plain big.bin");
    assert!(read_ino(&t.fs, big) == want);
    let reads = t.count("readfile");
    let hits = t.fs.read_cache().stats().0;
    assert!(read_ino(&t.fs, big) == want, "second pass");
    assert_eq!(t.count("readfile"), reads, "the second pass is served from the read cache");
    assert!(t.fs.read_cache().stats().0 > hits);
    assert!(t.fs.read_cache().bytes() <= t.fs.read_cache().capacity());

    let fh = t.fs.do_open(big, libc::O_RDONLY).unwrap();
    for &(off, len) in &[(0u64, 1u32), (524_287, 2), (1_048_566, 100_000), (2_499_990, 100), (2_500_000, 10), (9_999_999, 1)] {
        let got = t.fs.do_read(big, fh, off, len).unwrap();
        let s = (off as usize).min(want.len());
        let e = (off as usize + len as usize).min(want.len());
        assert!(got == want[s..e], "range {off}+{len}");
    }
    t.fs.do_release(big, fh);
}

#[test]
fn a_disabled_cache_still_reads_correctly() {
    let t = setup_with(Behaviour::default(), |c| c.cache_bytes = 0);
    assert!(t.read("/Documents/plain big.bin") == t.plain_of(51));
    assert!(t.read("/Crypto Folder/big.bin") == t.plain_of(104));
    assert!(t.fs.read_cache().is_empty());
}

#[test]
fn crypto_folder_lists_decrypted_names_and_reads_plaintext() {
    let t = setup();
    let mut want: Vec<String> = ENC_FILE_SIZES.iter().map(|&(_, n, _)| n.to_string()).collect();
    want.push("Sub folder".into());
    want.sort();
    assert_eq!(t.names("/Crypto Folder"), want, "an undecryptable name is hidden");
    for &(id, name, size) in ENC_FILE_SIZES {
        let path = format!("/Crypto Folder/{name}");
        let a = t.fs.do_getattr(t.ino(&path)).unwrap();
        assert_eq!(a.size, size as u64, "{name}: plaintext size");
        assert!(t.read(&path) == t.plain_of(id), "{name}");
    }
    assert!(t.read("/Crypto Folder/Sub folder/deep.dat") == t.plain_of(200));
    assert!(t.fs.node(t.ino("/Crypto Folder/Sub folder")).unwrap().encrypted);

    // ranges across the 512 KiB blocks of a three-group file
    let big = t.ino("/Crypto Folder/big.bin");
    let plain = t.plain_of(104);
    let fh = t.fs.do_open(big, libc::O_RDONLY).unwrap();
    for &(off, len) in &[(524_280u64, 20u32), (1_048_570, 600_000), (1_572_860, 4096), (100, 1)] {
        let got = t.fs.do_read(big, fh, off, len).unwrap();
        let e = (off as usize + len as usize).min(plain.len());
        assert!(got == plain[off as usize..e], "range {off}+{len}");
    }
    t.fs.do_release(big, fh);
}

#[test]
fn corrupted_ciphertext_is_an_io_error() {
    let t = setup_with(Behaviour { corrupt_read_at: Some(100), ..Default::default() }, |_| {});
    let ino = t.ino("/Crypto Folder/two sectors.bin");
    let fh = t.fs.do_open(ino, libc::O_RDONLY).unwrap();
    assert_eq!(t.fs.do_read(ino, fh, 0, 4096).unwrap_err(), Errno::EIO);
    t.fs.do_release(ino, fh);
    assert!(t.fs.read_cache().is_empty(), "nothing unverified is cached");
}

// ---- Crypto Folder lock state -------------------------------------------

#[test]
fn no_crypto_keeps_the_crypto_folder_locked() {
    let t = setup_with(Behaviour::default(), |c| c.crypto = false);
    let crypto = t.ino("/Crypto Folder");
    assert_eq!(t.fs.do_getattr(crypto).unwrap().kind, FileType::Directory);
    assert_eq!(t.fs.do_opendir(crypto).unwrap_err(), Errno::EACCES);
    assert_eq!(t.fs.do_lookup(crypto, os("tiny.txt")).unwrap_err(), Errno::EACCES);
    assert_eq!(t.fs.do_mkdir(crypto, os("x")).unwrap_err(), Errno::EACCES);
    assert_eq!(t.fs.do_create(crypto, os("x"), WRITE_NEW).unwrap_err(), Errno::EACCES);
    assert_eq!(t.fs.do_access(crypto, libc::R_OK).unwrap_err(), Errno::EACCES);
    assert_eq!(t.fs.do_rename(crypto, os("tiny.txt"), ROOT_INO, os("t"), 0).unwrap_err(), Errno::EACCES);
    // the rest of the drive works
    assert_eq!(t.read("/Documents/hello.txt"), b"hello, plain world\n");
    let cmds = t.srv.commands();
    assert!(!cmds.iter().any(|c| c.starts_with("crypto_")), "no key material fetched: {cmds:?}");
}

#[test]
fn a_wrong_passphrase_is_not_retried() {
    let t = setup();
    pass_file(t.dir.path(), "not the passphrase\n");
    let crypto = t.ino("/Crypto Folder");
    for _ in 0..3 {
        assert_eq!(t.fs.do_opendir(crypto).unwrap_err(), Errno::EACCES);
    }
    assert_eq!(t.count("crypto_getuserkeys"), 1, "a permanent failure is not retried");
    assert_eq!(t.names("/Documents"), ["hello.txt", "plain big.bin"]);
}

#[test]
fn a_startup_unlock_failure_keeps_the_folder_locked() {
    for permanent in [true, false] {
        let t = setup();
        t.fs.set_crypto_unavailable(permanent);
        assert_eq!(t.fs.do_opendir(t.ino("/Crypto Folder")).unwrap_err(), Errno::EACCES);
        assert_eq!(t.count("crypto_getuserkeys"), 0, "permanent={permanent}: no retry (yet)");
    }
}

// ---- mkdir --------------------------------------------------------------

#[test]
fn mkdir_plain() {
    let t = setup();
    let docs = t.ino("/Documents");
    let a = t.fs.do_mkdir(docs, os("New folder")).unwrap();
    assert_eq!((a.kind, a.nlink), (FileType::Directory, 2));
    let req = t.srv.last("createfolder").unwrap();
    assert_eq!((pn(&req, "folderid"), ps(&req, "name")), (Some(DOCS), Some("New folder")));
    assert_eq!(t.fs.do_lookup(docs, os("New folder")).unwrap().ino, a.ino);
    assert!(t.names("/Documents").contains(&"New folder".to_string()));
    let n = t.count("listfolder");
    assert!(t.names("/Documents/New folder").is_empty());
    assert_eq!(t.count("listfolder"), n, "a new folder's (empty) listing is known");
    assert!(t.server_has("/Documents/New folder"));

    assert_eq!(t.fs.do_mkdir(docs, os("New folder")).unwrap_err(), Errno::EEXIST);
    assert_eq!(t.fs.do_mkdir(docs, os("hello.txt")).unwrap_err(), Errno::EEXIST);
    assert_eq!(t.fs.do_mkdir(docs, os("a/b")).unwrap_err(), Errno::EINVAL);
    assert_eq!(t.fs.do_mkdir(docs, os("..")).unwrap_err(), Errno::EINVAL);
    assert_eq!(t.fs.do_mkdir(t.ino("/Documents/hello.txt"), os("x")).unwrap_err(), Errno::ENOTDIR);
    assert_eq!(t.count("createfolder"), 1);
}

#[test]
fn mkdir_in_the_crypto_folder_uses_a_fresh_isdir_key() {
    let t = setup();
    let crypto = t.ino("/Crypto Folder");
    let a = t.fs.do_mkdir(crypto, os("Neuer Ordner")).unwrap();
    let req = t.srv.last("createfolder").unwrap();
    assert_eq!(pn(&req, "folderid"), Some(CRYPTO));
    assert_eq!(req.param("encrypted").and_then(Value::as_bool), Some(true));
    let wire = ps(&req, "name").unwrap();
    assert_ne!(wire, "Neuer Ordner");
    assert_eq!(decrypt_name(&cipher(10), wire).unwrap(), "Neuer Ordner", "encrypted with the parent's key");
    let key = sym_from_b64(ps(&req, "key").unwrap());
    assert!(key.is_dir(), "a new folder key carries ISDIR");
    let n = t.fs.node(a.ino.0).unwrap();
    assert!(n.encrypted && n.is_dir);
    let Some(Remote::Folder(new_id)) = n.remote else { panic!("not a folder: {:?}", n.remote) };

    // a file created inside gets its name encrypted under the new folder's key
    t.write_new("/Crypto Folder/Neuer Ordner", "inner.txt", b"secret inner");
    let stored = t.srv.state.lock().unwrap().files.values().find(|f| f.parent == new_id.0).cloned().unwrap();
    assert!(stored.encrypted);
    assert_eq!(decrypt_name(&key.cipher, &stored.name).unwrap(), "inner.txt");
    assert_eq!(t.server_read("/Crypto Folder/Neuer Ordner/inner.txt"), b"secret inner");
    assert_eq!(t.names("/Crypto Folder/Neuer Ordner"), ["inner.txt"]);
}

// ---- writes -------------------------------------------------------------

#[test]
fn create_write_flush_and_read_back() {
    let t = setup();
    let watch = t.fs.dirty_watch();
    let docs = t.ino("/Documents");
    let (attr, fh) = t.fs.do_create(docs, os("new.txt"), libc::O_RDWR | libc::O_CREAT | libc::O_EXCL).unwrap();
    let ino = attr.ino.0;
    assert_eq!((attr.size, attr.kind), (0, FileType::RegularFile));
    assert!(t.fs.node(ino).unwrap().is_pending());
    assert_eq!((watch.pending(), watch.unsaved()), (1, 1), "a new file is unsaved until its first upload");
    assert_eq!(t.fs.do_write(ino, fh, 0, b"abc").unwrap(), 3);
    assert_eq!(t.fs.do_write(ino, fh, 3, b"def").unwrap(), 3);
    // visible locally before the upload
    assert_eq!(t.fs.do_getattr(ino).unwrap().size, 6);
    assert_eq!(t.fs.do_lookup(docs, os("new.txt")).unwrap().ino.0, ino);
    assert!(t.names("/Documents").contains(&"new.txt".to_string()));
    assert_eq!(t.fs.do_read(ino, fh, 2, 10).unwrap(), b"cdef");
    assert_eq!(t.fs.dirty_inodes(), vec![ino]);
    assert_eq!((watch.pending(), watch.unsaved()), (1, 1), "the watch sees what the filesystem sees");
    t.fs.on_destroy(); // reports unsaved changes; must not upload
    assert!(t.srv.write_commands().is_empty(), "nothing is uploaded before close");

    t.fs.do_flush(ino, fh).unwrap();
    assert_eq!(t.srv.write_commands(), ["uploadfile"]);
    assert!(t.fs.dirty_inodes().is_empty());
    assert_eq!((watch.pending(), watch.unsaved()), (1, 0), "uploaded, still open for writing");
    assert!(!t.fs.node(ino).unwrap().is_pending());
    assert_eq!(t.server_read("/Documents/new.txt"), b"abcdef");
    t.fs.do_flush(ino, fh).unwrap();
    t.fs.do_release(ino, fh);
    assert_eq!(t.srv.write_commands(), ["uploadfile"], "nothing new: no second upload");
    assert_eq!((watch.pending(), watch.unsaved()), (0, 0));
    assert_eq!(t.fs.open_handles(), 0);

    assert_eq!(t.fs.do_create(docs, os("new.txt"), WRITE_NEW | libc::O_EXCL).unwrap_err(), Errno::EEXIST);
    assert_eq!(t.fs.do_create(ROOT_INO, os("Documents"), WRITE_NEW).unwrap_err(), Errno::EISDIR);
    assert_eq!(t.fs.do_create(docs, os("bad/name"), WRITE_NEW).unwrap_err(), Errno::EINVAL);
    assert_eq!(t.read("/Documents/new.txt"), b"abcdef");
    assert_eq!(t.fs.do_getattr(ino).unwrap().size, 6);

    // fsync uploads too
    let (attr, fh) = t.fs.do_create(docs, os("synced.txt"), WRITE_NEW).unwrap();
    t.fs.do_write(attr.ino.0, fh, 0, b"synced").unwrap();
    t.fs.do_fsync(attr.ino.0, fh).unwrap();
    assert_eq!(t.server_read("/Documents/synced.txt"), b"synced");
    t.fs.do_release(attr.ino.0, fh);
    assert_eq!(t.count("uploadfile"), 2);
}

#[test]
fn create_on_an_existing_file_opens_it() {
    let t = setup();
    let docs = t.ino("/Documents");
    let hello = t.ino("/Documents/hello.txt");
    // O_CREAT without O_TRUNC keeps the content
    let (attr, fh) = t.fs.do_create(docs, os("hello.txt"), libc::O_WRONLY | libc::O_CREAT).unwrap();
    assert_eq!((attr.ino.0, attr.size), (hello, 19));
    t.fs.do_write(hello, fh, 0, b"HELLO").unwrap();
    t.fs.do_release(hello, fh);
    assert_eq!(t.server_read("/Documents/hello.txt"), b"HELLO, plain world\n");
    // with O_TRUNC it starts empty
    let (_, fh) = t.fs.do_create(docs, os("hello.txt"), WRITE_NEW).unwrap();
    t.fs.do_write(hello, fh, 0, b"x").unwrap();
    t.fs.do_release(hello, fh);
    assert_eq!(t.server_read("/Documents/hello.txt"), b"x");
    assert_eq!(t.read("/Documents/hello.txt"), b"x");
}

#[test]
fn large_encrypted_file_spills_to_disk_and_round_trips() {
    let t = setup_with(Behaviour::default(), |c| c.mem_limit = 64 << 10);
    let data = pattern(1_300_000, 77);
    let (attr, fh) = t.fs.do_create(t.ino("/Crypto Folder"), os("upload big.bin"), WRITE_NEW).unwrap();
    let ino = attr.ino.0;
    write_all(&t.fs, ino, fh, &data);
    assert_eq!(std::fs::read_dir(&t.fs.config().spool_dir).unwrap().count(), 0, "spilled content has no name on disk");
    assert!(t.fs.do_read(ino, fh, 1_000_000, 10).unwrap() == data[1_000_000..1_000_010]);
    t.fs.do_release(ino, fh); // close without a flush: the last release uploads

    let stored = t
        .srv
        .state
        .lock()
        .unwrap()
        .files
        .values()
        .find(|f| f.parent == CRYPTO && decrypt_name(&cipher(10), &f.name).ok().as_deref() == Some("upload big.bin"))
        .cloned()
        .unwrap();
    assert!(stored.encrypted && stored.remote.len() > data.len(), "stored as ciphertext");
    assert!(t.server_read("/Crypto Folder/upload big.bin") == data);
    assert!(read_ino(&t.fs, ino) == data, "read back through the filesystem");
}

#[test]
fn touch_creates_empty_files() {
    let t = setup();
    for dir in ["/Documents", "/Crypto Folder"] {
        let (attr, fh) = t.fs.do_create(t.ino(dir), os("touched"), libc::O_WRONLY | libc::O_CREAT).unwrap();
        t.fs.do_flush(attr.ino.0, fh).unwrap();
        t.fs.do_release(attr.ino.0, fh);
        let path = format!("{dir}/touched");
        assert!(t.server_read(&path).is_empty(), "{dir}");
        assert_eq!(t.fs.do_getattr(t.ino(&path)).unwrap().size, 0);
        assert!(t.read(&path).is_empty());
    }
    assert_eq!(t.count("uploadfile"), 2);
}

#[test]
fn overwriting_an_encrypted_file_keeps_its_id_and_key() {
    let t = setup();
    let ino = t.ino("/Crypto Folder/tiny.txt");
    let key = t.srv.state.lock().unwrap().files[&100].key_b64.clone();
    let fh = t.fs.do_open(ino, libc::O_WRONLY | libc::O_TRUNC).unwrap();
    t.fs.do_write(ino, fh, 0, b"rewritten").unwrap();
    t.fs.do_release(ino, fh);
    assert_eq!(t.srv.state.lock().unwrap().files[&100].key_b64, key, "the file key is reused (pfs.c)");
    assert_eq!(t.fs.node(ino).unwrap().remote, Some(Remote::File(pcloud_core::FileId(100))));
    assert_eq!(t.server_read("/Crypto Folder/tiny.txt"), b"rewritten");
    assert_eq!(t.read("/Crypto Folder/tiny.txt"), b"rewritten");
}

#[test]
fn o_trunc_and_truncate() {
    let t = setup();
    // open(O_TRUNC) + write + close replaces the content
    let hello = t.ino("/Documents/hello.txt");
    let fh = t.fs.do_open(hello, libc::O_WRONLY | libc::O_TRUNC).unwrap();
    assert_eq!(t.fs.do_getattr(hello).unwrap().size, 0);
    assert!(t.srv.write_commands().is_empty(), "the truncation is uploaded with the new content");
    t.fs.do_write(hello, fh, 0, b"new").unwrap();
    t.fs.do_flush(hello, fh).unwrap();
    t.fs.do_release(hello, fh);
    assert_eq!(t.count("readfile"), 0, "O_TRUNC never downloads the old content");
    assert_eq!(t.server_read("/Documents/hello.txt"), b"new");
    assert_eq!(t.srv.write_commands(), ["uploadfile"]);

    // truncate(2) by path, with nothing open: uploaded at once, only the kept prefix is read
    let big = t.ino("/Documents/plain big.bin");
    let orig = t.plain_of(51);
    let reads = t.count("readfile");
    t.fs.do_setattr(big, Some(1000), None, None).unwrap();
    assert_eq!(t.count("readfile"), reads + 1);
    assert_eq!(t.fs.do_getattr(big).unwrap().size, 1000);
    assert!(t.server_read("/Documents/plain big.bin") == orig[..1000]);
    // growing pads with zeros
    t.fs.do_setattr(hello, Some(6), None, None).unwrap();
    assert_eq!(t.server_read("/Documents/hello.txt"), b"new\0\0\0");
    // the same size again is a no-op
    let uploads = t.count("uploadfile");
    t.fs.do_setattr(hello, Some(6), None, None).unwrap();
    assert_eq!(t.count("uploadfile"), uploads);
    // encrypted
    let two = t.ino("/Crypto Folder/two sectors.bin");
    let plain = t.plain_of(102);
    t.fs.do_setattr(two, Some(3), None, None).unwrap();
    assert!(t.server_read("/Crypto Folder/two sectors.bin") == plain[..3]);
    assert!(t.read("/Crypto Folder/two sectors.bin") == plain[..3]);
    // ftruncate through an open handle is uploaded on close
    let fh = t.fs.do_open(hello, libc::O_RDWR).unwrap();
    t.fs.do_setattr(hello, Some(2), None, Some(fh)).unwrap();
    assert_eq!(t.fs.do_read(hello, fh, 0, 100).unwrap(), b"ne");
    assert_eq!(t.server_read("/Documents/hello.txt"), b"new\0\0\0", "not before close");
    t.fs.do_release(hello, fh);
    assert_eq!(t.server_read("/Documents/hello.txt"), b"ne");

    assert_eq!(t.fs.do_setattr(t.ino("/Documents"), Some(0), None, None).unwrap_err(), Errno::EISDIR);
    assert!(t.fs.dirty_inodes().is_empty());
    assert_eq!(t.fs.open_handles(), 0);
}

#[test]
fn utimens_sets_the_server_mtime() {
    let t = setup();
    let ino = t.ino("/Documents/hello.txt");
    let a = t.fs.do_setattr(ino, None, Some(TimeOrNow::SpecificTime(time(1_600_000_000))), None).unwrap();
    assert_eq!(a.mtime, time(1_600_000_000));
    let req = t.srv.last("setfilemtime").unwrap();
    assert_eq!(pn(&req, "fileid"), Some(50));
    assert_eq!(pn(&req, "oldtm"), Some(1_700_000_250));
    assert_eq!(pn(&req, "newtm"), Some(1_600_000_000));
    assert_eq!(ps(&req, "timeformat"), Some("timestamp"));
    assert_eq!(client(&t.srv, &t.dir).resolve("/Documents/hello.txt").unwrap().modified, Some(1_600_000_000));
    // the same time again: nothing to send
    t.fs.do_setattr(ino, None, Some(TimeOrNow::SpecificTime(time(1_600_000_000))), None).unwrap();
    // chmod/chown (no size, no time) are accepted and change nothing
    t.fs.do_setattr(ino, None, None, None).unwrap();
    assert_eq!(t.srv.write_commands(), ["setfilemtime"]);
    // folder times are not settable on pCloud: accepted, nothing sent
    t.fs.do_setattr(t.ino("/Documents"), None, Some(TimeOrNow::Now), None).unwrap();
    // inside the Crypto Folder
    let tiny = t.ino("/Crypto Folder/tiny.txt");
    assert_eq!(t.fs.do_setattr(tiny, None, Some(TimeOrNow::SpecificTime(time(1_234_567_890))), None).unwrap().mtime, time(1_234_567_890));
    assert_eq!(t.srv.write_commands(), ["setfilemtime", "setfilemtime"]);
}

#[test]
fn the_mtime_of_a_new_file_goes_with_its_upload() {
    let t = setup();
    let (attr, fh) = t.fs.do_create(t.ino("/Documents"), os("stamped.txt"), WRITE_NEW).unwrap();
    let ino = attr.ino.0;
    t.fs.do_write(ino, fh, 0, b"x").unwrap();
    let a = t.fs.do_setattr(ino, None, Some(TimeOrNow::SpecificTime(time(1_500_000_000))), Some(fh)).unwrap();
    assert_eq!(a.mtime, time(1_500_000_000));
    t.fs.do_flush(ino, fh).unwrap();
    t.fs.do_release(ino, fh);
    assert_eq!(t.count("setfilemtime"), 0, "applied with the upload");
    assert_eq!(pn(&t.srv.last("uploadfile").unwrap(), "mtime"), Some(1_500_000_000));
    assert_eq!(t.fs.do_getattr(ino).unwrap().mtime, time(1_500_000_000));
}

#[test]
fn failed_uploads_are_reported_and_stay_dirty() {
    let t = setup_with(Behaviour { fail_writes: Some((1, 2008)), ..Default::default() }, |_| {});
    let (attr, fh) = t.fs.do_create(t.ino("/Documents"), os("quota.txt"), WRITE_NEW).unwrap();
    let ino = attr.ino.0;
    t.fs.do_write(ino, fh, 0, b"data").unwrap();
    assert_eq!(t.fs.do_flush(ino, fh).unwrap_err(), Errno::ENOSPC, "close(2) reports the failure");
    assert_eq!(t.fs.dirty_inodes(), vec![ino]);
    t.fs.do_flush(ino, fh).unwrap();
    t.fs.do_release(ino, fh);
    assert_eq!(t.server_read("/Documents/quota.txt"), b"data");
}

// ---- rename -------------------------------------------------------------

#[test]
fn rename_files_and_folders_keeping_their_inodes() {
    let t = setup();
    let docs = t.ino("/Documents");
    let hello = t.ino("/Documents/hello.txt");
    t.fs.do_rename(docs, os("hello.txt"), docs, os("renamed.txt"), 0).unwrap();
    let r = t.srv.last("renamefile").unwrap();
    assert_eq!((pn(&r, "fileid"), pn(&r, "tofolderid"), ps(&r, "toname")), (Some(50), Some(DOCS), Some("renamed.txt")));
    assert_eq!(t.fs.do_lookup(docs, os("hello.txt")).unwrap_err(), Errno::ENOENT);
    assert_eq!(t.ino("/Documents/renamed.txt"), hello);
    t.fs.do_rename(docs, os("renamed.txt"), ROOT_INO, os("top.txt"), 0).unwrap();
    assert_eq!(t.ino("/top.txt"), hello);
    assert_eq!(t.read("/top.txt"), b"hello, plain world\n");
    assert!(t.server_has("/top.txt") && !t.server_has("/Documents/renamed.txt"));
    // a folder; its children follow
    t.fs.do_rename(ROOT_INO, os("Documents"), ROOT_INO, os("Docs"), 0).unwrap();
    assert_eq!(pn(&t.srv.last("renamefolder").unwrap(), "folderid"), Some(DOCS));
    assert_eq!(t.ino("/Docs"), docs);
    assert_eq!(t.names("/Docs"), ["plain big.bin"]);
    assert!(t.read("/Docs/plain big.bin") == t.plain_of(51));
    // no-ops and errors
    t.fs.do_rename(ROOT_INO, os("Docs"), ROOT_INO, os("Docs"), 0).unwrap();
    assert_eq!(t.count("renamefolder"), 1);
    assert_eq!(t.fs.do_rename(ROOT_INO, os("nope"), ROOT_INO, os("x"), 0).unwrap_err(), Errno::ENOENT);
    assert_eq!(t.fs.do_rename(ROOT_INO, os("top.txt"), ROOT_INO, os("a/b"), 0).unwrap_err(), Errno::EINVAL);
    let sub = t.fs.do_mkdir(docs, os("sub")).unwrap().ino.0;
    assert_eq!(t.fs.do_rename(ROOT_INO, os("Docs"), sub, os("loop"), 0).unwrap_err(), Errno::EINVAL, "into itself");
    assert_eq!(t.fs.do_rename(ROOT_INO, os("Docs"), docs, os("loop"), 0).unwrap_err(), Errno::EINVAL);
    assert_eq!(t.fs.do_rename(ROOT_INO, os("top.txt"), ROOT_INO, os("x"), libc::RENAME_EXCHANGE).unwrap_err(), Errno::EINVAL);
}

#[test]
fn rename_over_an_existing_file_replaces_it() {
    // the server overwrites, or refuses (2004) and the target is removed first
    for conflict in [None, Some(2004)] {
        let t = setup_with(Behaviour { rename_conflict: conflict, ..Default::default() }, |_| {});
        let a = t.write_new("/Documents", "a.txt", b"AAA");
        let b = t.write_new("/Documents", "b.txt", b"BBB");
        let docs = t.ino("/Documents");
        assert_eq!(t.fs.do_rename(docs, os("a.txt"), docs, os("b.txt"), libc::RENAME_NOREPLACE).unwrap_err(), Errno::EEXIST);
        t.fs.do_rename(docs, os("a.txt"), docs, os("b.txt"), 0).unwrap();
        assert_eq!(t.ino("/Documents/b.txt"), a, "{conflict:?}");
        assert!(t.fs.node(b).is_ok_and(|n| n.detached), "the replaced inode is detached");
        assert_eq!(t.read("/Documents/b.txt"), b"AAA");
        assert_eq!(t.server_read("/Documents/b.txt"), b"AAA");
        assert!(!t.server_has("/Documents/a.txt"));
        assert_eq!(t.names("/Documents"), ["b.txt", "hello.txt", "plain big.bin"]);
        assert_eq!(t.count("deletefile"), usize::from(conflict.is_some()));
    }
}

#[test]
fn rename_onto_directories() {
    let t = setup();
    let docs = t.ino("/Documents");
    t.fs.do_mkdir(docs, os("empty")).unwrap();
    t.fs.do_mkdir(docs, os("full")).unwrap();
    t.write_new("/Documents/full", "f.txt", b"f");
    let mover = t.fs.do_mkdir(docs, os("mover")).unwrap().ino.0;
    assert_eq!(t.fs.do_rename(docs, os("hello.txt"), docs, os("empty"), 0).unwrap_err(), Errno::EISDIR);
    assert_eq!(t.fs.do_rename(docs, os("mover"), docs, os("hello.txt"), 0).unwrap_err(), Errno::ENOTDIR);
    assert_eq!(t.fs.do_rename(docs, os("mover"), docs, os("full"), 0).unwrap_err(), Errno::ENOTEMPTY);
    t.fs.do_rename(docs, os("mover"), docs, os("empty"), 0).unwrap();
    assert_eq!(t.ino("/Documents/empty"), mover, "an empty folder is replaced");
    assert_eq!(t.count("deletefolder"), 1);
    assert_eq!(t.names("/Documents"), ["empty", "full", "hello.txt", "plain big.bin"]);
    assert!(t.server_has("/Documents/full/f.txt"));
}

#[test]
fn rename_a_file_that_is_open_or_not_uploaded_yet() {
    let t = setup();
    let docs = t.ino("/Documents");
    // renamed while still open and never uploaded, then written some more
    let (attr, fh) = t.fs.do_create(docs, os("tmp.part"), WRITE_NEW).unwrap();
    let ino = attr.ino.0;
    t.fs.do_write(ino, fh, 0, b"first").unwrap();
    t.fs.do_rename(docs, os("tmp.part"), docs, os("final.txt"), 0).unwrap();
    t.fs.do_write(ino, fh, 5, b" second").unwrap();
    t.fs.do_flush(ino, fh).unwrap();
    t.fs.do_release(ino, fh);
    assert_eq!(t.server_read("/Documents/final.txt"), b"first second");
    assert!(!t.server_has("/Documents/tmp.part"));
    assert_eq!(t.ino("/Documents/final.txt"), ino);
    // the editor pattern: write a new file, close it, rename it over the original
    t.write_new("/Documents", "hello.txt.new", b"edited");
    t.fs.do_rename(docs, os("hello.txt.new"), docs, os("hello.txt"), 0).unwrap();
    assert_eq!(t.server_read("/Documents/hello.txt"), b"edited");
    assert_eq!(t.read("/Documents/hello.txt"), b"edited");
    assert_eq!(t.names("/Documents"), ["final.txt", "hello.txt", "plain big.bin"]);
}

#[test]
fn crypto_renames_reencrypt_names_and_crossing_the_boundary_is_exdev() {
    let t = setup();
    let crypto = t.ino("/Crypto Folder");
    let sub = t.ino("/Crypto Folder/Sub folder");
    let tiny = t.ino("/Crypto Folder/tiny.txt");
    t.fs.do_rename(crypto, os("tiny.txt"), sub, os("tiny moved.txt"), 0).unwrap();
    let r = t.srv.last("renamefile").unwrap();
    assert_eq!(pn(&r, "tofolderid"), Some(SUB));
    assert_eq!(decrypt_name(&cipher(11), ps(&r, "toname").unwrap()).unwrap(), "tiny moved.txt", "under the destination folder's key");
    assert_eq!(t.ino("/Crypto Folder/Sub folder/tiny moved.txt"), tiny);
    assert!(t.read("/Crypto Folder/Sub folder/tiny moved.txt") == t.plain_of(100));
    assert!(t.server_read("/Crypto Folder/Sub folder/tiny moved.txt") == t.plain_of(100));
    // within one encrypted folder
    t.fs.do_rename(sub, os("deep.dat"), sub, os("deeper.dat"), 0).unwrap();
    assert_eq!(decrypt_name(&cipher(11), ps(&t.srv.last("renamefile").unwrap(), "toname").unwrap()).unwrap(), "deeper.dat");
    // a folder inside the Crypto Folder (its children keep their names and keys)
    t.fs.do_rename(crypto, os("Sub folder"), crypto, os("Renamed sub"), 0).unwrap();
    assert_eq!(decrypt_name(&cipher(10), ps(&t.srv.last("renamefolder").unwrap(), "toname").unwrap()).unwrap(), "Renamed sub");
    assert!(t.server_read("/Crypto Folder/Renamed sub/deeper.dat") == t.plain_of(200));

    // EXDEV both ways across the Crypto Folder boundary; nothing is sent
    let docs = t.ino("/Documents");
    let moves = t.count("renamefile") + t.count("renamefolder");
    let renamed = t.ino("/Crypto Folder/Renamed sub");
    assert_eq!(t.fs.do_rename(renamed, os("deeper.dat"), docs, os("deeper.dat"), 0).unwrap_err(), Errno::EXDEV);
    assert_eq!(t.fs.do_rename(docs, os("hello.txt"), crypto, os("hello.txt"), 0).unwrap_err(), Errno::EXDEV);
    assert_eq!(t.fs.do_rename(crypto, os("Renamed sub"), ROOT_INO, os("Renamed sub"), 0).unwrap_err(), Errno::EXDEV);
    assert_eq!(t.count("renamefile") + t.count("renamefolder"), moves);
}

#[test]
fn special_folders_cannot_be_moved_or_removed() {
    let t = setup();
    assert_eq!(t.fs.do_rename(ROOT_INO, os("Crypto Folder"), ROOT_INO, os("Renamed"), 0).unwrap_err(), Errno::EPERM);
    assert_eq!(t.fs.do_rmdir(ROOT_INO, os("Crypto Folder")).unwrap_err(), Errno::EPERM);
    assert_eq!(t.fs.do_rename(ROOT_INO, os("Public Folder"), ROOT_INO, os("P"), 0).unwrap_err(), Errno::EPERM);
    assert_eq!(t.fs.do_rename(ROOT_INO, os("My Backups"), ROOT_INO, os("B"), 0).unwrap_err(), Errno::EPERM);
    assert_eq!(t.fs.do_rmdir(ROOT_INO, os("Public Folder")).unwrap_err(), Errno::EACCES);
    assert_eq!(t.fs.do_rmdir(ROOT_INO, os("My Backups")).unwrap_err(), Errno::EACCES);
    let backups = t.ino("/My Backups");
    let docs = t.ino("/Documents");
    assert_eq!(t.fs.do_rename(docs, os("hello.txt"), backups, os("hello.txt"), 0).unwrap_err(), Errno::EACCES);
    assert!(t.srv.write_commands().is_empty());
}

// ---- unlink / rmdir -----------------------------------------------------

#[test]
fn unlink_files() {
    let t = setup();
    let docs = t.ino("/Documents");
    let hello = t.ino("/Documents/hello.txt");
    t.fs.do_unlink(docs, os("hello.txt")).unwrap();
    assert_eq!(pn(&t.srv.last("deletefile").unwrap(), "fileid"), Some(50));
    assert_eq!(t.fs.do_lookup(docs, os("hello.txt")).unwrap_err(), Errno::ENOENT);
    assert!(t.fs.node(hello).unwrap().detached, "still referenced by the kernel");
    assert!(!t.server_has("/Documents/hello.txt"));
    assert_eq!(t.fs.do_unlink(docs, os("hello.txt")).unwrap_err(), Errno::ENOENT);
    assert_eq!(t.fs.do_unlink(ROOT_INO, os("Documents")).unwrap_err(), Errno::EISDIR);
    // inside the Crypto Folder
    t.fs.do_unlink(t.ino("/Crypto Folder"), os("tiny.txt")).unwrap();
    assert!(!t.names("/Crypto Folder").contains(&"tiny.txt".to_string()));
    // a new file that was never uploaded is just forgotten
    let (attr, fh) = t.fs.do_create(docs, os("scratch"), WRITE_NEW).unwrap();
    t.fs.do_write(attr.ino.0, fh, 0, b"x").unwrap();
    t.fs.do_unlink(docs, os("scratch")).unwrap();
    t.fs.do_flush(attr.ino.0, fh).unwrap();
    t.fs.do_release(attr.ino.0, fh);
    // a modified open file that is unlinked is not uploaded on close
    let big = t.ino("/Documents/plain big.bin");
    let fh = t.fs.do_open(big, libc::O_WRONLY | libc::O_TRUNC).unwrap();
    t.fs.do_write(big, fh, 0, b"zzz").unwrap();
    let watch = t.fs.dirty_watch();
    assert_eq!((watch.pending(), watch.unsaved()), (1, 1));
    t.fs.do_unlink(docs, os("plain big.bin")).unwrap();
    assert_eq!((watch.pending(), watch.unsaved()), (0, 0), "a deleted file is not waited for, nor unsaved work");
    t.fs.do_release(big, fh);
    assert_eq!(t.srv.write_commands(), ["deletefile", "deletefile", "deletefile"]);
    assert!(t.names("/Documents").is_empty());
    assert!(t.fs.dirty_inodes().is_empty());
}

#[test]
fn rmdir_empty_and_non_empty_folders() {
    let t = setup();
    let docs = t.ino("/Documents");
    assert_eq!(t.fs.do_rmdir(ROOT_INO, os("Documents")).unwrap_err(), Errno::ENOTEMPTY);
    assert_eq!(t.fs.do_rmdir(docs, os("hello.txt")).unwrap_err(), Errno::ENOTDIR);
    assert_eq!(t.fs.do_rmdir(docs, os("missing")).unwrap_err(), Errno::ENOENT);
    assert_eq!(t.count("deletefolder"), 0);
    let gone = t.fs.do_mkdir(docs, os("gone")).unwrap().ino.0;
    t.fs.do_rmdir(docs, os("gone")).unwrap();
    assert_eq!(t.count("deletefolder"), 1);
    assert_eq!(t.fs.do_lookup(docs, os("gone")).unwrap_err(), Errno::ENOENT);
    assert_eq!(t.fs.do_opendir(gone).unwrap_err(), Errno::ENOENT);
    assert!(!t.server_has("/Documents/gone"));
    // a folder holding a file that is not uploaded yet is not empty
    let busy = t.fs.do_mkdir(docs, os("busy")).unwrap().ino.0;
    let (attr, fh) = t.fs.do_create(busy, os("pending"), WRITE_NEW).unwrap();
    assert_eq!(t.fs.do_rmdir(docs, os("busy")).unwrap_err(), Errno::ENOTEMPTY);
    assert_eq!(t.fs.do_rmdir(busy, os("pending")).unwrap_err(), Errno::ENOTDIR);
    t.fs.do_release(attr.ino.0, fh);
    // encrypted: empty the sub folder first
    let crypto = t.ino("/Crypto Folder");
    let sub = t.ino("/Crypto Folder/Sub folder");
    assert_eq!(t.fs.do_rmdir(crypto, os("Sub folder")).unwrap_err(), Errno::ENOTEMPTY);
    t.fs.do_unlink(sub, os("deep.dat")).unwrap();
    t.fs.do_rmdir(crypto, os("Sub folder")).unwrap();
    assert!(!t.names("/Crypto Folder").contains(&"Sub folder".to_string()));
    assert_eq!(t.count("deletefolder"), 2);
}

// ---- read-only, statfs, access ------------------------------------------

#[test]
fn a_read_only_mount_refuses_every_change() {
    let t = setup_with(Behaviour::default(), |c| c.read_only = true);
    let docs = t.ino("/Documents");
    let hello = t.ino("/Documents/hello.txt");
    assert_eq!(t.fs.do_mkdir(docs, os("x")).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_create(docs, os("x"), WRITE_NEW).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_open(hello, libc::O_RDWR).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_open(hello, libc::O_WRONLY | libc::O_TRUNC).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_unlink(docs, os("hello.txt")).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_rmdir(ROOT_INO, os("Documents")).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_rename(docs, os("hello.txt"), docs, os("y"), 0).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_setattr(hello, Some(0), None, None).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_setattr(hello, None, Some(TimeOrNow::Now), None).unwrap_err(), Errno::EROFS);
    assert_eq!(t.fs.do_access(hello, libc::W_OK).unwrap_err(), Errno::EROFS);
    t.fs.do_access(hello, libc::R_OK).unwrap();
    t.fs.do_setattr(hello, None, None, None).unwrap();
    let fh = t.fs.do_open(hello, libc::O_RDONLY).unwrap();
    assert_eq!(t.fs.do_write(hello, fh, 0, b"x").unwrap_err(), Errno::EROFS);
    t.fs.do_release(hello, fh);
    assert_eq!(t.read("/Documents/hello.txt"), b"hello, plain world\n");
    assert!(t.read("/Crypto Folder/tiny.txt") == t.plain_of(100));
    assert!(t.srv.write_commands().is_empty());
}

#[test]
fn statfs_reports_the_account_quota() {
    let t = setup();
    let s = t.fs.do_statfs().unwrap();
    assert_eq!((s.bsize, s.frsize, s.namelen, NAME_MAX), (4096, 4096, 1024, 1024));
    assert_eq!(s.blocks, 2_621_440, "10 GiB in 4 KiB blocks");
    assert_eq!(s.bfree, 2_621_440 - 262_144, "minus 1 GiB used");
    assert_eq!(s.bavail, s.bfree);
    let calls = t.count("userinfo");
    t.fs.do_statfs().unwrap();
    assert_eq!(t.count("userinfo"), calls, "cached");
    t.write_new("/Documents", "q.txt", b"q");
    t.fs.do_statfs().unwrap();
    assert_eq!(t.count("userinfo"), calls + 1, "an upload invalidates the cached quota");
}

#[test]
fn access_and_handle_checks() {
    let t = setup();
    let docs = t.ino("/Documents");
    let hello = t.ino("/Documents/hello.txt");
    t.fs.do_access(docs, libc::R_OK | libc::W_OK | libc::X_OK).unwrap();
    t.fs.do_access(hello, libc::R_OK | libc::W_OK).unwrap();
    t.fs.do_access(hello, libc::F_OK).unwrap();
    assert_eq!(t.fs.do_access(hello, libc::X_OK).unwrap_err(), Errno::EACCES);
    assert_eq!(t.fs.do_open(docs, libc::O_RDONLY).unwrap_err(), Errno::EISDIR);
    let fh = t.fs.do_open(hello, libc::O_RDONLY).unwrap();
    assert_eq!(t.fs.do_write(hello, fh, 0, b"x").unwrap_err(), Errno::EBADF, "a read-only handle");
    assert_eq!(t.fs.do_read(docs, fh, 0, 1).unwrap_err(), Errno::EBADF, "wrong inode for the handle");
    assert_eq!(t.fs.do_read(hello, 999_999, 0, 1).unwrap_err(), Errno::EBADF);
    assert_eq!(t.fs.dir_items(fh).unwrap_err(), Errno::ENOTDIR);
    t.fs.do_flush(hello, fh).unwrap();
    t.fs.do_release(hello, fh);
    assert_eq!(t.fs.open_handles(), 0);
    assert_eq!(t.fs.do_getattr(424_242).unwrap_err(), Errno::ENOENT);
    assert!(t.srv.write_commands().is_empty());
}

#[test]
fn errno_mapping() {
    let api = |code| Error::Api { code, message: String::new() };
    for (code, want) in [
        (2009, Errno::ENOENT),
        (2005, Errno::ENOENT),
        (2004, Errno::EEXIST),
        (2006, Errno::ENOTEMPTY),
        (2008, Errno::ENOSPC),
        (2003, Errno::EACCES),
        (2043, Errno::EINVAL),
        (2042, Errno::EPERM),
        (5000, Errno::EIO),
    ] {
        assert_eq!(errno_of(&api(code)), want, "API error {code}");
    }
    assert_eq!(errno_of(&Error::Crypto(CryptoError::Integrity("x".into()))), Errno::EIO);
    assert_eq!(errno_of(&Error::Crypto(CryptoError::Locked)), Errno::EACCES);
    assert_eq!(errno_of(&Error::NotFound("x".into())), Errno::ENOENT);
    assert_eq!(errno_of(&Error::Refused("x".into())), Errno::EPERM);
    assert_eq!(errno_of(&Error::Io(std::io::Error::other("x"))), Errno::EIO);
    assert!(unlock_failure_is_permanent(&Error::Crypto(CryptoError::WrongPassphrase)));
    assert!(unlock_failure_is_permanent(&api(2000)));
    assert!(!unlock_failure_is_permanent(&Error::Io(std::io::Error::other("x"))));
    // a connection that could not be set up (refused, reset, handshake timeout): an I/O error, and worth another try
    let refused = || Error::Connect(ConnectError::new("api-test.example", ConnectStage::Tcp, ConnectKind::Refused, "Connection refused"));
    assert_eq!(errno_of(&refused()), Errno::EIO);
    assert!(!unlock_failure_is_permanent(&refused()));
    // passphrase sources: a keyring that cannot be reached yet is retried,
    // a missing or unusable source is not
    assert!(!unlock_failure_is_permanent(&Error::Crypto(CryptoError::KeyringUnavailable("no session bus".into()))));
    assert!(unlock_failure_is_permanent(&Error::Crypto(CryptoError::PassSource("no passphrase".into()))));
    assert_eq!(errno_of(&Error::Crypto(CryptoError::KeyringUnavailable("x".into()))), Errno::EACCES);
}

// ---- concurrency --------------------------------------------------------

#[test]
fn concurrent_readers_and_writers() {
    let t = setup();
    let want_plain = t.plain_of(51);
    let want_enc = t.plain_of(104);
    let big = t.ino("/Documents/plain big.bin");
    let enc = t.ino("/Crypto Folder/big.bin");
    let docs = t.ino("/Documents");
    let crypto = t.ino("/Crypto Folder");
    let fs = &t.fs;
    std::thread::scope(|s| {
        for i in 0..4u64 {
            let (ino, want) = if i % 2 == 0 { (big, &want_plain) } else { (enc, &want_enc) };
            s.spawn(move || {
                let fh = fs.do_open(ino, libc::O_RDONLY).unwrap();
                let len = want.len() as u64;
                let mut off = (i * 300_001) % len;
                for _ in 0..8 {
                    let d = fs.do_read(ino, fh, off, 200_000).unwrap();
                    let e = (off + 200_000).min(len) as usize;
                    assert!(d == want[off as usize..e], "reader {i} at {off}");
                    off = (off + 777_777) % len;
                }
                fs.do_release(ino, fh);
            });
            s.spawn(move || {
                let parent = if i % 2 == 0 { docs } else { crypto };
                let data = pattern(150_000 + i as usize * 1000, 500 + i);
                let (attr, fh) = fs.do_create(parent, OsStr::new(&format!("concurrent {i}.bin")), WRITE_NEW).unwrap();
                write_all(fs, attr.ino.0, fh, &data);
                fs.do_flush(attr.ino.0, fh).unwrap();
                fs.do_release(attr.ino.0, fh);
                assert!(read_ino(fs, attr.ino.0) == data, "writer {i}");
            });
        }
    });
    for i in 0..4u64 {
        let dir = if i % 2 == 0 { "/Documents" } else { "/Crypto Folder" };
        assert!(t.server_read(&format!("{dir}/concurrent {i}.bin")) == pattern(150_000 + i as usize * 1000, 500 + i));
    }
    assert_eq!(t.fs.open_handles(), 0);
    assert!(t.fs.dirty_inodes().is_empty());
}
