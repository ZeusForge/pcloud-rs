//! Opt-in end-to-end check through the kernel. It mounts the filesystem,
//! backed by the in-process fake server, on a temporary directory with fuser
//! (pure Rust, fusermount3). It then uses the mount through ordinary file
//! system calls and stops it with SIGTERM via `shutdown::run`, checking that
//! no stale mount is left. It never touches ~/pCloudDrive or pCloud.
//!
//! Needs /dev/fuse and fusermount3, so it is `#[ignore]`d. Run it with:
//!   cargo test -p pcloud-fuse --test mount -- --ignored

#[path = "../../pcloud-core/tests/common/mod.rs"]
mod common;

use common::*;
use fuser::{Config, MountOption, Session, SessionACL};
use pcloud_core::api::ApiClient;
use pcloud_core::ops::Client;
use pcloud_core::secret::AuthToken;
use pcloud_fuse::fs::{DirtyWatch, FsConfig, PcloudFs};
use pcloud_fuse::{mountinfo, shutdown};
use signal_hook::consts::signal::SIGTERM;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, UNIX_EPOCH};

fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

fn exercise(srv: &Arc<FakeServer>, mp: &Path) {
    let m = mountinfo::parse(&std::fs::read("/proc/self/mountinfo").unwrap());
    let me = mountinfo::find_mount(&m, mp).expect("listed in mountinfo");
    assert_eq!(me.source, "pcloud-rs-test");
    assert!(me.fs_type.starts_with("fuse"), "{}", me.fs_type);

    // listings and attributes
    assert_eq!(names(mp), ["Crypto Folder", "Documents", "My Backups", "Public Folder"]);
    let hello = mp.join("Documents/hello.txt");
    let meta = std::fs::metadata(&hello).unwrap();
    assert_eq!((meta.len(), meta.mode() & 0o7777, meta.nlink(), meta.mtime()), (19, 0o644, 1, 1_700_000_250));
    assert_eq!(meta.uid(), std::fs::metadata("/proc/self").unwrap().uid());
    assert_eq!(std::fs::metadata(mp.join("Documents")).unwrap().mode() & 0o7777, 0o755);
    assert_eq!(std::fs::read(&hello).unwrap(), b"hello, plain world\n");

    // large reads through the kernel (readahead, big requests), plain and encrypted
    let (plain_big, enc_big) = {
        let st = srv.state.lock().unwrap();
        (st.files[&51].plain.clone(), st.files[&104].plain.clone())
    };
    assert!(std::fs::read(mp.join("Documents/plain big.bin")).unwrap() == plain_big);
    assert!(std::fs::read(mp.join("Crypto Folder/big.bin")).unwrap() == enc_big);
    assert_eq!(names(&mp.join("Crypto Folder")).len(), 7, "six files and a folder; the undecryptable name is hidden");

    // writes inside the Crypto Folder: create, append, ftruncate, futimens
    let new = mp.join("Crypto Folder/written through FUSE.txt");
    std::fs::write(&new, b"one").unwrap();
    assert_eq!(std::fs::read(&new).unwrap(), b"one");
    OpenOptions::new().append(true).open(&new).unwrap().write_all(b" two").unwrap();
    assert_eq!(std::fs::read(&new).unwrap(), b"one two");
    let f = OpenOptions::new().write(true).open(&new).unwrap();
    f.set_len(3).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000)).unwrap();
    drop(f);
    assert_eq!(std::fs::read(&new).unwrap(), b"one");
    assert_eq!(std::fs::metadata(&new).unwrap().mtime(), 1_600_000_000);
    // touch
    std::fs::File::create(mp.join("Documents/empty")).unwrap();
    assert_eq!(std::fs::metadata(mp.join("Documents/empty")).unwrap().len(), 0);

    // directories, renames, removal
    let sub = mp.join("Documents/sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join("a.txt"), b"A").unwrap();
    assert_eq!(std::fs::remove_dir(&sub).unwrap_err().raw_os_error(), Some(libc::ENOTEMPTY));
    std::fs::rename(sub.join("a.txt"), mp.join("Documents/a.txt")).unwrap();
    std::fs::remove_dir(&sub).unwrap();
    std::fs::rename(&hello, mp.join("Documents/a.txt")).unwrap(); // over an existing file
    assert_eq!(std::fs::read(mp.join("Documents/a.txt")).unwrap(), b"hello, plain world\n");
    assert!(!hello.exists());
    let exdev = std::fs::rename(mp.join("Documents/a.txt"), mp.join("Crypto Folder/a.txt")).unwrap_err();
    assert_eq!(exdev.raw_os_error(), Some(libc::EXDEV));
    std::fs::remove_file(mp.join("Documents/a.txt")).unwrap();
    assert_eq!(names(&mp.join("Documents")), ["empty", "plain big.bin"]);
    let eperm = std::fs::rename(mp.join("Crypto Folder"), mp.join("Renamed")).unwrap_err();
    assert_eq!(eperm.raw_os_error(), Some(libc::EPERM));

    // statfs: the account quota in 4 KiB blocks, name length 1024
    let out = Command::new("stat").args(["-f", "--format=%b %S %l"]).arg(mp).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "2621440 4096 1024");

    // what reached the server
    let st = srv.state.lock().unwrap();
    let (id, written) = st
        .files
        .iter()
        .find(|(_, f)| f.parent == CRYPTO && pcloud_core::crypto::name::decrypt_name(&cipher(10), &f.name).ok().as_deref() == Some("written through FUSE.txt"))
        .expect("uploaded into the Crypto Folder");
    assert!(written.encrypted);
    assert_eq!(st.mtimes.get(id), Some(&1_600_000_000), "the mtime set through futimens reached the server");
}

struct Mounted {
    mp: PathBuf,
    /// Exit code from `shutdown::run`.
    done: mpsc::Receiver<i32>,
    /// What `shutdown::run` watches.
    watch: DirtyWatch,
    _mnt: tempfile::TempDir,
    _state: tempfile::TempDir,
}

impl Drop for Mounted {
    /// After a failed assertion: leave no mount behind. A dead daemon's mount
    /// stays (fusermount3's auto_unmount watcher leaves it), and TempDir must
    /// not delete through a live one.
    fn drop(&mut self) {
        if mountinfo::is_mounted(&self.mp) {
            shutdown::fusermount_unmount(&self.mp);
        }
    }
}

/// Mount a fresh filesystem over `srv` (like main.rs, under a test FSName) and serve it via `shutdown::run`.
fn mount(srv: &Arc<FakeServer>) -> Mounted {
    let state = tempfile::tempdir().unwrap();
    let api = ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()));
    let client = Client::new(api, AuthToken::new(TOKEN.into()), pass_file(state.path(), &format!("{PASSPHRASE}\n")));
    let fs = PcloudFs::new(Arc::new(client), FsConfig::new(state.path().join("spool"))).unwrap();
    let mnt = tempfile::tempdir().unwrap();
    let mp = mountinfo::check_mountpoint(mnt.path()).unwrap();
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("pcloud-rs-test".into()),
        MountOption::AutoUnmount,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::RW,
    ];
    config.acl = SessionACL::Owner;
    config.n_threads = Some(4);
    let watch = fs.dirty_watch();
    let run_watch = watch.clone();
    let mut session = Session::new(fs, &mp, &config).unwrap();
    let unmounter = session.unmount_callable();
    let bg = session.spawn().unwrap();
    let (tx, rx) = mpsc::channel();
    let run_mp = mp.clone();
    std::thread::spawn(move || {
        let _ = tx.send(shutdown::run(bg, unmounter, run_mp, run_watch));
    });
    wait_for("mounted", || mountinfo::is_mounted(&mp));
    std::thread::sleep(Duration::from_millis(200)); // let run() install its signal handlers
    Mounted { mp, done: rx, watch, _mnt: mnt, _state: state }
}

/// Another process holding a file open for writing, with changes written
/// (killed on drop). It must not be this process: a fork+exec here, such as
/// the fusermount3 that unmounting runs, closes this process's descriptors in
/// the child, and every close of a descriptor flushes (uploads) the file. For
/// the same reason the shell never closes a copy of the file after writing:
/// `exec` makes fd 1 the file for good, and readiness is a marker file on fd 9.
struct Writer {
    child: Child,
    _dir: tempfile::TempDir,
}

impl Writer {
    fn start(path: &Path, data: &str) -> Writer {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let child = Command::new("sh")
            .args(["-c", r#"exec 3<>"$1" 1>&3 3>&- && printf '%s' "$2" && : 9>"$3" && exec sleep 120"#, "sh"])
            .arg(path)
            .arg(data)
            .arg(&ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let writer = Writer { child, _dir: dir }; // killed even if the wait fails
        wait_for("the writer has written", || ready.exists());
        writer
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// SIGTERM, as systemd sends it; resent if run() was not listening yet.
fn stop(m: &Mounted) -> Option<i32> {
    for _ in 0..3 {
        signal_hook::low_level::raise(SIGTERM).unwrap();
        if let Ok(c) = m.done.recv_timeout(Duration::from_secs(30)) {
            return Some(c);
        }
    }
    None
}

#[test]
#[ignore = "mounts a FUSE filesystem on a temporary directory (needs /dev/fuse and fusermount3); run with --ignored"]
fn the_mounted_filesystem_works_through_the_kernel_and_shuts_down_cleanly() {
    if !Path::new("/dev/fuse").exists() || !Path::new(shutdown::FUSERMOUNT).exists() {
        eprintln!("skipped: /dev/fuse or {} is missing", shutdown::FUSERMOUNT);
        return;
    }
    // A SIGTERM that arrives before shutdown::run listens must not kill the
    // test process. Signals are process-wide, so the phases run one after another.
    let _keep_alive = signal_hook::flag::register(SIGTERM, Arc::new(AtomicBool::new(false))).unwrap();
    let srv = FakeServer::new();

    // 1. everyday use, then SIGTERM: unmounted, exit code 0
    let m = mount(&srv);
    assert!(matches!(mountinfo::check_mountpoint(&m.mp), Err(mountinfo::MountCheckError::AlreadyMounted(_))), "a second instance is refused");
    let result = catch_unwind(AssertUnwindSafe(|| exercise(&srv, &m.mp)));
    let code = stop(&m);
    assert!(!mountinfo::is_mounted(&m.mp), "no stale mount is left");
    if let Err(p) = result {
        resume_unwind(p);
    }
    assert_eq!(code, Some(0), "clean exit code after SIGTERM");

    // 2. SIGTERM while a file is being written: the mount is detached at
    //    once; run() waits for the writer, a second signal ends the wait. The
    //    file's changes are reported, not uploaded half-written: the server
    //    keeps the last committed version. Open files keep working until they
    //    are closed (nothing hangs).
    let m = mount(&srv);
    let mut f = std::fs::File::open(m.mp.join("Documents/plain big.bin")).unwrap();
    let writer = Writer::start(&m.mp.join("Documents/empty"), "not committed");
    assert_eq!((m.watch.pending(), m.watch.unsaved()), (1, 1), "one file open for writing, with uncommitted changes");
    let before = srv.commands().len();
    signal_hook::low_level::raise(SIGTERM).unwrap();
    wait_for("detached", || !mountinfo::is_mounted(&m.mp));
    assert!(m.done.recv_timeout(Duration::from_millis(800)).is_err(), "waits while a file is being written");
    signal_hook::low_level::raise(SIGTERM).unwrap();
    assert_eq!(m.done.recv_timeout(Duration::from_secs(10)).ok(), Some(0), "the second signal ends the wait");
    let sent = srv.commands()[before..].to_vec();
    assert!(!sent.iter().any(|c| c.starts_with("upload")), "nothing is uploaded on the way out: {sent:?}");
    {
        let st = srv.state.lock().unwrap();
        let empty = st.files.values().find(|f| f.parent == DOCS && f.name == "empty").expect("the file from phase 1");
        assert!(empty.remote.is_empty(), "the server keeps the last committed version");
    }
    let mut head = [0u8; 4096];
    f.read_exact(&mut head).unwrap();
    assert!(head[..] == srv.state.lock().unwrap().files[&51].plain[..4096]);
    drop(f);
    drop(writer); // its close reaches this process, which still serves the detached mount

    // 3. SIGTERM while a file is open only for reading (or a shell sits in a
    //    directory): readers are not waited for
    let m = mount(&srv);
    let mut f = std::fs::File::open(m.mp.join("Documents/plain big.bin")).unwrap();
    assert_eq!(m.watch.pending(), 0);
    let start = Instant::now();
    signal_hook::low_level::raise(SIGTERM).unwrap();
    assert_eq!(m.done.recv_timeout(Duration::from_secs(10)).ok(), Some(0), "readers are not waited for");
    assert!(start.elapsed() < Duration::from_secs(5), "stopped after {:?}", start.elapsed());
    assert!(!mountinfo::is_mounted(&m.mp));
    let mut head = [0u8; 16];
    f.read_exact(&mut head).unwrap(); // still served: this test process is the daemon
    drop(f);

    // 4. unmounted from outside (fusermount3 -u): run() returns 0
    let m = mount(&srv);
    assert!(shutdown::fusermount_unmount(&m.mp));
    assert_eq!(m.done.recv_timeout(Duration::from_secs(10)).ok(), Some(0), "an external unmount ends the session cleanly");
    assert!(!mountinfo::is_mounted(&m.mp));
}
