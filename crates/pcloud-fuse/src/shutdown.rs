//! Signal handling and a clean unmount.
//!
//! SIGTERM, SIGINT, SIGHUP and SIGQUIT ask the FUSE session to unmount
//! (for an unprivileged user fuser detaches the mount with `fusermount3 -u -z`);
//! if that fails, `fusermount3 -u -z` is run directly. The process exits 0 once
//! the kernel connection has ended, so no stale mount or blocked process is
//! left behind. If open files keep the detached mount alive, it waits up to
//! [`GRACE`] only while files are open for writing (their close uploads them);
//! readers and working directories are not waited for. A second signal skips
//! the wait. An external `fusermount3 -u` ends the session too, also with exit
//! code 0.
//!
//! Changes are committed when a file is closed or fsynced, never half-written.
//! A file that still has changes when the wait ends is not uploaded (the server
//! keeps its last committed version), and this is logged as an error.

use crate::fs::DirtyWatch;
use crate::mountinfo::is_mounted;
use fuser::{BackgroundSession, SessionUnmounter};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use signal_hook::iterator::Signals;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub const FUSERMOUNT: &str = "/usr/bin/fusermount3";
/// How long to wait for files open for writing after unmounting.
pub const GRACE: Duration = Duration::from_secs(20);
/// How often to check them meanwhile.
const POLL: Duration = Duration::from_millis(200);

enum Event {
    Signal(i32),
    Ended(std::io::Result<()>),
}

/// `fusermount3 -u -z -- <mountpoint>` (lazy unmount). Returns whether it succeeded.
pub fn fusermount_unmount(mountpoint: &Path) -> bool {
    let bin = if Path::new(FUSERMOUNT).exists() { FUSERMOUNT } else { "fusermount3" };
    match Command::new(bin).args(["-u", "-z", "--"]).arg(mountpoint).status() {
        Ok(s) => s.success(),
        Err(e) => {
            tracing::warn!("cannot run {bin}: {e}");
            false
        }
    }
}

fn ended(r: std::io::Result<()>) -> i32 {
    match r {
        Ok(()) => {
            tracing::info!("unmounted");
            0
        }
        Err(e) => {
            tracing::error!("FUSE session ended with an error: {e}");
            1
        }
    }
}

fn detached_code(mountpoint: &Path) -> i32 {
    if is_mounted(mountpoint) {
        fusermount_unmount(mountpoint);
    }
    if is_mounted(mountpoint) {
        tracing::error!("{} is still mounted", mountpoint.display());
        1
    } else {
        0
    }
}

fn wait_for_end(rx: &Receiver<Event>, mountpoint: &Path, watch: &DirtyWatch) -> i32 {
    let deadline = Instant::now() + GRACE;
    loop {
        match rx.recv_timeout(POLL.min(deadline.saturating_duration_since(Instant::now()))) {
            Ok(Event::Ended(r)) => return ended(r),
            Ok(Event::Signal(s)) => {
                tracing::info!(signal = s, "second signal: not waiting for open files any longer");
                return give_up(mountpoint, watch);
            }
            Err(RecvTimeoutError::Disconnected) => return give_up(mountpoint, watch),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if watch.pending() == 0 {
            tracing::info!("the mount has been detached; no file is open for writing");
            return detached_code(mountpoint);
        }
        if Instant::now() >= deadline {
            tracing::warn!("files are still open for writing; not waiting for them any longer");
            return give_up(mountpoint, watch);
        }
    }
}

/// Stop waiting for open files: report changes that will be lost, and make
/// sure the mount is gone.
fn give_up(mountpoint: &Path, watch: &DirtyWatch) -> i32 {
    let n = watch.unsaved();
    if n > 0 {
        tracing::error!(files = n, "exiting with modified files still open: their changes since the last close or fsync are lost");
    }
    detached_code(mountpoint)
}

/// Serve until a signal arrives or the filesystem is unmounted from outside;
/// then make sure it is unmounted. `watch` (from [`crate::fs::PcloudFs::dirty_watch`])
/// tells which open files are being written. Returns the process exit code.
pub fn run(session: BackgroundSession, mut unmounter: SessionUnmounter, mountpoint: PathBuf, watch: DirtyWatch) -> i32 {
    let (tx, rx) = mpsc::channel::<Event>();
    let mut signals = match Signals::new([SIGTERM, SIGINT, SIGHUP, SIGQUIT]) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("cannot install signal handlers: {e}");
            if unmounter.unmount().is_err() {
                fusermount_unmount(&mountpoint);
            }
            return 1;
        }
    };
    let sig_handle = signals.handle();
    let stx = tx.clone();
    let spawned = std::thread::Builder::new().name("signals".into()).spawn(move || {
        for s in signals.forever() {
            if stx.send(Event::Signal(s)).is_err() {
                break;
            }
        }
    });
    if let Err(e) = spawned {
        tracing::error!("cannot start the signal thread: {e}");
    }
    let joined = std::thread::Builder::new().name("session".into()).spawn(move || {
        let r = session.join();
        let _ = tx.send(Event::Ended(r));
    });
    if let Err(e) = joined {
        tracing::error!("cannot start the session thread: {e}");
        return 1;
    }

    let code = match rx.recv() {
        Ok(Event::Ended(r)) => ended(r),
        Ok(Event::Signal(s)) => {
            tracing::info!(signal = s, "unmounting");
            if let Err(e) = unmounter.unmount() {
                tracing::warn!("unmount failed ({e}); trying {FUSERMOUNT} -u -z");
                fusermount_unmount(&mountpoint);
            }
            wait_for_end(&rx, &mountpoint, &watch)
        }
        Err(_) => 1,
    };
    sig_handle.close();
    code
}
