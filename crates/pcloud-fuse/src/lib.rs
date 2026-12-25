//! pcloud-fuse: the `pcloud-rs-fuse` FUSE daemon.
//!
//! * [`fs`]: the `fuser::Filesystem` backed by pcloud-core. All logic lives in
//!   `PcloudFs::do_*` methods returning `Result<_, Errno>` (tested against the
//!   fake server); the `Filesystem` impl is a thin adapter that replies.
//! * [`inodes`]: inode table (inode <-> folder/file id) and directory listing cache.
//! * [`readcache`]: bounded LRU of file blocks (plaintext), keyed by file revision.
//! * [`writebuf`]: dirty file contents, in memory up to a threshold, then in an
//!   unnamed 0600 temp file.
//! * [`mountinfo`]: refuse to start if the mount point is already mounted.
//! * [`shutdown`]: SIGTERM/SIGINT/SIGHUP handling and a clean unmount.
//!
//! The pure-Rust FUSE protocol implementation of `fuser` (no libfuse) talks to
//! `/dev/fuse` and mounts with `fusermount3`.

#![forbid(unsafe_code)]

pub mod fs;
pub mod inodes;
pub mod mountinfo;
pub mod readcache;
pub mod shutdown;
pub mod writebuf;

pub use fs::{FsConfig, PcloudFs};
