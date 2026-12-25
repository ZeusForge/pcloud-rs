//! The refuse-to-start check: /proc/self/mountinfo parsing and the mount point
//! busy check (an already mounted target is refused; any other directory is
//! fine even while the C client owns ~/pCloudDrive).

use pcloud_fuse::mountinfo::{check_mountpoint, check_mountpoint_with, find_mount, is_mounted, parse, parse_line, unescape, MountCheckError};
use std::path::{Path, PathBuf};

const SAMPLE: &str = "\
22 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
95 28 0:48 / /home/user/pCloudDrive rw,nosuid,nodev,relatime shared:50 - fuse pCloud.fs rw,user_id=1000,group_id=1000
96 28 0:49 / /mnt/with\\040space rw,relatime - tmpfs tmpfs rw
97 28 0:50 /export /mnt/multi rw,relatime shared:7 master:3 propagate_from:2 - nfs4 server:/export rw
garbage line
98 28 0:51 / /mnt/stacked rw - tmpfs first rw
99 98 0:52 / /mnt/stacked rw - tmpfs second rw
";

#[test]
fn unescape_decodes_kernel_octal_escapes_only() {
    assert_eq!(unescape(b"/mnt/with\\040space"), b"/mnt/with space");
    assert_eq!(unescape(b"tab\\011nl\\012bs\\134"), b"tab\tnl\nbs\\");
    assert_eq!(unescape(b"not\\9escape"), b"not\\9escape");
    assert_eq!(unescape(b"too\\777big"), b"too\\777big", "values over 255 stay literal");
    assert_eq!(unescape(b"short\\04"), b"short\\04");
    assert_eq!(unescape(b"plain"), b"plain");
}

#[test]
fn parses_mountinfo_lines() {
    let pcloud = parse_line(b"95 28 0:48 / /home/user/pCloudDrive rw,nosuid,nodev,relatime shared:50 - fuse pCloud.fs rw,user_id=1000").unwrap();
    assert_eq!(pcloud.mount_point, Path::new("/home/user/pCloudDrive"));
    assert_eq!((pcloud.fs_type.as_str(), pcloud.source.as_str()), ("fuse", "pCloud.fs"));
    // no optional fields, and several of them
    let t = parse_line(b"96 28 0:49 / /mnt/with\\040space rw,relatime - tmpfs tmpfs rw").unwrap();
    assert_eq!(t.mount_point, Path::new("/mnt/with space"));
    let m = parse_line(b"97 28 0:50 /export /mnt/multi rw shared:7 master:3 propagate_from:2 - nfs4 server:/export rw").unwrap();
    assert_eq!((m.mount_point.as_path(), m.fs_type.as_str(), m.source.as_str()), (Path::new("/mnt/multi"), "nfs4", "server:/export"));
    // malformed
    assert!(parse_line(b"").is_none());
    assert!(parse_line(b"garbage line").is_none());
    assert!(parse_line(b"1 2 3:4 / /x rw a b c d").is_none(), "no separator");
    assert!(parse_line(b"1 2 3:4 / /x rw - fuse").is_none(), "missing source");

    let all = parse(SAMPLE.as_bytes());
    assert_eq!(all.len(), 7, "the garbage line is skipped");
    assert!(find_mount(&all, Path::new("/home/user/pCloudDrive")).is_some());
    assert!(find_mount(&all, Path::new("/home/user")).is_none());
    assert_eq!(find_mount(&all, Path::new("/mnt/stacked")).unwrap().source, "second", "the top-most mount wins");
}

fn mountinfo_with(path: &Path) -> String {
    let p = path.to_str().unwrap().replace(' ', "\\040");
    format!("{SAMPLE}120 28 0:60 / {p} rw,nosuid,nodev - fuse pCloud.fs rw,user_id=1000\n")
}

#[test]
fn refuses_a_mounted_target_and_accepts_any_other_directory() {
    let dir = tempfile::tempdir().unwrap();
    let mp = std::fs::canonicalize(dir.path()).unwrap().join("pcloud-rs-test-mnt");
    std::fs::create_dir(&mp).unwrap();

    // the C client owns ~/pCloudDrive: mounting elsewhere is fine
    assert_eq!(check_mountpoint_with(&mp, SAMPLE.as_bytes()).unwrap(), mp);
    match check_mountpoint_with(Path::new("/home/user/pCloudDrive"), SAMPLE.as_bytes()) {
        Err(MountCheckError::AlreadyMounted(m)) => {
            assert_eq!(m.source, "pCloud.fs");
            assert!(MountCheckError::AlreadyMounted(m).to_string().contains("already mounted"));
        }
        other => panic!("expected AlreadyMounted, got {other:?}"),
    }
    // the target itself is mounted
    assert!(matches!(check_mountpoint_with(&mp, mountinfo_with(&mp).as_bytes()), Err(MountCheckError::AlreadyMounted(_))));
    // through a symlink: caught after canonicalisation
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&mp, &link).unwrap();
    assert!(matches!(check_mountpoint_with(&link, mountinfo_with(&mp).as_bytes()), Err(MountCheckError::AlreadyMounted(_))));
    assert_eq!(check_mountpoint_with(&link, SAMPLE.as_bytes()).unwrap(), mp);
    // escaped names
    let spaced = mp.join("with space");
    std::fs::create_dir(&spaced).unwrap();
    assert!(matches!(check_mountpoint_with(&spaced, mountinfo_with(&spaced).as_bytes()), Err(MountCheckError::AlreadyMounted(_))));
    // a parent being a mount point does not matter
    assert!(check_mountpoint_with(&spaced, mountinfo_with(&mp).as_bytes()).is_ok());
}

#[test]
fn rejects_missing_paths_and_non_directories() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    assert!(matches!(check_mountpoint_with(&missing, SAMPLE.as_bytes()), Err(MountCheckError::NotFound(_))));
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let e = check_mountpoint_with(&file, SAMPLE.as_bytes()).unwrap_err();
    assert!(matches!(e, MountCheckError::NotADirectory(_)));
    assert!(e.to_string().contains("not a directory"));
}

#[test]
fn checks_the_live_mount_table() {
    // "/" is always a mount point
    assert!(is_mounted(Path::new("/")));
    assert!(matches!(check_mountpoint(Path::new("/")), Err(MountCheckError::AlreadyMounted(_))));
    // a fresh directory is not
    let dir = tempfile::tempdir().unwrap();
    let canon: PathBuf = std::fs::canonicalize(dir.path()).unwrap();
    assert_eq!(check_mountpoint(dir.path()).unwrap(), canon);
    assert!(!is_mounted(&canon));
    // Read-only: when the C client is mounted on ~/pCloudDrive, it is refused.
    // This only reads /proc/self/mountinfo (the mount point itself is never touched).
    let Some(live) = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("pCloudDrive")) else {
        return;
    };
    let live = live.as_path();
    if is_mounted(live) {
        assert!(matches!(check_mountpoint(live), Err(MountCheckError::AlreadyMounted(_))));
    }
}
