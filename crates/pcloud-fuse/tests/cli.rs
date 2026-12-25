//! pcloud-rs-fuse command line: the passphrase source flags. Nothing is
//! mounted: every run stops at a flag check or at the missing login, with
//! HOME and the mount point in a temporary directory, no systemd credential,
//! stdin not a terminal and no reachable D-Bus session bus.

use std::path::Path;
use std::process::{Command, Output, Stdio};

fn isolated(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pcloud-rs-fuse"));
    c.env_remove("RUST_LOG")
        .env("HOME", dir)
        .env_remove("CREDENTIALS_DIRECTORY")
        .env("XDG_RUNTIME_DIR", dir)
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", dir.join("no-bus").display()))
        .stdin(Stdio::null());
    c
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn help_documents_the_passphrase_sources() {
    let dir = tempfile::tempdir().unwrap();
    let out = isolated(dir.path()).arg("--help").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for want in ["--crypto-pass-source <SOURCE>", "[default: auto]", "1. systemd:", "2. keyring:", "3. file:", "4. prompt:", "at startup only", "--crypto-pass-file <FILE>"] {
        assert!(s.contains(want), "missing {want:?} in help:\n{s}");
    }
}

#[test]
fn passphrase_flag_mistakes_stop_before_anything_else() {
    let dir = tempfile::tempdir().unwrap();
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();
    let sd = dir.path().join("state");
    let out = isolated(dir.path()).arg("--state-dir").arg(&sd).args(["--crypto-pass-source", "tpm"]).arg(&mnt).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    for source in ["prompt", "keyring", "systemd"] {
        let out = isolated(dir.path())
            .arg("--state-dir")
            .arg(&sd)
            .args(["--crypto-pass-source", source, "--crypto-pass-file", "pass.txt"])
            .arg(&mnt)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{source}: {}", stderr(&out));
        assert!(stderr(&out).contains("--crypto-pass-file cannot be used with --crypto-pass-source"), "{}", stderr(&out));
    }
    assert!(!sd.exists(), "refused before the state dir is touched");
}

#[test]
fn without_a_login_nothing_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();
    for source in ["auto", "prompt", "keyring", "systemd", "file"] {
        let out = isolated(dir.path())
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .args(["--crypto-pass-source", source])
            .arg(&mnt)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3), "{source}: {}", stderr(&out));
        assert!(!stderr(&out).contains("Crypto Passphrase"), "{}", stderr(&out));
    }
}
