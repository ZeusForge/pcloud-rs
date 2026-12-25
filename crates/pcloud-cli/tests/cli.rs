//! Offline CLI behaviour (no network): argument surface and error paths.

use std::process::Command;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pcloud-rs"));
    c.env_remove("RUST_LOG");
    c
}

#[test]
fn help_lists_phase1_commands() {
    let out = bin().arg("--help").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for cmd in ["login", "status", "ls", "stat", "hash", "get", "crypto"] {
        assert!(s.contains(cmd), "missing {cmd} in help:\n{s}");
    }
}

#[test]
fn password_cannot_be_passed_on_argv() {
    for flag in ["--password", "--pass", "-p"] {
        let out = bin().args(["login", "--username", "u@example.com", flag, "x"]).output().unwrap();
        assert!(!out.status.success(), "{flag} accepted");
        assert_eq!(out.status.code(), Some(2), "{flag}: expected a usage error");
    }
}

#[test]
fn commands_without_token_report_not_logged_in() {
    let dir = tempfile::tempdir().unwrap();
    let sd = dir.path().join("state");
    for args in [vec!["status"], vec!["ls", "/"], vec!["hash", "/x"], vec!["crypto", "check"]] {
        let out = bin().arg("--state-dir").arg(&sd).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    // no state dir or token file is created by read-only commands
    assert!(!sd.join("token").exists());
}

#[test]
fn json_errors_are_json() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin().arg("--json").arg("--state-dir").arg(dir.path()).args(["ls", "/"]).output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert!(v["error"].as_str().unwrap().contains("not logged in"));
}

#[test]
fn help_lists_phase2_commands() {
    let out = bin().arg("--help").output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    for cmd in ["mkdir", "mv", "put", "rm", "rmdir", "batch-mv", "verify"] {
        assert!(s.contains(cmd), "missing {cmd} in help:\n{s}");
    }
}

#[test]
fn deletes_refused_without_both_flags_before_anything_else() {
    let dir = tempfile::tempdir().unwrap();
    let sd = dir.path().join("state");
    for cmd in ["rm", "rmdir"] {
        for flags in [vec![], vec!["--allow-delete"], vec!["--yes"]] {
            let out = bin().arg("--state-dir").arg(&sd).arg(cmd).args(&flags).arg("/x").output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{cmd} {flags:?}");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("--allow-delete") && err.contains("--yes"), "{err}");
        }
        // JSON mode reports the refusal as JSON
        let out = bin().arg("--json").arg("--state-dir").arg(&sd).args([cmd, "--yes", "/x"]).output().unwrap();
        let v: serde_json::Value = serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
        assert!(v["error"].as_str().unwrap().contains("refusing to delete"));
        // both flags: passes the guard, then needs a login like everything else
        let out = bin().arg("--state-dir").arg(&sd).args([cmd, "--allow-delete", "--yes", "/x"]).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "{cmd}");
    }
    assert!(!sd.exists(), "the refusal happens before the state dir is touched");
}

#[test]
fn phase2_commands_without_token_report_not_logged_in() {
    let dir = tempfile::tempdir().unwrap();
    let sd = dir.path().join("state");
    let plan = dir.path().join("plan.tsv");
    std::fs::write(&plan, "/a\t/b\n").unwrap();
    let local = dir.path().join("f.bin");
    std::fs::write(&local, b"x").unwrap();
    let p = plan.to_str().unwrap();
    let l = local.to_str().unwrap();
    for args in [
        vec!["mkdir", "-p", "/a/b"],
        vec!["mv", "/a", "/b"],
        vec!["put", l, "/f.bin"],
        vec!["batch-mv", p],
        vec!["batch-mv", p, "--apply"],
        vec!["verify", p],
    ] {
        let out = bin().arg("--state-dir").arg(&sd).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(!sd.join("token").exists());
    assert!(!dir.path().join("plan.tsv.journal.jsonl").exists(), "no journal without a session");
}
