//! Offline CLI behaviour (no network): argument surface and error paths.
//!
//! Commands that could look up a Crypto Folder passphrase run [`isolated`]:
//! HOME is a temporary directory, there is no systemd credential, stdin is
//! not a terminal and the D-Bus session bus address points to a socket that
//! does not exist, so no test can reach a real passphrase file or OS keyring.

use std::path::Path;
use std::process::{Command, Stdio};

/// The network options and their environment variables.
const NET_OPTIONS: [(&str, &str); 5] = [
    ("--rate-limit", "PCLOUD_RS_RATE_LIMIT"),
    ("--connect-rate", "PCLOUD_RS_CONNECT_RATE"),
    ("--connect-timeout", "PCLOUD_RS_CONNECT_TIMEOUT"),
    ("--read-timeout", "PCLOUD_RS_READ_TIMEOUT"),
    ("--retries", "PCLOUD_RS_RETRIES"),
];

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pcloud-rs"));
    c.env_remove("RUST_LOG");
    // no network settings from the caller's environment
    for (_, var) in NET_OPTIONS {
        c.env_remove(var);
    }
    c
}

/// `bin()` cut off from the real passphrase sources (see the module docs).
fn isolated(dir: &Path) -> Command {
    let run = dir.join("run");
    std::fs::create_dir_all(&run).unwrap();
    let mut c = bin();
    c.env("HOME", dir)
        .env_remove("USERPROFILE")
        .env_remove("CREDENTIALS_DIRECTORY")
        .env("XDG_RUNTIME_DIR", &run)
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", dir.join("no-bus").display()))
        .stdin(Stdio::null());
    // no systemd-analyze / systemd-creds: the TPM2 check runs no programs
    #[cfg(target_os = "linux")]
    {
        let empty = dir.join("empty-path");
        std::fs::create_dir_all(&empty).unwrap();
        c.env("PATH", &empty);
    }
    c
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout_json(out: &std::process::Output) -> serde_json::Value {
    let s = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(s.trim()).unwrap_or_else(|e| panic!("not JSON ({e}): {s}"))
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
fn help_documents_the_network_options() {
    let out = bin().arg("--help").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for (flag, var) in NET_OPTIONS {
        assert!(s.contains(flag), "missing {flag} in help:\n{s}");
        assert!(s.contains(&format!("[env: {var}=]")), "missing {var} in help:\n{s}");
    }
    for want in ["--connect-rate <N>", "--connect-timeout <SECS>", "--read-timeout <SECS>", "--retries <N>", "each wait for data"] {
        assert!(s.contains(want), "missing {want:?} in help:\n{s}");
    }
}

#[test]
fn network_options_are_read_from_the_environment() {
    let dir = tempfile::tempdir().unwrap();
    let sd = dir.path().join("state");
    let status = |c: &mut Command| c.arg("--state-dir").arg(&sd).arg("status").output().unwrap();
    for (flag, var) in NET_OPTIONS {
        // a valid value is accepted: the command gets as far as the missing login
        let out = status(bin().env(var, "3"));
        assert_eq!(out.status.code(), Some(3), "{var}=3: {}", stderr(&out));
        // an invalid one is a usage error that names the option
        let out = status(bin().env(var, "lots"));
        assert_eq!(out.status.code(), Some(2), "{var}=lots: {}", stderr(&out));
        assert!(stderr(&out).contains(flag), "{var}=lots: {}", stderr(&out));
    }
    assert!(!sd.exists(), "nothing was written");
}

/// The `network settings` line that `-vv` logs, as its `key=value` words.
fn network_settings(c: &mut Command) -> Vec<String> {
    let out = c.output().unwrap();
    assert_eq!(out.status.code(), Some(3), "stops at the missing login: {}", stderr(&out));
    let log = stderr(&out);
    let line = log.lines().find(|l| l.contains("network settings")).unwrap_or_else(|| panic!("no network settings in:\n{log}"));
    line.split_whitespace().map(String::from).collect()
}

#[test]
fn the_command_line_wins_over_the_environment_and_the_environment_over_the_default() {
    let dir = tempfile::tempdir().unwrap();
    let sd = dir.path().join("state");
    let sd = sd.to_str().unwrap();
    let has = |words: &[String], want: &[&str]| {
        for w in want {
            assert!(words.iter().any(|x| x == w), "missing {w} in {words:?}");
        }
    };
    // the defaults, chosen from the speed test
    let words = network_settings(bin().args(["-vv", "--state-dir", sd, "status"]));
    has(&words, &["connect_timeout=20", "read_timeout=60", "retries=5", "connect_rate=10", "rate_limit=20"]);
    // every setting from its variable
    let mut c = bin();
    for (_, var) in NET_OPTIONS {
        c.env(var, "7");
    }
    let words = network_settings(c.args(["-vv", "--state-dir", sd, "status"]));
    has(&words, &["connect_timeout=7", "read_timeout=7", "retries=7", "connect_rate=7", "rate_limit=7"]);
    // options win over the variables, before the command and after it
    let mut c = bin();
    for (_, var) in NET_OPTIONS {
        c.env(var, "7");
    }
    let args = ["-vv", "--retries", "2", "--connect-rate", "3", "--state-dir", sd, "status", "--read-timeout", "4", "--connect-timeout", "0"];
    let words = network_settings(c.args(args));
    has(&words, &["retries=2", "connect_rate=3", "read_timeout=4", "connect_timeout=0", "rate_limit=7"]);
}

#[test]
fn hash_batch_checks_its_arguments_before_anything_else() {
    let dir = tempfile::tempdir().unwrap();
    let sd = dir.path().join("state");
    let list = dir.path().join("list.txt");
    std::fs::write(&list, "# two files\n/Documents/a.txt\n\n/Documents/b.txt\n").unwrap();
    let run = |args: &[&str]| bin().arg("--state-dir").arg(&sd).args(args).stdin(Stdio::null()).output().unwrap();
    let list_arg = list.to_str().unwrap();
    // usage errors: a path or a list, and --concurrency only with a list
    for bad in [&["hash"][..], &["hash", "/a", "--batch", list_arg], &["hash", "/a", "--concurrency", "2"]] {
        assert_eq!(run(bad).status.code(), Some(2), "{bad:?}");
    }
    // a list that cannot be read is named in the message
    let out = run(&["hash", "--batch", "/no/such/list.txt"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("cannot read /no/such/list.txt"), "{}", stderr(&out));
    // with a readable list (a file or stdin) the next stop is the missing login
    for args in [&["hash", "--batch", list_arg][..], &["hash", "--batch", "-", "--concurrency", "1"], &["--json", "hash", "--batch", list_arg]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(3), "{args:?}: {}", stderr(&out));
    }
    let out = bin().args(["hash", "--help"]).output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    for want in ["--batch <LIST>", "--concurrency", "one remote path per line"] {
        assert!(help.contains(want), "missing {want:?} in:\n{help}");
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

#[test]
fn help_documents_the_passphrase_sources() {
    let out = bin().arg("--help").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for want in [
        "--crypto-pass-source <SOURCE>",
        "--crypto-pass-file <FILE>",
        "[default: auto]",
        "1. systemd: $CREDENTIALS_DIRECTORY/pcloud_crypto_pass",
        "2. keyring:",
        "3. file:    ~/.pcloud_crypto_pass",
        "4. prompt:  \"Crypto Passphrase: \"",
        "crypto sources",
    ] {
        assert!(s.contains(want), "missing {want:?} in help:\n{s}");
    }
    for value in ["auto", "prompt", "keyring", "systemd", "file"] {
        assert!(s.contains(&format!("- {value}:")), "missing possible value {value} in help:\n{s}");
    }
    let out = bin().args(["crypto", "--help"]).output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    for cmd in ["status", "check", "sources", "keyring"] {
        assert!(s.contains(cmd), "missing {cmd} in crypto help:\n{s}");
    }
    let out = bin().args(["crypto", "keyring", "--help"]).output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    for cmd in ["set", "status", "delete"] {
        assert!(s.contains(cmd), "missing {cmd} in keyring help:\n{s}");
    }
    let out = bin().args(["crypto", "keyring", "set", "--help"]).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("--no-confirm"));
}

#[test]
fn passphrase_flag_mistakes_are_usage_errors() {
    let dir = tempfile::tempdir().unwrap();
    let sd = dir.path().join("state");
    let out = isolated(dir.path()).arg("--state-dir").arg(&sd).args(["--crypto-pass-source", "tpm", "ls"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    for source in ["prompt", "keyring", "systemd"] {
        let out = isolated(dir.path())
            .arg("--state-dir")
            .arg(&sd)
            .args(["--crypto-pass-source", source, "--crypto-pass-file", "pass.txt", "ls"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{source}: {}", stderr(&out));
        let err = stderr(&out);
        assert!(err.contains(&format!("--crypto-pass-file cannot be used with --crypto-pass-source {source}")), "{err}");
    }
    assert!(!sd.exists(), "refused before the state dir is touched");
    // file and auto take a passphrase file; then a login is needed like everywhere else
    for source in ["file", "auto"] {
        let out = isolated(dir.path())
            .arg("--state-dir")
            .arg(&sd)
            .args(["--crypto-pass-source", source, "--crypto-pass-file", "pass.txt", "ls"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3), "{source}: {}", stderr(&out));
    }
}

#[test]
fn login_asks_for_the_email_address() {
    let dir = tempfile::tempdir().unwrap();
    let out = isolated(dir.path()).arg("--state-dir").arg(dir.path().join("state")).arg("login").output().unwrap();
    let err = stderr(&out);
    assert!(err.starts_with("pCloud Email: "), "{err}");
    assert!(err.contains("empty e-mail address"), "{err}");
    assert!(!out.status.success());
}

#[test]
fn keyring_set_needs_a_terminal() {
    let dir = tempfile::tempdir().unwrap();
    for args in [vec!["crypto", "keyring", "set"], vec!["crypto", "keyring", "set", "--no-confirm"]] {
        let out = isolated(dir.path()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(5), "{args:?}: {}", stderr(&out));
        let err = stderr(&out);
        assert!(err.contains("not a terminal") && !err.contains("Crypto Passphrase: "), "{err}");
    }
    let out = isolated(dir.path()).args(["--json", "crypto", "keyring", "set"]).output().unwrap();
    assert!(stdout_json(&out)["error"].as_str().unwrap().contains("not a terminal"));
}

/// The Secret Service is reached over the session D-Bus, which `isolated`
/// points at a socket that does not exist: like a headless machine.
#[cfg(target_os = "linux")]
#[test]
fn keyring_status_without_a_session_bus_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!dir.path().join("no-bus").exists());
    let out = isolated(dir.path()).args(["crypto", "keyring", "status"]).output().unwrap();
    assert_eq!(out.status.code(), Some(5), "{}", stderr(&out));
    assert!(stderr(&out).contains("Secret Service is not available"), "{}", stderr(&out));
}

#[cfg(target_os = "linux")]
#[test]
fn crypto_sources_on_a_headless_machine() {
    let dir = tempfile::tempdir().unwrap();
    let out = isolated(dir.path()).args(["--json", "crypto", "sources"]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let v = stdout_json(&out);
    assert_eq!(v["selected"], "auto");
    assert_eq!(v["auto_order"], serde_json::json!(["systemd", "keyring", "file", "prompt"]));
    assert_eq!(v["would_use"], serde_json::Value::Null);
    let sources = v["sources"].as_array().unwrap();
    let names: Vec<&str> = sources.iter().map(|s| s["source"].as_str().unwrap()).collect();
    assert_eq!(names, ["prompt", "keyring", "systemd", "file"]);
    let state = |n: &str| sources.iter().find(|s| s["source"] == n).unwrap()["state"].as_str().unwrap().to_string();
    assert_eq!(state("prompt"), "no terminal");
    assert_eq!(state("keyring"), "unavailable");
    assert_eq!(state("systemd"), "missing");
    assert_eq!(state("file"), "missing");
    let file = sources.iter().find(|s| s["source"] == "file").unwrap();
    assert_eq!(file["location"].as_str().unwrap(), dir.path().join(".pcloud_crypto_pass").display().to_string());
    // no systemd tools on PATH: the verdict comes from the device nodes alone
    let t = &v["tpm2"];
    assert!(t["status"] == "partial" || t["status"] == "no", "{t}");
    assert_eq!((t["linux"].as_bool(), t["systemd_creds"].is_null(), t["has_tpm2"].is_null()), (Some(true), true, true));
    assert!(t["details"].as_array().unwrap().iter().any(|d| d.as_str().unwrap().contains("systemd-creds is not installed")));

    // the text form
    let out = isolated(dir.path()).args(["crypto", "sources"]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    for want in ["--crypto-pass-source auto", "auto order: systemd > keyring > file > prompt", "would use:", "TPM2 for systemd-creds:"] {
        assert!(s.contains(want), "missing {want:?}:\n{s}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn crypto_sources_finds_a_credential_or_file_and_never_prints_it() {
    let secret = "fake sources test passphrase";
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".pcloud_crypto_pass"), format!("{secret}\n")).unwrap();
    let out = isolated(dir.path()).args(["--json", "crypto", "sources"]).output().unwrap();
    let v = stdout_json(&out);
    assert_eq!(v["would_use"], "file", "{v}");
    let creds = dir.path().join("creds");
    std::fs::create_dir(&creds).unwrap();
    std::fs::write(creds.join("pcloud_crypto_pass"), secret).unwrap();
    for json in [true, false] {
        let mut c = isolated(dir.path());
        c.env("CREDENTIALS_DIRECTORY", &creds);
        if json {
            c.arg("--json");
        }
        let out = c.args(["crypto", "sources"]).output().unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
        assert!(!all.contains(secret) && !all.contains("fake sources"), "passphrase printed:\n{all}");
        if json {
            let v = stdout_json(&out);
            assert_eq!(v["would_use"], "systemd", "{v}");
        }
    }
    // an explicit source is reported as selected
    let out = isolated(dir.path()).args(["--json", "--crypto-pass-source", "keyring", "crypto", "sources"]).output().unwrap();
    let v = stdout_json(&out);
    assert_eq!((v["selected"].as_str(), v["would_use"].is_null()), (Some("keyring"), true), "{v}");
}
