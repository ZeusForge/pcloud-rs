//! pcloud-rs-fuse command line: the passphrase source flags and the network
//! options. Nothing is mounted: every run stops at a flag check or at the missing login, with
//! HOME and the mount point in a temporary directory, no systemd credential,
//! stdin not a terminal and no reachable D-Bus session bus.

use std::path::Path;
use std::process::{Command, Output, Stdio};

/// The network options and their environment variables.
const NET_OPTIONS: [(&str, &str); 5] = [
    ("--rate-limit", "PCLOUD_RS_RATE_LIMIT"),
    ("--connect-rate", "PCLOUD_RS_CONNECT_RATE"),
    ("--connect-timeout", "PCLOUD_RS_CONNECT_TIMEOUT"),
    ("--read-timeout", "PCLOUD_RS_READ_TIMEOUT"),
    ("--retries", "PCLOUD_RS_RETRIES"),
];

fn isolated(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pcloud-rs-fuse"));
    c.env_remove("RUST_LOG")
        .env("HOME", dir)
        .env_remove("CREDENTIALS_DIRECTORY")
        .env("XDG_RUNTIME_DIR", dir)
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", dir.join("no-bus").display()))
        .stdin(Stdio::null());
    // no network or cache settings from the caller's environment
    for (_, var) in NET_OPTIONS {
        c.env_remove(var);
    }
    c.env_remove("PCLOUD_RS_CACHE_TTL");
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

#[test]
fn help_documents_the_network_options() {
    let dir = tempfile::tempdir().unwrap();
    let out = isolated(dir.path()).arg("--help").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for (flag, var) in NET_OPTIONS {
        assert!(s.contains(flag), "missing {flag} in help:\n{s}");
        assert!(s.contains(&format!("[env: {var}=]")), "missing {var} in help:\n{s}");
    }
    for want in ["--connect-rate <N>", "--connect-timeout <SECS>", "--read-timeout <SECS>", "--retries <N>", "[default: 50]"] {
        assert!(s.contains(want), "missing {want:?} in help:\n{s}");
    }
}

#[test]
fn cache_ttl_is_an_option_and_an_environment_variable() {
    let dir = tempfile::tempdir().unwrap();
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();
    let sd = dir.path().join("state");
    let run = |c: &mut Command| c.arg("--state-dir").arg(&sd).arg(&mnt).output().unwrap();
    // accepted values get as far as the missing login
    assert_eq!(run(isolated(dir.path()).args(["--cache-ttl", "60"])).status.code(), Some(3));
    assert_eq!(run(isolated(dir.path()).env("PCLOUD_RS_CACHE_TTL", "0")).status.code(), Some(3));
    // out of range, on the command line or in the environment: a usage error
    let usage_error = |out: Output| {
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains("--cache-ttl"), "{}", stderr(&out));
    };
    usage_error(run(isolated(dir.path()).args(["--cache-ttl", "3601"])));
    usage_error(run(isolated(dir.path()).env("PCLOUD_RS_CACHE_TTL", "86400")));
    let out = isolated(dir.path()).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    for want in ["--cache-ttl <SECS>", "[env: PCLOUD_RS_CACHE_TTL=]", "[default: 5]"] {
        assert!(help.contains(want), "missing {want:?} in help:\n{help}");
    }
}

#[test]
fn network_options_are_read_from_the_environment() {
    let dir = tempfile::tempdir().unwrap();
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();
    let sd = dir.path().join("state");
    let run = |c: &mut Command| c.arg("--state-dir").arg(&sd).arg(&mnt).output().unwrap();
    for (flag, var) in NET_OPTIONS {
        // a valid value is accepted: the start gets as far as the missing login
        let out = run(isolated(dir.path()).env(var, "3"));
        assert_eq!(out.status.code(), Some(3), "{var}=3: {}", stderr(&out));
        // an invalid one is a usage error that names the option
        let out = run(isolated(dir.path()).env(var, "lots"));
        assert_eq!(out.status.code(), Some(2), "{var}=lots: {}", stderr(&out));
        assert!(stderr(&out).contains(flag), "{var}=lots: {}", stderr(&out));
    }
}

#[test]
fn the_command_line_wins_over_the_environment_and_the_environment_over_the_default() {
    let dir = tempfile::tempdir().unwrap();
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();
    let sd = dir.path().join("state");
    // the `network settings` line that -vv logs, as its `key=value` words
    let settings = |c: &mut Command| -> Vec<String> {
        let out = c.arg("-vv").arg("--state-dir").arg(&sd).arg(&mnt).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "stops at the missing login: {}", stderr(&out));
        let log = stderr(&out);
        let line = log.lines().find(|l| l.contains("network settings")).unwrap_or_else(|| panic!("no network settings in:\n{log}"));
        line.split_whitespace().map(String::from).collect()
    };
    let has = |words: &[String], want: &[&str]| {
        for w in want {
            assert!(words.iter().any(|x| x == w), "missing {w} in {words:?}");
        }
    };
    // the defaults: those of the command-line client, with the mount's higher request rate
    let words = settings(&mut isolated(dir.path()));
    has(&words, &["connect_timeout=20", "read_timeout=60", "retries=5", "connect_rate=10", "rate_limit=50"]);
    // every setting from its variable
    let mut c = isolated(dir.path());
    for (_, var) in NET_OPTIONS {
        c.env(var, "7");
    }
    let words = settings(&mut c);
    has(&words, &["connect_timeout=7", "read_timeout=7", "retries=7", "connect_rate=7", "rate_limit=7"]);
    // options win over the variables
    let mut c = isolated(dir.path());
    for (_, var) in NET_OPTIONS {
        c.env(var, "7");
    }
    let words = settings(c.args(["--retries", "2", "--connect-rate", "3", "--read-timeout", "4", "--connect-timeout", "0"]));
    has(&words, &["retries=2", "connect_rate=3", "read_timeout=4", "connect_timeout=0", "rate_limit=7"]);
}
