//! pcloud-rs: headless pCloud client (reads, mkdir, mv, put, batch-mv,
//! verify; deletes only with `--allow-delete --yes`).

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use pcloud_core::api::{ApiClient, DeleteGuard};
use pcloud_core::auth::{self, Identity, LoginOutcome};
use pcloud_core::batch::{self, BatchOptions, Journal, Outcome};
use pcloud_core::meta::Entry;
use pcloud_core::ops::Client;
use pcloud_core::secret::{Password, SecretString};
use pcloud_core::state::StateDir;
use pcloud_core::transport::TlsConnector;
use pcloud_core::{Error, Result};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

/// `$HOME/<rel>`, or `<rel>` relative to the current directory if HOME is unset.
fn home_path(rel: &str) -> PathBuf {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    // Windows normally sets USERPROFILE rather than HOME.
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()));
    match home {
        Some(home) => PathBuf::from(home).join(rel),
        None => PathBuf::from(rel),
    }
}

#[derive(Parser, Debug)]
#[command(name = "pcloud-rs", version, about = "Headless pCloud client with Crypto Folder support")]
struct Cli {
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    /// More logging (-v info, -vv debug). Secrets are never logged.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
    /// State directory (default: $XDG_STATE_HOME/pcloudcc-rs or ~/.local/state/pcloudcc-rs).
    #[arg(long, global = true, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// File holding the Crypto Folder passphrase; read only when unlocking
    /// (default: $HOME/.pcloud_crypto_pass).
    #[arg(long, global = true, value_name = "FILE")]
    crypto_pass_file: Option<PathBuf>,
    /// Maximum API requests per second (0 = unlimited).
    #[arg(long, global = true, default_value_t = 20)]
    rate_limit: u32,
    /// Override the binapi host.
    #[arg(long, global = true, value_name = "HOST")]
    host: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Log in interactively (password and 2FA code are read from the terminal, never argv/env).
    Login {
        #[arg(long)]
        username: Option<String>,
        /// Use a 2FA recovery code instead of an authenticator code.
        #[arg(long)]
        recovery_code: bool,
        /// Ask pCloud to trust this device for 2FA.
        #[arg(long)]
        trust_device: bool,
    },
    /// Show login and account status.
    Status,
    /// List a folder.
    Ls {
        #[arg(default_value = "/")]
        path: String,
        /// Long format.
        #[arg(short, long)]
        long: bool,
    },
    /// Show metadata of a file or folder.
    Stat { path: String },
    /// SHA-256 of a remote file's plaintext.
    Hash { path: String },
    /// Download a file (use `-` for stdout).
    Get {
        remote: String,
        local: String,
        /// Overwrite an existing local file.
        #[arg(long)]
        force: bool,
    },
    /// Crypto Folder commands.
    Crypto {
        #[command(subcommand)]
        cmd: CryptoCmd,
    },
    /// Create a folder (inside the Crypto Folder: fresh folder key, encrypted name).
    Mkdir {
        /// Create missing parents; an existing folder is not an error.
        #[arg(short, long)]
        parents: bool,
        path: String,
    },
    /// Move or rename a file or folder (never across the Crypto Folder boundary).
    Mv {
        /// Allow replacing an existing destination *file*.
        #[arg(long)]
        replace: bool,
        src: String,
        /// Final path, or an existing folder / path ending in `/` to move into.
        dst: String,
    },
    /// Upload a local file (encrypted when the destination is in the Crypto Folder).
    Put {
        /// Overwrite an existing remote file.
        #[arg(long)]
        force: bool,
        local: PathBuf,
        /// Remote path, or an existing folder / path ending in `/`.
        remote: String,
    },
    /// Delete a file. Refused unless both --allow-delete and --yes are given.
    Rm {
        #[arg(long)]
        allow_delete: bool,
        #[arg(long)]
        yes: bool,
        path: String,
    },
    /// Delete an empty folder. Refused unless both --allow-delete and --yes are given.
    Rmdir {
        #[arg(long)]
        allow_delete: bool,
        #[arg(long)]
        yes: bool,
        path: String,
    },
    /// Apply a `src<TAB>dst` move plan (dry run unless --apply).
    BatchMv {
        plan: PathBuf,
        /// Actually perform the moves (journaled, stops at the first failure).
        #[arg(long)]
        apply: bool,
        /// Allow replacing existing destination files.
        #[arg(long)]
        replace: bool,
        /// Journal file (default: <plan>.journal.jsonl); completed entries are skipped on re-run.
        #[arg(long, value_name = "PATH")]
        journal: Option<PathBuf>,
    },
    /// Verify remote files against a manifest (`sha256  path` lines, or `path<TAB>sha256`).
    Verify {
        manifest: PathBuf,
        /// Files verified in parallel (1-4).
        #[arg(long, default_value_t = pcloud_core::ops::verify::DEFAULT_CONCURRENCY)]
        concurrency: usize,
        /// Remote folder that relative manifest paths are relative to.
        #[arg(long, default_value = "/")]
        base: String,
    },
}

/// Exit status of a command that ran to completion.
enum Done {
    Ok,
    /// Some items failed (verify mismatches, batch failures): exit code 8.
    Failed(String),
}

#[derive(Subcommand, Debug)]
enum CryptoCmd {
    /// Show whether crypto is set up for the account.
    Status,
    /// Unlock with the passphrase file and verify the key pair.
    Check,
}

fn init_logging(verbose: u8) {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    // RUST_LOG is honoured only for our own crates' levels; values are never logged anyway.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(format!("pcloud_core={level},pcloud_rs={level},warn")));
    let _ = tracing_subscriber::fmt().with_writer(std::io::stderr).with_env_filter(filter).with_target(false).try_init();
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // never print the payload: it could contain data
        match info.location() {
            Some(l) => eprintln!("pcloud-rs: internal error at {}:{}", l.file(), l.line()),
            None => eprintln!("pcloud-rs: internal error"),
        }
    }));
}

fn main() -> ExitCode {
    install_panic_hook();
    let cli = Cli::parse();
    init_logging(cli.verbose);
    if let Err(msg) = check_delete_flags(&cli.cmd) {
        if cli.json {
            println!("{}", serde_json::json!({"error": msg}));
        } else {
            eprintln!("pcloud-rs: {msg}");
        }
        return ExitCode::from(2);
    }
    match run(&cli) {
        Ok(Done::Ok) => ExitCode::SUCCESS,
        Ok(Done::Failed(msg)) => {
            if !cli.json {
                eprintln!("pcloud-rs: {msg}");
            }
            ExitCode::from(8)
        }
        Err(e) => {
            if cli.json {
                println!("{}", serde_json::json!({"error": e.to_string()}));
            } else {
                eprintln!("pcloud-rs: {e}");
            }
            ExitCode::from(match e {
                Error::NotLoggedIn => 3,
                Error::NotFound(_) => 4,
                Error::Crypto(_) => 5,
                Error::Refused(_) | Error::NotAllowed(_) | Error::ReadOnly(_) => 6,
                Error::AlreadyExists(_) => 7,
                _ => 1,
            })
        }
    }
}

/// Deletes need both flags; checked before anything else (no state, no network).
fn check_delete_flags(cmd: &Cmd) -> std::result::Result<(), String> {
    match cmd {
        Cmd::Rm { allow_delete, yes, .. } | Cmd::Rmdir { allow_delete, yes, .. } if !(*allow_delete && *yes) => {
            Err("refusing to delete: both --allow-delete and --yes are required".into())
        }
        _ => Ok(()),
    }
}

fn print_json(v: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v).map_err(|e| Error::Invalid(e.to_string()))?);
    Ok(())
}

fn api_client(cli: &Cli, state: &StateDir) -> Result<ApiClient> {
    let host = match &cli.host {
        Some(h) => Some(h.clone()),
        None => state.api_server()?,
    };
    Ok(ApiClient::new(Box::new(TlsConnector::new()?), host).with_rate_limit(cli.rate_limit))
}

fn client(cli: &Cli, state: &StateDir) -> Result<Client> {
    let token = state.token()?.ok_or(Error::NotLoggedIn)?;
    Ok(Client::new(api_client(cli, state)?, token, cli.crypto_pass_file.clone().unwrap_or_else(|| home_path(".pcloud_crypto_pass"))))
}

fn run(cli: &Cli) -> Result<Done> {
    let state = StateDir::open(cli.state_dir.clone())?;
    match &cli.cmd {
        Cmd::Mkdir { .. }
        | Cmd::Mv { .. }
        | Cmd::Put { .. }
        | Cmd::Rm { .. }
        | Cmd::Rmdir { .. }
        | Cmd::BatchMv { .. }
        | Cmd::Verify { .. } => run_phase2(cli, &state),
        _ => run_phase1(cli, &state).map(|()| Done::Ok),
    }
}

fn run_phase1(cli: &Cli, state: &StateDir) -> Result<()> {
    match &cli.cmd {
        Cmd::Login { username, recovery_code, trust_device } => login(cli, state, username.clone(), *recovery_code, *trust_device),
        Cmd::Status => status(cli, state),
        Cmd::Ls { path, long } => {
            let c = client(cli, state)?;
            let l = c.list_path(path)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&l).map_err(|e| Error::Invalid(e.to_string()))?);
            } else {
                let mut entries = l.entries;
                entries.sort_by(|a, b| b.is_folder.cmp(&a.is_folder).then_with(|| a.name.cmp(&b.name)));
                for e in &entries {
                    print_entry(e, *long);
                }
            }
            Ok(())
        }
        Cmd::Stat { path } => {
            let c = client(cli, state)?;
            let e = c.resolve(path)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&e).map_err(|e| Error::Invalid(e.to_string()))?);
            } else {
                println!("name:      {}", e.name);
                println!("id:        {:?}", e.id);
                println!("type:      {}", if e.is_folder { "folder" } else { "file" });
                if let Some(s) = e.size {
                    println!("size:      {s}");
                }
                if e.encrypted && !e.is_folder {
                    println!("remote:    {} bytes (encrypted)", e.remote_size.unwrap_or(0));
                }
                println!("encrypted: {}", e.encrypted);
                if let Some(m) = e.modified {
                    println!("modified:  {m}");
                }
            }
            Ok(())
        }
        Cmd::Hash { path } => {
            let c = client(cli, state)?;
            let e = c.resolve(path)?;
            if e.is_folder {
                return Err(Error::Invalid(format!("{path} is a folder")));
            }
            let h = c.hash_file(&e)?;
            if cli.json {
                println!("{}", serde_json::json!({"path": path, "sha256": h, "size": e.size}));
            } else {
                println!("{h}  {path}");
            }
            Ok(())
        }
        Cmd::Get { remote, local, force } => get(cli, state, remote, local, *force),
        Cmd::Crypto { cmd } => {
            let c = client(cli, state)?;
            match cmd {
                CryptoCmd::Status => {
                    let id = Identity::new(state.device_id()?);
                    let tok = state.token()?.ok_or(Error::NotLoggedIn)?;
                    let s = auth::userinfo(c.api(), &id, &tok)?;
                    if cli.json {
                        println!("{}", serde_json::json!({"crypto_setup": s.crypto_setup, "crypto_subscription": s.crypto_subscription}));
                    } else {
                        println!("crypto set up:     {}", s.crypto_setup);
                        println!("crypto subscribed: {}", s.crypto_subscription);
                    }
                    Ok(())
                }
                CryptoCmd::Check => {
                    c.ensure_unlocked()?;
                    c.lock();
                    if cli.json {
                        println!("{}", serde_json::json!({"unlock": "ok"}));
                    } else {
                        println!("Crypto Folder unlock: OK (key pair verified)");
                    }
                    Ok(())
                }
            }
        }
        _ => Err(Error::Invalid("unknown read command".into())),
    }
}

fn run_phase2(cli: &Cli, state: &StateDir) -> Result<Done> {
    let c = client(cli, state)?;
    match &cli.cmd {
        Cmd::Mkdir { parents, path } => {
            let r = c.mkdir(path, *parents)?;
            if cli.json {
                print_json(&r)?;
            } else if r.created {
                println!("created {}{}", r.path, if r.entry.encrypted { " (encrypted)" } else { "" });
            } else {
                println!("exists  {}", r.path);
            }
        }
        Cmd::Mv { replace, src, dst } => {
            let r = c.mv(src, dst, *replace)?;
            if cli.json {
                print_json(&r)?;
            } else if r.noop {
                println!("unchanged {} (already at {})", r.src, r.dst);
            } else {
                println!("moved {} -> {}{}", r.src, r.dst, if r.replaced { " (replaced existing file)" } else { "" });
            }
        }
        Cmd::Put { force, local, remote } => {
            let r = c.put(local, remote, *force)?;
            if cli.json {
                print_json(&r)?;
            } else {
                println!(
                    "uploaded {} -> {} ({} bytes{}, sha256 {})",
                    local.display(),
                    r.path,
                    r.size,
                    if r.entry.encrypted { ", encrypted" } else { "" },
                    r.sha256
                );
            }
        }
        Cmd::Rm { path, .. } => {
            let e = c.rm(path, &DeleteGuard::confirmed())?;
            if cli.json {
                print_json(&serde_json::json!({"deleted": path, "entry": e}))?;
            } else {
                println!("deleted {path}");
            }
        }
        Cmd::Rmdir { path, .. } => {
            let e = c.rmdir(path, &DeleteGuard::confirmed())?;
            if cli.json {
                print_json(&serde_json::json!({"deleted": path, "entry": e}))?;
            } else {
                println!("deleted folder {path}");
            }
        }
        Cmd::BatchMv { plan, apply, replace, journal } => return batch_mv(cli, &c, plan, *apply, *replace, journal.as_deref()),
        Cmd::Verify { manifest, concurrency, base } => return verify(cli, &c, manifest, *concurrency, base),
        _ => return Err(Error::Invalid("unknown mutating command".into())),
    }
    Ok(Done::Ok)
}

fn batch_mv(cli: &Cli, c: &Client, plan: &Path, apply: bool, replace: bool, journal: Option<&Path>) -> Result<Done> {
    let text = std::fs::read_to_string(plan)?;
    let entries = batch::parse_plan(&text)?;
    let jpath = journal.map(Path::to_path_buf).unwrap_or_else(|| batch::default_journal_path(plan));
    let mut j = if apply { Journal::open(&jpath)? } else { Journal::load(&jpath)? };
    let r = batch::run_batch(c, &entries, BatchOptions { apply, replace }, Some(&mut j))?;
    if cli.json {
        print_json(&r)?;
    } else {
        for e in &r.entries {
            let to = e.to.as_deref().unwrap_or(&e.dst);
            match e.outcome {
                Outcome::WouldMove => println!("would move  {} -> {to}", e.src),
                Outcome::Moved => println!("moved       {} -> {to}", e.src),
                Outcome::Noop => println!("unchanged   {} (already at {to})", e.src),
                Outcome::SkippedDone => println!("skip (done) {} -> {to}", e.src),
                Outcome::Recovered => println!("recovered   {} -> {to}", e.src),
                Outcome::Failed => println!("FAILED      {} -> {}: {}", e.src, e.dst, e.error.as_deref().unwrap_or("?")),
                Outcome::NotRun => println!("not run     {} -> {}", e.src, e.dst),
            }
        }
        eprintln!(
            "{}: {} entries, {} moved, {} skipped, {} failed{}",
            if apply { "applied" } else { "dry run" },
            r.total,
            r.moved,
            r.skipped,
            r.failed,
            if apply { format!(" (journal {})", jpath.display()) } else { " (use --apply to perform)".into() }
        );
    }
    Ok(if r.ok() { Done::Ok } else { Done::Failed(format!("batch-mv: {} of {} entries failed", r.failed, r.total)) })
}

fn verify(cli: &Cli, c: &Client, manifest: &Path, concurrency: usize, base: &str) -> Result<Done> {
    let text = std::fs::read_to_string(manifest)?;
    let items: Vec<(String, String)> =
        pcloud_core::ops::parse_manifest(&text, base)?.into_iter().map(|m| (m.path, m.sha256)).collect();
    let res = c.verify(&items, concurrency);
    let bad = res.iter().filter(|r| !r.ok).count();
    if cli.json {
        print_json(&serde_json::json!({"total": res.len(), "failed": bad, "ok": bad == 0, "results": res}))?;
    } else {
        for r in &res {
            match (&r.error, r.ok) {
                (Some(e), _) => println!("ERROR    {}: {e}", r.path),
                (None, true) => println!("OK       {}", r.path),
                (None, false) => println!("MISMATCH {} (got {})", r.path, r.actual.as_deref().unwrap_or("?")),
            }
        }
        eprintln!("verified {} files: {} ok, {} failed", res.len(), res.len() - bad, bad);
    }
    Ok(if bad == 0 { Done::Ok } else { Done::Failed(format!("verify: {bad} of {} files failed", res.len())) })
}

fn print_entry(e: &Entry, long: bool) {
    let name = if e.name_error.is_some() { format!("{} [undecryptable]", e.raw_name) } else { e.name.clone() };
    if long {
        let kind = if e.is_folder { 'd' } else { '-' };
        let enc = if e.encrypted { 'E' } else { ' ' };
        let size = e.size.map(|s| s.to_string()).unwrap_or_default();
        println!("{kind}{enc} {size:>14} {:>11} {name}{}", e.modified.unwrap_or(0), if e.is_folder { "/" } else { "" });
    } else {
        println!("{name}{}", if e.is_folder { "/" } else { "" });
    }
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn login(cli: &Cli, state: &StateDir, username: Option<String>, recovery: bool, trust: bool) -> Result<()> {
    let username = match username {
        Some(u) => u,
        None => prompt_line("pCloud username (e-mail): ")?,
    };
    if username.is_empty() {
        return Err(Error::Invalid("empty username".into()));
    }
    let pw = Zeroizing::new(rpassword::prompt_password("pCloud password (hidden): ")?);
    if pw.is_empty() {
        return Err(Error::Invalid("empty password".into()));
    }
    let password = Password::new(pw.as_bytes().to_vec());
    drop(pw);
    let api = api_client(cli, state)?;
    let id = Identity::new(state.device_id()?);
    let session = match auth::login_password(&api, &id, &username, &password)? {
        LoginOutcome::Done(s) => s,
        LoginOutcome::NeedTfa { token, has_devices, tfa_type } => {
            match tfa_type {
                1 => eprintln!("Two-factor authentication required: enter the code pCloud sent by SMS or notification."),
                2 => eprintln!("Two-factor authentication required: enter the 6-digit code from your authenticator app."),
                _ if has_devices => {
                    eprintln!("Two-factor authentication required (check your authenticator app or trusted device).")
                }
                _ => eprintln!("Two-factor authentication required."),
            }
            // 2FA codes are short-lived and not a reusable secret, so show what is typed to avoid typos.
            let code = if recovery {
                eprintln!("Enter one of your 2FA recovery codes (typing is visible).");
                Zeroizing::new(prompt_line("2FA recovery code: ")?)
            } else {
                Zeroizing::new(prompt_line("2FA code (6 digits, typing is visible): ")?)
            };
            let code = SecretString::new(code.trim().to_string());
            if code.expose().is_empty() {
                return Err(Error::Invalid("empty 2FA code".into()));
            }
            auth::tfa_login(&api, &id, &token, &code, recovery, trust)?
        }
    };
    drop(password);
    state.save_token(&session.auth)?;
    if let Some(h) = &session.apiserver {
        if pcloud_core::state::valid_host(h) {
            state.save_api_server(h)?;
        }
    } else {
        state.save_api_server(&api.host())?;
    }
    if cli.json {
        println!("{}", serde_json::json!({"login": "ok", "userid": session.userid}));
    } else {
        println!("Logged in (userid {}). Token saved to {}", session.userid, state.path().display());
    }
    Ok(())
}

fn status(cli: &Cli, state: &StateDir) -> Result<()> {
    let tok = state.token()?.ok_or(Error::NotLoggedIn)?;
    let api = api_client(cli, state)?;
    let id = Identity::new(state.device_id()?);
    let s = auth::userinfo(&api, &id, &tok)?;
    if let Some(h) = &s.apiserver {
        if pcloud_core::state::valid_host(h) && *h != api.host() {
            state.save_api_server(h)?;
        }
    }
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "logged_in": true, "userid": s.userid, "email": s.email,
                "crypto_setup": s.crypto_setup, "quota": s.quota, "used_quota": s.used_quota,
                "api_host": api.host(),
            })
        );
    } else {
        println!("Logged in as {} (userid {})", s.email, s.userid);
        if let (Some(q), Some(u)) = (s.quota, s.used_quota) {
            println!("Quota: {} / {} bytes", u, q);
        }
        println!("Crypto set up: {}", s.crypto_setup);
        println!("API host: {}", api.host());
    }
    Ok(())
}

/// Refuse local destinations inside a pCloud FUSE mount (never write into pCloudDrive).
fn inside_pcloud_mount(p: &Path) -> bool {
    let abs = match p.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => std::fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()),
        None => std::env::current_dir().unwrap_or_default(),
    };
    let mut mounts: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        mounts.push(PathBuf::from(home).join("pCloudDrive"));
    }
    if let Ok(m) = std::fs::read_to_string("/proc/self/mounts") {
        for line in m.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 3 && f[2].starts_with("fuse") && (f[0].contains("pCloud") || f[1].contains("pCloud")) {
                mounts.push(PathBuf::from(f[1].replace("\\040", " ")));
            }
        }
    }
    mounts.iter().any(|m| abs.starts_with(m))
}

fn get(cli: &Cli, state: &StateDir, remote: &str, local: &str, force: bool) -> Result<()> {
    let c = client(cli, state)?;
    let e = c.resolve(remote)?;
    if e.is_folder {
        return Err(Error::Invalid(format!("{remote} is a folder")));
    }
    if local == "-" {
        let out = std::io::stdout();
        let mut out = out.lock();
        c.read_file(&e, |d| Ok(out.write_all(d)?))?;
        out.flush()?;
        return Ok(());
    }
    let dst = PathBuf::from(local);
    if inside_pcloud_mount(&dst) {
        return Err(Error::Invalid(format!("refusing to write into the pCloud mount: {local}")));
    }
    if dst.exists() && !force {
        return Err(Error::Invalid(format!("{local} exists (use --force to overwrite)")));
    }
    let file_name = dst.file_name().ok_or_else(|| Error::Invalid(format!("bad local path {local}")))?;
    let tmp = dst.with_file_name(format!(".{}.pcloud-rs.part", file_name.to_string_lossy()));
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
    let mut h = sha2::Sha256::new();
    let res = c.read_file(&e, |d| {
        sha2::Digest::update(&mut h, d);
        Ok(f.write_all(d)?)
    });
    if let Err(err) = res {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, &dst)?;
    let hex: String = sha2::Digest::finalize(h).iter().map(|b| format!("{b:02x}")).collect();
    if cli.json {
        println!("{}", serde_json::json!({"remote": remote, "local": local, "size": e.size, "sha256": hex}));
    } else {
        eprintln!("{} -> {} ({} bytes, sha256 {hex})", remote, local, e.size.unwrap_or(0));
    }
    Ok(())
}

use sha2::Digest as _;
