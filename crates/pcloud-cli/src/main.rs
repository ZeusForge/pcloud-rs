//! pcloud-rs: headless pCloud client (reads, mkdir, mv, put, batch-mv,
//! verify; deletes only with `--allow-delete --yes`), with a choice of Crypto
//! Folder passphrase sources (`--crypto-pass-source`, `crypto sources`,
//! `crypto keyring`).

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use pcloud_core::api::{ApiClient, DeleteGuard};
use pcloud_core::auth::{self, Identity, LoginOutcome};
use pcloud_core::batch::{self, BatchOptions, Journal, Outcome};
use pcloud_core::meta::Entry;
use pcloud_core::net::{self, NetConfig};
use pcloud_core::ops::Client;
use pcloud_core::passphrase::keyring::{KeyringError, OsKeyring, SecretStore, SERVICE, USER};
use pcloud_core::passphrase::{self, PassSource, Resolver, SourcesReport, Terminal};
use pcloud_core::secret::{Password, SecretString};
use pcloud_core::state::StateDir;
use pcloud_core::transport::TlsConnector;
use pcloud_core::{CryptoError, Error, Result};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

/// Interactive prompts (on stderr / the terminal).
const EMAIL_PROMPT: &str = "pCloud Email: ";
const PASSWORD_PROMPT: &str = "Password: ";
const TFA_PROMPT: &str = "2FA: ";
const RECOVERY_PROMPT: &str = "Recovery Code: ";

/// `--crypto-pass-source` values, with their descriptions in `--help`.
fn pass_source_parser() -> impl clap::builder::TypedValueParser<Value = PassSource> {
    use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser as _};
    PossibleValuesParser::new(PassSource::ALL.map(|s| PossibleValue::new(s.as_str()).help(s.help())))
        .try_map(|s: String| s.parse::<PassSource>())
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
    /// Where the Crypto Folder passphrase comes from, read only when unlocking.
    /// auto: systemd, then keyring, then file, then prompt.
    ///
    /// auto (the default) uses an explicit --crypto-pass-file; otherwise the first of:
    ///   1. systemd: $CREDENTIALS_DIRECTORY/pcloud_crypto_pass, if it exists
    ///   2. keyring: the OS keyring entry, if there is one (`crypto keyring set`)
    ///   3. file:    ~/.pcloud_crypto_pass, if it exists
    ///   4. prompt:  "Crypto Passphrase: ", if stdin is a terminal
    ///
    /// `pcloud-rs crypto sources` shows which are available here.
    #[arg(long, global = true, value_name = "SOURCE", default_value = "auto",
          value_parser = pass_source_parser(), verbatim_doc_comment)]
    crypto_pass_source: PassSource,
    /// Plaintext passphrase file for --crypto-pass-source file or auto
    /// (default: ~/.pcloud_crypto_pass); read only when unlocking.
    #[arg(long, global = true, value_name = "FILE")]
    crypto_pass_file: Option<PathBuf>,
    /// Maximum API requests per second (0 = unlimited).
    #[arg(long, global = true, default_value_t = 20, env = "PCLOUD_RS_RATE_LIMIT")]
    rate_limit: u32,
    /// Maximum new connections per second (0 = unlimited). pCloud refuses
    /// connections above roughly 30 to 50 per second.
    ///
    /// The limit is shared by every pcloud-rs process that uses the same state
    /// directory, so it also holds when many commands run in parallel.
    #[arg(long, global = true, value_name = "N", default_value_t = net::DEFAULT_CONNECT_RATE, env = "PCLOUD_RS_CONNECT_RATE")]
    connect_rate: u32,
    /// Seconds allowed for connecting (TCP connect plus TLS handshake) before
    /// a new connection is tried (0 = no limit).
    #[arg(long, global = true, value_name = "SECS", default_value_t = net::DEFAULT_CONNECT_TIMEOUT_SECS, env = "PCLOUD_RS_CONNECT_TIMEOUT")]
    connect_timeout: u64,
    /// Seconds to wait for data from the server before a connection counts as
    /// dead (0 = no limit).
    ///
    /// The limit applies to each wait for data. A transfer that keeps
    /// delivering data is never cut off, however long it takes. Replies to
    /// changes (uploads, moves, deletes) may take at least 180 seconds.
    #[arg(long, global = true, value_name = "SECS", default_value_t = net::DEFAULT_READ_TIMEOUT_SECS, env = "PCLOUD_RS_READ_TIMEOUT")]
    read_timeout: u64,
    /// How many times a failed attempt is repeated, with growing, randomised
    /// pauses in between (0 = never).
    ///
    /// Repeated: connections that are refused, reset or not answered while
    /// connecting, and read-only requests whose connection failed. A change
    /// that may have reached the server is never sent again.
    #[arg(long, global = true, value_name = "N", default_value_t = net::DEFAULT_RETRIES, env = "PCLOUD_RS_RETRIES")]
    retries: u32,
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
        /// pCloud e-mail address (asked for if missing).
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
    Hash {
        /// The remote file.
        #[arg(required_unless_present = "batch", conflicts_with = "batch")]
        path: Option<String>,
        /// Hash every file named in LIST, one remote path per line (`-`
        /// reads the list from stdin), in this one process.
        ///
        /// The files share a few kept-open connections, which spares a new
        /// process and a new connection per file. Blank lines and lines that
        /// start with `#` are skipped. A result is printed as soon as its
        /// file is done, so with several files in flight the output can be
        /// in another order than the list. A file that fails is reported on
        /// stderr (with --json: in its output line) and the exit code is 8.
        #[arg(long, value_name = "LIST")]
        batch: Option<PathBuf>,
        /// Files hashed in parallel with --batch (1-4).
        #[arg(long, default_value_t = pcloud_core::ops::verify::DEFAULT_CONCURRENCY, requires = "batch", conflicts_with = "path")]
        concurrency: usize,
    },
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
    /// Unlock with the passphrase source and verify the key pair.
    Check,
    /// Show the passphrase sources (prompt, keyring, systemd, file), which are
    /// available here, and TPM2 support for systemd-creds. Never shows a passphrase.
    Sources,
    /// Store, check or remove the passphrase in the OS keyring.
    Keyring {
        #[command(subcommand)]
        cmd: KeyringCmd,
    },
}

#[derive(Subcommand, Debug)]
enum KeyringCmd {
    /// Ask for the passphrase (twice) and store it in the OS keyring
    /// (service "pcloud-rs", user "crypto-passphrase").
    Set {
        /// Ask only once.
        #[arg(long)]
        no_confirm: bool,
    },
    /// Show whether a passphrase is stored (never prints it).
    Status,
    /// Remove the stored passphrase.
    Delete,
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
    // which value each setting got: from its option, its variable or the default
    tracing::debug!(
        connect_timeout = cli.connect_timeout,
        read_timeout = cli.read_timeout,
        retries = cli.retries,
        connect_rate = cli.connect_rate,
        rate_limit = cli.rate_limit,
        "network settings"
    );
    if let Err(msg) = check_delete_flags(&cli.cmd).and_then(|()| resolver(&cli).check_flags()) {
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

/// The passphrase lookup selected on the command line.
fn resolver(cli: &Cli) -> Resolver {
    Resolver::new(cli.crypto_pass_source, cli.crypto_pass_file.clone())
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
    let net = net_config(cli);
    let connector = TlsConnector::new()?.with_net(&net);
    // The new-connection cap is shared through a file in the state directory:
    // each command opens one connection, so a cap per process would not
    // limit anything when many commands run in parallel.
    Ok(ApiClient::new(Box::new(connector), host)
        .with_net(net)
        .with_shared_connect_limit(state.path())
        .with_rate_limit(cli.rate_limit))
}

/// Timeouts, retries and the new-connection cap selected on the command line.
fn net_config(cli: &Cli) -> NetConfig {
    NetConfig::from_options(cli.connect_timeout, cli.read_timeout, cli.retries, cli.connect_rate)
}

fn client(cli: &Cli, state: &StateDir) -> Result<Client> {
    client_with(cli, state, &resolver(cli))
}

/// A logged-in client that gets the passphrase from `pass` when unlocking.
fn client_with(cli: &Cli, state: &StateDir, pass: &Resolver) -> Result<Client> {
    let token = state.token()?.ok_or(Error::NotLoggedIn)?;
    Ok(Client::with_passphrase(api_client(cli, state)?, token, Box::new(pass.clone())))
}

fn run(cli: &Cli) -> Result<Done> {
    // Local passphrase commands: no login, no state directory.
    match &cli.cmd {
        Cmd::Crypto { cmd: CryptoCmd::Sources } => return crypto_sources(cli).map(|()| Done::Ok),
        Cmd::Crypto { cmd: CryptoCmd::Keyring { cmd } } => return keyring(cli, cmd).map(|()| Done::Ok),
        _ => {}
    }
    let state = StateDir::open(cli.state_dir.clone())?;
    match &cli.cmd {
        Cmd::Mkdir { .. }
        | Cmd::Mv { .. }
        | Cmd::Put { .. }
        | Cmd::Rm { .. }
        | Cmd::Rmdir { .. }
        | Cmd::BatchMv { .. }
        | Cmd::Verify { .. } => run_phase2(cli, &state),
        Cmd::Hash { batch: Some(list), concurrency, .. } => hash_batch(cli, &state, list, *concurrency),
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
        Cmd::Hash { path, .. } => {
            // without a path this is `hash --batch`, which `run` handles
            let path = path.as_deref().ok_or_else(|| Error::Invalid("hash needs a PATH or --batch LIST".into()))?;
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
            let pass = resolver(cli);
            let c = client_with(cli, state, &pass)?;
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
                    let source = pass.last_source().map(PassSource::as_str);
                    if cli.json {
                        println!("{}", serde_json::json!({"unlock": "ok", "source": source}));
                    } else {
                        println!("Crypto Folder unlock: OK (key pair verified, passphrase from {})", source.unwrap_or("?"));
                    }
                    Ok(())
                }
                CryptoCmd::Sources | CryptoCmd::Keyring { .. } => Err(Error::Invalid("unexpected crypto command".into())),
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

/// One line of a `hash --batch` list: a remote path, or `None` for a blank
/// line or a `#` comment (the rules of manifests and move plans).
fn listed_path(line: &str) -> Option<String> {
    let l = line.strip_suffix('\r').unwrap_or(line);
    (!l.trim().is_empty() && !l.trim_start().starts_with('#')).then(|| l.to_string())
}

/// `hash --batch`: the SHA-256 of every file named in `list`, in this one
/// process and over kept-open connections. Each result is printed as soon as
/// it is ready, and the list is read as the work proceeds, so both may be
/// pipes to a program that feeds paths and reads results.
fn hash_batch(cli: &Cli, state: &StateDir, list: &Path, concurrency: usize) -> Result<Done> {
    let input: Box<dyn BufRead + Send> = if list == Path::new("-") {
        Box::new(std::io::BufReader::new(std::io::stdin()))
    } else {
        let file = std::fs::File::open(list).map_err(|e| Error::Invalid(format!("cannot read {}: {e}", list.display())))?;
        Box::new(std::io::BufReader::new(file))
    };
    let c = client(cli, state)?;
    // The first failure to read the list or to write a result ends the run:
    // no further path is taken, and the files in flight are finished.
    let broken: std::sync::Mutex<Option<std::io::Error>> = std::sync::Mutex::new(None);
    let is_broken = || broken.lock().unwrap_or_else(|e| e.into_inner()).is_some();
    let fail = |e: std::io::Error| {
        broken.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(e);
    };
    let paths = input
        .lines()
        .map_while(|line| match line {
            Ok(l) if !is_broken() => Some(l),
            Ok(_) => None,
            Err(e) => {
                fail(e);
                None
            }
        })
        .filter_map(|l| listed_path(&l));
    let json = cli.json;
    let (mut ok, mut failed) = (0usize, 0usize);
    let out = std::io::stdout();
    c.hash_each(paths, concurrency, |r| {
        match r.error {
            None => ok += 1,
            Some(_) => failed += 1,
        }
        let written = match (&r.sha256, &r.error) {
            _ if json => writeln!(out.lock(), "{}", serde_json::to_string(&r).unwrap_or_else(|_| "{}".into())),
            (Some(sha256), _) => writeln!(out.lock(), "{sha256}  {}", r.path),
            (None, error) => {
                eprintln!("pcloud-rs: {}: {}", r.path, error.as_deref().unwrap_or("failed"));
                Ok(())
            }
        };
        if let Err(e) = written {
            fail(e);
        }
    });
    if let Some(e) = broken.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(Error::Io(e));
    }
    let total = ok + failed;
    if !json {
        eprintln!("hashed {total} files: {ok} ok, {failed} failed");
    }
    Ok(if failed == 0 { Done::Ok } else { Done::Failed(format!("hash: {failed} of {total} files failed")) })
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
        None => prompt_line(EMAIL_PROMPT)?,
    };
    if username.is_empty() {
        return Err(Error::Invalid("empty e-mail address".into()));
    }
    let pw = Zeroizing::new(rpassword::prompt_password(PASSWORD_PROMPT)?);
    if pw.is_empty() {
        return Err(Error::Invalid("empty password".into()));
    }
    let password = Password::new(pw.as_bytes().to_vec());
    drop(pw);
    let api = api_client(cli, state)?;
    let id = Identity::new(state.device_id()?);
    let session = match auth::login_password(&api, &id, &username, &password)? {
        LoginOutcome::Done(s) => s,
        LoginOutcome::NeedTfa { token, .. } => {
            // 2FA codes are short-lived and not a reusable secret, so show what is typed to avoid typos.
            let code = Zeroizing::new(prompt_line(if recovery { RECOVERY_PROMPT } else { TFA_PROMPT })?);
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

/// `crypto sources`: what each passphrase source offers here, and TPM2 support.
fn crypto_sources(cli: &Cli) -> Result<()> {
    let r = resolver(cli).report();
    if cli.json {
        return print_json(&r);
    }
    print_sources(&r);
    Ok(())
}

fn print_sources(r: &SourcesReport) {
    println!("Crypto Folder passphrase sources (--crypto-pass-source {}):", r.selected);
    for s in &r.sources {
        let mut lines = s.location.iter().map(String::as_str).chain([s.detail.as_str()]);
        println!("  {:<8} {:<12} {}", s.source.as_str(), s.state, lines.next().unwrap_or(""));
        for l in lines {
            println!("  {:<8} {:<12} {l}", "", "");
        }
    }
    let order: Vec<&str> = r.auto_order.iter().map(|s| s.as_str()).collect();
    println!();
    println!("auto order: {}", order.join(" > "));
    println!("would use:  {}", r.would_use.map_or("nothing (no source is available here)", PassSource::as_str));
    let t = &r.tpm2;
    println!();
    println!("TPM2 for systemd-creds: {}", t.status);
    for d in &t.devices {
        println!("  {:<14} {}", d.path, if d.present { "present" } else { "missing" });
    }
    if t.linux {
        println!("  {:<14} {}", "systemd-creds", t.systemd_creds.as_deref().unwrap_or("not found"));
    }
    if let Some(h) = &t.has_tpm2 {
        let parts: Vec<String> =
            h.components.iter().filter(|c| !c.sub).map(|c| format!("{}{}", if c.ok { '+' } else { '-' }, c.name)).collect();
        println!("  {:<14} {} ({}: {})", "has-tpm2", h.result, h.command, parts.join(" "));
    }
    for d in &t.details {
        println!("  - {d}");
    }
    println!("  {}", t.summary);
}

fn keyring_error(e: KeyringError) -> Error {
    match e {
        KeyringError::Unavailable(m) => Error::Crypto(CryptoError::KeyringUnavailable(m)),
        other => Error::Crypto(CryptoError::PassSource(other.to_string())),
    }
}

/// `crypto keyring set|status|delete`. The passphrase is never printed.
fn keyring(cli: &Cli, cmd: &KeyringCmd) -> Result<()> {
    let store = OsKeyring::new();
    let backend = store.backend();
    let entry = format!("{backend} (service {SERVICE:?}, user {USER:?})");
    match cmd {
        KeyringCmd::Set { no_confirm } => {
            // Asks first: without a terminal this fails before the keyring is touched.
            let pass = passphrase::ask_new_passphrase(&Terminal, !no_confirm)?;
            store.set(&pass).map_err(keyring_error)?;
            drop(pass);
            if cli.json {
                println!("{}", serde_json::json!({"stored": true, "backend": backend, "service": SERVICE, "user": USER}));
            } else {
                println!("Crypto Passphrase stored in {entry}.");
                eprintln!("Check it with: pcloud-rs --crypto-pass-source keyring crypto check");
            }
        }
        KeyringCmd::Status => {
            // The value is dropped (and zeroized) right away.
            let stored = store.get().map_err(keyring_error)?.is_some();
            if cli.json {
                println!("{}", serde_json::json!({"stored": stored, "backend": backend, "service": SERVICE, "user": USER}));
            } else if stored {
                println!("Crypto Passphrase: stored in {entry}");
            } else {
                println!("Crypto Passphrase: not stored in {entry}; store it with `pcloud-rs crypto keyring set`");
            }
        }
        KeyringCmd::Delete => {
            let deleted = store.delete().map_err(keyring_error)?;
            if cli.json {
                println!("{}", serde_json::json!({"deleted": deleted, "backend": backend, "service": SERVICE, "user": USER}));
            } else if deleted {
                println!("Crypto Passphrase removed from {entry}.");
            } else {
                println!("No Crypto Passphrase was stored in {entry}.");
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn prompts_are_exact() {
        assert_eq!(EMAIL_PROMPT, "pCloud Email: ");
        assert_eq!(PASSWORD_PROMPT, "Password: ");
        assert_eq!(TFA_PROMPT, "2FA: ");
        assert_eq!(RECOVERY_PROMPT, "Recovery Code: ");
        assert_eq!(passphrase::PROMPT, "Crypto Passphrase: ");
        assert_eq!(passphrase::CONFIRM_PROMPT, "Confirm Crypto Passphrase: ");
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn crypto_pass_source_values() {
        let parse = |args: &[&str]| Cli::try_parse_from(["pcloud-rs"].iter().chain(args)).map(|c| c.crypto_pass_source);
        assert_eq!(parse(&["status"]).unwrap(), PassSource::Auto);
        for s in PassSource::ALL {
            assert_eq!(parse(&["--crypto-pass-source", s.as_str(), "status"]).unwrap(), s);
            // global: also after the subcommand
            assert_eq!(parse(&["crypto", "check", "--crypto-pass-source", s.as_str()]).unwrap(), s);
        }
        assert!(parse(&["--crypto-pass-source", "Keyring", "status"]).is_err());
        assert!(parse(&["--crypto-pass-source", "tpm2", "status"]).is_err());
    }

    #[test]
    fn hash_takes_a_path_or_a_list() {
        let parse = |args: &[&str]| Cli::try_parse_from(["pcloud-rs"].iter().chain(args)).map(|c| c.cmd);
        match parse(&["hash", "/a b.txt"]).unwrap() {
            Cmd::Hash { path, batch, concurrency } => assert_eq!((path.as_deref(), batch, concurrency), (Some("/a b.txt"), None, 4)),
            other => panic!("{other:?}"),
        }
        match parse(&["hash", "--batch", "-", "--concurrency", "2"]).unwrap() {
            Cmd::Hash { path, batch, concurrency } => assert_eq!((path, batch, concurrency), (None, Some(PathBuf::from("-")), 2)),
            other => panic!("{other:?}"),
        }
        // one of the two, and --concurrency only with a list
        for bad in [&["hash"][..], &["hash", "/a", "--batch", "list"], &["hash", "/a", "--concurrency", "2"], &["hash", "--batch"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_list_has_one_path_per_line() {
        assert_eq!(listed_path("/Photos/a b.jpg").as_deref(), Some("/Photos/a b.jpg"));
        // Windows line ends are dropped, other spaces belong to the name
        assert_eq!(listed_path("/Photos/a.jpg\r").as_deref(), Some("/Photos/a.jpg"));
        assert_eq!(listed_path("/Photos/a.jpg ").as_deref(), Some("/Photos/a.jpg "));
        assert_eq!(listed_path("/Photos/#1.jpg").as_deref(), Some("/Photos/#1.jpg"));
        for skipped in ["", "   ", "\r", "# a comment", "  # indented comment"] {
            assert_eq!(listed_path(skipped), None, "{skipped:?}");
        }
    }

    /// The network options and their environment variables.
    const NET_OPTIONS: [(&str, &str); 5] = [
        ("rate_limit", "PCLOUD_RS_RATE_LIMIT"),
        ("connect_rate", "PCLOUD_RS_CONNECT_RATE"),
        ("connect_timeout", "PCLOUD_RS_CONNECT_TIMEOUT"),
        ("read_timeout", "PCLOUD_RS_READ_TIMEOUT"),
        ("retries", "PCLOUD_RS_RETRIES"),
    ];

    #[test]
    fn network_options_default_to_what_the_speed_test_showed() {
        if NET_OPTIONS.iter().any(|(_, var)| std::env::var_os(var).is_some()) {
            return; // the caller's environment overrides the defaults, as it should
        }
        let cli = Cli::try_parse_from(["pcloud-rs", "status"]).unwrap();
        assert_eq!((cli.rate_limit, cli.connect_rate, cli.connect_timeout, cli.read_timeout, cli.retries), (20, 10, 20, 60, 5));
        assert_eq!(net_config(&cli), NetConfig::default());
    }

    #[test]
    fn network_options_are_global_flags() {
        let parse = |args: &[&str]| Cli::try_parse_from(["pcloud-rs"].iter().chain(args)).map(|c| (net_config(&c), c.rate_limit));
        let before = ["--connect-timeout", "5", "--read-timeout", "30", "--retries", "2", "--connect-rate", "4", "--rate-limit", "7", "ls", "/"];
        assert_eq!(parse(&before).unwrap(), (NetConfig::from_options(5, 30, 2, 4), 7));
        // after the subcommand too; 0 switches a limit off
        let after = ["ls", "/", "--connect-timeout", "0", "--read-timeout", "0", "--retries", "0", "--connect-rate", "0", "--rate-limit", "0"];
        let (net, rate_limit) = parse(&after).unwrap();
        assert_eq!((net.connect_timeout, net.read_timeout, net.retries, net.connect_rate, rate_limit), (None, None, 0, 0, 0));
        for bad in [["--retries", "-1"], ["--connect-timeout", "soon"], ["--read-timeout", "1.5"], ["--connect-rate", "many"]] {
            assert!(parse(&[bad[0], bad[1], "status"]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn network_options_have_environment_variables() {
        let cmd = Cli::command();
        for (id, var) in NET_OPTIONS {
            let arg = cmd.get_arguments().find(|a| a.get_id() == id).unwrap_or_else(|| panic!("no option {id}"));
            assert_eq!(arg.get_env(), Some(std::ffi::OsStr::new(var)), "{id}");
            assert!(arg.is_global_set(), "{id}");
        }
    }
}
