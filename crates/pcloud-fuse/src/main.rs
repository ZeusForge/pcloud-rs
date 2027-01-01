//! pcloud-rs-fuse: mount pCloud Drive, including the Crypto Folder, via FUSE
//! (pure-Rust protocol over /dev/fuse, mounted with fusermount3).
//!
//! Startup: refuse an already-mounted mount point, load the login token from
//! the state directory, check the account, unlock the Crypto Folder with the
//! passphrase from `--crypto-pass-source` (unless `--no-crypto`; a prompt is
//! shown only now, on the terminal), list the root, mount, then serve until
//! SIGTERM/SIGINT or an external unmount.

#![forbid(unsafe_code)]

use clap::Parser;
use fuser::{Config, MountOption, SessionACL};
use pcloud_core::api::ApiClient;
use pcloud_core::net::{self, NetConfig};
use pcloud_core::ops::Client;
use pcloud_core::passphrase::{PassSource, Resolver};
use pcloud_core::state::StateDir;
use pcloud_core::transport::TlsConnector;
use pcloud_core::{CryptoError, Error};
use pcloud_fuse::fs::{unlock_failure_is_permanent, FsConfig, PcloudFs};
use pcloud_fuse::{mountinfo, shutdown};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

/// `$HOME/<rel>`, or `<rel>` relative to the current directory if HOME is unset.
fn home_path(rel: &str) -> PathBuf {
    match std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        Some(home) => PathBuf::from(home).join(rel),
        None => PathBuf::from(rel),
    }
}
/// FUSE request threads (slow uploads must not block other operations).
const FUSE_THREADS: usize = 8;
/// `--cache-ttl`: the default (the same as `FsConfig::new`) and the largest value.
const DEFAULT_CACHE_TTL_SECS: u64 = 5;
const MAX_CACHE_TTL_SECS: u64 = 3600;

/// `--crypto-pass-source` values, with their descriptions in `--help`.
fn pass_source_parser() -> impl clap::builder::TypedValueParser<Value = PassSource> {
    use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser as _};
    PossibleValuesParser::new(PassSource::ALL.map(|s| PossibleValue::new(s.as_str()).help(s.help())))
        .try_map(|s: String| s.parse::<PassSource>())
}

#[derive(Parser, Debug)]
#[command(name = "pcloud-rs-fuse", version, about = "Mount pCloud Drive (with the Crypto Folder) via FUSE")]
struct Cli {
    /// Mount point: an existing directory that is not mounted yet
    /// (default: $HOME/pCloudDrive).
    mountpoint: Option<PathBuf>,
    /// State directory (default: $XDG_STATE_HOME/pcloudcc-rs or ~/.local/state/pcloudcc-rs).
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Where the Crypto Folder passphrase comes from, read only when unlocking.
    /// auto: systemd, then keyring, then file, then prompt.
    ///
    /// auto (the default) uses an explicit --crypto-pass-file; otherwise the first of:
    ///   1. systemd: $CREDENTIALS_DIRECTORY/pcloud_crypto_pass, if it exists
    ///   2. keyring: the OS keyring entry, if there is one (`pcloud-rs crypto keyring set`)
    ///   3. file:    ~/.pcloud_crypto_pass, if it exists
    ///   4. prompt:  "Crypto Passphrase: ", if stdin is a terminal (at startup only)
    ///
    /// `pcloud-rs crypto sources` shows which are available here.
    #[arg(long, value_name = "SOURCE", default_value = "auto",
          value_parser = pass_source_parser(), verbatim_doc_comment)]
    crypto_pass_source: PassSource,
    /// Plaintext passphrase file for --crypto-pass-source file or auto
    /// (default: ~/.pcloud_crypto_pass); read only when unlocking.
    #[arg(long, value_name = "FILE")]
    crypto_pass_file: Option<PathBuf>,
    /// Do not unlock the Crypto Folder (everything inside it is EACCES).
    #[arg(long)]
    no_crypto: bool,
    /// Override the binapi host.
    #[arg(long, value_name = "HOST")]
    host: Option<String>,
    /// Mount read-only.
    #[arg(long)]
    read_only: bool,
    /// Read cache size in MiB (0 disables caching and readahead).
    #[arg(long, value_name = "MIB", default_value_t = 64)]
    cache_mb: u64,
    /// Seconds that folder listings and file attributes are cached (0 to 3600).
    ///
    /// With a longer time a walk over a big folder needs far fewer requests,
    /// and the cache uses more memory. Changes made outside this mount show
    /// up that much later.
    #[arg(long, value_name = "SECS", default_value_t = DEFAULT_CACHE_TTL_SECS, env = "PCLOUD_RS_CACHE_TTL",
          value_parser = clap::value_parser!(u64).range(0..=MAX_CACHE_TTL_SECS))]
    cache_ttl: u64,
    /// Maximum API requests per second (0 = unlimited).
    #[arg(long, value_name = "N", default_value_t = 50, env = "PCLOUD_RS_RATE_LIMIT")]
    rate_limit: u32,
    /// Maximum new connections per second (0 = unlimited). pCloud refuses
    /// connections above roughly 30 to 50 per second.
    ///
    /// The limit is shared with every pcloud-rs process that uses the same
    /// state directory. The mount keeps its connections open and reuses them.
    #[arg(long, value_name = "N", default_value_t = net::DEFAULT_CONNECT_RATE, env = "PCLOUD_RS_CONNECT_RATE")]
    connect_rate: u32,
    /// Seconds allowed for connecting (TCP connect plus TLS handshake) before
    /// a new connection is tried (0 = no limit).
    #[arg(long, value_name = "SECS", default_value_t = net::DEFAULT_CONNECT_TIMEOUT_SECS, env = "PCLOUD_RS_CONNECT_TIMEOUT")]
    connect_timeout: u64,
    /// Seconds to wait for data from the server before a connection counts as
    /// dead (0 = no limit).
    ///
    /// The limit applies to each wait for data. A transfer that keeps
    /// delivering data is never cut off, however long it takes. Replies to
    /// changes (uploads, moves, deletes) may take at least 180 seconds.
    #[arg(long, value_name = "SECS", default_value_t = net::DEFAULT_READ_TIMEOUT_SECS, env = "PCLOUD_RS_READ_TIMEOUT")]
    read_timeout: u64,
    /// How many times a failed attempt is repeated, with growing, randomised
    /// pauses in between (0 = never).
    ///
    /// Repeated: connections that are refused, reset or not answered while
    /// connecting, and read-only requests whose connection failed. A change
    /// that may have reached the server is never sent again.
    #[arg(long, value_name = "N", default_value_t = net::DEFAULT_RETRIES, env = "PCLOUD_RS_RETRIES")]
    retries: u32,
    /// More logging (-v more detail, -vv debug). Secrets are never logged.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn init_logging(verbose: u8) {
    let filter = match verbose {
        0 => "pcloud_core=warn,pcloud_fuse=info,pcloud_rs_fuse=info,warn",
        1 => "pcloud_core=info,pcloud_fuse=info,pcloud_rs_fuse=info,warn",
        _ => "pcloud_core=debug,pcloud_fuse=debug,pcloud_rs_fuse=debug,warn",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter));
    let _ = tracing_subscriber::fmt().with_writer(std::io::stderr).with_env_filter(filter).with_target(false).try_init();
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // never print the payload: it could contain data
        match info.location() {
            Some(l) => eprintln!("pcloud-rs-fuse: internal error at {}:{}", l.file(), l.line()),
            None => eprintln!("pcloud-rs-fuse: internal error"),
        }
    }));
}

/// A startup failure: exit code and message.
struct Fail(u8, String);

fn fail(code: u8) -> impl Fn(Error) -> Fail {
    move |e| Fail(code, e.to_string())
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
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(Fail(code, msg)) => {
            // once, on stderr (the terminal, or the service log); directly
            // if RUST_LOG filters errors out
            if tracing::enabled!(tracing::Level::ERROR) {
                tracing::error!("{msg}");
            } else {
                eprintln!("pcloud-rs-fuse: {msg}");
            }
            ExitCode::from(code)
        }
    }
}

fn run(cli: &Cli) -> Result<u8, Fail> {
    let pass = Resolver::new(cli.crypto_pass_source, cli.crypto_pass_file.clone());
    pass.check_flags().map_err(|m| Fail(2, m))?;
    let requested = cli.mountpoint.clone().unwrap_or_else(|| home_path("pCloudDrive"));
    let mountpoint = mountinfo::check_mountpoint(&requested).map_err(|e| Fail(2, e.to_string()))?;
    let cache_bytes = usize::try_from(cli.cache_mb)
        .ok()
        .and_then(|m| m.checked_mul(1 << 20))
        .ok_or_else(|| Fail(2, "--cache-mb is too large".into()))?;

    let state = StateDir::open(cli.state_dir.clone()).map_err(fail(1))?;
    let token = state.token().map_err(fail(1))?.ok_or_else(|| Fail(3, Error::NotLoggedIn.to_string()))?;
    let host = match &cli.host {
        Some(h) => Some(h.clone()),
        None => state.api_server().map_err(fail(1))?,
    };
    let net = NetConfig::from_options(cli.connect_timeout, cli.read_timeout, cli.retries, cli.connect_rate);
    let connector = TlsConnector::new().map_err(fail(1))?.with_net(&net);
    // One idle connection per FUSE thread stays open for reuse, so a busy
    // mount opens few new connections; the cap on those is shared with the
    // command-line client through the state directory.
    let api = ApiClient::new(Box::new(connector), host)
        .with_net(net)
        .with_shared_connect_limit(state.path())
        .with_max_idle(FUSE_THREADS)
        .with_rate_limit(cli.rate_limit);
    let mut client = Client::with_passphrase(api, token, Box::new(pass.clone()));

    match client.quota() {
        Ok((quota, used)) => tracing::info!(quota_gib = quota >> 30, used_gib = used >> 30, "logged in"),
        Err(e @ Error::Api { code: 1000 | 2000 | 2094, .. }) => {
            return Err(Fail(3, format!("the saved login was rejected ({e}); run `pcloud-rs login`")));
        }
        Err(e) => return Err(Fail(1, format!("cannot reach pCloud: {e}"))),
    }

    let mut unavailable = None;
    if cli.no_crypto {
        tracing::info!("--no-crypto: the Crypto Folder stays locked");
    } else {
        match client.ensure_unlocked() {
            Ok(_) => tracing::info!(source = pass.last_source().map(PassSource::as_str), "Crypto Folder unlocked"),
            Err(Error::Crypto(CryptoError::NotSetUp)) => {
                tracing::info!("this account has no Crypto Folder");
                unavailable = Some(true);
            }
            Err(e) => {
                let permanent = unlock_failure_is_permanent(&e);
                tracing::error!(permanent, "cannot unlock the Crypto Folder ({e}); it stays locked");
                unavailable = Some(permanent);
            }
        }
    }

    // Later unlock attempts (retries after a temporary failure) run on FUSE
    // threads for other processes' requests: never prompt there.
    client.set_passphrase_source(Box::new(pass.without_prompt("pcloud-rs-fuse asks for it only at startup")));
    let client = Arc::new(client);

    let mut cfg = FsConfig::new(state.path().join("spool"));
    cfg.read_only = cli.read_only;
    cfg.crypto = !cli.no_crypto;
    cfg.cache_bytes = cache_bytes;
    cfg.ttl = Duration::from_secs(cli.cache_ttl);
    let fs = PcloudFs::new(client, cfg).map_err(|e| Fail(1, format!("cannot list the root folder: {e}")))?;
    if let Some(permanent) = unavailable {
        fs.set_crypto_unavailable(permanent);
    }

    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("pCloud.fs".into()),
        MountOption::AutoUnmount,
        MountOption::NoSuid,
        MountOption::NoDev,
        if cli.read_only { MountOption::RO } else { MountOption::RW },
    ];
    config.acl = SessionACL::Owner;
    config.n_threads = Some(FUSE_THREADS);
    let watch = fs.dirty_watch();
    let mut session =
        fuser::Session::new(fs, &mountpoint, &config).map_err(|e| Fail(1, format!("cannot mount {}: {e}", mountpoint.display())))?;
    let unmounter = session.unmount_callable();
    let bg = session.spawn().map_err(|e| Fail(1, format!("cannot start the FUSE session: {e}")))?;
    tracing::info!(read_only = cli.read_only, cache_mb = cli.cache_mb, cache_ttl = cli.cache_ttl, "mounted at {}", mountpoint.display());
    let code = shutdown::run(bg, unmounter, mountpoint, watch);
    Ok(u8::try_from(code).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// The network options and their environment variables.
    const NET_OPTIONS: [(&str, &str); 5] = [
        ("rate_limit", "PCLOUD_RS_RATE_LIMIT"),
        ("connect_rate", "PCLOUD_RS_CONNECT_RATE"),
        ("connect_timeout", "PCLOUD_RS_CONNECT_TIMEOUT"),
        ("read_timeout", "PCLOUD_RS_READ_TIMEOUT"),
        ("retries", "PCLOUD_RS_RETRIES"),
    ];

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn cache_ttl() {
        let ttl = |args: &[&str]| Cli::try_parse_from(["pcloud-rs-fuse"].iter().chain(args)).map(|c| c.cache_ttl);
        assert_eq!(ttl(&["--cache-ttl", "0"]).unwrap(), 0);
        assert_eq!(ttl(&["--cache-ttl", "60", "/mnt/x"]).unwrap(), 60);
        assert_eq!(ttl(&["--cache-ttl", "3600"]).unwrap(), MAX_CACHE_TTL_SECS);
        for bad in ["3601", "-1", "1.5", "long"] {
            assert!(ttl(&["--cache-ttl", bad]).is_err(), "{bad}");
        }
        let cmd = Cli::command();
        let arg = cmd.get_arguments().find(|a| a.get_id() == "cache_ttl").unwrap();
        assert_eq!(arg.get_env(), Some(std::ffi::OsStr::new("PCLOUD_RS_CACHE_TTL")));
        if std::env::var_os("PCLOUD_RS_CACHE_TTL").is_none() {
            // the default is the library's own
            assert_eq!(Duration::from_secs(ttl(&[]).unwrap()), FsConfig::new(PathBuf::from("spool")).ttl);
            assert_eq!(ttl(&[]).unwrap(), DEFAULT_CACHE_TTL_SECS);
        }
    }

    #[test]
    fn network_options() {
        let cmd = Cli::command();
        for (id, var) in NET_OPTIONS {
            let arg = cmd.get_arguments().find(|a| a.get_id() == id).unwrap_or_else(|| panic!("no option {id}"));
            assert_eq!(arg.get_env(), Some(std::ffi::OsStr::new(var)), "{id}");
        }
        let args = ["pcloud-rs-fuse", "--connect-timeout", "5", "--read-timeout", "30", "--retries", "2", "--connect-rate", "4", "--rate-limit", "7", "/mnt/x"];
        let cli = Cli::try_parse_from(args).unwrap();
        assert_eq!((cli.connect_timeout, cli.read_timeout, cli.retries, cli.connect_rate, cli.rate_limit), (5, 30, 2, 4, 7));
        if NET_OPTIONS.iter().any(|(_, var)| std::env::var_os(var).is_some()) {
            return; // the caller's environment overrides the defaults, as it should
        }
        // the defaults: those of the command-line client, with the mount's higher request rate
        let cli = Cli::try_parse_from(["pcloud-rs-fuse"]).unwrap();
        assert_eq!((cli.connect_timeout, cli.read_timeout, cli.retries, cli.connect_rate, cli.rate_limit), (20, 60, 5, 10, 50));
        assert_eq!(NetConfig::from_options(cli.connect_timeout, cli.read_timeout, cli.retries, cli.connect_rate), NetConfig::default());
    }
}
