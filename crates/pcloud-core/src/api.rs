//! API client: connection pool, command allowlists, retries, host switching.
//!
//! Three disjoint entry points, each with its own allowlist checked before
//! anything reaches the network:
//!
//! * [`ApiClient::call`] / [`ApiClient::call_raw`] / [`ApiClient::call_with_data`]:
//!   [`READ_ONLY_COMMANDS`] only, no upload payload.
//! * [`ApiClient::call_write`] / [`ApiClient::call_write_with_data`]:
//!   [`WRITE_COMMANDS`] only (create, rename/move, upload).
//! * [`ApiClient::call_delete`]: [`DELETE_COMMANDS`] only, and only with a
//!   [`DeleteGuard`] the caller had to construct explicitly.
//!
//! # Retries
//!
//! Every call has one budget of [`NetConfig::retries`] retries, with
//! exponential backoff and jitter between the attempts
//! ([`crate::net::backoff_delay`]). What may be repeated depends on how far
//! the failed attempt got:
//!
//! * **The connection could not be set up** (refused, reset or no answer
//!   during the TCP connect or the TLS handshake, [`Error::Connect`]): no
//!   request was sent, so the attempt is repeated on a new connection for
//!   every kind of call, mutations included.
//! * **A read-only call failed after the request was sent** (I/O error,
//!   undecodable reply): repeated as well; reading twice does no harm.
//! * **A mutation failed after the request was sent**: reported as is, because
//!   the server may already have executed it. The one exception is the stale
//!   keep-alive case below.
//!
//! A *reused* pooled connection that fails with an I/O error before a single
//! response byte arrived was most likely closed by the server while it sat
//! idle. The request is then sent once more on a new connection, straight
//! away and without using up the retry budget; this is the only case in which
//! a mutation is sent a second time. After any part of a reply it never is.
//!
//! Mutations are serialised (one at a time per client).
//!
//! # New connections
//!
//! Connections are kept and reused ([`ApiClient::with_max_idle`]). Every new
//! one first waits for a slot of the [`ConnectLimiter`]
//! ([`NetConfig::connect_rate`] per second), because pCloud refuses
//! connections that arrive too quickly.

use crate::error::{Error, Result};
use crate::net::{ConnectLimiter, NetConfig};
use crate::proto::{Request, Value};
use crate::transport::{Conn, Connector, DEFAULT_HOST};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Every read-only command the client may send. Anything else is refused locally.
pub const READ_ONLY_COMMANDS: &[&str] = &[
    "login",
    "userinfo",
    "tfa_login",
    "tfa_loginwithrecoverycode",
    "listfolder",
    "stat",
    "checksumfile",
    "crypto_getuserkeys",
    "crypto_getfolderkey",
    "crypto_getfilekey",
    "readfile",
    "getapiserver",
];

pub fn is_read_only(cmd: &str) -> bool {
    READ_ONLY_COMMANDS.contains(&cmd)
}

/// Mutating commands. Names and parameters as used by the C client:
///
/// | command | params (C reference) |
/// |---|---|
/// | `createfolder` | auth, folderid, name, [encrypted=1, key], timeformat (pcloudcrypto.c:1458) |
/// | `createfolderifnotexists` | auth, folderid, name, timeformat, [encrypted=1, key], ctime (pfsupload.c:88-104, pfolder.c:178) |
/// | `renamefile` | auth, fileid, tofolderid, toname, timeformat (pfsupload.c:1307) |
/// | `renamefolder` | auth, folderid, tofolderid, toname, timeformat (pfsupload.c:1316) |
/// | `uploadfile` | auth, folderid, filename, nopartial=1, timeformat, mtime, [encrypted=1, key] + payload (pfsupload.c:200-232, psynclib.c:1913) |
/// | `upload_create` | auth, filesize (pfsupload.c:640-660) |
/// | `upload_write` | auth, uploadoffset, uploadid + payload (pfsupload.c:244) |
/// | `upload_save` | auth, folderid, name, uploadid, timeformat, mtime, [encrypted=1, key] (pfsupload.c:447-470) |
/// | `setfilemtime` | auth, fileid, timeformat, oldtm, newtm, isctime=0 (pfsupload.c:1237-1247; reply `metadata`: pfsupload.c:1290-1303) |
///
/// The `file_open` / `file_write` / `file_pwrite` / `file_pread` /
/// `file_truncate` / `file_size` / `file_close` binapi commands are **not**
/// used anywhere in the C client (its `psync_file_*` functions are local file
/// I/O), so their parameters cannot be verified against the reference and
/// they stay off every allowlist.
pub const WRITE_COMMANDS: &[&str] = &[
    "createfolder",
    "createfolderifnotexists",
    "renamefile",
    "renamefolder",
    "uploadfile",
    "upload_create",
    "upload_write",
    "upload_save",
    "setfilemtime",
];

/// Deleting commands: `deletefile` (auth, fileid, timeformat; pfsupload.c:1212)
/// and `deletefolder` (auth, folderid, timeformat; pfsupload.c:162, non-recursive).
/// `deletefolderrecursive` is deliberately absent.
pub const DELETE_COMMANDS: &[&str] = &["deletefile", "deletefolder"];

/// Commands that carry an upload payload.
const PAYLOAD_COMMANDS: &[&str] = &["uploadfile", "upload_write"];

pub fn is_write(cmd: &str) -> bool {
    WRITE_COMMANDS.contains(&cmd)
}

pub fn is_delete(cmd: &str) -> bool {
    DELETE_COMMANDS.contains(&cmd)
}

/// Proof that the caller explicitly decided to allow deletes (e.g. the CLI saw
/// both `--allow-delete` and `--yes`). There is no `Default`.
#[derive(Debug)]
pub struct DeleteGuard {
    _private: (),
}

impl DeleteGuard {
    /// Construct only after an explicit, human-confirmed decision to delete.
    pub fn confirmed() -> Self {
        DeleteGuard { _private: () }
    }
}

/// Idle connections kept for reuse unless [`ApiClient::with_max_idle`] says otherwise.
pub const DEFAULT_MAX_IDLE: usize = 4;
/// Largest readfile payload accepted per request.
pub const MAX_READ_CHUNK: u64 = 16 << 20;

pub struct ApiClient {
    connector: Box<dyn Connector>,
    host: Mutex<String>,
    pool: Mutex<Vec<Conn>>,
    max_idle: usize,
    min_interval: Option<Duration>,
    last_call: Mutex<Option<Instant>>,
    /// Serialises mutations (mutation concurrency 1).
    write_lock: Mutex<()>,
    net: NetConfig,
    limiter: ConnectLimiter,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Write,
    Delete,
}

/// The retry budget of one API call, shared by all its attempts.
struct Retries<'a> {
    net: &'a NetConfig,
    command: &'static str,
    used: u32,
}

impl<'a> Retries<'a> {
    fn new(net: &'a NetConfig, command: &'static str) -> Self {
        Retries { net, command, used: 0 }
    }

    /// After a failed attempt that may be repeated: wait before the next
    /// one. `false` (without waiting) when the budget is used up.
    fn wait(&mut self, e: &Error) -> bool {
        if self.used >= self.net.retries {
            return false;
        }
        self.used += 1;
        let delay = self.net.retry_delay(self.used);
        let (retry, of, wait_ms) = (self.used, self.net.retries, delay.as_millis() as u64);
        if retry == 1 {
            // one line per call at the default log level; the rest with -v
            tracing::warn!(command = self.command, "{e}; retrying in {wait_ms} ms (up to {of} retries)");
        } else {
            tracing::debug!(command = self.command, retry, of, wait_ms, "{e}; retrying");
        }
        std::thread::sleep(delay);
        true
    }

    /// The error to report when no further attempt is made.
    fn give_up(&self, e: Error) -> Error {
        match e {
            Error::Connect(mut c) if self.used > 0 => {
                c.attempts = self.used + 1;
                Error::Connect(c)
            }
            e => e,
        }
    }

    fn succeeded(&self) {
        if self.used > 0 {
            tracing::info!(command = self.command, retries = self.used, "succeeded after retrying");
        }
    }
}

/// A failed request/response exchange: the error, and whether any byte of a
/// response had arrived.
type Failed = (Error, bool);

impl ApiClient {
    /// A client with the default [`NetConfig`].
    pub fn new(connector: Box<dyn Connector>, host: Option<String>) -> Self {
        let net = NetConfig::default();
        ApiClient {
            connector,
            host: Mutex::new(host.unwrap_or_else(|| DEFAULT_HOST.to_string())),
            pool: Mutex::new(Vec::new()),
            max_idle: DEFAULT_MAX_IDLE,
            min_interval: None,
            last_call: Mutex::new(None),
            write_lock: Mutex::new(()),
            limiter: ConnectLimiter::new(net.connect_rate),
            net,
        }
    }

    /// Limit to at most `per_sec` requests per second (0 = unlimited).
    pub fn with_rate_limit(mut self, per_sec: u32) -> Self {
        self.min_interval = (per_sec > 0).then(|| Duration::from_secs_f64(1.0 / f64::from(per_sec)));
        self
    }

    /// Use the retry policy, the read timeouts and the new-connection cap of
    /// `net`. (The connect and write timeouts belong to the connector, see
    /// [`crate::transport::TlsConnector::with_net`].)
    pub fn with_net(mut self, net: NetConfig) -> Self {
        self.limiter.set_rate(net.connect_rate);
        self.net = net;
        self
    }

    /// Share the new-connection cap with every other process that uses the
    /// state directory `dir` (see [`ConnectLimiter::shared_in`]).
    pub fn with_shared_connect_limit(mut self, dir: &Path) -> Self {
        self.limiter = self.limiter.shared_in(dir);
        self
    }

    /// Keep at most `n` idle connections for reuse (0: a new connection for every call).
    pub fn with_max_idle(mut self, n: usize) -> Self {
        self.max_idle = n;
        self
    }

    pub fn net(&self) -> &NetConfig {
        &self.net
    }

    pub fn host(&self) -> String {
        self.host.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Switch to another API host (drops pooled connections).
    pub fn set_host(&self, host: &str) {
        let host = host.trim().to_string();
        tracing::debug!(%host, "switching API host");
        *self.host.lock().unwrap_or_else(|e| e.into_inner()) = host;
        self.pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn pace(&self) {
        if let Some(iv) = self.min_interval {
            let mut last = self.last_call.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = *last {
                let el = t.elapsed();
                if el < iv {
                    std::thread::sleep(iv - el);
                }
            }
            *last = Some(Instant::now());
        }
    }

    /// A connection for the next attempt, and whether it was reused from the
    /// pool. A new connection waits for its slot of the new-connection cap;
    /// if it cannot be set up, the attempt is repeated here within the
    /// call's retry budget. That is safe for every kind of call: no request
    /// has been sent on a connection that never came up.
    fn connection(&self, allow_pooled: bool, retries: &mut Retries) -> Result<(Conn, bool)> {
        if allow_pooled {
            let host = self.host();
            let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            // the most recently used one: the least likely to have been closed by the server
            if let Some(i) = p.iter().rposition(|c| c.host == host) {
                return Ok((p.remove(i), true));
            }
        }
        loop {
            let host = self.host();
            self.limiter.acquire();
            match self.connector.connect(&host) {
                Ok(stream) => return Ok((Conn::new(stream, host), false)),
                Err(e) if e.is_transient() && retries.wait(&e) => {}
                Err(e) => return Err(retries.give_up(e)),
            }
        }
    }

    fn put_conn(&self, c: Conn) {
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if p.len() < self.max_idle && c.host == self.host() {
            p.push(c);
        }
    }

    /// One request and its response on `c`. `timeout` limits each wait for
    /// response data.
    fn exchange(
        c: &mut Conn,
        req: &Request,
        payload: Option<&[u8]>,
        data_max: Option<u64>,
        timeout: Option<Duration>,
    ) -> std::result::Result<(Value, Option<Vec<u8>>), Failed> {
        c.set_read_timeout(timeout).map_err(|e| (e, false))?;
        match payload {
            Some(d) => c.send_with_data(req, d),
            None => c.send(req),
        }
        .map_err(|e| (e, false))?;
        let (res, answered) = c.recv_tracked();
        let v = res.map_err(|e| (e, answered))?;
        let mut data = None;
        if let (Some(max), Ok(0)) = (data_max, v.result_code()) {
            match v.get("data") {
                Some(Value::Data(n)) => data = Some(c.read_data(*n, max).map_err(|e| (e, true))?),
                _ => return Err((Error::Protocol(format!("{} response without data payload", req.command)), true)),
            }
        }
        // a response with a non-zero result never carries data; the connection is reusable
        Ok((v, data))
    }

    fn check_allowed(req: &Request) -> Result<()> {
        if !is_read_only(req.command) || req.data_len.is_some() {
            return Err(Error::ReadOnly(req.command.to_string()));
        }
        Ok(())
    }

    fn check_kind(req: &Request, kind: Kind, has_data: bool) -> Result<()> {
        match kind {
            Kind::Write => {
                if !is_write(req.command) {
                    return Err(Error::NotAllowed(req.command.to_string()));
                }
                if has_data != PAYLOAD_COMMANDS.contains(&req.command) {
                    return Err(Error::NotAllowed(format!("{} (payload mismatch)", req.command)));
                }
                if !has_data && req.data_len.is_some() {
                    return Err(Error::NotAllowed(format!("{} (unexpected payload)", req.command)));
                }
                if req.command == "renamefolder" && req.num_param("folderid").is_none_or(|i| i == 0) {
                    return Err(Error::NotAllowed("renamefolder of the root folder".into()));
                }
                Ok(())
            }
            Kind::Delete => {
                if !is_delete(req.command) || req.data_len.is_some() {
                    return Err(Error::NotAllowed(req.command.to_string()));
                }
                // defence in depth: an explicit, non-root target id is required
                let id = match req.command {
                    "deletefile" => req.num_param("fileid"),
                    _ => req.num_param("folderid"),
                };
                if id.is_none_or(|i| i == 0) {
                    return Err(Error::NotAllowed(format!("{} without a non-root target id", req.command)));
                }
                Ok(())
            }
        }
    }

    /// Send a mutating request ([`WRITE_COMMANDS`]); non-zero `result` is *not* an error here.
    pub fn call_write_raw(&self, req: &Request) -> Result<Value> {
        self.mutate(req, Kind::Write, None)
    }

    /// Send a mutating request; non-zero `result` becomes [`Error::Api`].
    pub fn call_write(&self, req: &Request) -> Result<Value> {
        self.call_write_raw(req)?.check()
    }

    /// Send a mutating request followed by an upload payload (`uploadfile`,
    /// `upload_write`). `req.data_len` must equal `data.len()`.
    pub fn call_write_with_data(&self, req: &Request, data: &[u8]) -> Result<Value> {
        self.mutate(req, Kind::Write, Some(data))?.check()
    }

    /// Send a delete ([`DELETE_COMMANDS`]); requires an explicit [`DeleteGuard`].
    pub fn call_delete(&self, req: &Request, _guard: &DeleteGuard) -> Result<Value> {
        self.mutate(req, Kind::Delete, None)?.check()
    }

    fn mutate(&self, req: &Request, kind: Kind, data: Option<&[u8]>) -> Result<Value> {
        Self::check_kind(req, kind, data.is_some())?;
        let _serial = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut retries = Retries::new(&self.net, req.command);
        // The reply may take long (an upload being committed) and a mutation
        // that timed out cannot be repeated, so wait at least as long as before.
        let timeout = self.net.mutation_read_timeout();
        let mut allow_pooled = true;
        loop {
            self.pace();
            tracing::debug!(command = req.command, params = ?req.params, payload = data.map(<[u8]>::len), "api write");
            // Only failures to set up a connection are retried in here: nothing was sent.
            let (mut c, reused) = self.connection(allow_pooled, &mut retries)?;
            match Self::exchange(&mut c, req, data, None, timeout) {
                Ok((v, _)) => {
                    self.put_conn(c);
                    retries.succeeded();
                    return Ok(v);
                }
                // A stale keep-alive connection: no byte of a response arrived, so
                // the request was not answered. Never retry once the server replied
                // (even partially or undecodably): it may have executed the mutation.
                Err((e @ Error::Io(_), false)) if reused => {
                    tracing::debug!(command = req.command, error = %e, "pooled connection failed, retrying once on a new one");
                    allow_pooled = false;
                }
                Err((e, _)) => return Err(e),
            }
        }
    }

    /// Send a request and return the raw response (non-zero `result` is *not* an error here).
    pub fn call_raw(&self, req: &Request) -> Result<Value> {
        self.call_inner(req, None).map(|(v, _)| v)
    }

    /// Send a request; non-zero `result` becomes [`Error::Api`].
    pub fn call(&self, req: &Request) -> Result<Value> {
        self.call_raw(req)?.check()
    }

    /// Send a request whose successful response carries a `data` payload (readfile).
    pub fn call_with_data(&self, req: &Request) -> Result<(Value, Vec<u8>)> {
        let (v, d) = self.call_inner(req, Some(MAX_READ_CHUNK))?;
        let v = v.check()?;
        Ok((v, d.unwrap_or_default()))
    }

    fn call_inner(&self, req: &Request, data_max: Option<u64>) -> Result<(Value, Option<Vec<u8>>)> {
        Self::check_allowed(req)?;
        let mut retries = Retries::new(&self.net, req.command);
        let mut allow_pooled = true;
        loop {
            self.pace();
            tracing::debug!(command = req.command, params = ?req.params, retries = retries.used, "api call");
            let (mut c, reused) = self.connection(allow_pooled, &mut retries)?;
            match Self::exchange(&mut c, req, None, data_max, self.net.read_timeout) {
                Ok(r) => {
                    self.put_conn(c);
                    retries.succeeded();
                    return Ok(r);
                }
                // A stale keep-alive connection (closed by the server while idle):
                // go again on a new one, at once and outside the retry budget.
                Err((e @ Error::Io(_), false)) if reused => {
                    tracing::debug!(command = req.command, error = %e, "pooled connection failed, retrying on a new one");
                    allow_pooled = false;
                }
                Err((e, _)) if e.is_transient() && retries.wait(&e) => {}
                Err((e, _)) => return Err(retries.give_up(e)),
            }
        }
    }
}
