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
//! Mutations are serialised (one at a time per client) and are retried at
//! most once: only when a *reused* pooled connection failed with an I/O or TLS
//! error before a single response byte arrived (the stale keep-alive case).
//! A failure on a fresh connection, or after any part of a reply, is reported
//! as is, because the server may already have executed the mutation.

use crate::error::{Error, Result};
use crate::proto::{Request, Value};
use crate::transport::{Conn, Connector, DEFAULT_HOST};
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

const MAX_TRIES: u32 = 3;
const MAX_POOL: usize = 4;
/// Largest readfile payload accepted per request.
pub const MAX_READ_CHUNK: u64 = 16 << 20;

pub struct ApiClient {
    connector: Box<dyn Connector>,
    host: Mutex<String>,
    pool: Mutex<Vec<Conn>>,
    min_interval: Option<Duration>,
    last_call: Mutex<Option<Instant>>,
    /// Serialises mutations (mutation concurrency 1).
    write_lock: Mutex<()>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Write,
    Delete,
}

impl ApiClient {
    pub fn new(connector: Box<dyn Connector>, host: Option<String>) -> Self {
        ApiClient {
            connector,
            host: Mutex::new(host.unwrap_or_else(|| DEFAULT_HOST.to_string())),
            pool: Mutex::new(Vec::new()),
            min_interval: None,
            last_call: Mutex::new(None),
            write_lock: Mutex::new(()),
        }
    }

    /// Limit to at most `per_sec` requests per second (0 = unlimited).
    pub fn with_rate_limit(mut self, per_sec: u32) -> Self {
        self.min_interval = (per_sec > 0).then(|| Duration::from_secs_f64(1.0 / f64::from(per_sec)));
        self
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

    fn get_conn(&self) -> Result<Conn> {
        self.get_conn_ex(true).map(|(c, _)| c)
    }

    /// Returns the connection and whether it was reused from the pool.
    fn get_conn_ex(&self, allow_pooled: bool) -> Result<(Conn, bool)> {
        let host = self.host();
        if allow_pooled {
            if let Some(c) = {
                let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                let pos = p.iter().position(|c| c.host == host);
                pos.map(|i| p.swap_remove(i))
            } {
                return Ok((c, true));
            }
        }
        Ok((Conn::new(self.connector.connect(&host)?, host), false))
    }

    fn put_conn(&self, c: Conn) {
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if p.len() < MAX_POOL && c.host == self.host() {
            p.push(c);
        }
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
        let mut allow_pooled = true;
        loop {
            self.pace();
            tracing::debug!(command = req.command, params = ?req.params, payload = data.map(<[u8]>::len), "api write");
            let (mut c, reused) = self.get_conn_ex(allow_pooled)?;
            let sent = match data {
                Some(d) => c.send_with_data(req, d),
                None => c.send(req),
            };
            let (res, answered) = match sent {
                Ok(()) => c.recv_tracked(),
                Err(e) => (Err(e), false),
            };
            match res {
                Ok(v) => {
                    self.put_conn(c);
                    return Ok(v);
                }
                // A stale keep-alive connection: no byte of a response arrived, so
                // the request was not answered. Never retry once the server replied
                // (even partially or undecodably): it may have executed the mutation.
                Err(e @ (Error::Io(_) | Error::Tls(_))) if reused && !answered => {
                    tracing::debug!(command = req.command, error = %e, "pooled connection failed, retrying once on a fresh one");
                    allow_pooled = false;
                }
                Err(e) => return Err(e),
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
        let mut tries = 0;
        loop {
            tries += 1;
            self.pace();
            tracing::debug!(command = req.command, params = ?req.params, try_ = tries, "api call");
            match self.try_once(req, data_max) {
                Ok(r) => return Ok(r),
                Err(e) if e.is_transient() && tries < MAX_TRIES => {
                    tracing::debug!(command = req.command, error = %e, "transient error, retrying");
                    std::thread::sleep(Duration::from_millis(250 * u64::from(tries)));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn try_once(&self, req: &Request, data_max: Option<u64>) -> Result<(Value, Option<Vec<u8>>)> {
        let mut c = self.get_conn()?;
        c.send(req)?;
        let v = c.recv()?;
        let mut data = None;
        if let (Some(max), Ok(0)) = (data_max, v.result_code()) {
            match v.get("data") {
                Some(Value::Data(n)) => data = Some(c.read_data(*n, max)?),
                _ => return Err(Error::Protocol(format!("{} response without data payload", req.command))),
            }
        }
        // a response with a non-zero result never carries data; connection is reusable
        self.put_conn(c);
        Ok((v, data))
    }
}
