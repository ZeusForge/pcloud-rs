//! Manifest verification: compare remote plaintext SHA-256 against expected
//! values with bounded concurrency (reads only). Also the batch form of
//! `hash`: the SHA-256 of a list of files in one process.

use super::Client;
use crate::error::{Error, Result};
use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Default and maximum number of concurrent verifications (reads ≤ 4,
/// matching the API connection pool).
pub const DEFAULT_CONCURRENCY: usize = 4;
pub const MAX_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub line: usize,
    pub path: String,
    /// Lowercase hex SHA-256.
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub path: String,
    pub expected: String,
    pub actual: Option<String>,
    pub ok: bool,
    pub error: Option<String>,
}

/// The SHA-256 of one remote file, or the reason it could not be computed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HashResult {
    pub path: String,
    /// Lowercase hex SHA-256 of the plaintext.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Size of the plaintext in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Undo sha256sum's escaping of names containing `\` or newline.
fn unescape(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                _ => return Err(Error::Invalid("bad escape in manifest path".into())),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn join_base(base: &str, p: &str) -> String {
    if p.starts_with('/') {
        return p.to_string();
    }
    let p = p.strip_prefix("./").unwrap_or(p);
    format!("{}/{}", base.trim_end_matches('/'), p)
}

/// Parse a manifest. Accepted line formats (blank lines and `#` comments are skipped):
///
/// * `sha256sum` output: `<64 hex>  <path>` or `<64 hex> *<path>` (with `\`-escaped names);
/// * TSV: `<path>\t<sha256>` or `<path>\t<size>\t<sha256>`.
///
/// Relative paths are joined to `base` (an absolute remote folder).
pub fn parse_manifest(text: &str, base: &str) -> Result<Vec<ManifestEntry>> {
    if !base.starts_with('/') {
        return Err(Error::Invalid("manifest base must be an absolute remote path".into()));
    }
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.strip_suffix('\r').unwrap_or(raw);
        if l.trim().is_empty() || l.trim_start().starts_with('#') {
            continue;
        }
        let bad = || Error::Invalid(format!("manifest line {line}: expected `sha256  path` or `path<TAB>sha256`"));
        let (sha, path) = if l.contains('\t') {
            let f: Vec<&str> = l.split('\t').collect();
            match f.as_slice() {
                [p, h] if is_sha256(h) => (h.to_string(), p.to_string()),
                [p, s, h] if is_sha256(h) && s.parse::<u64>().is_ok() => (h.to_string(), p.to_string()),
                _ => return Err(bad()),
            }
        } else {
            let (escaped, rest) = match l.strip_prefix('\\') {
                Some(r) => (true, r),
                None => (false, l),
            };
            // `get` keeps this panic-free on non-ASCII input
            let (Some(h), Some(sep), Some(p)) = (rest.get(..64), rest.get(64..66), rest.get(66..)) else {
                return Err(bad());
            };
            if !is_sha256(h) || !(sep == "  " || sep == " *") {
                return Err(bad());
            }
            (h.to_string(), if escaped { unescape(p)? } else { p.to_string() })
        };
        if path.is_empty() {
            return Err(bad());
        }
        out.push(ManifestEntry { line, path: join_base(base, &path), sha256: sha.to_ascii_lowercase() });
    }
    Ok(out)
}

impl Client {
    /// Verify one remote file against an expected SHA-256.
    pub fn verify_one(&self, path: &str, expected: &str) -> VerifyResult {
        let r = self.resolve(path).and_then(|e| {
            if e.is_folder {
                Err(Error::Invalid(format!("{path} is a folder")))
            } else {
                self.hash_file(&e)
            }
        });
        match r {
            Ok(h) => VerifyResult {
                path: path.to_string(),
                expected: expected.to_string(),
                ok: h.eq_ignore_ascii_case(expected),
                actual: Some(h),
                error: None,
            },
            Err(e) => VerifyResult { path: path.to_string(), expected: expected.to_string(), actual: None, ok: false, error: Some(e.to_string()) },
        }
    }

    /// Verify `(path, sha256)` pairs with at most `concurrency` (clamped to
    /// 1..=[`MAX_CONCURRENCY`]) files in flight. Results keep the input order.
    pub fn verify(&self, items: &[(String, String)], concurrency: usize) -> Vec<VerifyResult> {
        let workers = concurrency.clamp(1, MAX_CONCURRENCY).min(items.len().max(1));
        tracing::info!(files = items.len(), workers, "verifying");
        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<Option<VerifyResult>>> = Mutex::new(vec![None; items.len()]);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((path, sha)) = items.get(i) else { break };
                    let r = self.verify_one(path, sha);
                    tracing::debug!(index = i, ok = r.ok, "verified");
                    results.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(r);
                });
            }
        });
        results
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .into_iter()
            .zip(items)
            .map(|(r, (p, h))| {
                r.unwrap_or_else(|| VerifyResult {
                    path: p.clone(),
                    expected: h.clone(),
                    actual: None,
                    ok: false,
                    error: Some("worker did not finish".into()),
                })
            })
            .collect()
    }
}

impl Client {
    /// The SHA-256 of the plaintext of the remote file at `path`.
    pub fn hash_one(&self, path: &str) -> HashResult {
        let hashed = self.resolve(path).and_then(|e| {
            if e.is_folder {
                return Err(Error::Invalid(format!("{path} is a folder")));
            }
            Ok((self.hash_file(&e)?, e.size))
        });
        match hashed {
            Ok((sha256, size)) => HashResult { path: path.to_string(), sha256: Some(sha256), size, error: None },
            Err(e) => HashResult { path: path.to_string(), sha256: None, size: None, error: Some(e.to_string()) },
        }
    }

    /// Hash every file named by `paths` with this one client, with at most
    /// `concurrency` (clamped to 1..=[`MAX_CONCURRENCY`]) files in flight
    /// over its kept-open connections. Returns how many paths were taken.
    ///
    /// `paths` is read as the work proceeds and never ahead of it, so it may
    /// be a stream that is still being written. Each result is handed to
    /// `emit` as soon as its file is done: in the order of `paths` with one
    /// file in flight, in the order of completion otherwise.
    pub fn hash_each<I, F>(&self, paths: I, concurrency: usize, emit: F) -> usize
    where
        I: Iterator<Item = String> + Send,
        F: FnMut(HashResult) + Send,
    {
        let workers = concurrency.clamp(1, MAX_CONCURRENCY);
        tracing::info!(workers, "hashing a list of files");
        let source = Mutex::new(paths.fuse());
        let sink = Mutex::new((emit, 0usize));
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    // the list is locked only while the next path is taken from it
                    let next = source.lock().unwrap_or_else(|e| e.into_inner()).next();
                    let Some(path) = next else { break };
                    let r = self.hash_one(&path);
                    tracing::debug!(ok = r.error.is_none(), "hashed");
                    let mut sink = sink.lock().unwrap_or_else(|e| e.into_inner());
                    (sink.0)(r);
                    sink.1 += 1;
                });
            }
        });
        sink.into_inner().unwrap_or_else(|e| e.into_inner()).1
    }
}
