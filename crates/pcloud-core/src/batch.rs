//! Bulk moves: `plan.tsv` parsing, an append-only JSONL journal (fsync per
//! record, mode 0600), dry-run by default, and resume.
//!
//! Plan format: one `src<TAB>dst` per line, absolute remote paths; blank lines
//! and lines starting with `#` are ignored. Duplicate sources or destinations
//! are rejected before anything runs.
//!
//! Journal records (one JSON object per line):
//! `{"ts":…, "line":n, "src":…, "dst":…, "status":"start"|"done"|"failed", "id":"file:123", "to":…, "error":…}`
//! An entry is complete when its last record for the `(src, dst)` pair is
//! `done`. On resume, completed entries are skipped. An entry whose last record
//! is `start` (crash mid-move) is reconciled: if the source still exists with
//! the journaled id the move is redone; if the journaled destination holds that
//! id the move is recorded as done; anything else is reported as a failure.

use crate::error::{Error, Result};
use crate::meta::EntryId;
use crate::ops::{split_path, Client, MovePlan};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanEntry {
    pub line: usize,
    pub src: String,
    pub dst: String,
}

/// Parse a TSV plan.
pub fn parse_plan(text: &str) -> Result<Vec<PlanEntry>> {
    let mut out = Vec::new();
    let mut srcs = HashSet::new();
    let mut dsts = HashSet::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.strip_suffix('\r').unwrap_or(raw);
        if l.trim().is_empty() || l.trim_start().starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split('\t').collect();
        let [src, dst] = f.as_slice() else {
            return Err(Error::Invalid(format!("plan line {line}: expected exactly `src<TAB>dst`")));
        };
        for p in [src, dst] {
            split_path(p).map_err(|e| Error::Invalid(format!("plan line {line}: {e}")))?;
        }
        if split_path(src)?.is_empty() {
            return Err(Error::Invalid(format!("plan line {line}: cannot move the root folder")));
        }
        if !srcs.insert(src.to_string()) {
            return Err(Error::Invalid(format!("plan line {line}: duplicate source {src}")));
        }
        if !dsts.insert(dst.to_string()) {
            return Err(Error::Invalid(format!("plan line {line}: duplicate destination {dst}")));
        }
        out.push(PlanEntry { line, src: src.to_string(), dst: dst.to_string() });
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Start,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub ts: u64,
    pub line: usize,
    pub src: String,
    pub dst: String,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Final destination path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn id_string(id: EntryId) -> String {
    match id {
        EntryId::File(f) => format!("file:{}", f.0),
        EntryId::Folder(f) => format!("folder:{}", f.0),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Append-only JSONL journal.
pub struct Journal {
    path: PathBuf,
    file: Option<std::fs::File>,
    /// Last record per (src, dst).
    last: HashMap<(String, String), Record>,
}

impl Journal {
    /// Read an existing journal (if any) without opening it for writing.
    pub fn load(path: &Path) -> Result<Journal> {
        let mut last = HashMap::new();
        match std::fs::File::open(path) {
            Ok(f) => {
                for (i, l) in std::io::BufReader::new(f).lines().enumerate() {
                    let l = l?;
                    if l.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Record>(&l) {
                        Ok(r) => {
                            last.insert((r.src.clone(), r.dst.clone()), r);
                        }
                        // a torn final line from a crash mid-write is ignored
                        Err(e) => tracing::warn!(line = i + 1, "ignoring unreadable journal line: {e}"),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(Journal { path: path.to_path_buf(), file: None, last })
    }

    /// Open for appending (created 0600 if missing).
    pub fn open(path: &Path) -> Result<Journal> {
        let mut j = Self::load(path)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let f = opts.open(path)?;
        // a torn last line must not glue onto the next record
        if f.metadata()?.len() > 0 {
            let content = std::fs::read(path)?;
            if content.last() != Some(&b'\n') {
                (&f).write_all(b"\n")?;
            }
        }
        j.file = Some(f);
        Ok(j)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn last(&self, e: &PlanEntry) -> Option<&Record> {
        self.last.get(&(e.src.clone(), e.dst.clone()))
    }

    pub fn is_done(&self, e: &PlanEntry) -> bool {
        self.last(e).is_some_and(|r| r.status == Status::Done)
    }

    pub fn append(&mut self, r: Record) -> Result<()> {
        let f = self.file.as_mut().ok_or_else(|| Error::Invalid("journal not opened for writing".into()))?;
        let mut line = serde_json::to_vec(&r).map_err(|e| Error::Invalid(e.to_string()))?;
        line.push(b'\n');
        f.write_all(&line)?;
        f.sync_data()?;
        self.last.insert((r.src.clone(), r.dst.clone()), r);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Dry run: the move is valid now.
    WouldMove,
    /// Dry run / apply: source and destination are already the same entry.
    Noop,
    Moved,
    /// Completed in an earlier run (journal).
    SkippedDone,
    /// A crashed earlier attempt had in fact completed.
    Recovered,
    Failed,
    /// Not attempted because an earlier entry failed.
    NotRun,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryReport {
    pub line: usize,
    pub src: String,
    pub dst: String,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchReport {
    pub applied: bool,
    pub total: usize,
    pub moved: usize,
    pub skipped: usize,
    pub failed: usize,
    pub entries: Vec<EntryReport>,
}

impl BatchReport {
    pub fn ok(&self) -> bool {
        self.failed == 0 && self.entries.iter().all(|e| e.outcome != Outcome::NotRun)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BatchOptions {
    pub apply: bool,
    pub replace: bool,
}

fn report(e: &PlanEntry, outcome: Outcome, to: Option<String>, error: Option<String>) -> EntryReport {
    EntryReport { line: e.line, src: e.src.clone(), dst: e.dst.clone(), outcome, to, error }
}

fn record(e: &PlanEntry, status: Status, plan: Option<&MovePlan>, error: Option<String>) -> Record {
    Record {
        ts: now(),
        line: e.line,
        src: e.src.clone(),
        dst: e.dst.clone(),
        status,
        id: plan.map(|p| id_string(p.entry.id)),
        to: plan.map(|p| p.dst.clone()),
        error,
    }
}

/// Reconcile an entry whose last journal record is `start`.
fn reconcile(c: &Client, e: &PlanEntry, r: &Record) -> Result<Option<String>> {
    let (Some(id), Some(to)) = (&r.id, &r.to) else { return Ok(None) };
    if let Ok(s) = c.resolve(&e.src) {
        if &id_string(s.id) == id {
            return Ok(None); // not moved yet: redo
        }
    }
    match c.resolve(to) {
        Ok(d) if &id_string(d.id) == id => Ok(Some(to.clone())),
        _ => Err(Error::Invalid(format!(
            "interrupted earlier attempt: neither {} nor {to} holds {id}; check manually",
            e.src
        ))),
    }
}

/// Run (or dry-run) a plan. With `apply`, a journal is required, every move is
/// journaled (`start` before, `done`/`failed` after) and the run stops at the
/// first failure. Without `apply`, nothing is sent except reads.
pub fn run_batch(c: &Client, plan: &[PlanEntry], opts: BatchOptions, mut journal: Option<&mut Journal>) -> Result<BatchReport> {
    if opts.apply && journal.as_ref().is_none_or(|j| j.file.is_none()) {
        return Err(Error::Invalid("--apply needs a writable journal".into()));
    }
    let mut entries = Vec::with_capacity(plan.len());
    let mut stopped = false;
    for e in plan {
        if stopped {
            entries.push(report(e, Outcome::NotRun, None, None));
            continue;
        }
        let last = journal.as_ref().and_then(|j| j.last(e).cloned());
        if let Some(r) = last.as_ref().filter(|r| r.status == Status::Done) {
            entries.push(report(e, Outcome::SkippedDone, r.to.clone(), None));
            continue;
        }
        if let Some(r) = last.as_ref().filter(|r| r.status == Status::Start) {
            match reconcile(c, e, r) {
                Ok(Some(to)) => {
                    if let Some(j) = journal.as_deref_mut().filter(|_| opts.apply) {
                        let mut d = r.clone();
                        d.ts = now();
                        d.status = Status::Done;
                        j.append(d)?;
                    }
                    entries.push(report(e, Outcome::Recovered, Some(to), None));
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    entries.push(report(e, Outcome::Failed, r.to.clone(), Some(err.to_string())));
                    stopped = opts.apply;
                    continue;
                }
            }
        }
        let p = match c.plan_move(&e.src, &e.dst, opts.replace) {
            Ok(p) => p,
            Err(err) => {
                if opts.apply {
                    if let Some(j) = journal.as_deref_mut() {
                        j.append(record(e, Status::Failed, None, Some(err.to_string())))?;
                    }
                    stopped = true;
                }
                entries.push(report(e, Outcome::Failed, None, Some(err.to_string())));
                continue;
            }
        };
        if !opts.apply {
            entries.push(report(e, if p.noop { Outcome::Noop } else { Outcome::WouldMove }, Some(p.dst.clone()), None));
            continue;
        }
        let j = journal.as_deref_mut().ok_or_else(|| Error::Invalid("journal missing".into()))?;
        j.append(record(e, Status::Start, Some(&p), None))?;
        match c.execute_move(&p) {
            Ok(o) => {
                j.append(record(e, Status::Done, Some(&p), None))?;
                entries.push(report(e, if o.noop { Outcome::Noop } else { Outcome::Moved }, Some(o.dst), None));
            }
            Err(err) => {
                j.append(record(e, Status::Failed, Some(&p), Some(err.to_string())))?;
                entries.push(report(e, Outcome::Failed, Some(p.dst.clone()), Some(err.to_string())));
                stopped = true;
            }
        }
    }
    let count = |o: &[Outcome]| entries.iter().filter(|e| o.contains(&e.outcome)).count();
    Ok(BatchReport {
        applied: opts.apply,
        total: plan.len(),
        moved: count(&[Outcome::Moved, Outcome::Recovered]),
        skipped: count(&[Outcome::SkippedDone, Outcome::Noop]),
        failed: count(&[Outcome::Failed]),
        entries,
    })
}

/// Default journal path for a plan: `<plan>.journal.jsonl`.
pub fn default_journal_path(plan: &Path) -> PathBuf {
    let mut s = plan.as_os_str().to_os_string();
    s.push(".journal.jsonl");
    PathBuf::from(s)
}
