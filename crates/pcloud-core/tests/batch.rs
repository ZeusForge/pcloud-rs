//! batch-mv (plan parsing, dry run, apply, journal, resume after a crash),
//! manifest verification and batch hashing against the fake server.

mod common;

use common::*;
use pcloud_core::api::ApiClient;
use pcloud_core::batch::{default_journal_path, parse_plan, run_batch, BatchOptions, Journal, Outcome, Status};
use pcloud_core::ops::{parse_manifest, Client};
use pcloud_core::secret::AuthToken;
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn client(srv: &Arc<FakeServer>, dir: &tempfile::TempDir) -> Client {
    let api = ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()));
    Client::new(api, AuthToken::new(TOKEN.into()), pass_file(dir.path(), PASSPHRASE))
}

fn sha(b: &[u8]) -> String {
    pcloud_core::codec::hex_encode(&Sha256::digest(b))
}

const PLAN: &str = "# move test\n\
/Documents/hello.txt\t/Documents/Archive/hello.txt\n\
\n\
/Crypto Folder/tiny.txt\t/Crypto Folder/Sub folder/tiny moved.txt\n\
/Crypto Folder/empty\t/Crypto Folder/Sub folder/\n";

fn setup() -> (Arc<FakeServer>, tempfile::TempDir, Client) {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    c.mkdir("/Documents/Archive", false).unwrap();
    srv.clear_log();
    (srv, dir, c)
}

#[test]
fn plan_parsing() {
    let p = parse_plan(PLAN).unwrap();
    assert_eq!(p.len(), 3);
    assert_eq!((p[0].line, p[0].src.as_str(), p[0].dst.as_str()), (2, "/Documents/hello.txt", "/Documents/Archive/hello.txt"));
    assert_eq!(p[2].line, 5);
    assert!(parse_plan("/a\t/b\r\n").is_ok(), "CRLF tolerated");
    for bad in ["/a /b", "/a\t/b\t/c", "a\t/b", "/a\t../b", "/a\t/b\n/a\t/c", "/a\t/b\n/c\t/b", "/\t/x"] {
        assert!(parse_plan(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn dry_run_sends_no_writes() {
    let (srv, _dir, c) = setup();
    let plan = parse_plan(PLAN).unwrap();
    let r = run_batch(&c, &plan, BatchOptions::default(), None).unwrap();
    assert!(!r.applied && r.ok(), "{r:?}");
    assert!(r.entries.iter().all(|e| e.outcome == Outcome::WouldMove));
    assert_eq!(r.entries[2].to.as_deref(), Some("/Crypto Folder/Sub folder/empty"));
    assert!(srv.write_commands().is_empty());
    // a refused entry shows up as failed in the dry run, the others still get checked
    let bad = parse_plan("/Documents/hello.txt\t/Crypto Folder/x\n/Crypto Folder/tiny.txt\t/Crypto Folder/t2\n").unwrap();
    let r = run_batch(&c, &bad, BatchOptions::default(), None).unwrap();
    assert_eq!(r.entries[0].outcome, Outcome::Failed);
    assert!(r.entries[0].error.as_deref().unwrap().contains("cross-crypto"));
    assert_eq!(r.entries[1].outcome, Outcome::WouldMove);
    assert!(!r.ok());
    // --apply without a journal is refused
    assert!(run_batch(&c, &plan, BatchOptions { apply: true, replace: false }, None).is_err());
    assert!(srv.write_commands().is_empty());
}

#[test]
fn apply_journals_and_rerun_skips_completed() {
    let (srv, dir, c) = setup();
    let plan = parse_plan(PLAN).unwrap();
    let jp = dir.path().join("plan.journal.jsonl");
    let mut j = Journal::open(&jp).unwrap();
    let r = run_batch(&c, &plan, BatchOptions { apply: true, replace: false }, Some(&mut j)).unwrap();
    assert!(r.ok() && r.moved == 3, "{r:?}");
    assert_eq!(srv.write_commands(), vec!["renamefile"; 3]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&jp).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let lines: Vec<serde_json::Value> =
        std::fs::read_to_string(&jp).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines.iter().map(|l| l["status"].as_str().unwrap()).collect::<Vec<_>>(), ["start", "done", "start", "done", "start", "done"]);
    assert_eq!(lines[1]["id"], "file:50");
    assert_eq!(lines[5]["to"], "/Crypto Folder/Sub folder/empty");
    // final tree equals the plan
    let c2 = client(&srv, &dir);
    assert!(c2.resolve("/Documents/Archive/hello.txt").is_ok());
    assert_eq!(c2.hash_file(&c2.resolve("/Crypto Folder/Sub folder/tiny moved.txt").unwrap()).unwrap(), sha(&pattern(5, 100)));
    assert!(c2.resolve("/Crypto Folder/Sub folder/empty").is_ok());
    // re-run: everything skipped from the journal, nothing sent
    srv.clear_log();
    let mut j = Journal::open(&jp).unwrap();
    let r = run_batch(&c, &plan, BatchOptions { apply: true, replace: false }, Some(&mut j)).unwrap();
    assert!(r.ok());
    assert!(r.entries.iter().all(|e| e.outcome == Outcome::SkippedDone), "{r:?}");
    assert!(srv.write_commands().is_empty());
    assert_eq!(default_journal_path(std::path::Path::new("/x/plan.tsv")), std::path::PathBuf::from("/x/plan.tsv.journal.jsonl"));
}

#[test]
fn resume_from_partial_journal_after_crash() {
    let (srv, dir, c) = setup();
    let plan = parse_plan(PLAN).unwrap();
    let jp = dir.path().join("j.jsonl");
    // simulate: entry 1 done; entry 2 moved but crashed before "done"; entry 3 never started.
    {
        let mut j = Journal::open(&jp).unwrap();
        let r = run_batch(&c, &plan[..1], BatchOptions { apply: true, replace: false }, Some(&mut j)).unwrap();
        assert!(r.ok());
        let p2 = c.plan_move(&plan[1].src, &plan[1].dst, false).unwrap();
        j.append(pcloud_core::batch::Record {
            ts: 1,
            line: plan[1].line,
            src: plan[1].src.clone(),
            dst: plan[1].dst.clone(),
            status: Status::Start,
            id: Some("file:100".into()),
            to: Some(p2.dst.clone()),
            error: None,
        })
        .unwrap();
        c.execute_move(&p2).unwrap();
    }
    // plus a torn last line from the crash
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&jp).unwrap();
        f.write_all(b"{\"ts\":2,\"line\":5,\"src\":\"/Cry").unwrap();
    }
    srv.clear_log();
    let mut j = Journal::open(&jp).unwrap();
    let r = run_batch(&c, &plan, BatchOptions { apply: true, replace: false }, Some(&mut j)).unwrap();
    assert!(r.ok(), "{r:?}");
    let outcomes: Vec<_> = r.entries.iter().map(|e| e.outcome).collect();
    assert_eq!(outcomes, [Outcome::SkippedDone, Outcome::Recovered, Outcome::Moved]);
    assert_eq!(srv.write_commands(), vec!["renamefile"], "only the never-started entry is moved");
    // journal is still valid JSONL apart from the torn line, and now complete
    let j = Journal::load(&jp).unwrap();
    assert!(plan.iter().all(|e| j.is_done(e)));
    // started-but-not-moved: the move is redone
    let (srv, dir, c) = setup();
    let jp = dir.path().join("j2.jsonl");
    {
        let mut j = Journal::open(&jp).unwrap();
        let p0 = c.plan_move(&plan[0].src, &plan[0].dst, false).unwrap();
        j.append(pcloud_core::batch::Record {
            ts: 1,
            line: plan[0].line,
            src: plan[0].src.clone(),
            dst: plan[0].dst.clone(),
            status: Status::Start,
            id: Some("file:50".into()),
            to: Some(p0.dst),
            error: None,
        })
        .unwrap();
    }
    let mut j = Journal::open(&jp).unwrap();
    let r = run_batch(&c, &plan, BatchOptions { apply: true, replace: false }, Some(&mut j)).unwrap();
    assert_eq!(r.entries.iter().map(|e| e.outcome).collect::<Vec<_>>(), [Outcome::Moved; 3]);
    assert_eq!(srv.write_commands(), vec!["renamefile"; 3]);
}

#[test]
fn apply_stops_at_first_failure_and_resume_retries_it() {
    let (srv, dir, c) = setup();
    // entry 2 conflicts with an existing file
    let plan = parse_plan(
        "/Documents/hello.txt\t/Documents/Archive/hello.txt\n\
         /Crypto Folder/tiny.txt\t/Crypto Folder/two sectors.bin\n\
         /Crypto Folder/empty\t/Crypto Folder/Sub folder/empty\n",
    )
    .unwrap();
    let jp = dir.path().join("j.jsonl");
    let mut j = Journal::open(&jp).unwrap();
    let r = run_batch(&c, &plan, BatchOptions { apply: true, replace: false }, Some(&mut j)).unwrap();
    assert_eq!(r.entries.iter().map(|e| e.outcome).collect::<Vec<_>>(), [Outcome::Moved, Outcome::Failed, Outcome::NotRun]);
    assert!(r.entries[1].error.as_deref().unwrap().contains("already exists"));
    assert!(!r.ok());
    assert_eq!(srv.write_commands(), vec!["renamefile"]);
    // resume with --replace: entry 1 skipped, entry 2 retried and replaces, entry 3 runs
    let mut j = Journal::open(&jp).unwrap();
    let r = run_batch(&c, &plan, BatchOptions { apply: true, replace: true }, Some(&mut j)).unwrap();
    assert_eq!(r.entries.iter().map(|e| e.outcome).collect::<Vec<_>>(), [Outcome::SkippedDone, Outcome::Moved, Outcome::Moved]);
    assert_eq!(c.hash_file(&c.resolve("/Crypto Folder/two sectors.bin").unwrap()).unwrap(), sha(&pattern(5, 100)));
}

#[test]
fn manifest_parsing() {
    let h1 = "a".repeat(64);
    let h2 = "B".repeat(64);
    let text = format!(
        "# comment\n\n{h1}  /Documents/hello.txt\n{h1} *rel/path.bin\n\\{h1}  /odd\\\\name\\nx\n/tsv/a b\t{h2}\n/tsv/c\t42\t{h1}\r\n"
    );
    let m = parse_manifest(&text, "/Crypto Folder").unwrap();
    let paths: Vec<_> = m.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/Documents/hello.txt", "/Crypto Folder/rel/path.bin", "/odd\\name\nx", "/tsv/a b", "/tsv/c"]);
    assert_eq!(m[3].sha256, "b".repeat(64), "normalised to lowercase");
    assert_eq!(m[0].line, 3);
    for bad in ["xyz  /a", &format!("{h1} /a"), &format!("{}  /a", &h1[..63]), "/a\tnothex", &format!("{h1}  "), "ü".repeat(40).as_str()] {
        assert!(parse_manifest(bad, "/").is_err(), "{bad:?}");
    }
    assert!(parse_manifest("", "relative").is_err());
}

#[test]
fn verify_manifest_with_bounded_concurrency() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let mut items: Vec<(String, String)> = {
        let st = srv.state.lock().unwrap();
        let mut v = vec![("/Documents/hello.txt".to_string(), sha(&st.files[&50].plain))];
        for &(id, n, _) in ENC_FILE_SIZES {
            v.push((format!("/Crypto Folder/{n}"), sha(&st.files[&id].plain)));
        }
        v
    };
    for conc in [0, 1, 3, 100] {
        let res = c.verify(&items, conc);
        assert_eq!(res.len(), items.len());
        assert!(res.iter().all(|r| r.ok && r.error.is_none()), "conc {conc}: {res:?}");
        assert!(res.iter().zip(&items).all(|(r, (p, _))| &r.path == p), "order preserved");
    }
    items.push(("/Documents/plain big.bin".into(), "0".repeat(64)));
    items.push(("/Documents/missing.bin".into(), "0".repeat(64)));
    items.push(("/Documents".into(), "0".repeat(64)));
    let res = c.verify(&items, 4);
    let bad: Vec<_> = res.iter().filter(|r| !r.ok).collect();
    assert_eq!(bad.len(), 3);
    assert!(bad[0].actual.is_some() && bad[0].error.is_none(), "mismatch reports the actual hash");
    assert!(bad[1].error.as_deref().unwrap().contains("not found"));
    assert!(bad[2].error.is_some());
    assert!(srv.write_commands().is_empty(), "verify is read-only");
}

/// Every test file with its SHA-256, then three paths that cannot be hashed.
fn hash_list(srv: &Arc<FakeServer>) -> (Vec<(String, String)>, Vec<String>) {
    let st = srv.state.lock().unwrap();
    let mut good = vec![("/Documents/hello.txt".to_string(), sha(&st.files[&50].plain))];
    for &(id, n, _) in ENC_FILE_SIZES {
        good.push((format!("/Crypto Folder/{n}"), sha(&st.files[&id].plain)));
    }
    let mut paths: Vec<String> = good.iter().map(|(p, _)| p.clone()).collect();
    paths.extend(["/Documents/missing.bin", "/Documents", "no/leading/slash"].map(String::from));
    (good, paths)
}

#[test]
fn hash_each_hashes_a_list_in_one_client() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let (good, paths) = hash_list(&srv);
    for conc in [0, 1, 3, 100] {
        let mut got = Vec::new();
        let taken = c.hash_each(paths.iter().cloned(), conc, |r| got.push(r));
        assert_eq!((taken, got.len()), (paths.len(), paths.len()), "conc {conc}");
        if conc <= 1 {
            let order: Vec<&String> = got.iter().map(|r| &r.path).collect();
            assert_eq!(order, paths.iter().collect::<Vec<_>>(), "one file in flight keeps the order of the list");
        }
        // every path is answered exactly once, whatever the order
        got.sort_by_key(|r| paths.iter().position(|p| *p == r.path).unwrap());
        for (r, (p, h)) in got.iter().zip(&good) {
            assert_eq!((&r.path, r.sha256.as_ref(), r.error.as_ref()), (p, Some(h), None), "conc {conc}");
            assert!(r.size.is_some());
        }
        let bad = &got[good.len()..];
        assert!(bad.iter().all(|r| r.sha256.is_none() && r.size.is_none() && r.error.is_some()), "{bad:?}");
        assert!(bad[0].error.as_deref().unwrap().contains("not found"), "{bad:?}");
        assert!(bad[1].error.as_deref().unwrap().contains("is a folder"), "{bad:?}");
    }
    assert_eq!(c.hash_one(&good[0].0).sha256.as_ref(), Some(&good[0].1));
    assert!(srv.write_commands().is_empty(), "hashing is read-only");
    // An empty list is fine.
    assert_eq!(c.hash_each(std::iter::empty(), 4, |_| panic!("nothing to report")), 0);
    // The point of the batch: all those files over a handful of connections
    // (at most 4 in flight, so at most 4 connections at a time are needed).
    let connections = srv.state.lock().unwrap().hosts.len();
    assert!(connections <= 8, "{connections} connections for {} files, hashed 4 times", paths.len());
}

#[test]
fn hash_each_reads_its_list_as_it_goes() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let (good, _) = hash_list(&srv);
    // The list is a stream: its second path is written only after the first
    // result was read, as a program on the other end of a pipe would do.
    let (reported, first_result) = std::sync::mpsc::channel::<String>();
    let mut stage = 0;
    let first = good[0].0.clone();
    let second = good[1].0.clone();
    let paths = std::iter::from_fn(move || {
        stage += 1;
        match stage {
            1 => Some(first.clone()),
            2 => {
                let seen = first_result.recv_timeout(std::time::Duration::from_secs(60)).expect("the first result before the second path");
                assert_eq!(seen, first);
                Some(second.clone())
            }
            _ => None,
        }
    });
    let mut got = Vec::new();
    let taken = c.hash_each(paths, 4, |r| {
        let _ = reported.send(r.path.clone());
        got.push(r);
    });
    assert_eq!(taken, 2);
    assert_eq!(got.iter().map(|r| r.sha256.clone().unwrap()).collect::<Vec<_>>(), [good[0].1.clone(), good[1].1.clone()]);
}
