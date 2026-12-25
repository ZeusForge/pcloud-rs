//! Secret hygiene: with TRACE logging, crypto mkdir, upload,
//! overwrite, move, batch journal and delete never log the token, passphrase,
//! generated keys (raw or RSA-wrapped), plaintext content or plaintext names
//! of encrypted entries' ciphertext keys.

mod common;

use common::*;
use pcloud_core::api::{ApiClient, DeleteGuard};
use pcloud_core::batch::{parse_plan, run_batch, BatchOptions, Journal};
use pcloud_core::ops::Client;
use pcloud_core::secret::AuthToken;
use std::io::Write;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const CONTENT: &[u8] = b"TOP-SECRET-FILE-CONTENT-0123456789";

#[test]
fn trace_of_write_operations_contains_no_secrets() {
    let cap = Capture::default();
    let writer = cap.clone();
    let sub = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_writer(move || writer.clone()).with_ansi(false).finish();
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("journal.jsonl");
    tracing::subscriber::with_default(sub, || {
        let api = ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()));
        let c = Client::new(api, AuthToken::new(TOKEN.into()), pass_file(dir.path(), PASSPHRASE));
        let m = c.mkdir("/Crypto Folder/Secret Plans/inner", true).unwrap();
        tracing::debug!(created = ?m, "mkdir");
        let parent = c.resolve("/Crypto Folder/Secret Plans").unwrap();
        let o = c.write_file_bytes(&parent, "a.txt", CONTENT, false).unwrap();
        tracing::debug!(outcome = ?o, "put");
        c.write_file_bytes(&parent, "a.txt", CONTENT, true).unwrap();
        let big = pattern((8 << 20) + 5000, 3);
        c.write_file_bytes(&parent, "big.bin", &big, false).unwrap();
        let plan = parse_plan("/Crypto Folder/Secret Plans/a.txt\t/Crypto Folder/Secret Plans/inner/b.txt\n").unwrap();
        let mut j = Journal::open(&journal_path).unwrap();
        let r = run_batch(&c, &plan, BatchOptions { apply: true, replace: false }, Some(&mut j)).unwrap();
        assert!(r.ok());
        let mv = c.plan_move("/Crypto Folder/Secret Plans/inner/b.txt", "/Crypto Folder/Secret Plans/c.txt", false).unwrap();
        tracing::debug!(plan = ?mv, "plan");
        c.execute_move(&mv).unwrap();
        c.rm("/Crypto Folder/Secret Plans/c.txt", &DeleteGuard::confirmed()).unwrap();
        let ctx = c.ensure_unlocked().unwrap();
        let nk = ctx.new_file_key().unwrap();
        tracing::debug!(key = ?nk, ctx = ?ctx, "keys");
    });
    let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("api write"), "trace capture did not work:\n{log}");
    let mut secrets: Vec<String> = vec![TOKEN.into(), PASSPHRASE.into(), "FAKE-".into(), String::from_utf8(CONTENT.to_vec()).unwrap()];
    // every `key` param that went over the wire (RSA-wrapped new keys) must not be logged either
    for r in srv.state.lock().unwrap().log.iter() {
        if let Some(k) = r.param("key").and_then(|v| v.as_str()) {
            secrets.push(k[..32].to_string());
        }
    }
    assert!(secrets.len() > 4, "expected key params in the server log");
    for s in &secrets {
        assert!(!log.contains(s.as_str()), "secret {s:?} leaked into trace output");
    }
    // the journal holds paths and ids only
    let j = std::fs::read_to_string(&journal_path).unwrap();
    for s in &secrets {
        assert!(!j.contains(s.as_str()), "secret leaked into journal");
    }
}
