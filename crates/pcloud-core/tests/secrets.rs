//! Secret hygiene: with debug tracing enabled for a full login + unlock +
//! download, no token, password, passphrase or 2FA code appears in the log
//! output, and Debug impls redact.

mod common;

use common::*;
use pcloud_core::api::ApiClient;
use pcloud_core::auth::{self, Identity, LoginOutcome};
use pcloud_core::ops::Client;
use pcloud_core::secret::{load_passphrase_file, passphrase_from_bytes, AuthToken, Password, SecretString};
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

#[test]
fn debug_trace_contains_no_secrets() {
    let cap = Capture::default();
    let writer = cap.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(sub, || {
        let srv = FakeServer::with(Behaviour { require_tfa: true, ..Default::default() });
        let api = ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()));
        let id = Identity::new("00112233445566778899aabbccddeeff".into());
        let LoginOutcome::NeedTfa { token, .. } =
            auth::login_password(&api, &id, USERNAME, &Password::new(PASSWORD.as_bytes().to_vec())).unwrap()
        else {
            panic!()
        };
        let s = auth::tfa_login(&api, &id, &token, &SecretString::new(TFA_CODE.into()), false, false).unwrap();
        tracing::debug!(session = ?s, "session");
        let dir = tempfile::tempdir().unwrap();
        let c = Client::new(api, s.auth, pass_file(dir.path(), PASSPHRASE));
        let e = c.resolve("/Crypto Folder/tiny.txt").unwrap();
        c.hash_file(&e).unwrap();
        tracing::debug!(entry = ?e, "entry");
    });
    let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("api call"), "trace capture did not work:\n{log}");
    for secret in [TOKEN, PASSWORD, PASSPHRASE, TFA_TOKEN, TFA_CODE, "fake test", "FAKE-"] {
        assert!(!log.contains(secret), "secret {secret:?} leaked into trace output");
    }
}

#[test]
fn debug_impls_redact() {
    let t = AuthToken::new(TOKEN.into());
    let p = Password::new(PASSWORD.as_bytes().to_vec());
    for s in [format!("{t:?}"), format!("{p:?}")] {
        assert!(s.contains("REDACTED"));
        assert!(!s.contains(TOKEN) && !s.contains(PASSWORD));
    }
}

#[test]
fn passphrase_file_handling() {
    let dir = tempfile::tempdir().unwrap();
    let p = pass_file(dir.path(), "abc\r\n");
    let (pp, warnings) = load_passphrase_file(&p).unwrap();
    assert_eq!(pp.expose(), b"abc");
    assert!(warnings.is_empty(), "{warnings:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (_, warnings) = load_passphrase_file(&p).unwrap();
        assert!(!warnings.is_empty());
        assert!(warnings.iter().all(|w| !w.contains("abc")));
    }
    #[cfg(not(unix))]
    let _ = warnings;
    assert!(passphrase_from_bytes(b"\n").is_err());
    assert!(passphrase_from_bytes(b"a\0b").is_err());
    assert_eq!(passphrase_from_bytes(b"two\nlines\n").unwrap().expose(), b"two\nlines");
    let big = dir.path().join("big");
    std::fs::write(&big, vec![b'a'; 10_000]).unwrap();
    assert!(load_passphrase_file(&big).is_err());
}
