//! End-to-end flows against the fake binapi server: auth, listing (plain and
//! Crypto Folder), path resolution, reads, hashing, integrity, read-only guard.

mod common;

use common::*;
use pcloud_core::api::{ApiClient, READ_ONLY_COMMANDS};
use pcloud_core::auth::{self, Identity, LoginOutcome};
use pcloud_core::ops::{split_path, Client};
use pcloud_core::proto::Request;
use pcloud_core::secret::{AuthToken, Password, SecretString};
use pcloud_core::{CryptoError, Error};
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn api(srv: &Arc<FakeServer>) -> ApiClient {
    ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()))
}

fn ident() -> Identity {
    Identity::new("00112233445566778899aabbccddeeff".into())
}

fn client(srv: &Arc<FakeServer>, dir: &tempfile::TempDir) -> Client {
    Client::new(api(srv), AuthToken::new(TOKEN.into()), pass_file(dir.path(), &format!("{PASSPHRASE}\n")))
}

fn password() -> Password {
    Password::new(PASSWORD.as_bytes().to_vec())
}

fn param<'a>(r: &'a pcloud_core::proto::DecodedRequest, n: &str) -> Option<&'a str> {
    r.param(n).and_then(|v| v.as_str())
}

#[test]
fn password_login_sends_password_over_tls_never_digest() {
    let srv = FakeServer::new();
    let a = api(&srv);
    let out = auth::login_password(&a, &ident(), USERNAME, &password()).unwrap();
    let LoginOutcome::Done(s) = out else { panic!("expected session") };
    assert_eq!(s.auth.expose(), TOKEN);
    assert_eq!(s.userid, 4242);
    assert_eq!(s.apiserver.as_deref(), Some("api-fake.example"));
    let st = srv.state.lock().unwrap();
    // no getdigest round trip any more: a single login request (pdiff.c:353-365)
    assert_eq!(srv_commands(&st.log), vec!["login".to_string()]);
    let login = st.log.iter().find(|r| r.command == "login").unwrap();
    assert_eq!(param(login, "timeformat"), Some("timestamp"));
    assert_eq!(param(login, "username"), Some(USERNAME));
    assert_eq!(param(login, "password"), Some(PASSWORD));
    assert!(login.param("passworddigest").is_none());
    assert!(login.param("digest").is_none());
    assert_eq!(login.param("os").and_then(|v| v.as_num()), Some(7));
    for flag in ["getauth", "cryptokeyssign", "getapiserver", "getlastsubscription"] {
        assert!(login.param(flag).is_some(), "missing {flag}");
    }
    for name in ["osversion", "appversion", "deviceid", "device"] {
        assert!(login.param(name).is_some(), "missing {name}");
    }
}

fn srv_commands(log: &[pcloud_core::proto::DecodedRequest]) -> Vec<String> {
    log.iter().map(|r| r.command.clone()).collect()
}

#[test]
fn legacy_passworddigest_login_is_rejected_like_pcloud_does_now() {
    // The fake server mirrors pCloud since late Nov 2026: passworddigest -> 2000.
    let srv = FakeServer::new();
    let a = api(&srv);
    let req = Request::new("login").str("timeformat", "timestamp").str("username", USERNAME).str("digest", DIGEST).str("passworddigest", "00");
    let v = a.call_raw(&req).unwrap();
    assert_eq!(v.result_code().unwrap(), 2000);
}

#[test]
fn wrong_password_is_auth_error() {
    let srv = FakeServer::new();
    let e = auth::login_password(&api(&srv), &ident(), USERNAME, &Password::new(b"nope".to_vec())).unwrap_err();
    assert!(matches!(e, Error::Auth(_)), "{e:?}");
    assert!(e.to_string().contains("2000"), "{e}");
}

#[test]
fn two_factor_flow() {
    let srv = FakeServer::with(Behaviour { require_tfa: true, tfa_type: Some(2), ..Default::default() });
    let a = api(&srv);
    let LoginOutcome::NeedTfa { token, tfa_type, .. } = auth::login_password(&a, &ident(), USERNAME, &password()).unwrap() else {
        panic!("expected 2FA")
    };
    assert_eq!(tfa_type, 2);
    assert_eq!(token.expose(), TFA_TOKEN);
    let login = srv.state.lock().unwrap().log.iter().find(|r| r.command == "login").cloned().unwrap();
    assert_eq!(param(&login, "password"), Some(PASSWORD));
    let bad = auth::tfa_login(&a, &ident(), &token, &SecretString::new("000000".into()), false, false).unwrap_err();
    assert!(matches!(bad, Error::Auth(_)));
    assert!(bad.to_string().contains("2064"), "{bad}");
    let s = auth::tfa_login(&a, &ident(), &token, &SecretString::new(TFA_CODE.into()), false, true).unwrap();
    assert_eq!(s.auth.expose(), TOKEN);
    let st = srv.state.lock().unwrap();
    let tfa = st.log.iter().rev().find(|r| r.command == "tfa_login").unwrap();
    assert_eq!(param(tfa, "timeformat"), Some("timestamp"));
    assert_eq!(param(tfa, "token"), Some(TFA_TOKEN));
    assert_eq!(param(tfa, "code"), Some(TFA_CODE));
    assert!(tfa.param("trustdevice").is_some());
    assert_eq!(tfa.param("os").and_then(|v| v.as_num()), Some(7));
}

#[test]
fn two_factor_recovery_code_uses_recovery_command() {
    let srv = FakeServer::with(Behaviour { require_tfa: true, ..Default::default() });
    let a = api(&srv);
    let LoginOutcome::NeedTfa { token, tfa_type, .. } = auth::login_password(&a, &ident(), USERNAME, &password()).unwrap() else {
        panic!("expected 2FA")
    };
    assert_eq!(tfa_type, 1);
    let s = auth::tfa_login(&a, &ident(), &token, &SecretString::new(TFA_CODE.into()), true, false).unwrap();
    assert_eq!(s.auth.expose(), TOKEN);
    let cmds = srv.commands();
    assert!(cmds.contains(&"tfa_loginwithrecoverycode".to_string()), "{cmds:?}");
    assert!(!cmds.contains(&"tfa_login".to_string()), "{cmds:?}");
}

#[test]
fn relocation_2321_switches_host() {
    let srv = FakeServer::with(Behaviour { relocate_to: Some("eapi-fake.example".into()), ..Default::default() });
    let a = api(&srv);
    assert!(matches!(auth::login_password(&a, &ident(), USERNAME, &password()).unwrap(), LoginOutcome::Done(_)));
    assert_eq!(a.host(), "eapi-fake.example");
    assert!(srv.state.lock().unwrap().hosts.contains(&"eapi-fake.example".to_string()));
}

#[test]
fn relocation_2321_then_two_factor() {
    let srv = FakeServer::with(Behaviour {
        relocate_to: Some("eapi-fake.example".into()),
        require_tfa: true,
        ..Default::default()
    });
    let a = api(&srv);
    let LoginOutcome::NeedTfa { token, .. } = auth::login_password(&a, &ident(), USERNAME, &password()).unwrap() else {
        panic!("expected 2FA after relocation")
    };
    assert_eq!(a.host(), "eapi-fake.example");
    let s = auth::tfa_login(&a, &ident(), &token, &SecretString::new(TFA_CODE.into()), false, false).unwrap();
    assert_eq!(s.auth.expose(), TOKEN);
    let st = srv.state.lock().unwrap();
    assert_eq!(srv_commands(&st.log), vec!["login", "login", "tfa_login"]);
    assert!(st.hosts.iter().skip(1).all(|h| h == "eapi-fake.example"), "{:?}", st.hosts);
}

#[test]
fn reset_2330_falls_back_to_default_host() {
    let srv = FakeServer::with(Behaviour { reset_host_once: true, ..Default::default() });
    let a = ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("stale-fake.example".into()));
    assert!(matches!(auth::login_password(&a, &ident(), USERNAME, &password()).unwrap(), LoginOutcome::Done(_)));
    assert_eq!(a.host(), pcloud_core::transport::DEFAULT_HOST);
    assert_eq!(pcloud_core::transport::DEFAULT_HOST, "binapi.pcloud.com");
}

#[test]
fn default_api_host_is_us_binapi() {
    let srv = FakeServer::new();
    let a = ApiClient::new(Box::new(FakeConnector(srv.clone())), None);
    assert_eq!(a.host(), "binapi.pcloud.com");
}

#[test]
fn login_error_codes_map_to_clear_auth_errors() {
    for (code, needle) in [(2306, "2306"), (4000, "4000"), (2237, "2237")] {
        let srv = FakeServer::with(Behaviour { login_error: Some(code), ..Default::default() });
        let e = auth::login_password(&api(&srv), &ident(), USERNAME, &password()).unwrap_err();
        assert!(matches!(e, Error::Auth(_)), "{code}: {e:?}");
        assert!(e.to_string().contains(needle), "{code}: {e}");
        // no retry storm on a definitive refusal
        assert_eq!(srv.commands().len(), 1, "{code}");
    }
}

#[test]
fn unexpected_2237_is_an_error_without_retry() {
    let srv = FakeServer::with(Behaviour { demand_plain_password: true, ..Default::default() });
    let e = auth::login_password(&api(&srv), &ident(), USERNAME, &password()).unwrap_err();
    assert!(e.to_string().contains("2237"), "{e}");
    assert!(!srv.commands().contains(&"getdigest".to_string()));
}

#[test]
fn token_userinfo() {
    let srv = FakeServer::new();
    let s = auth::userinfo(&api(&srv), &ident(), &AuthToken::new(TOKEN.into())).unwrap();
    assert!(s.crypto_setup);
    let e = auth::userinfo(&api(&srv), &ident(), &AuthToken::new("bad".into())).unwrap_err();
    assert!(matches!(e, Error::Api { code: 1000, .. }), "{e:?}");
}

#[test]
fn non_allowlisted_commands_never_reach_the_network() {
    let srv = FakeServer::new();
    let a = api(&srv);
    for cmd in ["deletefile", "deletefolder", "renamefile", "createfolder", "uploadfile", "file_open", "crypto_setuserkeys"] {
        let e = a.call(&Request::new(cmd).str("auth", TOKEN)).unwrap_err();
        assert!(matches!(e, Error::ReadOnly(_)), "{cmd}: {e:?}");
    }
    let mut up = Request::new("listfolder");
    up.data_len = Some(1);
    assert!(matches!(a.call(&up).unwrap_err(), Error::ReadOnly(_)));
    assert!(srv.commands().is_empty());
    assert!(!READ_ONLY_COMMANDS.iter().any(|c| c.contains("delete") || c.contains("rename") || c.contains("upload")));
}

#[test]
fn list_plain_and_crypto_folders() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let root = c.list_path("/").unwrap();
    let names: Vec<_> = root.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"Documents") && names.contains(&"Crypto Folder"), "{names:?}");
    assert!(!c.is_unlocked(), "listing a plain folder must not unlock");
    let docs = c.list_path("/Documents").unwrap();
    assert_eq!(docs.entries.len(), 2);
    let cf = c.list_path("/Crypto Folder").unwrap();
    assert!(c.is_unlocked());
    let mut names: Vec<_> = cf.entries.iter().filter(|e| e.name_error.is_none()).map(|e| e.name.clone()).collect();
    names.sort();
    let mut want: Vec<String> = ENC_FILE_SIZES.iter().map(|(_, n, _)| n.to_string()).collect();
    want.push("Sub folder".into());
    want.sort();
    assert_eq!(names, want);
    let bad: Vec<_> = cf.entries.iter().filter(|e| e.name_error.is_some()).collect();
    assert_eq!(bad.len(), 1, "wrong-key name must be reported, not fatal");
    for &(_, n, size) in ENC_FILE_SIZES {
        let e = cf.entries.iter().find(|e| e.name == n).unwrap();
        assert_eq!(e.size, Some(size as u64), "{n}");
        assert!(e.encrypted);
    }
    let deep = c.list_path("/Crypto Folder/Sub folder").unwrap();
    assert_eq!(deep.entries[0].name, "deep.dat");
}

#[test]
fn resolve_errors() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    assert!(matches!(c.resolve("/nope").unwrap_err(), Error::NotFound(_)));
    assert!(matches!(c.resolve("/Documents/hello.txt/x").unwrap_err(), Error::NotFound(_)));
    assert!(c.resolve("relative").is_err());
    assert!(split_path("/a/../b").is_err());
    assert_eq!(split_path("//a/./b/").unwrap(), vec!["a", "b"]);
}

fn sha(b: &[u8]) -> String {
    pcloud_core::codec::hex_encode(&Sha256::digest(b))
}

#[test]
fn hash_and_read_plain_and_encrypted_files() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let expected: Vec<(String, Vec<u8>)> = {
        let st = srv.state.lock().unwrap();
        let mut v = vec![
            ("/Documents/hello.txt".to_string(), st.files[&50].plain.clone()),
            ("/Documents/plain big.bin".to_string(), st.files[&51].plain.clone()),
            ("/Crypto Folder/Sub folder/deep.dat".to_string(), st.files[&200].plain.clone()),
        ];
        for &(id, n, _) in ENC_FILE_SIZES {
            v.push((format!("/Crypto Folder/{n}"), st.files[&id].plain.clone()));
        }
        v
    };
    for (path, plain) in expected {
        let e = c.resolve(&path).unwrap();
        assert_eq!(c.hash_file(&e).unwrap(), sha(&plain), "{path}");
        let mut got = Vec::new();
        c.read_file(&e, |d| {
            got.extend_from_slice(d);
            Ok(())
        })
        .unwrap();
        assert!(got == plain, "{path}");
    }
    // everything sent was read-only
    for cmd in srv.commands() {
        assert!(READ_ONLY_COMMANDS.contains(&cmd.as_str()), "{cmd}");
    }
}

#[test]
fn corrupted_encrypted_download_fails() {
    // flip a byte inside the data area of big.bin as served by readfile
    let srv = FakeServer::with(Behaviour { corrupt_read_at: Some(4096 * 130 + 5), ..Default::default() });
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let e = c.resolve("/Crypto Folder/big.bin").unwrap();
    let err = c.hash_file(&e).unwrap_err();
    assert!(matches!(err, Error::Crypto(CryptoError::Integrity(_))), "{err:?}");
}

#[test]
fn corrupted_plain_download_fails_checksum() {
    let srv = FakeServer::with(Behaviour { corrupt_read_at: Some(3), ..Default::default() });
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let e = c.resolve("/Documents/hello.txt").unwrap();
    assert!(c.hash_file(&e).is_err());
}

#[test]
fn dropped_connection_is_retried() {
    let srv = FakeServer::with(Behaviour { drop_after: Some(1), ..Default::default() });
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    c.list_path("/").unwrap();
    c.list_path("/Documents").unwrap();
    assert!(srv.state.lock().unwrap().dropped);
}

#[test]
fn wrong_passphrase_file_fails_cleanly() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = Client::new(api(&srv), AuthToken::new(TOKEN.into()), pass_file(dir.path(), "wrong passphrase\n"));
    let e = c.list_path("/Crypto Folder").unwrap_err();
    assert!(matches!(e, Error::Crypto(CryptoError::WrongPassphrase)), "{e:?}");
    assert!(!c.is_unlocked());
    let missing = Client::new(api(&srv), AuthToken::new(TOKEN.into()), dir.path().join("does-not-exist"));
    assert!(matches!(missing.list_path("/Crypto Folder").unwrap_err(), Error::Crypto(CryptoError::PassFile(_))));
}

#[test]
fn lock_drops_keys() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    c.ensure_unlocked().unwrap();
    assert!(c.is_unlocked());
    c.lock();
    assert!(!c.is_unlocked());
    // Q7: user keys are downloaded again at the next unlock
    c.ensure_unlocked().unwrap();
    assert_eq!(srv.commands().iter().filter(|c| *c == "crypto_getuserkeys").count(), 2);
}
