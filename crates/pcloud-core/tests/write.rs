//! Mutations against the fake server: allowlists, mkdir (plain and
//! crypto), mv (rename, cross-folder with name re-encryption, refusals,
//! no-overwrite pre-check, --replace), put/get round trips, rm/rmdir.

mod common;

use common::*;
use pcloud_core::api::{ApiClient, DeleteGuard, DELETE_COMMANDS, READ_ONLY_COMMANDS, WRITE_COMMANDS};
use pcloud_core::crypto::name::decrypt_name;
use pcloud_core::crypto::symkey::parse_sym_key;
use pcloud_core::crypto::userkeys::rsa_decrypt;
use pcloud_core::ops::write::DIRECT_UPLOAD_LIMIT;
use pcloud_core::ops::Client;
use pcloud_core::proto::{DecodedRequest, Request, Value};
use pcloud_core::secret::AuthToken;
use pcloud_core::Error;
use rsa::pkcs1::DecodeRsaPrivateKey;
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn api(srv: &Arc<FakeServer>) -> ApiClient {
    ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()))
}

fn client(srv: &Arc<FakeServer>, dir: &tempfile::TempDir) -> Client {
    Client::new(api(srv), AuthToken::new(TOKEN.into()), pass_file(dir.path(), &format!("{PASSPHRASE}\n")))
}

fn p<'a>(r: &'a DecodedRequest, n: &str) -> Option<&'a str> {
    r.param(n).and_then(|v| v.as_str())
}
fn pn(r: &DecodedRequest, n: &str) -> Option<u64> {
    r.param(n).and_then(Value::as_num)
}

fn sha(b: &[u8]) -> String {
    pcloud_core::codec::hex_encode(&Sha256::digest(b))
}

fn read_all(c: &Client, path: &str) -> Vec<u8> {
    let e = c.resolve(path).unwrap();
    let mut v = Vec::new();
    c.read_file(&e, |d| {
        v.extend_from_slice(d);
        Ok(())
    })
    .unwrap();
    v
}

/// Decrypt a `key` param as the server would hand it back, with the test private key.
fn sym_from_b64(b64: &str) -> pcloud_core::crypto::symkey::SymKey {
    let private = rsa::RsaPrivateKey::from_pkcs1_der(PKCS1_DER).unwrap();
    let enc = pcloud_core::codec::base64_decode(b64.as_bytes()).unwrap();
    parse_sym_key(&rsa_decrypt(&private, &enc).unwrap()).unwrap()
}

// ---- allowlists ---------------------------------------------------------

#[test]
fn allowlists_are_disjoint_and_enforced_locally() {
    for w in WRITE_COMMANDS {
        assert!(!READ_ONLY_COMMANDS.contains(w) && !DELETE_COMMANDS.contains(w), "{w}");
    }
    for d in DELETE_COMMANDS {
        assert!(!READ_ONLY_COMMANDS.contains(d), "{d}");
    }
    assert!(!WRITE_COMMANDS.iter().chain(DELETE_COMMANDS).any(|c| c.contains("recursive")));
    let srv = FakeServer::new();
    let a = api(&srv);
    let tok = |c: &'static str| Request::new(c).str("auth", TOKEN);
    // reads stay read-only
    for cmd in ["createfolder", "renamefile", "uploadfile", "deletefile"] {
        assert!(matches!(a.call(&tok(cmd)).unwrap_err(), Error::ReadOnly(_)), "{cmd}");
    }
    // the write path refuses reads, deletes and unknown commands (incl. file_* which C never uses)
    for cmd in ["listfolder", "deletefile", "deletefolder", "deletefolderrecursive", "file_open", "file_write", "file_pwrite", "file_close", "file_truncate", "crypto_setuserkeys", "copyfile"] {
        assert!(matches!(a.call_write(&tok(cmd)).unwrap_err(), Error::NotAllowed(_)), "{cmd}");
    }
    // payload rules: only uploadfile/upload_write carry one, and they must
    assert!(matches!(a.call_write(&tok("uploadfile")).unwrap_err(), Error::NotAllowed(_)));
    assert!(matches!(a.call_write_with_data(&tok("renamefile").with_data(1), b"x").unwrap_err(), Error::NotAllowed(_)));
    assert!(matches!(a.call_write(&tok("renamefile").with_data(1)).unwrap_err(), Error::NotAllowed(_)));
    // declared length must match the payload
    assert!(a.call_write_with_data(&tok("uploadfile").with_data(5), b"xy").is_err());
    // the delete path only takes delete commands
    let g = DeleteGuard::confirmed();
    for cmd in ["renamefile", "listfolder", "deletefolderrecursive", "file_delete"] {
        assert!(matches!(a.call_delete(&tok(cmd), &g).unwrap_err(), Error::NotAllowed(_)), "{cmd}");
    }
    assert!(srv.commands().is_empty(), "refused commands reached the server: {:?}", srv.commands());
}

#[test]
fn upload_payload_is_framed_after_the_request() {
    let srv = FakeServer::new();
    let a = api(&srv);
    let data = b"payload bytes";
    let req = Request::new("uploadfile")
        .str("auth", TOKEN)
        .num("folderid", DOCS)
        .str("filename", "raw.bin")
        .bool("nopartial", true)
        .with_data(data.len() as u64);
    let v = a.call_write_with_data(&req, data).unwrap();
    assert!(v.get("metadata").is_some());
    let r = srv.last("uploadfile").unwrap();
    assert_eq!(r.data_len, Some(data.len() as u64));
    let st = srv.state.lock().unwrap();
    assert!(st.files.values().any(|f| f.name == "raw.bin" && f.remote == data));
    // the connection stays usable after a payload
    drop(st);
    assert!(a.call(&Request::new("listfolder").str("auth", TOKEN).num("folderid", 0)).is_ok());
}

#[test]
fn writes_retry_only_on_unanswered_pooled_connection() {
    // pooled (reused) connection dies before answering: retried once on a fresh one
    let srv = FakeServer::with(Behaviour { drop_on_command: Some("createfolder"), ..Default::default() });
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let r = c.mkdir("/Documents/retry", false).unwrap();
    assert!(r.created);
    assert_eq!(srv.write_commands(), vec!["createfolder"], "executed exactly once");
    // fresh connection dies: reported, not retried
    let srv = FakeServer::with(Behaviour { drop_on_command: Some("renamefile"), ..Default::default() });
    let a = api(&srv);
    let req = Request::new("renamefile").str("auth", TOKEN).num("fileid", 50).num("tofolderid", DOCS).str("toname", "x.txt");
    assert!(matches!(a.call_write(&req).unwrap_err(), Error::Io(_)));
    assert!(srv.write_commands().is_empty());
    assert!(srv.state.lock().unwrap().files[&50].name == "hello.txt");
}

#[test]
fn delete_and_root_guards_in_api_layer() {
    let srv = FakeServer::new();
    let a = api(&srv);
    let g = DeleteGuard::confirmed();
    for req in [
        Request::new("deletefolder").str("auth", TOKEN).num("folderid", 0),
        Request::new("deletefolder").str("auth", TOKEN),
        Request::new("deletefile").str("auth", TOKEN),
        Request::new("deletefile").str("auth", TOKEN).num("folderid", 50),
    ] {
        assert!(matches!(a.call_delete(&req, &g).unwrap_err(), Error::NotAllowed(_)));
    }
    let root_mv = Request::new("renamefolder").str("auth", TOKEN).num("folderid", 0).num("tofolderid", DOCS).str("toname", "r");
    assert!(matches!(a.call_write(&root_mv).unwrap_err(), Error::NotAllowed(_)));
    assert!(srv.commands().is_empty());
}

// ---- mkdir ----------------------------------------------------------------

#[test]
fn mkdir_plain_and_parents() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let r = c.mkdir("/Documents/New", false).unwrap();
    assert!(r.created && r.entry.is_folder && !r.entry.encrypted);
    assert_eq!(r.entry.name, "New");
    let req = srv.last("createfolder").unwrap();
    assert_eq!(p(&req, "name"), Some("New"));
    assert_eq!(pn(&req, "folderid"), Some(DOCS));
    assert!(req.param("key").is_none() && req.param("encrypted").is_none());
    assert!(matches!(c.mkdir("/Documents/New", false).unwrap_err(), Error::AlreadyExists(_)));
    assert!(matches!(c.mkdir("/Documents/hello.txt", true).unwrap_err(), Error::AlreadyExists(_)));
    assert!(matches!(c.mkdir("/Documents/missing/child", false).unwrap_err(), Error::NotFound(_)));
    srv.clear_log();
    let r = c.mkdir("/Documents/a/b/c", true).unwrap();
    assert!(r.created);
    assert_eq!(r.path, "/Documents/a/b/c");
    assert_eq!(srv.write_commands(), vec!["createfolderifnotexists"; 3]);
    let again = c.mkdir("/Documents/a/b/c", true).unwrap();
    assert!(!again.created);
    assert_eq!(again.entry.id, r.entry.id);
    assert!(c.resolve("/Documents/a/b/c").unwrap().is_folder);
    assert!(c.mkdir("/", true).is_err());
    assert!(c.mkdir("/Documents/..", true).is_err());
}

#[test]
fn mkdir_in_crypto_folder_uses_fresh_isdir_key_and_encrypted_name() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let r = c.mkdir("/Crypto Folder/Neuer Ordner", false).unwrap();
    assert!(r.created && r.entry.encrypted);
    let req = srv.last("createfolder").unwrap();
    assert_eq!(pn(&req, "folderid"), Some(CRYPTO));
    assert_eq!(req.param("encrypted").and_then(Value::as_bool), Some(true));
    let wire = p(&req, "name").unwrap();
    assert_ne!(wire, "Neuer Ordner");
    assert_eq!(decrypt_name(&cipher(10), wire).unwrap(), "Neuer Ordner", "name must be encrypted with the parent's key");
    let key = sym_from_b64(p(&req, "key").unwrap());
    assert!(key.is_dir(), "new folder keys carry ISDIR");
    // nested -p inside the new folder; then a fresh client (no caches) sees everything
    c.mkdir("/Crypto Folder/Neuer Ordner/x/y", true).unwrap();
    let inner = srv.last("createfolderifnotexists").unwrap();
    let new_id = r.entry.folder_id().unwrap().0;
    let x_id = srv.folder_by_raw_name(new_id, &pcloud_core::crypto::name::encrypt_name(&key.cipher, "x").unwrap());
    assert!(x_id.is_some(), "child name must be encrypted with the *new* folder's key");
    assert!(sym_from_b64(p(&inner, "key").unwrap()).is_dir());
    let c2 = client(&srv, &dir);
    let l = c2.list_path("/Crypto Folder/Neuer Ordner/x").unwrap();
    assert_eq!(l.entries.len(), 1);
    assert_eq!(l.entries[0].name, "y");
    // a file in the new nested folder round-trips through a fresh client
    let data = pattern(5000, 9);
    c.write_file_bytes(&c.resolve("/Crypto Folder/Neuer Ordner/x/y").unwrap(), "f.bin", &data, false).unwrap();
    assert!(read_all(&client(&srv, &dir), "/Crypto Folder/Neuer Ordner/x/y/f.bin") == data);
}

#[test]
fn mkdir_p_existing_crypto_folder_does_not_cache_unused_key() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let r = c.mkdir("/Crypto Folder/Sub folder", true).unwrap();
    assert!(!r.created);
    assert!(srv.write_commands().is_empty(), "existing folder: nothing to create");
    // race: the folder appears between lookup and create; createfolderifnotexists
    // answers created=false and the key we generated must NOT replace the real one
    let crypto = c.resolve("/Crypto Folder").unwrap();
    let (e, created) = c.create_folder(&crypto, "Sub folder", true).unwrap();
    assert!(!created);
    assert_eq!(e.folder_id().unwrap().0, SUB);
    assert!(srv.last("createfolderifnotexists").unwrap().param("key").is_some());
    // the existing key (seed 11) still decrypts the existing child
    assert_eq!(c.list_path("/Crypto Folder/Sub folder").unwrap().entries[0].name, "deep.dat");
}

// ---- mv -------------------------------------------------------------------

#[test]
fn mv_plain_rename_move_into_and_noop() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let o = c.mv("/Documents/hello.txt", "/Documents/renamed.txt", false).unwrap();
    assert_eq!(o.dst, "/Documents/renamed.txt");
    let r = srv.last("renamefile").unwrap();
    assert_eq!((pn(&r, "fileid"), pn(&r, "tofolderid"), p(&r, "toname")), (Some(50), Some(DOCS), Some("renamed.txt")));
    assert_eq!(p(&r, "timeformat"), Some("timestamp"));
    assert!(c.resolve("/Documents/hello.txt").is_err());
    // into an existing folder (with and without trailing slash)
    c.mkdir("/Documents/Archive", false).unwrap();
    let o = c.mv("/Documents/renamed.txt", "/Documents/Archive", false).unwrap();
    assert_eq!(o.dst, "/Documents/Archive/renamed.txt");
    let o = c.mv("/Documents/Archive/renamed.txt", "/", false).unwrap();
    assert_eq!(o.dst, "/renamed.txt");
    // folder move
    let o = c.mv("/Documents/Archive", "/Archive 2", false).unwrap();
    assert!(o.entry.is_folder);
    assert_eq!(srv.last("renamefolder").and_then(|r| p(&r, "toname").map(str::to_string)).as_deref(), Some("Archive 2"));
    // same path: nothing is sent
    srv.clear_log();
    assert!(c.mv("/renamed.txt", "/renamed.txt", false).unwrap().noop);
    assert!(srv.write_commands().is_empty());
}

#[test]
fn mv_refuses_overwrite_unless_replace() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    srv.clear_log();
    let e = c.mv("/Documents/hello.txt", "/Documents/plain big.bin", false).unwrap_err();
    assert!(matches!(e, Error::AlreadyExists(_)), "{e:?}");
    assert!(srv.write_commands().is_empty(), "pre-check must stop before renamefile");
    // replace: file onto file is allowed
    let o = c.mv("/Documents/hello.txt", "/Documents/plain big.bin", true).unwrap();
    assert!(o.replaced);
    assert!(read_all(&c, "/Documents/plain big.bin") == b"hello, plain world\n");
    // never replace folders, or a file with a folder
    c.mkdir("/Documents/D1", false).unwrap();
    c.mkdir("/Documents/D2", false).unwrap();
    srv.clear_log();
    assert!(matches!(c.mv("/Documents/D1", "/Documents/plain big.bin", true).unwrap_err(), Error::Refused(_)));
    // D2 is an existing folder, so this is "move into D2", which is fine
    assert_eq!(c.mv("/Documents/D1", "/Documents/D2", true).unwrap().dst, "/Documents/D2/D1");
    // server-side conflict is reported, not hidden
    let srv = FakeServer::with(Behaviour { rename_conflict: Some(2004), ..Default::default() });
    let c = client(&srv, &dir);
    assert!(matches!(c.mv("/Documents/hello.txt", "/Documents/plain big.bin", true).unwrap_err(), Error::Api { code: 2004, .. }));
}

#[test]
fn mv_crypto_rename_reencrypts_name_under_same_parent() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let before = c.hash_file(&c.resolve("/Crypto Folder/tiny.txt").unwrap()).unwrap();
    c.mv("/Crypto Folder/tiny.txt", "/Crypto Folder/tiny renamed.txt", false).unwrap();
    let r = srv.last("renamefile").unwrap();
    assert_eq!(pn(&r, "tofolderid"), Some(CRYPTO));
    assert_eq!(decrypt_name(&cipher(10), p(&r, "toname").unwrap()).unwrap(), "tiny renamed.txt");
    let c2 = client(&srv, &dir);
    let e = c2.resolve("/Crypto Folder/tiny renamed.txt").unwrap();
    assert_eq!(c2.hash_file(&e).unwrap(), before, "content and file key unchanged by a rename");
}

#[test]
fn mv_crypto_cross_folder_reencrypts_under_destination_key() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let name = "Größe ünïcode — long file name that spans blocks.dat";
    let plain = srv.state.lock().unwrap().files[&103].plain.clone();
    let o = c.mv(&format!("/Crypto Folder/{name}"), "/Crypto Folder/Sub folder/", false).unwrap();
    assert_eq!(o.dst, format!("/Crypto Folder/Sub folder/{name}"));
    let r = srv.last("renamefile").unwrap();
    assert_eq!(pn(&r, "tofolderid"), Some(SUB));
    let wire = p(&r, "toname").unwrap();
    assert_eq!(decrypt_name(&cipher(11), wire).unwrap(), name, "must be encrypted with the destination folder key");
    assert!(decrypt_name(&cipher(10), wire).is_err() || decrypt_name(&cipher(10), wire).unwrap() != name);
    assert!(read_all(&client(&srv, &dir), &o.dst) == plain);
    // a folder moves too (its own key, and so its children's names, are untouched)
    c.mkdir("/Crypto Folder/Moved", false).unwrap();
    let o = c.mv("/Crypto Folder/Sub folder", "/Crypto Folder/Moved/Sub renamed", false).unwrap();
    let r = srv.last("renamefolder").unwrap();
    let moved_id = c.resolve("/Crypto Folder/Moved").unwrap().folder_id().unwrap().0;
    assert_eq!(pn(&r, "tofolderid"), Some(moved_id));
    let c2 = client(&srv, &dir);
    let l = c2.list_path(&o.dst).unwrap();
    let mut names: Vec<_> = l.entries.iter().map(|e| e.name.clone()).collect();
    names.sort();
    let mut want = vec!["deep.dat".to_string(), name.to_string()];
    want.sort();
    assert_eq!(names, want);
    assert!(read_all(&c2, &format!("{}/deep.dat", o.dst)) == srv.state.lock().unwrap().files[&200].plain);
}

#[test]
fn mv_refuses_cross_crypto_and_special_folders() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    srv.clear_log();
    let refused = |src: &str, dst: &str| {
        let e = c.mv(src, dst, true).unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{src} -> {dst}: {e:?}");
    };
    refused("/Documents/hello.txt", "/Crypto Folder/hello.txt");
    refused("/Documents/hello.txt", "/Crypto Folder/Sub folder/");
    refused("/Crypto Folder/tiny.txt", "/Documents/tiny.txt");
    refused("/Crypto Folder/Sub folder", "/Documents/");
    refused("/Crypto Folder", "/Documents/Crypto Folder");
    refused("/Crypto Folder", "/Crypto renamed");
    refused("/", "/Documents/root");
    refused("/My Backups", "/Documents/");
    refused("/Public Folder", "/Public renamed");
    refused("/Documents/hello.txt", "/My Backups/hello.txt");
    refused("/Documents", "/Documents/inside");
    assert!(srv.write_commands().is_empty(), "refusals must not send anything: {:?}", srv.write_commands());
    // undecryptable names cannot be addressed at all
    assert!(c.resolve("/Crypto Folder/wrong key").is_err());
}

// ---- put / get --------------------------------------------------------------

#[test]
fn put_get_round_trip_plain_and_crypto_all_sizes() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let big = (DIRECT_UPLOAD_LIMIT + 3 * 4096 + 123) as usize; // chunked upload path
    let sizes = [0usize, 1, 5, 15, 16, 17, 4095, 4096, 4097, 3 * 4096, 128 * 4096, 128 * 4096 + 1, 300_000, big];
    for (i, &n) in sizes.iter().enumerate() {
        for folder in ["/Documents", "/Crypto Folder/Sub folder"] {
            let data = pattern(n, 500 + i as u64);
            let local = dir.path().join(format!("f{i}.bin"));
            std::fs::write(&local, &data).unwrap();
            let remote = format!("{folder}/up {n}.bin");
            srv.clear_log();
            let o = c.put(&local, &remote, false).unwrap();
            assert_eq!(o.path, remote);
            assert_eq!(o.sha256, sha(&data));
            assert_eq!(o.size, n as u64);
            assert_eq!(o.entry.size, Some(n as u64), "{remote}");
            let encrypted = folder.starts_with("/Crypto");
            assert_eq!(o.entry.encrypted, encrypted);
            let cmds = srv.write_commands();
            if n > big - 1 {
                assert!(cmds.contains(&"upload_create".into()) && cmds.contains(&"upload_save".into()), "{cmds:?}");
                assert!(cmds.iter().filter(|c| *c == "upload_write").count() >= 2);
            } else {
                assert_eq!(cmds, vec!["uploadfile"], "{remote}");
                let r = srv.last("uploadfile").unwrap();
                assert_eq!(r.param("nopartial").and_then(Value::as_bool), Some(true));
                assert_eq!(r.param("encrypted").and_then(Value::as_bool), encrypted.then_some(true));
                if encrypted {
                    assert_eq!(decrypt_name(&cipher(11), p(&r, "filename").unwrap()).unwrap(), format!("up {n}.bin"));
                    assert!(!sym_from_b64(p(&r, "key").unwrap()).is_dir(), "file keys have flags 0");
                } else {
                    assert_eq!(p(&r, "filename"), Some(format!("up {n}.bin").as_str()));
                }
            }
            // fresh client: keys come from the server, content verified end to end
            let c2 = client(&srv, &dir);
            assert!(read_all(&c2, &remote) == data, "{remote}");
            assert_eq!(c2.hash_file(&c2.resolve(&remote).unwrap()).unwrap(), sha(&data));
        }
    }
}

#[test]
fn put_refuses_overwrite_without_force_and_reuses_key_with_force() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let local = dir.path().join("tiny.txt");
    std::fs::write(&local, b"new content, longer than before").unwrap();
    srv.clear_log();
    assert!(matches!(c.put(&local, "/Crypto Folder/tiny.txt", false).unwrap_err(), Error::AlreadyExists(_)));
    assert!(c.put(&local, "/Crypto Folder/Sub folder", false).is_ok(), "into a folder by local name");
    assert!(matches!(c.put(&local, "/Crypto Folder/Sub folder/", false).unwrap_err(), Error::AlreadyExists(_)));
    assert!(matches!(c.put(&local, "/Documents", false).unwrap(), o if o.path == "/Documents/tiny.txt"));
    let old_key = srv.state.lock().unwrap().files[&100].key_b64.clone().unwrap();
    let o = c.put(&local, "/Crypto Folder/tiny.txt", true).unwrap();
    assert!(o.replaced);
    assert_eq!(o.entry.file_id().unwrap().0, 100, "overwrite keeps the fileid");
    let r = srv.last("uploadfile").unwrap();
    assert_eq!(p(&r, "key"), Some(old_key.as_str()), "overwrite re-sends the existing file key (pfs.c:1365)");
    assert!(read_all(&client(&srv, &dir), "/Crypto Folder/tiny.txt") == b"new content, longer than before");
    // a folder is never overwritten
    assert!(matches!(c.put(&local, "/Crypto Folder/Sub folder/../x", true), Err(Error::Invalid(_))));
    let d = dir.path().join("Sub folder");
    std::fs::write(&d, b"x").unwrap();
    assert!(matches!(c.put(&d, "/Crypto Folder/Sub folder", true).unwrap(), o if o.path == "/Crypto Folder/Sub folder/Sub folder"));
    assert!(matches!(c.write_file_bytes(&c.resolve("/Crypto Folder").unwrap(), "Sub folder", b"x", true).unwrap_err(), Error::AlreadyExists(_)));
    assert!(c.put(dir.path(), "/Documents/x", false).is_err(), "directories are not uploaded");
}

#[test]
fn failed_upload_is_reported() {
    let srv = FakeServer::with(Behaviour { fail_writes: Some((1, 2008)), ..Default::default() });
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let e = c.write_file_bytes(&c.resolve("/Documents").unwrap(), "q.bin", b"data", false).unwrap_err();
    assert!(matches!(e, Error::Api { code: 2008, .. }), "{e:?}");
    assert!(c.resolve("/Documents/q.bin").is_err());
}

// ---- rm / rmdir -------------------------------------------------------------

#[test]
fn rm_and_rmdir() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let c = client(&srv, &dir);
    let g = DeleteGuard::confirmed();
    let e = c.rm("/Crypto Folder/tiny.txt", &g).unwrap();
    assert_eq!(e.name, "tiny.txt");
    let r = srv.last("deletefile").unwrap();
    assert_eq!(pn(&r, "fileid"), Some(100));
    assert!(matches!(c.resolve("/Crypto Folder/tiny.txt").unwrap_err(), Error::NotFound(_)));
    assert!(c.rm("/Documents", &g).is_err(), "rm does not take folders");
    srv.clear_log();
    assert!(matches!(c.rmdir("/Crypto Folder/Sub folder", &g).unwrap_err(), Error::Refused(_)), "not empty");
    assert!(matches!(c.rmdir("/Crypto Folder", &g).unwrap_err(), Error::Refused(_)), "crypto root");
    assert!(matches!(c.rmdir("/", &g).unwrap_err(), Error::Refused(_)));
    assert!(matches!(c.rmdir("/My Backups", &g).unwrap_err(), Error::Refused(_)));
    assert!(c.rmdir("/Documents/hello.txt", &g).is_err(), "rmdir does not take files");
    assert!(srv.write_commands().is_empty());
    c.mkdir("/Crypto Folder/scratch", false).unwrap();
    c.rmdir("/Crypto Folder/scratch", &g).unwrap();
    assert_eq!(srv.last("deletefolder").map(|r| r.command), Some("deletefolder".into()));
    assert!(c.resolve("/Crypto Folder/scratch").is_err());
}
