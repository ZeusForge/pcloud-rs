//! Crypto Folder passphrase sources (`--crypto-pass-source`) and the TPM2
//! check, with fakes only: an in-memory keyring (never the OS keyring), a
//! scripted prompter (never the terminal), temporary files, and a fake
//! machine for the TPM2 probe (no programs are run).

mod common;

use common::*;
use pcloud_core::api::ApiClient;
use pcloud_core::ops::Client;
use pcloud_core::passphrase::keyring::{MemoryKeyring, SecretStore};
use pcloud_core::passphrase::tpm2::{self, Probe, Tpm2Status};
use pcloud_core::passphrase::{
    self, PassSource, PassphraseSource, Primed, Prompter, Resolver, CONFIRM_PROMPT, CREDENTIAL, PROMPT, SYSTEMD_SUPPORTED,
};
use pcloud_core::secret::{AuthToken, Passphrase};
use pcloud_core::{CryptoError, Error};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Answers prompts from a script and records what was asked.
#[derive(Default)]
struct FakePrompt {
    tty: bool,
    answers: Mutex<Vec<&'static str>>,
    asked: Mutex<Vec<String>>,
}

impl FakePrompt {
    fn tty(answers: &[&'static str]) -> Arc<Self> {
        Arc::new(FakePrompt { tty: true, answers: Mutex::new(answers.to_vec()), asked: Mutex::default() })
    }
    fn none() -> Arc<Self> {
        Arc::new(FakePrompt::default())
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Prompter for FakePrompt {
    fn interactive(&self) -> bool {
        self.tty
    }
    fn ask(&self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
        self.asked.lock().unwrap().push(prompt.to_string());
        let mut a = self.answers.lock().unwrap();
        if a.is_empty() {
            return Err(std::io::Error::other("no more answers"));
        }
        Ok(Zeroizing::new(a.remove(0).to_string()))
    }
}

/// A fake machine for the TPM2 check.
#[derive(Default)]
struct FakeMachine {
    devices: Vec<&'static str>,
    programs: Vec<&'static str>,
    /// Standard output of `<program> has-tpm2`, by program name.
    outputs: HashMap<&'static str, &'static str>,
    ran: Mutex<Vec<String>>,
}

impl Probe for FakeMachine {
    fn exists(&self, path: &Path) -> bool {
        self.devices.iter().any(|d| Path::new(d) == path)
    }
    fn which(&self, program: &str) -> Option<PathBuf> {
        self.programs.contains(&program).then(|| PathBuf::from("/usr/bin").join(program))
    }
    fn run(&self, program: &Path, args: &[&str]) -> Option<String> {
        let name = program.file_name()?.to_str()?;
        self.ran.lock().unwrap().push(format!("{name} {}", args.join(" ")));
        self.outputs.get(name).map(|s| s.to_string())
    }
}

const HAS_TPM2_YES: &str = "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n  +libtss2-esys.so.0\n  +libtss2-rc.so.0\n  +libtss2-mu.so.0\n";
const HAS_TPM2_PARTIAL: &str =
    "partial\n-firmware\n+driver\n+system\n+subsystem\n-libraries\n  -libtss2-esys.so.0\n  +libtss2-rc.so.0\n  +libtss2-mu.so.0\n";

fn machine_yes() -> FakeMachine {
    FakeMachine {
        devices: vec!["/dev/tpmrm0", "/dev/tpm0"],
        programs: vec!["systemd-analyze", "systemd-creds"],
        outputs: HashMap::from([("systemd-analyze", HAS_TPM2_YES)]),
        ..Default::default()
    }
}

/// A resolver that sees only fakes and files below `dir`.
fn resolver(dir: &Path, source: PassSource, file: Option<PathBuf>) -> Resolver {
    Resolver::new(source, file)
        .with_default_file(dir.join("default_pass"))
        .with_credentials_dir(None)
        .with_keyring(Arc::new(MemoryKeyring::new()))
        .with_prompter(FakePrompt::none())
        .with_tpm2_probe(Arc::new(FakeMachine::default()))
}

fn write(path: &Path, content: &str) {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).unwrap().write_all(content.as_bytes()).unwrap();
}

fn text(p: &Passphrase) -> &str {
    std::str::from_utf8(p.expose()).unwrap()
}

fn fetch(r: &Resolver) -> (PassSource, String) {
    let (s, p) = r.fetch().unwrap();
    (s, text(&p).to_string())
}

fn err_text(r: &Resolver) -> String {
    match r.fetch() {
        Ok((s, _)) => panic!("expected an error, got a passphrase from {s}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn source_names_parse_and_auto_order_is_fixed() {
    for s in PassSource::ALL {
        assert_eq!(s.as_str().parse::<PassSource>().unwrap(), s);
        assert_eq!(s.to_string(), s.as_str());
        assert!(!s.help().is_empty());
    }
    let e = "tpm".parse::<PassSource>().unwrap_err();
    assert!(e.contains("auto, prompt, keyring, systemd or file"), "{e}");
    assert_eq!(PassSource::AUTO_ORDER, [PassSource::Systemd, PassSource::Keyring, PassSource::File, PassSource::Prompt]);
    assert_eq!(serde_json::to_string(&PassSource::Keyring).unwrap(), "\"keyring\"");
}

#[test]
fn auto_tries_systemd_then_keyring_then_file_then_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let creds = dir.path().join("creds");
    std::fs::create_dir(&creds).unwrap();
    write(&creds.join(CREDENTIAL), "from systemd\n");
    write(&dir.path().join("default_pass"), "from file\n");
    let keyring = Arc::new(MemoryKeyring::with_secret("from keyring"));
    let prompt = FakePrompt::tty(&["typed"]);
    let r = resolver(dir.path(), PassSource::Auto, None)
        .with_credentials_dir(Some(creds.clone()))
        .with_keyring(keyring.clone())
        .with_prompter(prompt.clone());

    if SYSTEMD_SUPPORTED {
        assert_eq!(fetch(&r), (PassSource::Systemd, "from systemd".into()));
    }
    std::fs::remove_file(creds.join(CREDENTIAL)).unwrap();
    assert_eq!(fetch(&r), (PassSource::Keyring, "from keyring".into()));
    keyring.delete().unwrap();
    assert_eq!(fetch(&r), (PassSource::File, "from file".into()));
    std::fs::remove_file(dir.path().join("default_pass")).unwrap();
    assert!(prompt.asked().is_empty(), "no prompt while another source works");
    assert_eq!(fetch(&r), (PassSource::Prompt, "typed".into()));
    assert_eq!(prompt.asked(), [PROMPT]);
    assert_eq!(PROMPT, "Crypto Passphrase: ");

    // nothing left and no terminal: an actionable error
    let e = err_text(&r.with_prompter(FakePrompt::none()));
    assert!(e.contains("no Crypto Folder passphrase found"), "{e}");
    for hint in ["--crypto-pass-source keyring", "pcloud-rs crypto keyring set", "--crypto-pass-file"] {
        assert!(e.contains(hint), "{hint} missing: {e}");
    }
    assert_eq!(e.contains("--crypto-pass-source systemd"), SYSTEMD_SUPPORTED, "{e}");
}

#[test]
fn an_explicit_pass_file_wins_in_auto_mode() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("explicit");
    write(&file, "explicit file\n");
    let r = resolver(dir.path(), PassSource::Auto, Some(file.clone()))
        .with_keyring(Arc::new(MemoryKeyring::with_secret("from keyring")))
        .with_prompter(FakePrompt::tty(&["typed"]));
    assert_eq!(fetch(&r), (PassSource::File, "explicit file".into()));
    // and it is not silently skipped when missing
    std::fs::remove_file(&file).unwrap();
    assert!(matches!(r.fetch().unwrap_err(), Error::Crypto(CryptoError::PassFile(_))));
}

#[test]
fn explicit_sources_do_not_fall_back() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("default_pass"), "from file\n");
    let keyring = Arc::new(MemoryKeyring::with_secret("from keyring"));
    let base = resolver(dir.path(), PassSource::Auto, None).with_keyring(keyring.clone());

    assert_eq!(fetch(&base.pinned(PassSource::Keyring)), (PassSource::Keyring, "from keyring".into()));
    assert_eq!(fetch(&base.pinned(PassSource::File)), (PassSource::File, "from file".into()));

    // prompt without a terminal: says what to use instead
    let e = err_text(&base.pinned(PassSource::Prompt));
    assert!(e.contains("not a terminal"), "{e}");
    for hint in ["--crypto-pass-source keyring", "--crypto-pass-file"] {
        assert!(e.contains(hint), "{hint} missing: {e}");
    }
    assert_eq!(e.contains("--crypto-pass-source systemd"), SYSTEMD_SUPPORTED, "{e}");

    // keyring without an entry
    keyring.delete().unwrap();
    let e = err_text(&base.pinned(PassSource::Keyring));
    assert!(e.contains("pcloud-rs crypto keyring set") && e.contains("crypto-passphrase"), "{e}");
    // an unreachable keyring is a temporary failure
    let down = base.pinned(PassSource::Keyring).with_keyring(Arc::new(MemoryKeyring::unavailable("no session bus")));
    assert!(matches!(down.fetch().unwrap_err(), Error::Crypto(CryptoError::KeyringUnavailable(_))));

    // file: missing file
    std::fs::remove_file(dir.path().join("default_pass")).unwrap();
    assert!(matches!(base.pinned(PassSource::File).fetch().unwrap_err(), Error::Crypto(CryptoError::PassFile(_))));
}

#[test]
fn auto_reports_an_unreachable_keyring_as_temporary() {
    let dir = tempfile::tempdir().unwrap();
    let r = resolver(dir.path(), PassSource::Auto, None).with_keyring(Arc::new(MemoryKeyring::unavailable("no session bus")));
    match r.fetch().unwrap_err() {
        Error::Crypto(CryptoError::KeyringUnavailable(m)) => {
            assert!(m.contains("no session bus") && m.contains("no Crypto Folder passphrase found"), "{m}")
        }
        e => panic!("{e:?}"),
    }
    // the same without the keyring problem is permanent
    let r = resolver(dir.path(), PassSource::Auto, None);
    assert!(matches!(r.fetch().unwrap_err(), Error::Crypto(CryptoError::PassSource(_))));
}

#[test]
fn systemd_source_explains_tpm2_and_alternatives() {
    let dir = tempfile::tempdir().unwrap();
    let r = resolver(dir.path(), PassSource::Systemd, None);
    let e = err_text(&r);
    assert!(e.contains("--crypto-pass-source keyring") && e.contains("--crypto-pass-source prompt"), "{e}");
    if !SYSTEMD_SUPPORTED {
        assert!(e.contains("Linux-only"), "{e}");
        return;
    }
    assert!(e.contains("$CREDENTIALS_DIRECTORY is not set"), "{e}");
    assert!(e.contains("TPM2: no") && e.contains("systemd-creds encrypt --with-key=tpm2"), "{e}");
    let e = err_text(&r.clone().with_tpm2_probe(Arc::new(machine_yes())));
    assert!(e.contains("TPM2: yes"), "{e}");

    // a credentials directory without our credential
    let creds = dir.path().join("creds");
    std::fs::create_dir(&creds).unwrap();
    let r = r.with_credentials_dir(Some(creds.clone()));
    let e = err_text(&r);
    assert!(e.contains(&format!("has no credential {CREDENTIAL}")), "{e}");
    // with it
    write(&creds.join(CREDENTIAL), "sealed one\n");
    assert_eq!(fetch(&r), (PassSource::Systemd, "sealed one".into()));
    // an empty credential is refused
    write(&creds.join(CREDENTIAL), "");
    let e = err_text(&r);
    assert!(e.contains("systemd credential") && e.contains("empty"), "{e}");
}

#[test]
fn the_prompt_is_shown_at_most_once() {
    let dir = tempfile::tempdir().unwrap();
    let prompt = FakePrompt::tty(&["first", "second"]);
    let r = resolver(dir.path(), PassSource::Prompt, None).with_prompter(prompt.clone());
    let copy = r.clone();
    assert_eq!(fetch(&r), (PassSource::Prompt, "first".into()));
    let e = err_text(&copy);
    assert!(e.contains("already asked"), "{e}");
    assert_eq!(prompt.asked(), [PROMPT]);
    // an empty answer is an error, not an empty passphrase
    let r = resolver(dir.path(), PassSource::Prompt, None).with_prompter(FakePrompt::tty(&[""]));
    assert!(err_text(&r).contains("empty"));
}

#[test]
fn without_prompt_never_asks() {
    let dir = tempfile::tempdir().unwrap();
    let r = resolver(dir.path(), PassSource::Auto, None)
        .with_prompter(FakePrompt::tty(&["typed"]))
        .without_prompt("the daemon asks only at startup");
    let e = err_text(&r);
    assert!(e.contains("the daemon asks only at startup"), "{e}");
    let e = err_text(&r.pinned(PassSource::Prompt));
    assert!(e.contains("the daemon asks only at startup"), "{e}");
}

#[test]
fn pass_file_flag_goes_with_file_or_auto_only() {
    let dir = tempfile::tempdir().unwrap();
    let f = Some(dir.path().join("f"));
    for s in [PassSource::Auto, PassSource::File] {
        assert!(resolver(dir.path(), s, f.clone()).check_flags().is_ok());
    }
    for s in [PassSource::Prompt, PassSource::Keyring, PassSource::Systemd] {
        let e = resolver(dir.path(), s, f.clone()).check_flags().unwrap_err();
        assert!(e.contains("--crypto-pass-file") && e.contains(s.as_str()), "{e}");
        assert!(resolver(dir.path(), s, None).check_flags().is_ok());
    }
}

#[test]
fn new_passphrases_are_confirmed() {
    assert_eq!(CONFIRM_PROMPT, "Confirm Crypto Passphrase: ");
    let p = FakePrompt::tty(&["new secret", "new secret"]);
    let pass = passphrase::ask_new_passphrase(&*p, true).unwrap();
    assert_eq!(pass.as_str(), "new secret");
    assert_eq!(p.asked(), [PROMPT, CONFIRM_PROMPT]);

    let p = FakePrompt::tty(&["new secret", "new secreT"]);
    let e = passphrase::ask_new_passphrase(&*p, true).unwrap_err().to_string();
    assert!(e.contains("do not match"), "{e}");
    assert!(!e.contains("secret"), "the passphrase must not be echoed: {e}");

    let p = FakePrompt::tty(&["only once"]);
    assert_eq!(passphrase::ask_new_passphrase(&*p, false).unwrap().as_str(), "only once");
    assert_eq!(p.asked(), [PROMPT]);

    let p = FakePrompt::tty(&[""]);
    assert!(passphrase::ask_new_passphrase(&*p, true).unwrap_err().to_string().contains("empty"));

    let p = FakePrompt::none();
    let e = passphrase::ask_new_passphrase(&*p, true).unwrap_err().to_string();
    assert!(e.contains("not a terminal"), "{e}");
    assert!(p.asked().is_empty());
}

#[test]
fn primed_passphrase_is_handed_out_once() {
    let first = Primed::new(Passphrase::new(b"at startup".to_vec()), None);
    assert_eq!(first.passphrase().unwrap().expose(), b"at startup");
    let e = first.passphrase().unwrap_err().to_string();
    assert!(e.contains("restart"), "{e}");

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("then");
    write(&file, "afterwards\n");
    let then = Primed::new(Passphrase::new(b"at startup".to_vec()), Some(Box::new(passphrase::PassFile(file))));
    assert_eq!(then.passphrase().unwrap().expose(), b"at startup");
    assert_eq!(then.passphrase().unwrap().expose(), b"afterwards");
}

#[test]
fn report_lists_every_source_and_never_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("default_pass"), &format!("{PASSPHRASE}\n"));
    let r = resolver(dir.path(), PassSource::Auto, None)
        .with_keyring(Arc::new(MemoryKeyring::with_secret(PASSPHRASE)))
        .with_tpm2_probe(Arc::new(machine_yes()));
    let report = r.report();
    let json = serde_json::to_string_pretty(&report).unwrap();
    assert!(!json.contains(PASSPHRASE) && !json.contains("fake test"), "secret in report:\n{json}");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["selected"], "auto");
    assert_eq!(v["auto_order"], serde_json::json!(["systemd", "keyring", "file", "prompt"]));
    assert_eq!(v["would_use"], "keyring");
    let state = |name: &str| {
        let s = v["sources"].as_array().unwrap().iter().find(|s| s["source"] == name).unwrap();
        (s["available"].as_bool().unwrap(), s["state"].as_str().unwrap().to_string())
    };
    assert_eq!(v["sources"].as_array().unwrap().len(), 4);
    assert_eq!(state("prompt"), (false, "no terminal".into()));
    assert_eq!(state("keyring"), (true, "stored".into()));
    assert_eq!(state("file"), (true, "present".into()));
    if SYSTEMD_SUPPORTED {
        assert_eq!(state("systemd"), (false, "missing".into()));
        assert_eq!(v["tpm2"]["status"], "yes");
        assert_eq!(v["tpm2"]["has_tpm2"]["command"], "systemd-analyze has-tpm2");
    } else {
        assert_eq!(state("systemd"), (false, "unsupported".into()));
        assert_eq!(v["tpm2"]["status"], "no");
    }

    // nothing available
    let r = resolver(dir.path(), PassSource::Keyring, None).with_keyring(Arc::new(MemoryKeyring::unavailable("no bus")));
    let v = serde_json::to_value(r.report()).unwrap();
    assert_eq!(v["would_use"], serde_json::Value::Null);
    let keyring = v["sources"].as_array().unwrap().iter().find(|s| s["source"] == "keyring").unwrap().clone();
    assert_eq!(keyring["state"], "unavailable");
    assert!(keyring["detail"].as_str().unwrap().contains("no bus"));
}

#[cfg(unix)]
#[test]
fn report_warns_about_a_readable_pass_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("default_pass");
    write(&f, "x\n");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let v = serde_json::to_value(resolver(dir.path(), PassSource::File, None).report()).unwrap();
    let file = v["sources"].as_array().unwrap().iter().find(|s| s["source"] == "file").unwrap().clone();
    assert!(file["detail"].as_str().unwrap().contains("0600"), "{file}");
}

fn api(srv: &Arc<FakeServer>) -> ApiClient {
    ApiClient::new(Box::new(FakeConnector(srv.clone())), Some("api-test.example".into()))
}

#[test]
fn the_client_unlocks_from_the_keyring_or_the_prompt() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let r = resolver(dir.path(), PassSource::Keyring, None).with_keyring(Arc::new(MemoryKeyring::with_secret(PASSPHRASE)));
    let c = Client::with_passphrase(api(&srv), AuthToken::new(TOKEN.into()), Box::new(r.clone()));
    assert_eq!(r.last_source(), None, "nothing is fetched before an unlock is needed");
    assert!(!c.list_path("/Crypto Folder").unwrap().entries.is_empty());
    assert_eq!(r.last_source(), Some(PassSource::Keyring));

    let prompt = FakePrompt::tty(&[PASSPHRASE]);
    let r = resolver(dir.path(), PassSource::Auto, None).with_prompter(prompt.clone());
    let c = Client::with_passphrase(api(&srv), AuthToken::new(TOKEN.into()), Box::new(r.clone()));
    c.ensure_unlocked().unwrap();
    assert_eq!((r.last_source(), prompt.asked()), (Some(PassSource::Prompt), vec![PROMPT.to_string()]));

    let r = resolver(dir.path(), PassSource::Prompt, None).with_prompter(FakePrompt::tty(&["wrong passphrase"]));
    let c = Client::with_passphrase(api(&srv), AuthToken::new(TOKEN.into()), Box::new(r));
    assert!(matches!(c.ensure_unlocked().unwrap_err(), Error::Crypto(CryptoError::WrongPassphrase)));
    assert!(!c.is_unlocked());
}

#[test]
fn has_tpm2_output_is_parsed() {
    let (s, c) = tpm2::parse_has_tpm2(HAS_TPM2_YES).unwrap();
    assert_eq!(s, Tpm2Status::Yes);
    assert_eq!(c.len(), 8);
    assert!(c.iter().all(|c| c.ok));
    assert!(c[5].sub && !c[4].sub && c[5].name == "libtss2-esys.so.0");
    let (s, c) = tpm2::parse_has_tpm2(HAS_TPM2_PARTIAL).unwrap();
    assert_eq!(s, Tpm2Status::Partial);
    assert_eq!(c.iter().filter(|c| !c.ok).map(|c| c.name.as_str()).collect::<Vec<_>>(), ["firmware", "libraries", "libtss2-esys.so.0"]);
    assert_eq!(tpm2::parse_has_tpm2("no\n-firmware\n-driver\n").unwrap().0, Tpm2Status::No);
    // colours are ignored
    assert_eq!(tpm2::parse_has_tpm2("\u{1b}[0;1;32myes\u{1b}[0m\n").unwrap().0, Tpm2Status::Yes);
    for junk in ["", "Unknown command verb 'has-tpm2'.\n", "maybe\n+firmware\n"] {
        assert!(tpm2::parse_has_tpm2(junk).is_none(), "{junk:?}");
    }
}

#[test]
fn tpm2_check_yes_partial_no() {
    let r = tpm2::check_with(&machine_yes());
    assert_eq!(r.status, Tpm2Status::Yes);
    assert!(r.linux && r.details.is_empty(), "{:?}", r.details);
    assert!(r.summary.contains("--with-key=tpm2"), "{}", r.summary);
    assert_eq!(r.systemd_creds, Some(PathBuf::from("/usr/bin").join("systemd-creds").display().to_string()));

    // systemd reports partial support: every missing part is explained
    let m = FakeMachine { outputs: HashMap::from([("systemd-analyze", HAS_TPM2_PARTIAL)]), ..machine_yes() };
    let r = tpm2::check_with(&m);
    assert_eq!(r.status, Tpm2Status::Partial);
    let d = r.details.join("\n");
    assert!(d.contains("firmware") && d.contains("tpm2-tss") && d.contains("missing library: libtss2-esys.so.0"), "{d}");
    assert!(r.summary.contains("keyring") && r.summary.contains("prompt"), "{}", r.summary);

    // nothing at all
    let r = tpm2::check_with(&FakeMachine::default());
    assert_eq!(r.status, Tpm2Status::No);
    let d = r.details.join("\n");
    assert!(d.contains("no TPM device") && d.contains("systemd-creds is not installed"), "{d}");
    assert!(r.summary.contains("--crypto-pass-source keyring") && r.summary.contains("--crypto-pass-source prompt"));
    assert!(r.has_tpm2.is_none());

    // only /dev/tpm0: probably a TPM 1.2; without a systemd answer that is partial
    let r = tpm2::check_with(&FakeMachine { devices: vec!["/dev/tpm0"], ..Default::default() });
    assert_eq!(r.status, Tpm2Status::Partial);
    assert!(r.details.join("\n").contains("TPM 1.2"), "{:?}", r.details);

    // systemd says yes, but systemd-creds itself is missing
    let m = FakeMachine { programs: vec!["systemd-analyze"], ..machine_yes() };
    assert_eq!(tpm2::check_with(&m).status, Tpm2Status::Partial);
}

#[test]
fn tpm2_check_falls_back_to_systemd_creds() {
    // systemd before 257: systemd-analyze does not know the verb (prints nothing on stdout)
    let m = FakeMachine { outputs: HashMap::from([("systemd-creds", HAS_TPM2_YES)]), ..machine_yes() };
    let r = tpm2::check_with(&m);
    assert_eq!(r.status, Tpm2Status::Yes);
    assert_eq!(r.has_tpm2.as_ref().unwrap().command, "systemd-creds has-tpm2");
    assert_eq!(*m.ran.lock().unwrap(), ["systemd-analyze has-tpm2", "systemd-creds has-tpm2"]);

    // neither answers
    let m = FakeMachine { outputs: HashMap::new(), ..machine_yes() };
    let r = tpm2::check_with(&m);
    assert_eq!(r.status, Tpm2Status::Partial);
    assert!(r.details.join("\n").contains("gave an answer"), "{:?}", r.details);
}

#[test]
fn tpm2_report_json_shape() {
    let v = serde_json::to_value(tpm2::check_with(&machine_yes())).unwrap();
    assert_eq!(v["status"], "yes");
    assert_eq!(v["devices"][0], serde_json::json!({"path": "/dev/tpmrm0", "present": true}));
    let comps = v["has_tpm2"]["components"].as_array().unwrap();
    assert_eq!(comps[0], serde_json::json!({"name": "firmware", "ok": true}));
    assert_eq!(comps[5], serde_json::json!({"name": "libtss2-esys.so.0", "ok": true, "sub": true}));
    // elsewhere systemd-creds does not exist
    let other = serde_json::to_value(tpm2::unsupported_os()).unwrap();
    assert_eq!((other["status"].as_str(), other["linux"].as_bool()), (Some("no"), Some(false)));
    assert!(other["summary"].as_str().unwrap().contains("Linux-only"));
}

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
fn passphrase_sources_never_log_the_passphrase() {
    // A process-wide subscriber (only this test sets one): with a thread-local
    // one, a log call site first reached by another test thread could be
    // cached as disabled, and its events would be missing here. It also
    // captures the other tests of this file, which must not log secrets either.
    let cap = Capture::default();
    let writer = cap.clone();
    let sub = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_writer(move || writer.clone()).with_ansi(false).finish();
    tracing::subscriber::set_global_default(sub).expect("no other test sets a global subscriber");
    {
        let srv = FakeServer::new();
        let dir = tempfile::tempdir().unwrap();
        let creds = dir.path().join("creds");
        std::fs::create_dir(&creds).unwrap();
        write(&creds.join(CREDENTIAL), &format!("{PASSPHRASE}\n"));
        for r in [
            resolver(dir.path(), PassSource::Keyring, None).with_keyring(Arc::new(MemoryKeyring::with_secret(PASSPHRASE))),
            resolver(dir.path(), PassSource::Prompt, None).with_prompter(FakePrompt::tty(&[PASSPHRASE])),
            resolver(dir.path(), PassSource::Auto, None).with_credentials_dir(Some(creds.clone())).with_keyring(Arc::new(
                MemoryKeyring::with_secret(PASSPHRASE),
            )),
        ] {
            let c = Client::with_passphrase(api(&srv), AuthToken::new(TOKEN.into()), Box::new(r.clone()));
            c.ensure_unlocked().unwrap();
            tracing::debug!(resolver = ?r, report = ?r.report(), "resolver");
        }
        // failures too
        let r = resolver(dir.path(), PassSource::Prompt, None).with_prompter(FakePrompt::tty(&["fake test wrong"]));
        let c = Client::with_passphrase(api(&srv), AuthToken::new(TOKEN.into()), Box::new(r));
        let e = c.ensure_unlocked().unwrap_err();
        tracing::debug!(error = ?e, "unlock failed: {e}");
    }
    let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("Crypto Folder passphrase source"), "trace capture did not work:\n{log}");
    for secret in [PASSPHRASE, "fake test", TOKEN] {
        assert!(!log.contains(secret), "secret {secret:?} leaked into trace output:\n{log}");
    }
}
