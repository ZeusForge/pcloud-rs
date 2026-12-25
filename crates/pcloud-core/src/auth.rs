//! Login (pdiff.c:115-500). The password is sent directly over the TLS
//! connection (`password`, pdiff.c:353-365), the same way pcloudcc does since
//! pcloudcc-lneely PR #209: since late Nov 2026 pCloud rejects `passworddigest`
//! logins on 2FA accounts with a bare 2000 instead of the 2297 2FA challenge.

use crate::api::ApiClient;
use crate::codec::hex_encode;
use crate::error::{Error, Result};
use crate::proto::{Request, Value};
use crate::secret::{AuthToken, Password, SecretString};
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

pub const APP_VERSION: &str = concat!("pcloudcc-rs ", env!("CARGO_PKG_VERSION"));
pub const OS_LINUX: u64 = 7;

/// Device identity sent with login requests (Q4 default: own strings + own random deviceid).
#[derive(Debug, Clone)]
pub struct Identity {
    pub device: String,
    pub deviceid: String,
    pub osversion: String,
    pub appversion: String,
}

impl Identity {
    /// The device string deliberately omits the hostname (no local details sent).
    pub fn new(deviceid: String) -> Self {
        Identity { device: "pcloudcc-rs (Linux)".to_string(), deviceid, osversion: os_version(), appversion: APP_VERSION.to_string() }
    }

    fn add(&self, r: Request) -> Request {
        r.str("osversion", &self.osversion)
            .str("appversion", &self.appversion)
            .str("deviceid", &self.deviceid)
            .str("device", &self.device)
            .bool("getauth", true)
            .bool("cryptokeyssign", true)
            .bool("getapiserver", true)
            .bool("getlastsubscription", true)
            .num("os", OS_LINUX)
    }
}

fn os_version() -> String {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    format!("Linux {}", rel.trim())
}

/// A new random device id: 16 random bytes, hex.
pub fn new_device_id() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex_encode(&b)
}

/// Legacy pCloud `passworddigest` = sha1hex(password || sha1hex(lowercase(username)) || digest).
/// Kept only for the C known-answer vectors (`tests/cvectors.rs`); login no longer uses it.
pub fn password_digest(username: &str, password: &[u8], digest: &[u8]) -> Zeroizing<String> {
    let user_hash = hex_encode(&Sha1::digest(username.to_ascii_lowercase().as_bytes()));
    let mut h = Sha1::new();
    h.update(password);
    h.update(user_hash.as_bytes());
    h.update(digest);
    Zeroizing::new(hex_encode(&h.finalize()))
}

/// Information from a successful login / userinfo.
#[derive(Debug)]
pub struct Session {
    pub auth: AuthToken,
    pub userid: u64,
    pub email: String,
    pub crypto_setup: bool,
    pub crypto_subscription: bool,
    pub quota: Option<u64>,
    pub used_quota: Option<u64>,
    pub apiserver: Option<String>,
}

/// Outcome of a password login.
#[derive(Debug)]
pub enum LoginOutcome {
    Done(Session),
    /// 2FA needed: continue with [`tfa_login`].
    NeedTfa { token: SecretString, has_devices: bool, tfa_type: u64 },
}

fn session_from(v: &Value, auth: Option<AuthToken>) -> Result<Session> {
    let auth = match (v.opt_string("auth"), auth) {
        (Some(a), _) => AuthToken::new(a.to_string()),
        (None, Some(a)) => a,
        (None, None) => return Err(Error::Protocol("login response without auth token".into())),
    };
    let apiserver = v
        .get("apiserver")
        .and_then(|a| a.get("binapi"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(Session {
        auth,
        userid: v.num("userid")?,
        email: v.opt_string("email").unwrap_or("").to_string(),
        crypto_setup: v.bool_or("cryptosetup", false),
        crypto_subscription: v.bool_or("cryptosubscription", false),
        quota: v.opt_num("quota"),
        used_quota: v.opt_num("usedquota"),
        apiserver,
    })
}

/// Map login error codes (pdiff.c:394-490) to errors. Returns Ok(()) when the
/// request should be retried against a new host (2321 / 2330).
fn handle_login_error(api: &ApiClient, v: &Value, code: u64) -> Result<()> {
    let msg = v.opt_string("error").unwrap_or("").to_string();
    match code {
        2321 => {
            let host = v
                .get("location")
                .and_then(|l| l.opt_string("binapi"))
                .ok_or_else(|| Error::Protocol("2321 without location.binapi".into()))?;
            if !crate::state::valid_host(host) {
                return Err(Error::Protocol("2321 with an invalid API host".into()));
            }
            api.set_host(host);
            Ok(())
        }
        2330 => {
            api.set_host(crate::transport::DEFAULT_HOST);
            Ok(())
        }
        2000 => Err(Error::Auth("invalid username or password (2000)".into())),
        2012 | 2064 | 2074 | 2092 => Err(Error::Auth(format!("invalid or expired 2FA code ({code})"))),
        2205 | 2229 => Err(Error::Auth(format!("session token expired ({code}); run `pcloud-rs login` again"))),
        2237 => Err(Error::Auth(
            "server rejected this login method and asked for a plaintext-password login (2237); update pcloud-rs".into(),
        )),
        2306 => Err(Error::Auth("account e-mail verification required (2306); verify via the pCloud web site".into())),
        4000 => Err(Error::Auth("too many login attempts (4000); wait at least 5 minutes".into())),
        _ => Err(Error::Api { code, message: msg }),
    }
}

/// Password login: `login` with `username` + `password` over TLS (pdiff.c:353-365).
///
/// The password is copied into the request's zeroizing parameter buffer; request
/// parameters are never logged (only names are printed by `Debug`).
pub fn login_password(api: &ApiClient, id: &Identity, username: &str, password: &Password) -> Result<LoginOutcome> {
    for _ in 0..4 {
        let req = id.add(
            Request::new("login")
                .str("timeformat", "timestamp")
                .str("username", username)
                .str("password", password.expose()),
        );
        let v = api.call_raw(&req)?;
        match v.result_code()? {
            0 => return Ok(LoginOutcome::Done(session_from(&v, None)?)),
            2297 => {
                return Ok(LoginOutcome::NeedTfa {
                    token: SecretString::new(v.string("token")?.to_string()),
                    has_devices: v.bool_or("hasdevices", false),
                    tfa_type: v.opt_num("tfatype").unwrap_or(0),
                })
            }
            code => handle_login_error(api, &v, code)?,
        }
    }
    Err(Error::Auth("too many API server redirects".into()))
}

/// Second step of 2FA login. `recovery` selects tfa_loginwithrecoverycode.
pub fn tfa_login(api: &ApiClient, id: &Identity, token: &SecretString, code: &SecretString, recovery: bool, trust: bool) -> Result<Session> {
    let cmd = if recovery { "tfa_loginwithrecoverycode" } else { "tfa_login" };
    for _ in 0..4 {
        let req = id.add(
            Request::new(cmd)
                .str("timeformat", "timestamp")
                .str("token", token.expose())
                .str("code", code.expose())
                .bool("trustdevice", trust),
        );
        let v = api.call_raw(&req)?;
        match v.result_code()? {
            0 => return session_from(&v, None),
            c => handle_login_error(api, &v, c)?,
        }
    }
    Err(Error::Auth("too many API server redirects".into()))
}

/// Validate a saved token (the C client uses `userinfo`, not `login`, for this).
pub fn userinfo(api: &ApiClient, id: &Identity, auth: &AuthToken) -> Result<Session> {
    for _ in 0..4 {
        let req = id.add(Request::new("userinfo").str("timeformat", "timestamp").str("auth", auth.expose()));
        let v = api.call_raw(&req)?;
        match v.result_code()? {
            0 => return session_from(&v, Some(AuthToken::new(auth.expose().to_string()))),
            c => handle_login_error(api, &v, c)?,
        }
    }
    Err(Error::Auth("too many API server redirects".into()))
}
