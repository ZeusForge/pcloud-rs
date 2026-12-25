//! Unlocked crypto state: the user's RSA private key and bounded, expiring
//! caches of decrypted folder and file keys. Dropping the context (lock)
//! zeroizes everything (RsaPrivateKey and KeyCipher zeroize on drop).

use super::symkey::{generate_sym_key, parse_sym_key, KeyCipher, SymKey, SYM_FLAG_ISDIR};
use super::userkeys::{rsa_decrypt, rsa_encrypt};
use crate::codec::{base64_decode, base64_encode};
use crate::error::CryptoError;
use rsa::{RsaPrivateKey, RsaPublicKey};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const FOLDER_KEY_TTL: Duration = Duration::from_secs(600);
pub const FILE_KEY_TTL: Duration = Duration::from_secs(300);
pub const MAX_CACHED_KEYS: usize = 1024;

struct Cache {
    ttl: Duration,
    map: HashMap<u64, (Instant, Arc<KeyCipher>)>,
}

impl Cache {
    fn new(ttl: Duration) -> Self {
        Cache { ttl, map: HashMap::new() }
    }
    fn get(&mut self, id: u64) -> Option<Arc<KeyCipher>> {
        match self.map.get(&id) {
            Some((t, k)) if t.elapsed() < self.ttl => Some(k.clone()),
            Some(_) => {
                self.map.remove(&id);
                None
            }
            None => None,
        }
    }
    fn put(&mut self, id: u64, k: Arc<KeyCipher>) {
        if self.map.len() >= MAX_CACHED_KEYS {
            let ttl = self.ttl;
            self.map.retain(|_, (t, _)| t.elapsed() < ttl);
            if self.map.len() >= MAX_CACHED_KEYS {
                if let Some(oldest) = self.map.iter().min_by_key(|(_, (t, _))| *t).map(|(id, _)| *id) {
                    self.map.remove(&oldest);
                }
            }
        }
        self.map.insert(id, (Instant::now(), k));
    }
}

/// A freshly generated key: the cipher, and the base64 RSA-encrypted
/// `sym_key_ver1` to send as the `key` parameter. The base64 blob is only
/// decryptable with the user's private key, but is still never logged.
pub struct NewKey {
    pub cipher: Arc<KeyCipher>,
    pub key_b64: String,
}

impl fmt::Debug for NewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewKey([REDACTED])")
    }
}

pub struct CryptoContext {
    private: RsaPrivateKey,
    public: RsaPublicKey,
    folders: Mutex<Cache>,
    files: Mutex<Cache>,
}

impl fmt::Debug for CryptoContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CryptoContext([REDACTED])")
    }
}

impl CryptoContext {
    pub fn new(private: RsaPrivateKey) -> Self {
        let public = private.to_public_key();
        CryptoContext {
            private,
            public,
            folders: Mutex::new(Cache::new(FOLDER_KEY_TTL)),
            files: Mutex::new(Cache::new(FILE_KEY_TTL)),
        }
    }

    /// Generate a new symmetric key and its server form: `sym_key_ver1`
    /// RSA-OAEP(SHA-1, MGF1-SHA-1, empty label) encrypted with the user's public key
    /// (psync_ssl_rsa_encrypt_data, pssl-mbedtls.c:581-596: `rsa_rsaes_oaep_encrypt`
    /// with the context's SHA-1 hash), then pCloud base64 (URL-safe, no padding,
    /// plibs.c:260-290) for the `key` parameter.
    pub fn new_encrypted_key(&self, flags: u32) -> Result<NewKey, CryptoError> {
        let k = generate_sym_key(flags, &mut rand::rngs::OsRng);
        let enc = rsa_encrypt(&self.public, &k.raw)?;
        Ok(NewKey { cipher: Arc::new(k.cipher), key_b64: base64_encode(&enc) })
    }

    /// New `ISDIR` key for a folder about to be created.
    pub fn new_folder_key(&self) -> Result<NewKey, CryptoError> {
        self.new_encrypted_key(SYM_FLAG_ISDIR)
    }

    /// New file key (`flags = 0`, pcloudcrypto.c:1514-1539).
    pub fn new_file_key(&self) -> Result<NewKey, CryptoError> {
        self.new_encrypted_key(0)
    }

    /// Cache a folder key we generated ourselves (after the server confirmed creation).
    pub fn put_folder_key(&self, folderid: u64, k: Arc<KeyCipher>) {
        self.folders.lock().unwrap_or_else(|e| e.into_inner()).put(folderid, k);
    }

    /// Cache a file key we generated ourselves (after a successful upload).
    pub fn put_file_key(&self, fileid: u64, k: Arc<KeyCipher>) {
        self.files.lock().unwrap_or_else(|e| e.into_inner()).put(fileid, k);
    }

    /// Forget a cached file key (the file got a new revision).
    pub fn forget_file_key(&self, fileid: u64) {
        self.files.lock().unwrap_or_else(|e| e.into_inner()).map.remove(&fileid);
    }

    /// RSA-decrypt a base64 encrypted `sym_key_ver1`.
    pub fn decrypt_sym_key(&self, b64: &[u8]) -> Result<SymKey, CryptoError> {
        let enc = base64_decode(b64).ok_or(CryptoError::InvalidKey("key is not base64"))?;
        let raw = Zeroizing::new(rsa_decrypt(&self.private, &enc)?);
        parse_sym_key(&raw)
    }

    pub fn cached_folder_key(&self, folderid: u64) -> Option<Arc<KeyCipher>> {
        self.folders.lock().unwrap_or_else(|e| e.into_inner()).get(folderid)
    }
    pub fn cached_file_key(&self, fileid: u64) -> Option<Arc<KeyCipher>> {
        self.files.lock().unwrap_or_else(|e| e.into_inner()).get(fileid)
    }

    /// Decode and cache a folder key. A missing ISDIR flag is only warned about
    /// (the C folder *decoder* does not check it either).
    pub fn install_folder_key(&self, folderid: u64, b64: &[u8]) -> Result<Arc<KeyCipher>, CryptoError> {
        let sk = self.decrypt_sym_key(b64)?;
        if !sk.is_dir() {
            tracing::warn!(folderid, "folder key without ISDIR flag");
        }
        let k = Arc::new(sk.cipher);
        self.folders.lock().unwrap_or_else(|e| e.into_inner()).put(folderid, k.clone());
        Ok(k)
    }

    /// Decode and cache a file key; keys flagged ISDIR are rejected (pcloudcrypto.c:1244).
    pub fn install_file_key(&self, fileid: u64, b64: &[u8]) -> Result<Arc<KeyCipher>, CryptoError> {
        let sk = self.decrypt_sym_key(b64)?;
        if sk.is_dir() {
            return Err(CryptoError::InvalidKey("folder key returned for a file"));
        }
        let k = Arc::new(sk.cipher);
        self.files.lock().unwrap_or_else(|e| e.into_inner()).put(fileid, k.clone());
        Ok(k)
    }
}
