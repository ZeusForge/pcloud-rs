use crate::error::CryptoError;
use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use hmac::{Hmac, Mac};
use sha2::Sha512;
use std::fmt;
use zeroize::Zeroizing;

pub const AES_KEY_LEN: usize = 32;
pub const MAC_KEY_LEN: usize = 128;
/// sizeof(sym_key_ver1): u32 type, u32 flags, aes[32], hmac[128].
pub const SYM_KEY_LEN: usize = 8 + AES_KEY_LEN + MAC_KEY_LEN;
pub const SYM_TYPE_AES256_1024BIT_HMAC: u32 = 0;
pub const SYM_FLAG_ISDIR: u32 = 1;
pub const BLOCK: usize = 16;

/// AES-256 + HMAC-SHA512 key pair used by the name and sector ciphers
/// (`psync_crypto_aes256_*_create`: aes = key[0..32], "iv" = key[32..160]).
pub struct KeyCipher {
    aes: Aes256,
    mac: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KeyCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyCipher([REDACTED])")
    }
}

impl KeyCipher {
    pub fn new(aes: &[u8; AES_KEY_LEN], mac: &[u8; MAC_KEY_LEN]) -> Self {
        KeyCipher { aes: Aes256::new(GenericArray::from_slice(aes)), mac: Zeroizing::new(mac.to_vec()) }
    }

    pub(crate) fn enc(&self, b: &mut [u8; BLOCK]) {
        self.aes.encrypt_block(GenericArray::from_mut_slice(b));
    }
    pub(crate) fn dec(&self, b: &mut [u8; BLOCK]) {
        self.aes.decrypt_block(GenericArray::from_mut_slice(b));
    }
    pub(crate) fn mac_key(&self) -> &[u8] {
        &self.mac
    }
    /// HMAC-SHA512 keyed with the 128-byte MAC key over the concatenation of `parts`.
    pub(crate) fn hmac(&self, parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
        let mut m = <Hmac<Sha512> as Mac>::new_from_slice(&self.mac).expect("hmac accepts any key length");
        for p in parts {
            m.update(p);
        }
        let mut out = Zeroizing::new([0u8; 64]);
        out.copy_from_slice(&m.finalize().into_bytes());
        out
    }
}

/// A decoded `sym_key_ver1`.
#[derive(Debug)]
pub struct SymKey {
    pub flags: u32,
    pub cipher: KeyCipher,
}

impl SymKey {
    pub fn is_dir(&self) -> bool {
        self.flags & SYM_FLAG_ISDIR != 0
    }
}

/// Parse a decrypted `sym_key_ver1` blob (pcloudcrypto.c:77-82, 950-977).
pub fn parse_sym_key(raw: &[u8]) -> Result<SymKey, CryptoError> {
    if raw.len() < 4 {
        return Err(CryptoError::InvalidKey("symmetric key too short"));
    }
    let typ = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    if typ != SYM_TYPE_AES256_1024BIT_HMAC {
        return Err(CryptoError::UnknownKeyFormat(typ));
    }
    if raw.len() != SYM_KEY_LEN {
        return Err(CryptoError::InvalidKey("bad symmetric key length"));
    }
    let flags = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let mut aes = Zeroizing::new([0u8; AES_KEY_LEN]);
    let mut mac = Zeroizing::new([0u8; MAC_KEY_LEN]);
    aes.copy_from_slice(&raw[8..8 + AES_KEY_LEN]);
    mac.copy_from_slice(&raw[8 + AES_KEY_LEN..]);
    Ok(SymKey { flags, cipher: KeyCipher::new(&aes, &mac) })
}

/// A freshly generated symmetric key: the cipher plus its serialized
/// `sym_key_ver1` (to be RSA-encrypted for the server). Debug is redacted.
pub struct NewSymKey {
    pub cipher: KeyCipher,
    pub raw: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for NewSymKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewSymKey([REDACTED])")
    }
}

/// Generate a new folder (`flags = SYM_FLAG_ISDIR`) or file (`flags = 0`) key
/// exactly like psync_cloud_crypto_mkdir / psync_cloud_crypto_get_new_encoded_key
/// (pcloudcrypto.c:1509-1530, 1577-1585): type 0, 128 random HMAC key bytes,
/// 32 random AES key bytes, from a cryptographically strong RNG.
pub fn generate_sym_key(flags: u32, rng: &mut (impl rand::RngCore + rand::CryptoRng)) -> NewSymKey {
    let mut aes = Zeroizing::new([0u8; AES_KEY_LEN]);
    let mut mac = Zeroizing::new([0u8; MAC_KEY_LEN]);
    rng.fill_bytes(&mut mac[..]);
    rng.fill_bytes(&mut aes[..]);
    NewSymKey { cipher: KeyCipher::new(&aes, &mac), raw: encode_sym_key(flags, &aes, &mac) }
}

/// Serialize a `sym_key_ver1` (used by tests and the fake server).
pub fn encode_sym_key(flags: u32, aes: &[u8; AES_KEY_LEN], mac: &[u8; MAC_KEY_LEN]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(SYM_KEY_LEN));
    v.extend_from_slice(&SYM_TYPE_AES256_1024BIT_HMAC.to_le_bytes());
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(aes);
    v.extend_from_slice(mac);
    v
}
