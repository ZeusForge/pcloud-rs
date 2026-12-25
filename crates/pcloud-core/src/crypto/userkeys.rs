//! User RSA key pair (pcloudcrypto.c:180-279, 433-590).
//!
//! `crypto_getuserkeys` returns base64 `publickey` = pub_key_ver1
//! {u32 type, u32 flags, DER} and `privatekey` = priv_key_ver1
//! {u32 type, u32 flags, salt[64], CTR-encrypted DER}. The CTR key/IV is
//! PBKDF2-HMAC-SHA512(passphrase, salt, 20000) → 32-byte AES key + 16-byte IV.

use super::symkey::BLOCK;
use crate::codec::base64_decode;
use crate::error::CryptoError;
use crate::secret::Passphrase;
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes256;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use std::fmt;
use zeroize::Zeroizing;

pub const PUB_TYPE_RSA4096: u32 = 0;
pub const PRIV_TYPE_RSA4096_64BYTESALT_20000IT: u32 = 0;
pub const SALT_LEN: usize = 64;
pub const PBKDF2_ITERATIONS: u32 = 20000;

/// Downloaded (still encrypted) user keys.
pub struct UserKeys {
    pub public_der: Vec<u8>,
    pub private_enc: Zeroizing<Vec<u8>>,
    pub salt: [u8; SALT_LEN],
    pub flags: u32,
}

impl fmt::Debug for UserKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserKeys")
            .field("public_der_len", &self.public_der.len())
            .field("private", &"[REDACTED]")
            .field("flags", &self.flags)
            .finish()
    }
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[0..4].try_into().unwrap())
}

/// Parse the base64 `privatekey` / `publickey` strings of `crypto_getuserkeys`.
pub fn parse_user_keys(private_b64: &[u8], public_b64: &[u8]) -> Result<UserKeys, CryptoError> {
    let pubs = base64_decode(public_b64).ok_or(CryptoError::InvalidKey("public key is not base64"))?;
    let privs = Zeroizing::new(base64_decode(private_b64).ok_or(CryptoError::InvalidKey("private key is not base64"))?);
    if pubs.len() < 4 {
        return Err(CryptoError::InvalidKey("public key too short"));
    }
    let pt = u32le(&pubs);
    if pt != PUB_TYPE_RSA4096 {
        return Err(CryptoError::UnknownKeyFormat(pt));
    }
    if pubs.len() <= 8 {
        return Err(CryptoError::InvalidKey("public key too short"));
    }
    if privs.len() < 4 {
        return Err(CryptoError::InvalidKey("private key too short"));
    }
    let st = u32le(&privs);
    if st != PRIV_TYPE_RSA4096_64BYTESALT_20000IT {
        return Err(CryptoError::UnknownKeyFormat(st));
    }
    if privs.len() <= 8 + SALT_LEN {
        return Err(CryptoError::InvalidKey("private key too short"));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&privs[8..8 + SALT_LEN]);
    Ok(UserKeys {
        public_der: pubs[8..].to_vec(),
        private_enc: Zeroizing::new(privs[8 + SALT_LEN..].to_vec()),
        salt,
        flags: u32le(&privs[4..]),
    })
}

/// PBKDF2-HMAC-SHA512 → 48 bytes (AES key 32 + IV 16).
pub fn derive_key(pass: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 48]> {
    let mut out = Zeroizing::new([0u8; 48]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pass, salt, iterations, &mut out[..]);
    out
}

/// psync_crypto_aes256_ctr_encode_decode_inplace with dataoffset 0:
/// counter block i = u64le(IV[0..8]) ^ i || IV[8..16].
pub fn ctr_xor(key: &[u8; 32], iv: &[u8; BLOCK], data: &mut [u8]) {
    let aes = Aes256::new(GenericArray::from_slice(key));
    let base = u64::from_le_bytes(iv[..8].try_into().unwrap());
    for (i, chunk) in data.chunks_mut(BLOCK).enumerate() {
        let mut blk = [0u8; BLOCK];
        blk[..8].copy_from_slice(&(base ^ i as u64).to_le_bytes());
        blk[8..].copy_from_slice(&iv[8..]);
        let ga = GenericArray::from_mut_slice(&mut blk);
        aes.encrypt_block(ga);
        for (d, k) in chunk.iter_mut().zip(blk.iter()) {
            *d ^= k;
        }
        zeroize::Zeroize::zeroize(&mut blk);
    }
}

/// Length of the outer DER SEQUENCE, so trailing padding after the key is tolerated.
fn der_outer_len(b: &[u8]) -> Option<usize> {
    if b.len() < 2 || b[0] != 0x30 {
        return None;
    }
    let l0 = b[1] as usize;
    if l0 < 0x80 {
        return Some(2 + l0);
    }
    let nl = l0 & 0x7f;
    if nl == 0 || nl > 4 || b.len() < 2 + nl {
        return None;
    }
    let len = b[2..2 + nl].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
    2usize.checked_add(nl)?.checked_add(len).filter(|&t| t <= b.len())
}

fn parse_private(der: &[u8]) -> Option<RsaPrivateKey> {
    let der = &der[..der_outer_len(der)?];
    RsaPrivateKey::from_pkcs1_der(der).ok().or_else(|| RsaPrivateKey::from_pkcs8_der(der).ok())
}

pub fn parse_public(der: &[u8]) -> Result<RsaPublicKey, CryptoError> {
    let der = &der[..der_outer_len(der).ok_or(CryptoError::InvalidKey("public key is not DER"))?];
    RsaPublicKey::from_public_key_der(der)
        .or_else(|_| RsaPublicKey::from_pkcs1_der(der))
        .map_err(|_| CryptoError::InvalidKey("cannot parse public key"))
}

/// Decrypt the private key with the passphrase and check it against the public
/// key (crypto_keys_match: OAEP round trip of 64 random bytes).
pub fn unlock(keys: &UserKeys, pass: &Passphrase) -> Result<RsaPrivateKey, CryptoError> {
    let public = parse_public(&keys.public_der)?;
    let dk = derive_key(pass.expose(), &keys.salt, PBKDF2_ITERATIONS);
    let mut aes = Zeroizing::new([0u8; 32]);
    let mut iv = Zeroizing::new([0u8; BLOCK]);
    aes.copy_from_slice(&dk[..32]);
    iv.copy_from_slice(&dk[32..]);
    let mut der = Zeroizing::new(keys.private_enc.to_vec());
    ctr_xor(&aes, &iv, &mut der);
    let private = parse_private(&der).ok_or(CryptoError::WrongPassphrase)?;
    if private.to_public_key() != public {
        return Err(CryptoError::KeysDontMatch);
    }
    keys_match(&public, &private)?;
    Ok(private)
}

fn keys_match(public: &RsaPublicKey, private: &RsaPrivateKey) -> Result<(), CryptoError> {
    let mut rng = rand::rngs::OsRng;
    let mut probe = Zeroizing::new([0u8; 64]);
    rand::RngCore::fill_bytes(&mut rng, &mut probe[..]);
    let enc = public.encrypt(&mut rng, Oaep::new::<Sha1>(), &probe[..]).map_err(|_| CryptoError::Rsa)?;
    let dec = Zeroizing::new(rsa_decrypt(private, &enc)?);
    if dec.as_slice() == &probe[..] {
        Ok(())
    } else {
        Err(CryptoError::KeysDontMatch)
    }
}

/// RSA-OAEP(SHA-1) decrypt with blinding.
pub fn rsa_decrypt(private: &RsaPrivateKey, ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut rng = rand::rngs::OsRng;
    private.decrypt_blinded(&mut rng, Oaep::new::<Sha1>(), ct).map_err(|_| CryptoError::Rsa)
}

/// RSA-OAEP(SHA-1) encrypt (tests / fake server).
pub fn rsa_encrypt(public: &RsaPublicKey, pt: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut rng = rand::rngs::OsRng;
    public.encrypt(&mut rng, Oaep::new::<Sha1>(), pt).map_err(|_| CryptoError::Rsa)
}

/// Build a `privatekey` blob (pre-base64) from a DER key — used by tests.
pub fn wrap_private_key(der: &[u8], pass: &[u8], salt: &[u8; SALT_LEN], flags: u32) -> Vec<u8> {
    let dk = derive_key(pass, salt, PBKDF2_ITERATIONS);
    let mut aes = [0u8; 32];
    let mut iv = [0u8; BLOCK];
    aes.copy_from_slice(&dk[..32]);
    iv.copy_from_slice(&dk[32..]);
    let mut enc = der.to_vec();
    ctr_xor(&aes, &iv, &mut enc);
    let mut out = Vec::with_capacity(8 + SALT_LEN + enc.len());
    out.extend_from_slice(&PRIV_TYPE_RSA4096_64BYTESALT_20000IT.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(&enc);
    out
}

/// Build a `publickey` blob (pre-base64) from a DER key — used by tests.
pub fn wrap_public_key(der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + der.len());
    out.extend_from_slice(&PUB_TYPE_RSA4096.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(der);
    out
}
