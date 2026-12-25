//! Name cipher (pcrypto.c:247-356). Output is base32 (plibs.c).

use super::symkey::{KeyCipher, BLOCK};
use crate::codec::{base32_decode, base32_encode};
use crate::error::CryptoError;

/// Upper bound on encrypted name length we accept (bytes of ciphertext).
pub const MAX_NAME_CIPHERTEXT: usize = 8192;

fn xor16(a: &mut [u8; BLOCK], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn padded_block(src: &[u8]) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    b[..src.len()].copy_from_slice(src);
    b
}

/// Encrypt raw name bytes. Empty names and names containing NUL are rejected
/// (the C code reads out of bounds for empty names and truncates at NUL).
pub fn encrypt_name_raw(k: &KeyCipher, name: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if name.is_empty() {
        return Err(CryptoError::BadName("empty name"));
    }
    if name.contains(&0) {
        return Err(CryptoError::BadName("name contains NUL"));
    }
    if name.len() > MAX_NAME_CIPHERTEXT - BLOCK {
        return Err(CryptoError::BadName("name too long"));
    }
    let mut out = Vec::with_capacity(name.len().div_ceil(BLOCK) * BLOCK);
    if name.len() <= BLOCK {
        let mut b = padded_block(name);
        xor16(&mut b, &k.mac_key()[..BLOCK]);
        k.enc(&mut b);
        out.extend_from_slice(&b);
        return Ok(out);
    }
    let h = k.hmac(&[&name[BLOCK..]]);
    let mut prev = padded_block(&name[..BLOCK]);
    xor16(&mut prev, &h[..BLOCK]);
    k.enc(&mut prev);
    out.extend_from_slice(&prev);
    for chunk in name[BLOCK..].chunks(BLOCK) {
        let mut b = padded_block(chunk);
        xor16(&mut b, &prev);
        k.enc(&mut b);
        out.extend_from_slice(&b);
        prev = b;
    }
    Ok(out)
}

/// Decrypt raw name ciphertext; NUL-terminated semantics with strict
/// zero-padding check, as in psync_crypto_aes256_decode_text.
pub fn decrypt_name_raw(k: &KeyCipher, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.is_empty() || !data.len().is_multiple_of(BLOCK) {
        return Err(CryptoError::BadName("ciphertext length not a multiple of 16"));
    }
    if data.len() > MAX_NAME_CIPHERTEXT {
        return Err(CryptoError::BadName("ciphertext too long"));
    }
    let nblocks = data.len() / BLOCK;
    let mut out = vec![0u8; data.len()];
    for i in 0..nblocks {
        let mut b: [u8; BLOCK] = data[i * BLOCK..(i + 1) * BLOCK].try_into().unwrap();
        k.dec(&mut b);
        if i == 0 {
            if nblocks == 1 {
                xor16(&mut b, &k.mac_key()[..BLOCK]);
            }
        } else {
            xor16(&mut b, &data[(i - 1) * BLOCK..i * BLOCK]);
        }
        out[i * BLOCK..(i + 1) * BLOCK].copy_from_slice(&b);
    }
    let name_len = if nblocks == 1 {
        out.iter().position(|&c| c == 0).unwrap_or(out.len())
    } else {
        let rest_len = out[BLOCK..].iter().position(|&c| c == 0).unwrap_or(out.len() - BLOCK);
        let h = k.hmac(&[&out[BLOCK..BLOCK + rest_len]]);
        for (x, y) in out[..BLOCK].iter_mut().zip(h.iter()) {
            *x ^= y;
        }
        if out[..BLOCK].contains(&0) {
            return Err(CryptoError::BadName("NUL inside first name block"));
        }
        BLOCK + rest_len
    };
    if out[name_len..].iter().any(|&c| c != 0) {
        return Err(CryptoError::BadName("non-zero padding"));
    }
    if name_len == 0 {
        return Err(CryptoError::BadName("empty name"));
    }
    out.truncate(name_len);
    Ok(out)
}

/// Encrypt a UTF-8 name and return its base32 form.
pub fn encrypt_name(k: &KeyCipher, name: &str) -> Result<String, CryptoError> {
    Ok(base32_encode(&encrypt_name_raw(k, name.as_bytes())?))
}

/// Encode a plaintext name for storage in an encrypted folder whose key is `folder_key`
/// (psync_cloud_crypto_encode_filename, pcloudcrypto.c:1219). Same as [`encrypt_name`].
pub fn encode_name(folder_key: &KeyCipher, name: &str) -> Result<String, CryptoError> {
    encrypt_name(folder_key, name)
}

/// Decrypt a base32 encrypted name; the result must be valid UTF-8.
pub fn decrypt_name(k: &KeyCipher, b32: &str) -> Result<String, CryptoError> {
    if b32.len() > MAX_NAME_CIPHERTEXT * 8 / 5 + 8 {
        return Err(CryptoError::BadName("encrypted name too long"));
    }
    let raw = base32_decode(b32).ok_or(CryptoError::BadName("invalid base32"))?;
    let plain = decrypt_name_raw(k, &raw)?;
    String::from_utf8(plain).map_err(|_| CryptoError::BadName("name is not UTF-8"))
}
