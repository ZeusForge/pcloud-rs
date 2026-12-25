//! The real Crypto Folder sector cipher (pcrypto.c:447-590).
//!
//! The C code uses AES-256-CBC with
//! ciphertext stealing (CS2 style), IV = first 16 bytes of
//! HMAC-SHA512(mac, plaintext || u64le(sectorid) || R) where R is 16 random
//! bytes, and stores R and the HMAC tag inside a 32-byte auth record.

use super::symkey::{KeyCipher, BLOCK};
use crate::error::CryptoError;
use subtle::ConstantTimeEq;

pub const SECTOR_SIZE: usize = 4096;
pub const AUTH_SIZE: usize = 32;
pub type Auth = [u8; AUTH_SIZE];

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

fn block(s: &[u8]) -> [u8; BLOCK] {
    s[..BLOCK].try_into().unwrap()
}

fn tag(k: &KeyCipher, plain: &[u8], sectorid: u64, r: &[u8; BLOCK]) -> [u8; BLOCK] {
    let h = k.hmac(&[plain, &sectorid.to_le_bytes(), r]);
    block(&h[..])
}

/// Encrypt one sector (0..=4096 bytes). `rnd` must be fresh random bytes.
pub fn encrypt_sector(k: &KeyCipher, plain: &[u8], sectorid: u64, rnd: &[u8; BLOCK]) -> (Vec<u8>, Auth) {
    assert!(plain.len() <= SECTOR_SIZE, "sector larger than 4096 bytes");
    let n = plain.len();
    let t = tag(k, plain, sectorid, rnd);
    let mut auth = [0u8; AUTH_SIZE];
    if n < BLOCK {
        let mut b0 = *rnd;
        xor_into(&mut b0[..n], plain);
        let mut b1 = t;
        k.enc(&mut b0);
        k.enc(&mut b1);
        auth[..BLOCK].copy_from_slice(&b0);
        auth[BLOCK..].copy_from_slice(&b1);
        return (rnd[..n].to_vec(), auth);
    }
    let mut a0 = [0u8; BLOCK];
    a0[..8].copy_from_slice(&rnd[..8]);
    a0[8..].copy_from_slice(&t[..8]);
    let mut a1 = [0u8; BLOCK];
    a1[..8].copy_from_slice(&t[8..]);
    a1[8..].copy_from_slice(&rnd[8..]);
    k.enc(&mut a0);
    k.enc(&mut a1);
    auth[..BLOCK].copy_from_slice(&a0);
    auth[BLOCK..].copy_from_slice(&a1);

    let r = n % BLOCK;
    let full = if r == 0 { n } else { n - r - BLOCK };
    let mut out = vec![0u8; n];
    let mut prev = t;
    for i in (0..full).step_by(BLOCK) {
        let mut b = block(&plain[i..]);
        xor_into(&mut b, &prev);
        k.enc(&mut b);
        out[i..i + BLOCK].copy_from_slice(&b);
        prev = b;
    }
    if r != 0 {
        let mut x = block(&plain[full..]);
        xor_into(&mut x, &prev);
        k.enc(&mut x);
        out[full + BLOCK..].copy_from_slice(&x[..r]);
        xor_into(&mut x[..r], &plain[full + BLOCK..]);
        k.enc(&mut x);
        out[full..full + BLOCK].copy_from_slice(&x);
    }
    (out, auth)
}

/// Decrypt and authenticate one sector.
pub fn decrypt_sector(k: &KeyCipher, data: &[u8], auth: &Auth, sectorid: u64) -> Result<Vec<u8>, CryptoError> {
    if data.len() > SECTOR_SIZE {
        return Err(CryptoError::Integrity("sector larger than 4096 bytes".into()));
    }
    let n = data.len();
    let mut d0 = block(&auth[..BLOCK]);
    let mut d1 = block(&auth[BLOCK..]);
    k.dec(&mut d0);
    k.dec(&mut d1);
    let (out, r, t) = if n < BLOCK {
        let mut p = d0[..n].to_vec();
        xor_into(&mut p, data);
        let mut r = d0;
        r[..n].copy_from_slice(data);
        (p, r, d1)
    } else {
        let mut r = [0u8; BLOCK];
        r[..8].copy_from_slice(&d0[..8]);
        r[8..].copy_from_slice(&d1[8..]);
        let mut t = [0u8; BLOCK];
        t[..8].copy_from_slice(&d0[8..]);
        t[8..].copy_from_slice(&d1[..8]);
        let rem = n % BLOCK;
        let full = if rem == 0 { n } else { n - rem - BLOCK };
        let mut out = vec![0u8; n];
        let mut prev = t;
        for i in (0..full).step_by(BLOCK) {
            let c = block(&data[i..]);
            let mut b = c;
            k.dec(&mut b);
            xor_into(&mut b, &prev);
            out[i..i + BLOCK].copy_from_slice(&b);
            prev = c;
        }
        if rem != 0 {
            let mut y = block(&data[full..]);
            k.dec(&mut y);
            let tail = &data[full + BLOCK..];
            let mut x = y;
            x[..rem].copy_from_slice(tail);
            xor_into(&mut y[..rem], tail);
            out[full + BLOCK..].copy_from_slice(&y[..rem]);
            k.dec(&mut x);
            xor_into(&mut x, &prev);
            out[full..full + BLOCK].copy_from_slice(&x);
        }
        (out, r, t)
    };
    let expect = tag(k, &out, sectorid, &r);
    if bool::from(expect.ct_eq(&t)) {
        Ok(out)
    } else {
        Err(CryptoError::Integrity(format!("sector {sectorid} authentication failed")))
    }
}

/// Sign an auth sector (a run of 32-byte records) for the next tree level:
/// E(H[0..16]) || E(H[16..32]) with H = HMAC-SHA512(mac, data).
pub fn sign_auth_sector(k: &KeyCipher, data: &[u8]) -> Auth {
    let h = k.hmac(&[data]);
    let mut a0 = block(&h[..]);
    let mut a1 = block(&h[BLOCK..]);
    k.enc(&mut a0);
    k.enc(&mut a1);
    let mut out = [0u8; AUTH_SIZE];
    out[..BLOCK].copy_from_slice(&a0);
    out[BLOCK..].copy_from_slice(&a1);
    out
}

/// Constant-time comparison of two auth records.
pub fn auth_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
