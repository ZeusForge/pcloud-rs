//! Crypto round-trip, tamper and unlock tests.

mod common;

use common::*;
use pcloud_core::codec::base64_encode;
use pcloud_core::crypto::layout::{data_offset, Offsets, SECTOR, TREE};
use pcloud_core::crypto::name::{decrypt_name, decrypt_name_raw, encrypt_name, encrypt_name_raw};
use pcloud_core::crypto::reader::CryptoReader;
use pcloud_core::crypto::sector::{decrypt_sector, encrypt_sector};
use pcloud_core::crypto::symkey::{encode_sym_key, parse_sym_key, SYM_FLAG_ISDIR};
use pcloud_core::crypto::userkeys::{parse_public, parse_user_keys, rsa_encrypt, unlock, wrap_private_key, wrap_public_key, SALT_LEN};
use pcloud_core::crypto::writer::encrypt_file;
use pcloud_core::crypto::CryptoContext;
use pcloud_core::secret::Passphrase;
use pcloud_core::{CryptoError, Error};
use rand::{rngs::StdRng, SeedableRng};
use std::sync::Arc;

#[test]
fn sector_roundtrip_all_lengths() {
    let k = cipher(1);
    for n in (0..=64).chain([255, 256, 1000, 4080, 4095, 4096]) {
        let p = pattern(n, n as u64);
        let rnd = [n as u8; 16];
        let (c, a) = encrypt_sector(&k, &p, 7, &rnd);
        assert_eq!(c.len(), n);
        assert_eq!(decrypt_sector(&k, &c, &a, 7).unwrap(), p, "len {n}");
    }
}

#[test]
fn sector_tamper_detected() {
    let k = cipher(1);
    for n in [1usize, 15, 16, 17, 31, 33, 4096] {
        let p = pattern(n, 3);
        let (c, a) = encrypt_sector(&k, &p, 5, &[9; 16]);
        assert!(decrypt_sector(&k, &c, &a, 6).is_err(), "wrong sector id, len {n}");
        for i in [0, n / 2, n - 1] {
            let mut c2 = c.clone();
            c2[i] ^= 0x80;
            assert!(decrypt_sector(&k, &c2, &a, 5).is_err(), "cipher flip at {i}, len {n}");
        }
        for i in [0, 15, 16, 31] {
            let mut a2 = a;
            a2[i] ^= 1;
            assert!(decrypt_sector(&k, &c, &a2, 5).is_err(), "auth flip at {i}, len {n}");
        }
        assert!(decrypt_sector(&cipher(2), &c, &a, 5).is_err(), "wrong key");
    }
}

#[test]
fn names_roundtrip_and_reject_garbage() {
    let k = cipher(3);
    for name in ["a", "exactly16bytes!!", "seventeen bytes!!", "Größe — ünïcode 名前 with a fairly long tail.txt", &"x".repeat(255)] {
        let e = encrypt_name(&k, name).unwrap();
        assert!(e.bytes().all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c)), "{e}");
        assert_eq!(decrypt_name(&k, &e).unwrap(), name);
        assert!(decrypt_name(&cipher(4), &e).is_err() || decrypt_name(&cipher(4), &e).unwrap() != name);
    }
    for len in (1..=64).chain([127, 128, 129, 255]) {
        let name: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        assert_eq!(decrypt_name(&k, &encrypt_name(&k, &name).unwrap()).unwrap(), name, "len {len}");
    }
    assert!(encrypt_name_raw(&k, b"").is_err());
    assert!(encrypt_name_raw(&k, b"a\0b").is_err());
    assert!(decrypt_name(&k, "not base32 !").is_err());
    assert!(decrypt_name(&k, "").is_err());
    assert!(decrypt_name_raw(&k, &[0u8; 15]).is_err());
    // flipping ciphertext of a multi-block name breaks the padding/HMAC structure
    let raw = encrypt_name_raw(&k, b"a name that is longer than one block").unwrap();
    let mut bad = raw.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_ne!(decrypt_name_raw(&k, &bad).ok(), Some(b"a name that is longer than one block".to_vec()));
}

fn roundtrip_file(n: usize) {
    let k = cipher(5);
    let p = pattern(n, n as u64 + 1);
    let mut rng = StdRng::seed_from_u64(n as u64);
    let c = encrypt_file(&k, &p, &mut rng).unwrap();
    assert_eq!(c.len() as u64, Offsets::by_plainsize(n as u64).unwrap().crypto_size());
    let mut r = CryptoReader::new(&k, &c[..], c.len() as u64).unwrap();
    assert_eq!(r.plain_size(), n as u64);
    let mut out = Vec::new();
    r.read_all(|d| {
        out.extend_from_slice(d);
        Ok(())
    })
    .unwrap();
    assert_eq!(out.len(), p.len());
    assert!(out == p, "content mismatch for size {n}");
    if n > 10 {
        let mut r = CryptoReader::new(&k, &c[..], c.len() as u64).unwrap();
        let a = n as u64 / 3;
        assert_eq!(r.read_at(a, 5000).unwrap(), p[a as usize..(a as usize + 5000).min(n)]);
        assert_eq!(r.read_at(n as u64 - 1, 100).unwrap(), p[n - 1..]);
        assert!(r.read_at(n as u64, 10).unwrap().is_empty());
    }
}

#[test]
fn file_roundtrip_sizes() {
    let s = SECTOR as usize;
    let g = s * TREE as usize;
    for n in [0, 1, 15, 16, 17, s - 1, s, s + 1, 2 * s + 100, g - 1, g, g + 1, 2 * g + s, 5 * g + 12345] {
        roundtrip_file(n);
    }
}

#[test]
fn file_roundtrip_two_level_tree() {
    // > 128*128 sectors: level-1 auth sectors interleaved, treelevels = 2 (+ master)
    let n = (SECTOR * TREE * TREE + 3 * SECTOR + 5) as usize;
    let o = Offsets::by_plainsize(n as u64).unwrap();
    assert_eq!(o.treelevels, 3);
    roundtrip_file(n);
}

fn tampered(c: &[u8], off: u64) -> Vec<u8> {
    let mut t = c.to_vec();
    t[off as usize] ^= 0x01;
    t
}

fn read_fails(k: &pcloud_core::crypto::KeyCipher, c: &[u8]) -> bool {
    let mut r = match CryptoReader::new(k, c, c.len() as u64) {
        Ok(r) => r,
        Err(_) => return true,
    };
    r.read_all(|_| Ok(())).is_err()
}

#[test]
fn file_tamper_detected_everywhere() {
    let k = cipher(6);
    let n = (SECTOR * TREE * 2 + 4000) as usize;
    let p = pattern(n, 11);
    let c = encrypt_file(&k, &p, &mut StdRng::seed_from_u64(1)).unwrap();
    let o = Offsets::by_plainsize(n as u64).unwrap();
    assert!(!read_fails(&k, &c));
    let (a0, _, _) = o.auth_sector_off(0, 0).unwrap();
    let (a_last, _, _) = o.auth_sector_off(o.sector_count() - 1, 0).unwrap();
    let (l1, _, _) = o.auth_sector_off(0, 1).unwrap();
    for (what, off) in [
        ("first data byte", 0),
        ("data in group 1", data_offset(TREE) + 17),
        ("last data byte", a_last - 1),
        ("level-0 auth sector 0", a0 + 3),
        ("last level-0 auth sector", a_last + 40),
        ("level-1 auth sector", l1 + 1),
        ("master record", o.masterauthoff + 31),
    ] {
        assert!(read_fails(&k, &tampered(&c, off)), "tamper in {what} not detected");
    }
    // swapping two whole data sectors must fail (sector id is authenticated)
    let mut sw = c.clone();
    let (x, y) = (data_offset(1) as usize, data_offset(2) as usize);
    let s1 = sw[x..x + 4096].to_vec();
    let s2 = sw[y..y + 4096].to_vec();
    sw[x..x + 4096].copy_from_slice(&s2);
    sw[y..y + 4096].copy_from_slice(&s1);
    assert!(read_fails(&k, &sw));
    // truncation: wrong crypto size is rejected or fails verification
    assert!(read_fails(&k, &c[..c.len() - 32]));
    assert!(read_fails(&cipher(7), &c));
}

#[test]
fn small_file_tamper_detected() {
    let k = cipher(6);
    for n in [1usize, 100, 4096] {
        let c = encrypt_file(&k, &pattern(n, 1), &mut StdRng::seed_from_u64(2)).unwrap();
        for off in [0, (n - 1) as u64, n as u64, (n + 31) as u64] {
            assert!(read_fails(&k, &tampered(&c, off)), "n={n} off={off}");
        }
    }
}

#[test]
fn sym_key_parsing() {
    let (a, m) = test_key(1);
    let raw = encode_sym_key(SYM_FLAG_ISDIR, &a, &m);
    let sk = parse_sym_key(&raw).unwrap();
    assert!(sk.is_dir());
    assert!(matches!(parse_sym_key(&raw[..100]), Err(CryptoError::InvalidKey(_))));
    let mut bad = raw.to_vec();
    bad[0] = 9;
    assert_eq!(parse_sym_key(&bad).unwrap_err(), CryptoError::UnknownKeyFormat(9));
    assert!(!format!("{sk:?}").contains(&format!("{:?}", &a[..4])));
}

fn passphrase(s: &str) -> Passphrase {
    Passphrase::new(s.as_bytes().to_vec())
}

fn keys(private_der: &[u8], public_der: &[u8], pass: &str) -> pcloud_core::crypto::userkeys::UserKeys {
    let salt = [7u8; SALT_LEN];
    let priv_b64 = base64_encode(&wrap_private_key(private_der, pass.as_bytes(), &salt, 0));
    let pub_b64 = base64_encode(&wrap_public_key(public_der));
    parse_user_keys(priv_b64.as_bytes(), pub_b64.as_bytes()).unwrap()
}

#[test]
fn unlock_accepts_pkcs1_and_pkcs8_with_spki_or_pkcs1_public() {
    for (pd, ud) in [(PKCS1_DER, PUB_SPKI_DER), (PKCS8_DER, PUB_SPKI_DER), (PKCS1_DER, PUB_PKCS1_DER), (PKCS8_DER, PUB_PKCS1_DER)] {
        let k = keys(pd, ud, PASSPHRASE);
        unlock(&k, &passphrase(PASSPHRASE)).unwrap();
    }
}

#[test]
fn unlock_wrong_passphrase() {
    let k = keys(PKCS1_DER, PUB_SPKI_DER, PASSPHRASE);
    assert_eq!(unlock(&k, &passphrase("not the passphrase")).unwrap_err(), CryptoError::WrongPassphrase);
}

#[test]
fn unlock_detects_mismatched_public_key() {
    // public key with a different modulus: flip a byte inside the modulus of the SPKI
    let mut other = PUB_PKCS1_DER.to_vec();
    other[20] ^= 0x10;
    let k = keys(PKCS1_DER, &other, PASSPHRASE);
    let e = unlock(&k, &passphrase(PASSPHRASE)).unwrap_err();
    assert!(matches!(e, CryptoError::KeysDontMatch | CryptoError::InvalidKey(_)), "{e:?}");
}

#[test]
fn user_key_format_errors() {
    let salt = [7u8; SALT_LEN];
    let mut p = wrap_private_key(PKCS1_DER, b"x", &salt, 0);
    p[0] = 3;
    let pubk = base64_encode(&wrap_public_key(PUB_SPKI_DER));
    assert_eq!(parse_user_keys(base64_encode(&p).as_bytes(), pubk.as_bytes()).unwrap_err(), CryptoError::UnknownKeyFormat(3));
    assert!(parse_user_keys(b"!!!", pubk.as_bytes()).is_err());
    assert!(parse_user_keys(base64_encode(&[0u8; 20]).as_bytes(), pubk.as_bytes()).is_err());
}

#[test]
fn context_key_install_rules_and_concurrency() {
    let k = keys(PKCS1_DER, PUB_SPKI_DER, PASSPHRASE);
    let ctx = Arc::new(CryptoContext::new(unlock(&k, &passphrase(PASSPHRASE)).unwrap()));
    let public = parse_public(PUB_SPKI_DER).unwrap();
    let enc = |seed: u8, flags: u32| {
        let (a, m) = test_key(seed);
        base64_encode(&rsa_encrypt(&public, &encode_sym_key(flags, &a, &m)).unwrap())
    };
    // file key flagged ISDIR is rejected; folder key without ISDIR is accepted (warn only)
    assert!(ctx.install_file_key(1, enc(1, SYM_FLAG_ISDIR).as_bytes()).is_err());
    assert!(ctx.install_folder_key(2, enc(2, 0).as_bytes()).is_ok());
    assert!(ctx.cached_folder_key(2).is_some());
    assert!(ctx.cached_file_key(1).is_none());
    // concurrent RSA decryptions sharing one private key
    let blobs: Vec<String> = (0..8).map(|i| enc(i, 0)).collect();
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let ctx = ctx.clone();
            let blobs = blobs.clone();
            std::thread::spawn(move || {
                for (i, b) in blobs.iter().enumerate() {
                    let key = ctx.install_file_key(1000 + (t * 100 + i) as u64, b.as_bytes()).unwrap();
                    let name = encrypt_name(&key, "probe").unwrap();
                    assert_eq!(decrypt_name(&cipher(i as u8), &name).unwrap(), "probe");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn crypto_errors_carry_no_secrets() {
    let e: Error = CryptoError::WrongPassphrase.into();
    let s = format!("{e} {e:?}");
    assert!(!s.contains(PASSPHRASE));
}
