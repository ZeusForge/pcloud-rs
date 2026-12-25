//! Crypto: streaming encryptor vs whole-object encryptor (byte
//! identity, which ties it to the C-verified layout), round trips through the
//! verified reader, key generation in the exact `sym_key_ver1` format, and
//! RSA-OAEP(SHA-1) wrapping of new keys.

mod common;

use common::*;
use pcloud_core::codec::base64_decode;
use pcloud_core::crypto::layout::{crypto_size, Offsets, SECTOR};
use pcloud_core::crypto::name::{decrypt_name, encode_name, encrypt_name};
use pcloud_core::crypto::reader::{CryptoReader, CryptoSource};
use pcloud_core::crypto::symkey::{generate_sym_key, parse_sym_key, SYM_FLAG_ISDIR, SYM_KEY_LEN};
use pcloud_core::crypto::userkeys::rsa_decrypt;
use pcloud_core::crypto::writer::{encrypt_file, encrypt_stream, StreamEncryptor};
use pcloud_core::crypto::{CryptoContext, KeyCipher};
use rand::{rngs::StdRng, SeedableRng};
use rsa::pkcs1::DecodeRsaPrivateKey;

struct Mem(Vec<u8>);
impl CryptoSource for Mem {
    fn read_at(&mut self, off: u64, len: usize) -> pcloud_core::Result<Vec<u8>> {
        Ok(self.0[off as usize..off as usize + len].to_vec())
    }
}

fn read_back(k: &KeyCipher, enc: Vec<u8>) -> Vec<u8> {
    let size = enc.len() as u64;
    let mut r = CryptoReader::new(k, Mem(enc), size).unwrap();
    let mut out = Vec::new();
    r.read_all(|d| {
        out.extend_from_slice(d);
        Ok(())
    })
    .unwrap();
    out
}

fn stream(k: &KeyCipher, plain: &[u8], seed: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let n = encrypt_stream(k, plain.len() as u64, &mut &plain[..], &mut StdRng::seed_from_u64(seed), |b| {
        out.extend_from_slice(b);
        Ok(())
    })
    .unwrap();
    assert_eq!(n, out.len() as u64);
    out
}

const T: usize = 128;
const S: usize = 4096;

#[test]
fn stream_encryptor_is_byte_identical_to_encrypt_file() {
    let k = cipher(77);
    let sizes = [
        0,
        1,
        5,
        15,
        16,
        17,
        4095,
        4096,
        4097,
        2 * S,
        T * S - 1,
        T * S,
        T * S + 1,
        T * S + S,
        2 * T * S,
        2 * T * S + 17,
        3 * T * S + 777,
    ];
    for (i, &n) in sizes.iter().enumerate() {
        let plain = pattern(n, 1000 + i as u64);
        let a = encrypt_file(&k, &plain, &mut StdRng::seed_from_u64(i as u64)).unwrap();
        let b = stream(&k, &plain, i as u64);
        assert_eq!(a.len() as u64, crypto_size(n as u64).unwrap(), "size {n}");
        assert!(a == b, "stream output differs from encrypt_file for size {n}");
        assert!(read_back(&k, b) == plain, "round trip {n}");
    }
}

#[test]
fn stream_encryptor_two_level_tree_boundary() {
    // exactly 128*128 sectors (64 MiB) is the last 2-level size; +1 byte needs 3 levels
    let k = cipher(78);
    for n in [T * T * S, T * T * S + 1] {
        let plain = pattern(n, n as u64);
        let a = encrypt_file(&k, &plain, &mut StdRng::seed_from_u64(5)).unwrap();
        let b = stream(&k, &plain, 5);
        assert!(a == b, "size {n}");
        assert_eq!(Offsets::by_plainsize(n as u64).unwrap().treelevels, if n == T * T * S { 2 } else { 3 });
    }
}

#[test]
fn stream_encryptor_rejects_wrong_lengths() {
    let k = cipher(79);
    let plain = pattern(5000, 1);
    // source shorter than declared
    let e = encrypt_stream(&k, 6000, &mut &plain[..], &mut StdRng::seed_from_u64(1), |_| Ok(()));
    assert!(e.is_err());
    // source longer than declared
    let e = encrypt_stream(&k, 4000, &mut &plain[..], &mut StdRng::seed_from_u64(1), |_| Ok(()));
    assert!(e.is_err());
    // short middle sector / early finish
    let mut enc = StreamEncryptor::new(&k, 5000).unwrap();
    let mut rng = StdRng::seed_from_u64(1);
    assert!(enc.push_sector(&plain[..100], &mut rng, &mut |_| Ok(())).is_err());
    enc.push_sector(&plain[..SECTOR as usize], &mut rng, &mut |_| Ok(())).unwrap();
    assert!(enc.finish(&mut |_| Ok(())).is_err());
}

#[test]
fn generated_keys_have_c_sym_key_ver1_layout() {
    let mut rng = StdRng::seed_from_u64(3);
    for flags in [0, SYM_FLAG_ISDIR] {
        let k = generate_sym_key(flags, &mut rng);
        assert_eq!(k.raw.len(), SYM_KEY_LEN);
        assert_eq!(SYM_KEY_LEN, 168, "u32 type + u32 flags + aes[32] + hmac[128]");
        assert_eq!(&k.raw[0..4], &0u32.to_le_bytes(), "type AES256_1024BIT_HMAC");
        assert_eq!(&k.raw[4..8], &flags.to_le_bytes());
        let parsed = parse_sym_key(&k.raw).unwrap();
        assert_eq!(parsed.is_dir(), flags == SYM_FLAG_ISDIR);
        // the returned cipher and the serialized key are the same key
        let a = encrypt_name(&k.cipher, "some name.txt").unwrap();
        assert_eq!(decrypt_name(&parsed.cipher, &a).unwrap(), "some name.txt");
        assert!(format!("{k:?}").contains("REDACTED"));
    }
    let a = generate_sym_key(0, &mut rng);
    let b = generate_sym_key(0, &mut rng);
    assert_ne!(&a.raw[8..], &b.raw[8..], "keys must be random");
}

#[test]
fn new_keys_are_rsa_oaep_sha1_wrapped_for_the_user_key() {
    let private = rsa::RsaPrivateKey::from_pkcs1_der(PKCS1_DER).unwrap();
    let ctx = CryptoContext::new(private.clone());
    for (nk, dir) in [(ctx.new_folder_key().unwrap(), true), (ctx.new_file_key().unwrap(), false)] {
        // pCloud base64 is URL-safe without padding
        assert!(!nk.key_b64.contains(['+', '/', '=']), "not URL-safe base64");
        let enc = base64_decode(nk.key_b64.as_bytes()).unwrap();
        assert_eq!(enc.len(), 256, "RSA-2048 test key ciphertext");
        let raw = rsa_decrypt(&private, &enc).unwrap();
        let sk = parse_sym_key(&raw).unwrap();
        assert_eq!(sk.is_dir(), dir);
        // the same path the reader uses accepts it
        let installed = if dir { ctx.install_folder_key(1, nk.key_b64.as_bytes()) } else { ctx.install_file_key(1, nk.key_b64.as_bytes()) };
        let installed = installed.unwrap();
        let n = encode_name(&nk.cipher, "x").unwrap();
        assert_eq!(decrypt_name(&installed, &n).unwrap(), "x");
        assert!(format!("{nk:?}").contains("REDACTED") && !format!("{nk:?}").contains(&nk.key_b64));
    }
}

#[test]
fn encode_name_matches_encrypt_name() {
    let k = cipher(10);
    for n in ["a", "exactly16bytes!!", "seventeen bytes!!", "Größe ünïcode — long file name"] {
        assert_eq!(encode_name(&k, n).unwrap(), encrypt_name(&k, n).unwrap());
        assert_eq!(decrypt_name(&k, &encode_name(&k, n).unwrap()).unwrap(), n);
    }
    assert!(encode_name(&k, "").is_err());
    assert!(encode_name(&k, "a\0b").is_err());
}
