//! Known-answer tests against vectors produced by the original C code
//! (tools/cvectors: the C functions compiled out-of-tree against OpenSSL).

use pcloud_core::auth::password_digest;
use pcloud_core::codec::{base32_decode, base32_encode, base64_decode, base64_encode, hex_decode, hex_encode};
use pcloud_core::crypto::layout::{self, auth_offset, data_offset, data_sectorid_by_sectorid, Offsets};
use pcloud_core::crypto::name::{decrypt_name_raw, encrypt_name_raw};
use pcloud_core::crypto::sector::{decrypt_sector, encrypt_sector, sign_auth_sector};
use pcloud_core::crypto::userkeys::{ctr_xor, derive_key};
use pcloud_core::crypto::KeyCipher;
use std::collections::HashMap;

const VECTORS: &str = include_str!("data/cvectors.txt");

struct Line<'a> {
    kind: &'a str,
    kv: HashMap<&'a str, &'a str>,
}

impl Line<'_> {
    fn s(&self, k: &str) -> &str {
        self.kv.get(k).unwrap_or_else(|| panic!("missing {k} in {}", self.kind))
    }
    fn u(&self, k: &str) -> u64 {
        self.s(k).parse().unwrap()
    }
    fn hex(&self, k: &str) -> Vec<u8> {
        let v = self.s(k);
        if v == "-" {
            return vec![];
        }
        hex_decode(v).unwrap()
    }
    fn list(&self, k: &str) -> Vec<u64> {
        self.s(k).split(',').map(|x| x.parse().unwrap()).collect()
    }
}

fn lines() -> Vec<Line<'static>> {
    VECTORS
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut it = l.split(' ');
            let kind = it.next().unwrap();
            let kv = it.filter_map(|p| p.split_once('=')).collect();
            Line { kind, kv }
        })
        .collect()
}

fn of(kind: &str) -> Vec<Line<'static>> {
    let v: Vec<_> = lines().into_iter().filter(|l| l.kind == kind).collect();
    assert!(!v.is_empty(), "no {kind} vectors");
    v
}

fn key() -> KeyCipher {
    let l = &of("key")[0];
    let aes: [u8; 32] = l.hex("aes").try_into().unwrap();
    let mac: [u8; 128] = l.hex("mac").try_into().unwrap();
    KeyCipher::new(&aes, &mac)
}

fn check_offsets(l: &Line, o: &Offsets) {
    assert_eq!(o.plainsize, l.u("plain"), "plain for arg {}", l.s("arg"));
    assert_eq!(o.masterauthoff, l.u("master"), "master for arg {}", l.s("arg"));
    assert_eq!(o.needmasterauth as u64, l.u("need"), "need for arg {}", l.s("arg"));
    assert_eq!(o.treelevels as u64, l.u("levels"), "levels for arg {}", l.s("arg"));
    let offs = l.list("offs");
    let lens = l.list("lens");
    for i in 0..6 {
        assert_eq!(o.lastauthsectoroff[i], offs[i], "off[{i}] for arg {}", l.s("arg"));
        assert_eq!(o.lastauthsectorlen[i] as u64, lens[i], "len[{i}] for arg {}", l.s("arg"));
    }
}

#[test]
fn offsets_by_plainsize() {
    for l in of("byplain") {
        check_offsets(&l, &Offsets::by_plainsize(l.u("arg")).unwrap());
    }
}

#[test]
fn offsets_by_cryptosize() {
    for l in of("bycrypto") {
        check_offsets(&l, &Offsets::by_cryptosize(l.u("arg")).unwrap());
    }
}

#[test]
fn crypto_and_plain_size() {
    for l in of("cryptosize") {
        assert_eq!(layout::crypto_size(l.u("plain")).unwrap(), l.u("crypto"));
        assert_eq!(layout::plain_size(l.u("crypto")).unwrap(), l.u("back"));
    }
}

#[test]
fn auth_sector_offsets() {
    let v = of("authsect");
    assert!(v.len() > 100);
    for l in v {
        let o = Offsets::by_plainsize(l.u("plain")).unwrap();
        let (off, size, aid) = o.auth_sector_off(l.u("sector"), l.u("level") as u32).unwrap();
        assert_eq!((off, size as u64, aid as u64), (l.u("off"), l.u("size"), l.u("aid")), "plain={} sector={} level={}", l.s("plain"), l.s("sector"), l.s("level"));
    }
}

#[test]
fn data_offsets() {
    for l in of("dataoff") {
        assert_eq!(data_offset(l.u("sector")), l.u("off"));
        assert_eq!(data_sectorid_by_sectorid(l.u("sector")), l.u("dsid"));
    }
}

#[test]
fn auth_offsets() {
    for l in of("authoff") {
        assert_eq!(auth_offset(l.u("level") as u32, l.u("id")), l.u("off"));
    }
}

#[test]
fn name_cipher() {
    let k = key();
    for l in of("name") {
        let plain = l.hex("plain");
        let enc = encrypt_name_raw(&k, &plain).unwrap();
        assert_eq!(hex_encode(&enc), l.s("enc"), "name {}", l.s("plain"));
        assert_eq!(base32_encode(&enc), l.s("b32"));
        assert_eq!(decrypt_name_raw(&k, &enc).unwrap(), plain);
        assert_eq!(base32_decode(l.s("b32")).unwrap(), enc);
    }
}

#[test]
fn sector_cipher() {
    let k = key();
    let v = of("sector");
    assert!(v.len() >= 60);
    for l in v {
        let id = l.u("id");
        let rnd: [u8; 16] = l.hex("rnd").try_into().unwrap();
        let plain = l.hex("plain");
        let (c, a) = encrypt_sector(&k, &plain, id, &rnd);
        assert_eq!(hex_encode(&c), hex_encode(&l.hex("cipher")), "cipher len={} id={id}", plain.len());
        assert_eq!(hex_encode(&a), l.s("auth"), "auth len={} id={id}", plain.len());
        let auth: [u8; 32] = l.hex("auth").try_into().unwrap();
        assert_eq!(decrypt_sector(&k, &l.hex("cipher"), &auth, id).unwrap(), plain);
        assert_eq!(l.u("decode"), 0);
        assert_eq!(l.u("match"), 1);
    }
}

#[test]
fn sign_auth() {
    let k = key();
    for l in of("sign") {
        assert_eq!(hex_encode(&sign_auth_sector(&k, &l.hex("data"))), l.s("auth"));
    }
}

#[test]
fn private_key_ctr() {
    for l in of("ctr") {
        let key: [u8; 32] = l.hex("key").try_into().unwrap();
        let iv: [u8; 16] = l.hex("iv").try_into().unwrap();
        let mut d = l.hex("plain");
        ctr_xor(&key, &iv, &mut d);
        assert_eq!(hex_encode(&d), hex_encode(&l.hex("cipher")));
    }
}

#[test]
fn codecs() {
    for l in of("codec") {
        let data = l.hex("data");
        let b32 = if l.s("b32") == "-" { "" } else { l.s("b32") };
        let b64 = if l.s("b64") == "-" { "" } else { l.s("b64") };
        assert_eq!(base32_encode(&data), b32);
        assert_eq!(base64_encode(&data), b64);
        assert_eq!(base32_decode(b32).unwrap(), data);
        assert_eq!(base64_decode(b64.as_bytes()).unwrap(), data);
    }
}

#[test]
fn pbkdf2() {
    for l in of("pbkdf2") {
        assert_eq!(l.u("iter"), 20000);
        let out = derive_key(&l.hex("pass"), &l.hex("salt"), 20000);
        assert_eq!(hex_encode(&out[..]), l.s("out"));
    }
}

#[test]
fn login_password_digest() {
    for l in of("pwdigest") {
        let user = String::from_utf8(l.hex("user")).unwrap();
        let d = password_digest(&user, &l.hex("pass"), &l.hex("digest"));
        assert_eq!(d.as_str(), l.s("out"));
    }
}
