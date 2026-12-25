//! binapi wire format: request encoding, response decoding, hostile input.

use pcloud_core::proto::{decode_request, decode_value, encode_value, DecodeError, Request, Value, MAX_DEPTH};
use proptest::prelude::*;

#[test]
fn request_frame_layout_matches_papi_c() {
    let r = Request::new("stat").str("auth", "tok").num("fileid", 0x0102).bool("x", true);
    let b = r.encode().unwrap();
    let mut want = vec![];
    let body_len = b.len() as u16 - 2;
    want.extend_from_slice(&body_len.to_le_bytes());
    want.push(4);
    want.extend_from_slice(b"stat");
    want.push(3);
    want.push(4); // STR type 0, name len 4
    want.extend_from_slice(b"auth");
    want.extend_from_slice(&3u32.to_le_bytes());
    want.extend_from_slice(b"tok");
    want.push((1 << 6) | 6);
    want.extend_from_slice(b"fileid");
    want.extend_from_slice(&0x0102u64.to_le_bytes());
    want.push((2 << 6) | 1);
    want.extend_from_slice(b"x");
    want.push(1);
    assert_eq!(&b[..], &want[..]);
    let d = decode_request(&b[2..]).unwrap();
    assert_eq!(d.command, "stat");
    assert_eq!(d.param("fileid"), Some(&Value::Num(0x102)));
    assert_eq!(d.param("auth").unwrap().as_str(), Some("tok"));
    assert_eq!(d.data_len, None);
}

#[test]
fn request_with_payload_sets_high_bit() {
    let mut r = Request::new("upload_write");
    r.data_len = Some(77);
    let b = r.encode().unwrap();
    assert_eq!(b[2], 12 | 0x80);
    assert_eq!(&b[3..11], &77u64.to_le_bytes());
    assert_eq!(decode_request(&b[2..]).unwrap().data_len, Some(77));
}

#[test]
fn request_limits() {
    assert!(Request::new("").encode().is_err());
    let long: &'static str = Box::leak("x".repeat(128).into_boxed_str());
    assert!(Request::new(long).encode().is_err());
    let pname: &'static str = Box::leak("p".repeat(64).into_boxed_str());
    assert!(Request::new("a").num(pname, 1).encode().is_err());
    assert!(Request::new("a").str("big", vec![0u8; 70000]).encode().is_err());
}

#[test]
fn debug_never_shows_param_values() {
    let r = Request::new("userinfo").str("auth", "SUPERSECRETTOKEN");
    let s = format!("{r:?}");
    assert!(!s.contains("SUPERSECRET"), "{s}");
    let v = Value::hash([("auth", Value::str("SUPERSECRETTOKEN"))]);
    assert!(!format!("{v:?}").contains("SUPERSECRET"));
}

#[test]
fn decode_all_tag_kinds() {
    // hash { "a": short str "xy", "b": NUM2 0x1234, "c": small 7, "d": true, "e": [rstr0, rstr "xy"], "f": data 9 }
    let mut b = vec![16u8];
    b.extend([101, b'a', 102, b'x', b'y']); // key "a" (#0), "xy" (#1)
    b.extend([101, b'b', 9, 0x34, 0x12]); // "b" (#2)
    b.extend([101, b'c', 207]); // "c" (#3)
    b.extend([101, b'd', 19]); // "d" (#4)
    b.extend([101, b'e', 17, 150, 4, 1, 255]); // "e" (#5): [ "a", "xy" ]
    b.extend([101, b'f', 20]);
    b.extend(9u64.to_le_bytes());
    b.extend([0, 3, b'l', b'o', b'n']); // STR1 key "lon"
    b.push(18); // false
    b.push(255);
    let v = decode_value(&b).unwrap();
    assert_eq!(v.get("a").unwrap().as_str(), Some("xy"));
    assert_eq!(v.num("b").unwrap(), 0x1234);
    assert_eq!(v.num("c").unwrap(), 7);
    assert!(v.bool_or("d", false));
    let e = v.array("e").unwrap();
    assert_eq!(e[0].as_str(), Some("a"));
    assert_eq!(e[1].as_str(), Some("xy"));
    assert_eq!(v.get("f"), Some(&Value::Data(9)));
    assert_eq!(v.get("lon"), Some(&Value::Bool(false)));
}

#[test]
fn non_string_hash_keys_are_dropped() {
    let b = [16u8, 201, 202, 101, b'k', 203, 255];
    let v = decode_value(&b).unwrap();
    assert_eq!(v, Value::hash([("k", Value::Num(3))]));
}

#[test]
fn hostile_inputs_are_errors_not_panics() {
    assert!(matches!(decode_value(&[]), Err(DecodeError::Truncated(_))));
    assert!(matches!(decode_value(&[3, 0xff, 0xff, 0xff, 0xff]), Err(DecodeError::Truncated(_))));
    assert!(matches!(decode_value(&[150]), Err(DecodeError::BadStringRef { .. })));
    assert!(matches!(decode_value(&[7, 0, 0, 0, 0]), Err(DecodeError::BadStringRef { .. })));
    assert!(matches!(decode_value(&[21]), Err(DecodeError::BadTag { .. })));
    assert!(matches!(decode_value(&[255]), Err(DecodeError::UnexpectedEnd(_))));
    assert!(matches!(decode_value(&[16, 101, b'k', 255]), Err(DecodeError::UnexpectedEnd(_))));
    assert!(matches!(decode_value(&[17, 17, 17]), Err(DecodeError::Truncated(_))));
    let deep = vec![17u8; MAX_DEPTH + 10];
    assert_eq!(decode_value(&deep), Err(DecodeError::TooDeep));
    let ok_depth: Vec<u8> = std::iter::repeat_n(17u8, MAX_DEPTH).chain(std::iter::repeat_n(255u8, MAX_DEPTH)).collect();
    assert!(decode_value(&ok_depth).is_ok());
}

#[test]
fn repeated_strings_share_memory() {
    // one 40-byte string referenced 1000 times
    let mut b = vec![17u8, 0, 40];
    b.extend([b'z'; 40]);
    b.extend(std::iter::repeat_n(150u8, 1000));
    b.push(255);
    let v = decode_value(&b).unwrap();
    let a = v.as_array().unwrap();
    assert_eq!(a.len(), 1001);
    if let (Value::Str(x), Value::Str(y)) = (&a[0], &a[1000]) {
        assert!(std::sync::Arc::ptr_eq(x, y));
    } else {
        panic!()
    }
}

#[test]
fn check_maps_errors() {
    let v = Value::hash([("result", Value::Num(2005)), ("error", Value::str("Directory does not exist."))]);
    match v.check() {
        Err(pcloud_core::Error::Api { code, message }) => {
            assert_eq!(code, 2005);
            assert!(message.contains("Directory"));
        }
        other => panic!("{other:?}"),
    }
}

fn arb_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Value::Num),
        any::<bool>().prop_map(Value::Bool),
        proptest::collection::vec(any::<u8>(), 0..80).prop_map(|b| Value::bytes(&b)),
        "[a-c]{0,3}".prop_map(|s| Value::str(&s)),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::vec(("[a-d]{1,3}", inner), 0..6).prop_map(Value::hash),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn encode_decode_roundtrip(v in arb_value()) {
        let b = encode_value(&v);
        prop_assert_eq!(decode_value(&b).unwrap(), v);
    }

    #[test]
    fn decoder_never_panics(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_value(&b);
        let _ = decode_request(&b);
    }

    #[test]
    fn decoder_never_panics_on_mutations(v in arb_value(), pos in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut b = encode_value(&v);
        if !b.is_empty() {
            let i = pos.index(b.len());
            b[i] = byte;
        }
        let _ = decode_value(&b);
        b.truncate(b.len() / 2);
        let _ = decode_value(&b);
    }
}

#[test]
fn every_width_tag_hand_built() {
    // STR1..STR4 (tags 0-3): explicit length widths 1..4 bytes
    for w in 1..=4u8 {
        let mut b = vec![w - 1];
        b.extend(&3u32.to_le_bytes()[..w as usize]);
        b.extend(b"abc");
        assert_eq!(decode_value(&b).unwrap().as_str(), Some("abc"), "STR{w}");
    }
    // RSTR1..RSTR4 (tags 4-7) referencing string #0 inside an array
    for w in 1..=4u8 {
        let mut b = vec![17u8, 101, b'q', 3 + w];
        b.extend(&0u32.to_le_bytes()[..w as usize]);
        b.push(255);
        let v = decode_value(&b).unwrap();
        assert_eq!(v.as_array().unwrap()[1].as_str(), Some("q"), "RSTR{w}");
    }
    // NUM1..NUM8 (tags 8-15)
    for w in 1..=8u8 {
        let n: u64 = if w == 8 { u64::MAX } else { (1u64 << (8 * w as u32)) - 1 };
        let mut b = vec![7 + w];
        b.extend(&n.to_le_bytes()[..w as usize]);
        assert_eq!(decode_value(&b).unwrap(), Value::Num(n), "NUM{w}");
    }
    // short strings (100-149), short repeated strings (150-199), small numbers (200-219)
    for len in 0..50u8 {
        let mut b = vec![17u8, 100 + len];
        b.extend(std::iter::repeat_n(b'x', len as usize));
        b.push(150);
        b.push(255);
        let v = decode_value(&b).unwrap();
        let a = v.as_array().unwrap();
        assert_eq!(a[0].as_bytes().unwrap().len(), len as usize);
        assert_eq!(a[0], a[1]);
    }
    for i in 0..50u8 {
        // 150+i needs i+1 known strings
        let mut b = vec![17u8];
        b.extend(std::iter::repeat_n(100u8, i as usize + 1));
        b.push(150 + i);
        b.push(255);
        assert!(decode_value(&b).is_ok(), "short rstr {i}");
        let mut bad = vec![17u8];
        bad.extend(std::iter::repeat_n(100u8, i as usize));
        bad.push(150 + i);
        bad.push(255);
        assert!(matches!(decode_value(&bad), Err(DecodeError::BadStringRef { .. })), "short rstr {i} out of range");
    }
    for n in 0..20u8 {
        assert_eq!(decode_value(&[200 + n]).unwrap(), Value::Num(n as u64));
    }
    for t in [21u8, 50, 99, 220, 254] {
        assert!(matches!(decode_value(&[t]), Err(DecodeError::BadTag { .. })), "tag {t}");
    }
}
