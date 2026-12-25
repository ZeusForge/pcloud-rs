//! Layout properties: the writer's data sectors, auth sectors and master
//! record tile [0, crypto_size) exactly; size mapping is a bijection.

use pcloud_core::crypto::layout::{data_offset, Offsets, SECTOR, TREE};
use proptest::prelude::*;

/// All (offset, len) regions of an encrypted file of plaintext size `n`.
fn regions(n: u64) -> Vec<(u64, u64)> {
    let o = Offsets::by_plainsize(n).unwrap();
    let mut v = Vec::new();
    let ns = o.sector_count();
    for i in 0..ns {
        v.push((data_offset(i), o.sector_len(i)));
    }
    let mut count = ns;
    for level in 0..o.treelevels {
        let sectors = count.div_ceil(TREE);
        for j in 0..sectors {
            let (off, len) = o.auth_sector_placement(level, j, sectors);
            v.push((off, len as u64));
        }
        count = sectors;
    }
    if o.needmasterauth {
        v.push((o.masterauthoff, 32));
    }
    v
}

fn assert_tiles(n: u64) {
    let o = Offsets::by_plainsize(n).unwrap();
    let mut r = regions(n);
    r.sort();
    let mut pos = 0;
    for (off, len) in r {
        assert_eq!(off, pos, "gap/overlap at {pos} for plain size {n}");
        pos += len;
    }
    assert_eq!(pos, o.crypto_size(), "plain size {n}");
}

#[test]
fn tiling_edge_sizes() {
    let s = SECTOR;
    let g = SECTOR * TREE;
    for n in [0, 1, 15, 16, 17, s - 1, s, s + 1, 2 * s, g - 1, g, g + 1, g + s, 2 * g, TREE * g - 1, TREE * g, TREE * g + 1, TREE * g + 5 * s + 3] {
        assert_tiles(n);
    }
}

#[test]
fn reader_auth_sector_lookup_agrees_with_writer_placement() {
    for n in [SECTOR * TREE * TREE + 9 * SECTOR + 1, SECTOR * TREE * 3 + 1, 2 * SECTOR] {
        let o = Offsets::by_plainsize(n).unwrap();
        let ns = o.sector_count();
        for i in [0, 1, TREE - 1, TREE, ns - 1].into_iter().filter(|&i| i < ns) {
            for level in 0..o.treelevels {
                let (off, len, _) = o.auth_sector_off(i, level).unwrap();
                let div = TREE.pow(level + 1);
                let j = i / div;
                let count = ns.div_ceil(div);
                assert_eq!((off, len), o.auth_sector_placement(level, j, count), "n={n} i={i} level={level}");
            }
        }
    }
}

#[test]
fn invalid_crypto_sizes_are_rejected() {
    for bad in [1u64, 31, 32, 4096 + 32 + 1, 4129, 4130] {
        // 4129 / 4130 are not produced by any plaintext size
        if Offsets::by_cryptosize(bad).is_ok() {
            let p = Offsets::by_cryptosize(bad).unwrap().plainsize;
            assert_eq!(Offsets::by_plainsize(p).unwrap().crypto_size(), bad);
        }
    }
    assert!(Offsets::by_cryptosize(1).is_err());
    assert!(Offsets::by_cryptosize(32).is_err());
    assert!(Offsets::by_cryptosize(u64::MAX).is_err());
    assert!(Offsets::by_plainsize(u64::MAX).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..ProptestConfig::default() })]

    #[test]
    fn tiling_random_sizes(n in 0u64..(SECTOR * TREE * 300)) {
        assert_tiles(n);
    }

    #[test]
    fn size_mapping_roundtrip(n in 0u64..(1u64 << 44)) {
        let c = Offsets::by_plainsize(n).unwrap().crypto_size();
        prop_assert_eq!(Offsets::by_cryptosize(c).unwrap().plainsize, n);
    }

    #[test]
    fn by_cryptosize_never_panics(c in any::<u64>()) {
        if let Ok(o) = Offsets::by_cryptosize(c) {
            prop_assert_eq!(o.crypto_size(), c);
        }
    }
}
