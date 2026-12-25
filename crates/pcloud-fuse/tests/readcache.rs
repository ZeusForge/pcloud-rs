//! Read cache: byte-bounded LRU of plaintext blocks keyed by (file, revision, block).

use pcloud_fuse::readcache::{Block, BlockKey, ReadCache, BLOCK};
use std::collections::VecDeque;
use std::sync::Arc;
use zeroize::Zeroizing;

fn blk(n: usize, fill: u8) -> Block {
    Arc::new(Zeroizing::new(vec![fill; n]))
}

fn key(file: u64, block: u64) -> BlockKey {
    BlockKey { file, hash: 1, block }
}

#[test]
fn a_block_is_one_encrypted_group() {
    assert_eq!(BLOCK, 128 * 4096);
}

#[test]
fn evicts_the_least_recently_used_block() {
    let c = ReadCache::new(30);
    assert!(c.enabled());
    for b in 0..3 {
        c.insert(key(1, b), blk(10, b as u8));
    }
    assert_eq!((c.len(), c.bytes()), (3, 30));
    assert_eq!(c.get(&key(1, 0)).unwrap()[0], 0, "a hit makes block 0 the most recent");
    c.insert(key(1, 3), blk(10, 3));
    assert!(c.get(&key(1, 1)).is_none(), "block 1 was the least recently used");
    for b in [0, 2, 3] {
        assert!(c.get(&key(1, b)).is_some(), "block {b}");
    }
    assert_eq!((c.len(), c.bytes()), (3, 30));
    // a big block pushes out as many as needed
    c.insert(key(2, 0), blk(25, 9));
    assert_eq!((c.len(), c.bytes()), (1, 25));
}

#[test]
fn replacing_a_block_does_not_double_count() {
    let c = ReadCache::new(100);
    c.insert(key(1, 0), blk(10, 1));
    c.insert(key(1, 0), blk(20, 2));
    assert_eq!((c.len(), c.bytes()), (1, 20));
    assert_eq!(c.get(&key(1, 0)).unwrap().len(), 20);
}

#[test]
fn oversized_blocks_and_a_zero_capacity_cache_store_nothing() {
    let c = ReadCache::new(10);
    c.insert(key(1, 0), blk(11, 1));
    assert!(c.is_empty());
    let off = ReadCache::new(0);
    assert!(!off.enabled());
    off.insert(key(1, 0), blk(0, 0));
    off.insert(key(1, 1), blk(1, 0));
    assert!(off.is_empty());
    assert_eq!(off.capacity(), 0);
}

#[test]
fn revisions_never_share_blocks_and_invalidation_drops_all_of_a_file() {
    let c = ReadCache::new(1000);
    c.insert(BlockKey { file: 1, hash: 1, block: 0 }, blk(10, 1));
    c.insert(BlockKey { file: 1, hash: 2, block: 0 }, blk(10, 2));
    c.insert(BlockKey { file: 2, hash: 1, block: 0 }, blk(10, 3));
    assert!(c.get(&BlockKey { file: 1, hash: 3, block: 0 }).is_none(), "a new revision misses");
    assert_eq!(c.get(&BlockKey { file: 1, hash: 2, block: 0 }).unwrap()[0], 2);
    c.invalidate_file(1);
    assert_eq!((c.len(), c.bytes()), (1, 10));
    assert!(c.get(&BlockKey { file: 2, hash: 1, block: 0 }).is_some());
    c.clear();
    assert!(c.is_empty());
    assert_eq!(c.bytes(), 0);
}

#[test]
fn counts_hits_and_misses() {
    let c = ReadCache::new(100);
    assert!(c.get(&key(1, 0)).is_none());
    c.insert(key(1, 0), blk(5, 0));
    c.get(&key(1, 0));
    c.get(&key(1, 0));
    assert_eq!(c.stats(), (2, 1));
}

/// The cache against a simple LRU model, over a long deterministic sequence of
/// gets and inserts of equal-sized blocks.
#[test]
fn matches_a_reference_lru() {
    const CAP: usize = 8;
    let c = ReadCache::new(CAP * 10);
    let mut model: VecDeque<u64> = VecDeque::new();
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    for step in 0..5000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let k = x % 20;
        if x.is_multiple_of(3) {
            c.insert(key(9, k), blk(10, k as u8));
            model.retain(|&m| m != k);
            model.push_back(k);
            while model.len() > CAP {
                model.pop_front();
            }
        } else {
            let hit = c.get(&key(9, k));
            let pos = model.iter().position(|&m| m == k);
            assert_eq!(hit.is_some(), pos.is_some(), "step {step}, key {k}");
            if let Some(p) = pos {
                assert_eq!(hit.unwrap()[0], k as u8);
                model.remove(p);
                model.push_back(k);
            }
        }
        assert_eq!(c.len(), model.len(), "step {step}");
        assert!(c.bytes() <= c.capacity());
    }
}
