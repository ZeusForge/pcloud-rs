//! Bounded LRU cache of file blocks (plaintext), so repeated and sequential
//! reads are fast while RSS stays bounded by `--cache-mb`.
//!
//! Keys include the file's revision hash, so a new revision never sees old
//! blocks; [`ReadCache::invalidate_file`] drops a file's blocks after a local
//! change. Blocks are zeroed when the last reference goes.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

/// Block size: one encrypted-file group (128 sectors of 4096 bytes), so a
/// block maps to exactly one authenticated region of an encrypted file.
pub const BLOCK: u64 = pcloud_core::ops::CRYPTO_GROUP;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockKey {
    pub file: u64,
    pub hash: u64,
    pub block: u64,
}

pub type Block = Arc<Zeroizing<Vec<u8>>>;

pub struct ReadCache {
    cap: usize,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    map: HashMap<BlockKey, (Block, u64)>,
    order: BTreeMap<u64, BlockKey>,
    bytes: usize,
    tick: u64,
    hits: u64,
    misses: u64,
}

impl Inner {
    fn remove(&mut self, k: &BlockKey) {
        if let Some((v, t)) = self.map.remove(k) {
            self.order.remove(&t);
            self.bytes -= v.len();
        }
    }
}

impl ReadCache {
    /// A cache holding at most `cap_bytes` of block data (0 disables it).
    pub fn new(cap_bytes: usize) -> Self {
        ReadCache { cap: cap_bytes, inner: Mutex::new(Inner::default()) }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn enabled(&self) -> bool {
        self.cap > 0
    }

    /// Look up a block and mark it most recently used.
    pub fn get(&self, k: &BlockKey) -> Option<Block> {
        let mut g = self.lock();
        let inner = &mut *g;
        inner.tick += 1;
        let tick = inner.tick;
        match inner.map.get_mut(k) {
            Some((v, t)) => {
                let old = *t;
                inner.order.remove(&old);
                *t = tick;
                inner.order.insert(tick, *k);
                inner.hits += 1;
                Some(v.clone())
            }
            None => {
                inner.misses += 1;
                None
            }
        }
    }

    /// Insert (or replace) a block, evicting least recently used blocks to
    /// stay within the capacity. Blocks larger than the capacity are not kept.
    pub fn insert(&self, k: BlockKey, v: Block) {
        if !self.enabled() || v.len() > self.cap {
            return;
        }
        let mut g = self.lock();
        g.remove(&k);
        while g.bytes + v.len() > self.cap {
            let Some((_, oldest)) = g.order.pop_first() else { break };
            if let Some((old, _)) = g.map.remove(&oldest) {
                g.bytes -= old.len();
            }
        }
        g.tick += 1;
        let tick = g.tick;
        g.bytes += v.len();
        g.order.insert(tick, k);
        g.map.insert(k, (v, tick));
    }

    /// Drop every cached block of `file` (any revision).
    pub fn invalidate_file(&self, file: u64) {
        let mut g = self.lock();
        let keys: Vec<BlockKey> = g.map.keys().filter(|k| k.file == file).copied().collect();
        for k in keys {
            g.remove(&k);
        }
    }

    pub fn clear(&self) {
        let mut g = self.lock();
        g.map.clear();
        g.order.clear();
        g.bytes = 0;
    }

    /// Bytes of block data currently held.
    pub fn bytes(&self) -> usize {
        self.lock().bytes
    }

    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// (hits, misses) since creation.
    pub fn stats(&self) -> (u64, u64) {
        let g = self.lock();
        (g.hits, g.misses)
    }
}
