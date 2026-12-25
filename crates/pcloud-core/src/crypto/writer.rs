//! Encryptors producing the exact C layout (pfscrypto.c:528-640):
//! [`encrypt_file`] (whole object in memory, test fixtures and small uploads)
//! and [`StreamEncryptor`] / [`encrypt_stream`] (file-order streaming, used by
//! uploads and reusable by pcloud-fuse).

use super::layout::{data_offset, Offsets, SECTOR, TREE};
use super::sector::{encrypt_sector, sign_auth_sector, Auth};
use super::symkey::KeyCipher;
use crate::error::CryptoError;
use rand::RngCore;

/// Encrypt `plain` into the full Crypto Folder file representation.
pub fn encrypt_file(k: &KeyCipher, plain: &[u8], rng: &mut impl RngCore) -> Result<Vec<u8>, CryptoError> {
    let offs = Offsets::by_plainsize(plain.len() as u64)?;
    let mut out = vec![0u8; offs.crypto_size() as usize];
    if plain.is_empty() {
        return Ok(out);
    }
    let mut records: Vec<Auth> = Vec::with_capacity(offs.sector_count() as usize);
    for (i, chunk) in plain.chunks(SECTOR as usize).enumerate() {
        let mut rnd = [0u8; 16];
        rng.fill_bytes(&mut rnd);
        let (c, a) = encrypt_sector(k, chunk, i as u64, &rnd);
        let o = data_offset(i as u64) as usize;
        out[o..o + c.len()].copy_from_slice(&c);
        records.push(a);
    }
    for level in 0..offs.treelevels {
        let count = (records.len() as u64).div_ceil(TREE);
        let mut next = Vec::with_capacity(count as usize);
        for (j, group) in records.chunks(TREE as usize).enumerate() {
            let bytes: Vec<u8> = group.iter().flatten().copied().collect();
            let (o, len) = offs.auth_sector_placement(level, j as u64, count);
            debug_assert_eq!(len as usize, bytes.len());
            out[o as usize..o as usize + bytes.len()].copy_from_slice(&bytes);
            next.push(sign_auth_sector(k, &bytes));
        }
        records = next;
    }
    if offs.needmasterauth {
        debug_assert_eq!(records.len(), 1);
        let o = offs.masterauthoff as usize;
        out[o..o + 32].copy_from_slice(&records[0]);
    }
    Ok(out)
}

/// Streaming encryptor that emits the encrypted object **in file order**
/// without holding it in memory: data sectors, then each auth sector right
/// after the run of sectors it covers, then the truncated last auth sector of
/// every level and the master record (the same layout as [`encrypt_file`],
/// pfscrypto.c:85-191). The plaintext size must be known up front because
/// it fixes the tree depth and the final placement.
///
/// Output for a given RNG stream is byte-identical to [`encrypt_file`].
pub struct StreamEncryptor<'k> {
    key: &'k KeyCipher,
    offs: Offsets,
    /// Pending records per level; index `treelevels` collects the master record.
    pending: Vec<Vec<Auth>>,
    next_sector: u64,
    emitted: u64,
}

impl<'k> StreamEncryptor<'k> {
    pub fn new(key: &'k KeyCipher, plain_size: u64) -> Result<Self, CryptoError> {
        let offs = Offsets::by_plainsize(plain_size)?;
        let levels = offs.treelevels as usize + 1;
        Ok(StreamEncryptor { key, offs, pending: vec![Vec::new(); levels], next_sector: 0, emitted: 0 })
    }

    /// Total encrypted size this encryptor will emit.
    pub fn crypto_size(&self) -> u64 {
        self.offs.crypto_size()
    }

    pub fn sector_count(&self) -> u64 {
        self.offs.sector_count()
    }

    fn emit(&mut self, bytes: &[u8], sink: &mut impl FnMut(&[u8]) -> crate::Result<()>) -> crate::Result<()> {
        self.emitted += bytes.len() as u64;
        sink(bytes)
    }

    /// Emit an auth sector at `level` whose records are `recs`, and push its
    /// signature one level up.
    fn flush_level(&mut self, level: usize, sink: &mut impl FnMut(&[u8]) -> crate::Result<()>) -> crate::Result<()> {
        let recs = std::mem::take(&mut self.pending[level]);
        let bytes: Vec<u8> = recs.iter().flatten().copied().collect();
        self.emit(&bytes, sink)?;
        let sig = sign_auth_sector(self.key, &bytes);
        self.pending[level + 1].push(sig);
        Ok(())
    }

    /// Encrypt the next plaintext sector. Every sector but the last must be
    /// exactly 4096 bytes; the last one has the remaining length.
    pub fn push_sector(
        &mut self,
        plain: &[u8],
        rng: &mut impl RngCore,
        sink: &mut impl FnMut(&[u8]) -> crate::Result<()>,
    ) -> crate::Result<()> {
        let i = self.next_sector;
        if i >= self.offs.sector_count() || plain.len() as u64 != self.offs.sector_len(i) {
            return Err(crate::Error::Invalid(format!("unexpected plaintext sector {i} of length {}", plain.len())));
        }
        debug_assert_eq!(self.emitted, data_offset(i), "stream out of layout order");
        let mut rnd = [0u8; 16];
        rng.fill_bytes(&mut rnd);
        let (c, a) = encrypt_sector(self.key, plain, i, &rnd);
        self.emit(&c, sink)?;
        self.pending[0].push(a);
        self.next_sector += 1;
        // a full auth sector at a non-top level is final at its position
        let top = self.offs.treelevels as usize;
        let mut level = 0;
        while level < top && self.pending[level].len() as u64 == TREE {
            self.flush_level(level, sink)?;
            level += 1;
        }
        Ok(())
    }

    /// Emit the remaining (partial) auth sectors and the master record.
    pub fn finish(mut self, sink: &mut impl FnMut(&[u8]) -> crate::Result<()>) -> crate::Result<u64> {
        if self.next_sector != self.offs.sector_count() {
            return Err(crate::Error::Invalid(format!(
                "plaintext ended after {} of {} sectors",
                self.next_sector,
                self.offs.sector_count()
            )));
        }
        let top = self.offs.treelevels as usize;
        for level in 0..top {
            if !self.pending[level].is_empty() {
                self.flush_level(level, sink)?;
            }
        }
        if self.offs.needmasterauth {
            let master = self.pending[top].first().copied().ok_or_else(|| crate::Error::Invalid("missing master auth".into()))?;
            self.emit(&master, sink)?;
        }
        if self.emitted != self.offs.crypto_size() {
            return Err(crate::Error::Invalid(format!(
                "encrypted stream length {} != layout size {}",
                self.emitted,
                self.offs.crypto_size()
            )));
        }
        Ok(self.emitted)
    }
}

/// Encrypt exactly `plain_size` bytes read from `src`, streaming the
/// encrypted object to `sink` in file order. Returns the encrypted size.
pub fn encrypt_stream(
    k: &KeyCipher,
    plain_size: u64,
    src: &mut impl std::io::Read,
    rng: &mut impl RngCore,
    mut sink: impl FnMut(&[u8]) -> crate::Result<()>,
) -> crate::Result<u64> {
    let mut enc = StreamEncryptor::new(k, plain_size)?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; SECTOR as usize]);
    for i in 0..enc.sector_count() {
        let n = enc.offs.sector_len(i) as usize;
        src.read_exact(&mut buf[..n])?;
        enc.push_sector(&buf[..n], rng, &mut sink)?;
    }
    let mut extra = [0u8; 1];
    if src.read(&mut extra)? != 0 {
        return Err(crate::Error::Invalid("plaintext source is longer than its declared size".into()));
    }
    enc.finish(&mut sink)
}
