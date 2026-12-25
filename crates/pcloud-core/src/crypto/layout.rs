//! Encrypted file layout (pfscrypto.c:85-249, 1720-1754).
//!
//! Data sector `i` (4096 plaintext bytes → 4096 ciphertext bytes, the last one
//! may be shorter) is followed every 128 sectors by a level-0 auth sector of
//! 128 × 32-byte records; every 128 level-l auth sectors are followed by a
//! level-(l+1) auth sector, and so on. The last auth sector of every level is
//! truncated and stored sequentially at the end, followed by a 32-byte master
//! auth record when the file is larger than one sector.

use crate::error::CryptoError;

pub const SECTOR: u64 = 4096;
pub const AUTH: u64 = 32;
pub const TREE: u64 = 128;
pub const MAX_LEVEL: usize = 6;
pub const MAX_LEVEL_SIZE: [u64; MAX_LEVEL + 1] =
    [0x1000, 0x81000, 0x4081000, 0x204081000, 0x10204081000, 0x810204081000, 0x40810204081000];
/// Largest plaintext we accept: sector ids are u32 in the C client.
pub const MAX_PLAIN_SIZE: u64 = SECTOR << 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Offsets {
    pub plainsize: u64,
    pub masterauthoff: u64,
    pub needmasterauth: bool,
    pub treelevels: u32,
    /// Index `treelevels` holds the master record slot (C indexes one past its 6-entry array).
    pub lastauthsectoroff: [u64; MAX_LEVEL + 1],
    pub lastauthsectorlen: [u32; MAX_LEVEL + 1],
}

fn bad(msg: &str) -> CryptoError {
    CryptoError::Integrity(msg.to_string())
}

/// psync_fs_crypto_data_sectorid_by_sectorid: index of a data sector among all sectors.
pub fn data_sectorid_by_sectorid(mut sectorid: u64) -> u64 {
    let mut s = sectorid;
    while sectorid >= TREE {
        sectorid /= TREE;
        s += sectorid;
    }
    s
}

/// Offset of data sector `sectorid` in the encrypted file.
pub fn data_offset(sectorid: u64) -> u64 {
    data_sectorid_by_sectorid(sectorid) * SECTOR
}

/// Offset of (non-last) auth sector `id` at `level`.
pub fn auth_offset(level: u32, mut id: u64) -> u64 {
    let mut ret = MAX_LEVEL_SIZE[level as usize + 1] * (id + 1) - SECTOR;
    while id >= TREE {
        id /= TREE;
        ret += id * SECTOR;
    }
    ret
}

impl Offsets {
    /// psync_fs_crypto_offsets_by_plainsize.
    pub fn by_plainsize(size: u64) -> Result<Offsets, CryptoError> {
        if size > MAX_PLAIN_SIZE {
            return Err(bad("file too large for the Crypto Folder layout"));
        }
        let mut o = Offsets { plainsize: size, needmasterauth: size > SECTOR, ..Default::default() };
        if size == 0 {
            return Ok(o);
        }
        let mut lastsectorid = size / SECTOR;
        let mut lastsectorsize = size % SECTOR;
        if lastsectorsize == 0 {
            lastsectorid -= 1;
            lastsectorsize = SECTOR;
        }
        let mut off = data_offset(lastsectorid) + lastsectorsize;
        let mut level = 0usize;
        let mut n = size.div_ceil(SECTOR);
        loop {
            let mut sz = n % TREE;
            n = n.div_ceil(TREE);
            if sz == 0 {
                sz = TREE;
            }
            sz *= AUTH;
            o.lastauthsectoroff[level] = off;
            o.lastauthsectorlen[level] = sz as u32;
            off += sz;
            level += 1;
            if n <= 1 {
                break;
            }
        }
        o.lastauthsectoroff[level] = off;
        o.lastauthsectorlen[level] = AUTH as u32;
        o.masterauthoff = off;
        o.treelevels = level as u32;
        Ok(o)
    }

    /// psync_fs_crypto_offsets_by_cryptosize, made strict: the size must be one
    /// that `by_plainsize` can produce.
    pub fn by_cryptosize(size: u64) -> Result<Offsets, CryptoError> {
        if size == 0 {
            return Ok(Offsets::default());
        }
        if size <= AUTH {
            return Err(bad("encrypted file too short"));
        }
        let needmaster = size > SECTOR + AUTH;
        let mut sz = if needmaster { size - AUTH } else { size };
        let mut level = 1usize;
        while level <= MAX_LEVEL && sz > MAX_LEVEL_SIZE[level] {
            level += 1;
        }
        if level > MAX_LEVEL {
            return Err(bad("encrypted file too large"));
        }
        while level > 0 {
            level -= 1;
            let cnt = sz.div_ceil(MAX_LEVEL_SIZE[level] + AUTH);
            sz = sz.checked_sub(cnt * AUTH).ok_or_else(|| bad("inconsistent encrypted size"))?;
        }
        let o = Offsets::by_plainsize(sz)?;
        if o.crypto_size() != size {
            return Err(bad("encrypted size does not match any plaintext size"));
        }
        Ok(o)
    }

    /// psync_fs_crypto_crypto_size.
    pub fn crypto_size(&self) -> u64 {
        self.masterauthoff + if self.needmasterauth { AUTH } else { 0 }
    }

    pub fn sector_count(&self) -> u64 {
        self.plainsize.div_ceil(SECTOR)
    }

    /// Plaintext length of data sector `i`.
    pub fn sector_len(&self, i: u64) -> u64 {
        let start = i * SECTOR;
        self.plainsize.saturating_sub(start).min(SECTOR)
    }

    /// psync_fs_crypto_get_auth_sector_off: (offset, size, index-within-parent)
    /// of the level-`level` auth sector covering data sector `sectorid`.
    pub fn auth_sector_off(&self, sectorid: u64, level: u32) -> Result<(u64, u32, u32), CryptoError> {
        if self.plainsize == 0 || sectorid >= self.sector_count() || level > self.treelevels {
            return Err(bad("auth sector out of range"));
        }
        let mut sizesecd = (self.plainsize - 1) / SECTOR / TREE;
        let mut secd = sectorid / TREE;
        let mut aid = sectorid % TREE;
        for _ in 0..level {
            sizesecd /= TREE;
            aid = secd % TREE;
            secd /= TREE;
        }
        if secd == sizesecd {
            Ok((self.lastauthsectoroff[level as usize], self.lastauthsectorlen[level as usize], aid as u32))
        } else {
            Ok((auth_offset(level, secd), SECTOR as u32, aid as u32))
        }
    }

    /// Placement of auth sector number `j` at `level` (writer side).
    pub fn auth_sector_placement(&self, level: u32, j: u64, count_at_level: u64) -> (u64, u32) {
        if j + 1 == count_at_level {
            (self.lastauthsectoroff[level as usize], self.lastauthsectorlen[level as usize])
        } else {
            (auth_offset(level, j), SECTOR as u32)
        }
    }
}

/// Plaintext size for an encrypted remote size.
pub fn plain_size(crypto_size: u64) -> Result<u64, CryptoError> {
    Ok(Offsets::by_cryptosize(crypto_size)?.plainsize)
}

/// Encrypted size for a plaintext size.
pub fn crypto_size(plain_size: u64) -> Result<u64, CryptoError> {
    Ok(Offsets::by_plainsize(plain_size)?.crypto_size())
}
