//! Verified reader for encrypted files.
//!
//! Reads one group of up to 128 data sectors plus its level-0 auth sector in a
//! single contiguous request, verifies every auth sector up the tree to the
//! master record (one cached, already-verified sector per level), then decrypts
//! and authenticates each data sector with sector id = plaintext sector index.

use super::layout::{data_offset, Offsets, AUTH, SECTOR, TREE};
use super::sector::{auth_eq, decrypt_sector, sign_auth_sector, Auth, AUTH_SIZE};
use super::symkey::KeyCipher;
use crate::error::{CryptoError, Error, Result};

/// Random-access source of encrypted bytes (remote `readfile`, local file, test buffer).
pub trait CryptoSource {
    /// Read exactly `len` bytes at `off` (short reads are an error).
    fn read_at(&mut self, off: u64, len: usize) -> Result<Vec<u8>>;
}

impl CryptoSource for &[u8] {
    fn read_at(&mut self, off: u64, len: usize) -> Result<Vec<u8>> {
        let start = usize::try_from(off).map_err(|_| Error::Invalid("offset too large".into()))?;
        let end = start.checked_add(len).ok_or_else(|| Error::Invalid("range overflow".into()))?;
        self.get(start..end).map(<[u8]>::to_vec).ok_or_else(|| Error::Protocol("short read".into()))
    }
}

fn integrity(msg: String) -> Error {
    Error::Crypto(CryptoError::Integrity(msg))
}

pub struct CryptoReader<'k, S: CryptoSource> {
    key: &'k KeyCipher,
    src: S,
    offs: Offsets,
    /// Per level: (offset, bytes) of the last auth sector verified up to the master.
    verified: Vec<Option<(u64, Vec<u8>)>>,
    master: Option<Auth>,
}

impl<'k, S: CryptoSource> CryptoReader<'k, S> {
    /// `crypto_size` is the remote (encrypted) size of the file.
    pub fn new(key: &'k KeyCipher, src: S, crypto_size: u64) -> Result<Self> {
        let offs = Offsets::by_cryptosize(crypto_size)?;
        Ok(CryptoReader { key, src, offs, verified: vec![None; offs.treelevels as usize + 1], master: None })
    }

    pub fn plain_size(&self) -> u64 {
        self.offs.plainsize
    }
    pub fn offsets(&self) -> &Offsets {
        &self.offs
    }
    pub fn group_count(&self) -> u64 {
        self.offs.sector_count().div_ceil(TREE)
    }

    fn master(&mut self) -> Result<Auth> {
        if let Some(m) = self.master {
            return Ok(m);
        }
        let b = self.src.read_at(self.offs.masterauthoff, AUTH_SIZE)?;
        let m: Auth = b.as_slice().try_into().map_err(|_| Error::Protocol("short master auth read".into()))?;
        self.master = Some(m);
        Ok(m)
    }

    /// Verify a level-0 auth sector (at `off0`) for data sector `datasector` up to the master record.
    fn verify_chain(&mut self, datasector: u64, off0: u64, s0: &[u8]) -> Result<()> {
        if !self.offs.needmasterauth {
            // single-sector file: the only record is protected by the sector HMAC itself
            return Ok(());
        }
        let top = self.offs.treelevels - 1;
        let mut pending: Vec<(u32, u64, Vec<u8>)> = Vec::new();
        let mut cur = s0.to_vec();
        let mut cur_off = off0;
        let mut level = 0u32;
        loop {
            let rec = sign_auth_sector(self.key, &cur);
            if level == top {
                let m = self.master()?;
                if !auth_eq(&rec, &m) {
                    return Err(integrity("master auth record mismatch".into()));
                }
                pending.push((level, cur_off, cur));
                break;
            }
            let (poff, psize, aid) = self.offs.auth_sector_off(datasector, level + 1)?;
            let a = aid as usize * AUTH_SIZE;
            let cached = matches!(&self.verified[level as usize + 1], Some((o, _)) if *o == poff);
            if cached {
                let parent = &self.verified[level as usize + 1].as_ref().unwrap().1;
                if parent.len() < a + AUTH_SIZE || !auth_eq(&rec, &parent[a..a + AUTH_SIZE]) {
                    return Err(integrity(format!("auth tree mismatch at level {}", level + 1)));
                }
                pending.push((level, cur_off, cur));
                break;
            }
            let parent = self.src.read_at(poff, psize as usize)?;
            if parent.len() != psize as usize || parent.len() % AUTH_SIZE != 0 || parent.len() < a + AUTH_SIZE {
                return Err(integrity(format!("bad auth sector size at level {}", level + 1)));
            }
            if !auth_eq(&rec, &parent[a..a + AUTH_SIZE]) {
                return Err(integrity(format!("auth tree mismatch at level {}", level + 1)));
            }
            pending.push((level, cur_off, cur));
            cur = parent;
            cur_off = poff;
            level += 1;
        }
        for (l, o, b) in pending {
            self.verified[l as usize] = Some((o, b));
        }
        Ok(())
    }

    /// Decrypt group `g` (data sectors g*128 .. g*128+127) and return its plaintext.
    pub fn read_group(&mut self, g: u64) -> Result<Vec<u8>> {
        let nsect = self.offs.sector_count();
        let first = g.checked_mul(TREE).filter(|&f| f < nsect).ok_or_else(|| Error::Invalid("group out of range".into()))?;
        let last = (first + TREE).min(nsect) - 1;
        let (aoff, asize, _) = self.offs.auth_sector_off(first, 0)?;
        let nrec = (last - first + 1) as usize;
        if asize as usize != nrec * AUTH_SIZE {
            return Err(integrity("level-0 auth sector size mismatch".into()));
        }
        let start = data_offset(first);
        let data_end = data_offset(last) + self.offs.sector_len(last);
        if data_end != aoff {
            return Err(integrity("layout: data not followed by its auth sector".into()));
        }
        let end = aoff + u64::from(asize);
        let region = self.src.read_at(start, (end - start) as usize)?;
        if region.len() as u64 != end - start {
            return Err(Error::Protocol("short read".into()));
        }
        let s0 = &region[(aoff - start) as usize..];
        self.verify_chain(first, aoff, s0)?;
        let mut out = Vec::with_capacity((data_end - start) as usize);
        for i in first..=last {
            let doff = (data_offset(i) - start) as usize;
            let dlen = self.offs.sector_len(i) as usize;
            let r = ((i - first) as usize) * AUTH_SIZE;
            let auth: Auth = s0[r..r + AUTH_SIZE].try_into().unwrap();
            let plain = decrypt_sector(self.key, &region[doff..doff + dlen], &auth, i)?;
            out.extend_from_slice(&plain);
        }
        Ok(out)
    }

    /// Stream the whole plaintext to `sink`, in group-sized chunks (≤ 512 KiB).
    pub fn read_all(&mut self, mut sink: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        for g in 0..self.group_count() {
            let chunk = self.read_group(g)?;
            sink(&chunk)?;
        }
        Ok(())
    }

    /// Read `len` plaintext bytes at `off` (clamped to the file size).
    pub fn read_at(&mut self, off: u64, len: u64) -> Result<Vec<u8>> {
        let size = self.offs.plainsize;
        if off >= size || len == 0 {
            return Ok(Vec::new());
        }
        let end = off.saturating_add(len).min(size);
        let group_bytes = SECTOR * TREE;
        let mut out = Vec::with_capacity((end - off) as usize);
        for g in off / group_bytes..=(end - 1) / group_bytes {
            let chunk = self.read_group(g)?;
            let gs = g * group_bytes;
            let a = off.max(gs) - gs;
            let b = end.min(gs + chunk.len() as u64) - gs;
            out.extend_from_slice(&chunk[a as usize..b as usize]);
        }
        Ok(out)
    }
}

const _: () = assert!(AUTH as usize == AUTH_SIZE);
