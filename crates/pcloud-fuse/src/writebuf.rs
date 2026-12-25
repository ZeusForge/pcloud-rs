//! Contents of a file being written: in memory up to a threshold, then in an
//! unnamed temporary file (`O_TMPFILE` where available, mode 0600) inside the
//! private (0700) spool directory, so nothing is left on disk after close or a
//! crash. Memory copies are zeroed when they are dropped or reallocated.

use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub struct WriteBuf {
    mem: Vec<u8>,
    file: Option<File>,
    len: u64,
    limit: usize,
    dir: PathBuf,
}

impl WriteBuf {
    /// An empty buffer that keeps up to `limit` bytes in memory before
    /// spilling to a temp file in `dir`.
    pub fn new(dir: &Path, limit: usize) -> Self {
        WriteBuf { mem: Vec::new(), file: None, len: 0, limit, dir: dir.to_path_buf() }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the content lives in a temp file.
    pub fn is_spilled(&self) -> bool {
        self.file.is_some()
    }

    fn spill(&mut self) -> io::Result<()> {
        let f = tempfile::tempfile_in(&self.dir)?;
        f.write_all_at(&self.mem, 0)?;
        self.mem.zeroize();
        self.mem = Vec::new();
        self.file = Some(f);
        Ok(())
    }

    /// Grow the in-memory content to `end` bytes (zero-filled), zeroing any
    /// buffer left behind by a reallocation.
    fn grow_mem(&mut self, end: usize) {
        if end <= self.mem.len() {
            return;
        }
        if end > self.mem.capacity() {
            let cap = self.mem.capacity().saturating_mul(2).min(self.limit).max(end);
            let mut v = Vec::with_capacity(cap);
            v.extend_from_slice(&self.mem);
            self.mem.zeroize();
            self.mem = v;
        }
        self.mem.resize(end, 0);
    }

    /// Write `data` at `off`; a gap after the current end reads as zeros.
    pub fn write_at(&mut self, off: u64, data: &[u8]) -> io::Result<()> {
        let end = off.checked_add(data.len() as u64).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        if self.file.is_none() && end > self.limit as u64 {
            self.spill()?;
        }
        match &self.file {
            Some(f) => f.write_all_at(data, off)?,
            None => {
                let (s, e) = (off as usize, end as usize);
                self.grow_mem(e);
                self.mem[s..e].copy_from_slice(data);
            }
        }
        self.len = self.len.max(end);
        Ok(())
    }

    pub fn append(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_at(self.len, data)
    }

    /// Up to `size` bytes at `off` (short at the end, empty past it).
    pub fn read_at(&self, off: u64, size: usize) -> io::Result<Vec<u8>> {
        if off >= self.len || size == 0 {
            return Ok(Vec::new());
        }
        let end = off.saturating_add(size as u64).min(self.len);
        let n = (end - off) as usize;
        match &self.file {
            Some(f) => {
                let mut v = vec![0u8; n];
                f.read_exact_at(&mut v, off)?;
                Ok(v)
            }
            None => Ok(self.mem[off as usize..end as usize].to_vec()),
        }
    }

    /// Set the length: cut off, or extend with zeros.
    pub fn truncate(&mut self, size: u64) -> io::Result<()> {
        if self.file.is_none() && size > self.limit as u64 {
            self.spill()?;
        }
        match &self.file {
            Some(f) => f.set_len(size)?,
            None => {
                let size = size as usize;
                if size > self.mem.len() {
                    self.grow_mem(size);
                } else {
                    self.mem[size..].zeroize();
                    self.mem.truncate(size);
                }
            }
        }
        self.len = size;
        Ok(())
    }

    /// A reader over the whole content, from the start (for uploading).
    pub fn reader(&self) -> ContentReader<'_> {
        ContentReader { buf: self, pos: 0 }
    }
}

impl Drop for WriteBuf {
    fn drop(&mut self) {
        self.mem.zeroize();
    }
}

pub struct ContentReader<'a> {
    buf: &'a WriteBuf,
    pos: u64,
}

impl Read for ContentReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.buf.len || out.is_empty() {
            return Ok(0);
        }
        let n = (out.len() as u64).min(self.buf.len - self.pos) as usize;
        match &self.buf.file {
            Some(f) => f.read_exact_at(&mut out[..n], self.pos)?,
            None => {
                let p = self.pos as usize;
                out[..n].copy_from_slice(&self.buf.mem[p..p + n]);
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}
