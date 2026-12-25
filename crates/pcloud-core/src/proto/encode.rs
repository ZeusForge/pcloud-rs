use super::{ptype, tag, Value};
use crate::error::{Error, Result};
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

/// Maximum request frame length (everything after the u16 length, papi.c:486).
pub const MAX_FRAME: usize = 0xffff;

/// One request parameter. String values are held in zeroizing buffers because
/// they may be secrets (auth token, password digest, passphrase-derived data).
pub enum Param {
    Str(&'static str, Zeroizing<Vec<u8>>),
    Num(&'static str, u64),
    Bool(&'static str, bool),
}

impl Param {
    pub fn name(&self) -> &'static str {
        match self {
            Param::Str(n, _) | Param::Num(n, _) | Param::Bool(n, _) => n,
        }
    }
}

impl fmt::Debug for Param {
    // never print values
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// A binapi request.
#[derive(Debug)]
pub struct Request {
    pub command: &'static str,
    pub params: Vec<Param>,
    /// Length of an upload payload that follows the frame (`cmd_len | 0x80`).
    pub data_len: Option<u64>,
}

impl Request {
    pub fn new(command: &'static str) -> Self {
        Request { command, params: Vec::new(), data_len: None }
    }
    pub fn str(mut self, name: &'static str, v: impl AsRef<[u8]>) -> Self {
        self.params.push(Param::Str(name, Zeroizing::new(v.as_ref().to_vec())));
        self
    }
    pub fn num(mut self, name: &'static str, v: u64) -> Self {
        self.params.push(Param::Num(name, v));
        self
    }
    pub fn bool(mut self, name: &'static str, v: bool) -> Self {
        self.params.push(Param::Bool(name, v));
        self
    }
    /// Declare an upload payload of `len` bytes that follows the frame
    /// (`cmdlen | 0x80` + u64 LE length, papi.c:487-494).
    pub fn with_data(mut self, len: u64) -> Self {
        self.data_len = Some(len);
        self
    }
    /// Value of a numeric parameter (for local policy checks; never logged).
    pub fn num_param(&self, name: &str) -> Option<u64> {
        self.params.iter().find_map(|p| match p {
            Param::Num(n, v) if *n == name => Some(*v),
            _ => None,
        })
    }

    /// Encode the full frame including the u16 LE length prefix
    /// (do_prepare_command, papi.c:467-521). The upload payload itself is
    /// *not* part of the frame and must be written separately.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let cmd = self.command.as_bytes();
        if cmd.is_empty() || cmd.len() > 0x7f {
            return Err(Error::Encode(format!("bad command length {}", cmd.len())));
        }
        if self.params.len() > 255 {
            return Err(Error::Encode("more than 255 params".into()));
        }
        let mut b = Zeroizing::new(Vec::with_capacity(64));
        b.extend_from_slice(&[0, 0]);
        match self.data_len {
            Some(n) => {
                b.push(cmd.len() as u8 | 0x80);
                b.extend_from_slice(&n.to_le_bytes());
            }
            None => b.push(cmd.len() as u8),
        }
        b.extend_from_slice(cmd);
        b.push(self.params.len() as u8);
        for p in &self.params {
            let name = p.name().as_bytes();
            if name.is_empty() || name.len() > 63 {
                return Err(Error::Encode(format!("bad param name length {}", name.len())));
            }
            let (t, value): (u8, &[u8]) = match p {
                Param::Str(_, v) => (ptype::STR, v),
                Param::Num(..) => (ptype::NUM, &[]),
                Param::Bool(..) => (ptype::BOOL, &[]),
            };
            b.push((t << 6) | name.len() as u8);
            b.extend_from_slice(name);
            match p {
                Param::Str(..) => {
                    let len = u32::try_from(value.len()).map_err(|_| Error::Encode("string too long".into()))?;
                    b.extend_from_slice(&len.to_le_bytes());
                    b.extend_from_slice(value);
                }
                Param::Num(_, n) => b.extend_from_slice(&n.to_le_bytes()),
                Param::Bool(_, v) => b.push(u8::from(*v)),
            }
            if b.len() - 2 > MAX_FRAME {
                return Err(Error::Encode("request frame exceeds 65535 bytes".into()));
            }
        }
        let len = (b.len() - 2) as u16;
        b[..2].copy_from_slice(&len.to_le_bytes());
        Ok(b)
    }
}

/// Encode a value in server (response) format, using the compact tags and
/// repeated-string references. Used by test servers and round-trip tests.
pub fn encode_value(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let mut seen: HashMap<Vec<u8>, u64> = HashMap::new();
    enc(v, &mut out, &mut seen);
    out
}

fn enc_uint(out: &mut Vec<u8>, base: u8, n: u64) {
    let bytes = n.to_le_bytes();
    let len = (8 - (n.leading_zeros() / 8) as usize).max(1);
    out.push(base + len as u8 - 1);
    out.extend_from_slice(&bytes[..len]);
}

fn enc_str(s: &[u8], out: &mut Vec<u8>, seen: &mut HashMap<Vec<u8>, u64>) {
    if let Some(&id) = seen.get(s) {
        if id < u64::from(tag::SHORT_RSTR_CNT) {
            out.push(tag::SHORT_RSTR_BASE + id as u8);
        } else {
            let len = (8 - (id.leading_zeros() / 8) as usize).clamp(1, 4);
            out.push(tag::RSTR1 + len as u8 - 1);
            out.extend_from_slice(&id.to_le_bytes()[..len]);
        }
        return;
    }
    let id = seen.len() as u64;
    seen.insert(s.to_vec(), id);
    if s.len() < usize::from(tag::SHORT_STR_CNT) {
        out.push(tag::SHORT_STR_BASE + s.len() as u8);
    } else {
        let n = s.len() as u64;
        let len = (8 - (n.leading_zeros() / 8) as usize).clamp(1, 4);
        out.push(tag::STR1 + len as u8 - 1);
        out.extend_from_slice(&n.to_le_bytes()[..len]);
    }
    out.extend_from_slice(s);
}

fn enc(v: &Value, out: &mut Vec<u8>, seen: &mut HashMap<Vec<u8>, u64>) {
    match v {
        Value::Str(s) => enc_str(s, out, seen),
        Value::Num(n) if *n < u64::from(tag::SMALL_NUM_CNT) => out.push(tag::SMALL_NUM_BASE + *n as u8),
        Value::Num(n) => enc_uint(out, tag::NUM1, *n),
        Value::Bool(b) => out.push(if *b { tag::BTRUE } else { tag::BFALSE }),
        Value::Array(a) => {
            out.push(tag::ARRAY);
            for x in a {
                enc(x, out, seen);
            }
            out.push(tag::END);
        }
        Value::Hash(h) => {
            out.push(tag::HASH);
            for (k, x) in h {
                enc_str(k, out, seen);
                enc(x, out, seen);
            }
            out.push(tag::END);
        }
        Value::Data(n) => {
            out.push(tag::DATA);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}
