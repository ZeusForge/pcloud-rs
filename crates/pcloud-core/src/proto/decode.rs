use super::{ptype, tag, Value};
use std::sync::Arc;

/// Maximum nesting of arrays/hashes accepted from the network.
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("truncated input at offset {0}")]
    Truncated(usize),
    #[error("invalid type tag {tag} at offset {offset}")]
    BadTag { tag: u8, offset: usize },
    #[error("repeated-string index {index} out of range ({known} strings known) at offset {offset}")]
    BadStringRef { index: u64, known: usize, offset: usize },
    #[error("nesting deeper than {MAX_DEPTH}")]
    TooDeep,
    #[error("unexpected end marker at offset {0}")]
    UnexpectedEnd(usize),
    #[error("malformed request: {0}")]
    BadRequest(&'static str),
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    strings: Vec<Arc<[u8]>>,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, DecodeError> {
        let b = *self.buf.get(self.pos).ok_or(DecodeError::Truncated(self.pos))?;
        self.pos += 1;
        Ok(b)
    }
    fn peek(&self) -> Result<u8, DecodeError> {
        self.buf.get(self.pos).copied().ok_or(DecodeError::Truncated(self.pos))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated(self.pos))?;
        let s = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated(self.pos))?;
        self.pos = end;
        Ok(s)
    }
    fn uint_le(&mut self, n: usize) -> Result<u64, DecodeError> {
        let b = self.take(n)?;
        Ok(b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
    }
    fn new_string(&mut self, len: usize) -> Result<Value, DecodeError> {
        let s: Arc<[u8]> = Arc::from(self.take(len)?);
        self.strings.push(s.clone());
        Ok(Value::Str(s))
    }
    fn string_ref(&mut self, index: u64, offset: usize) -> Result<Value, DecodeError> {
        let s = usize::try_from(index)
            .ok()
            .and_then(|i| self.strings.get(i))
            .ok_or(DecodeError::BadStringRef { index, known: self.strings.len(), offset })?;
        Ok(Value::Str(s.clone()))
    }

    fn value(&mut self, depth: usize) -> Result<Value, DecodeError> {
        let offset = self.pos;
        let t = self.byte()?;
        match t {
            tag::STR1..=tag::STR4 => {
                let len = self.uint_le(usize::from(t - tag::STR1 + 1))?;
                let len = usize::try_from(len).map_err(|_| DecodeError::Truncated(offset))?;
                self.new_string(len)
            }
            tag::RSTR1..=tag::RSTR4 => {
                let idx = self.uint_le(usize::from(t - tag::RSTR1 + 1))?;
                self.string_ref(idx, offset)
            }
            tag::NUM1..=tag::NUM8 => Ok(Value::Num(self.uint_le(usize::from(t - tag::NUM1 + 1))?)),
            tag::HASH | tag::ARRAY => {
                if depth >= MAX_DEPTH {
                    return Err(DecodeError::TooDeep);
                }
                let is_hash = t == tag::HASH;
                let mut arr = Vec::new();
                let mut hash = Vec::new();
                loop {
                    if self.peek()? == tag::END {
                        self.pos += 1;
                        break;
                    }
                    if is_hash {
                        let k = self.value(depth + 1)?;
                        if self.peek()? == tag::END {
                            return Err(DecodeError::UnexpectedEnd(self.pos));
                        }
                        let v = self.value(depth + 1)?;
                        // non-string keys are dropped, like papi.c:339-342
                        if let Value::Str(k) = k {
                            hash.push((k, v));
                        }
                    } else {
                        arr.push(self.value(depth + 1)?);
                    }
                }
                Ok(if is_hash { Value::Hash(hash) } else { Value::Array(arr) })
            }
            tag::BFALSE => Ok(Value::Bool(false)),
            tag::BTRUE => Ok(Value::Bool(true)),
            tag::DATA => Ok(Value::Data(self.uint_le(8)?)),
            t if (tag::SHORT_STR_BASE..tag::SHORT_STR_BASE + tag::SHORT_STR_CNT).contains(&t) => {
                self.new_string(usize::from(t - tag::SHORT_STR_BASE))
            }
            t if (tag::SHORT_RSTR_BASE..tag::SHORT_RSTR_BASE + tag::SHORT_RSTR_CNT).contains(&t) => {
                self.string_ref(u64::from(t - tag::SHORT_RSTR_BASE), offset)
            }
            t if (tag::SMALL_NUM_BASE..tag::SMALL_NUM_BASE + tag::SMALL_NUM_CNT).contains(&t) => {
                Ok(Value::Num(u64::from(t - tag::SMALL_NUM_BASE)))
            }
            tag::END => Err(DecodeError::UnexpectedEnd(offset)),
            tag => Err(DecodeError::BadTag { tag, offset }),
        }
    }
}

/// Decode one response body (the bytes after the u32 length prefix).
/// Never panics; trailing bytes after the top-level value are ignored (as in C).
pub fn decode_value(buf: &[u8]) -> Result<Value, DecodeError> {
    let mut r = Reader { buf, pos: 0, strings: Vec::new() };
    r.value(0)
}

/// A decoded request (used by test servers and for round-trip tests).
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedRequest {
    pub command: String,
    pub params: Vec<(String, Value)>,
    pub data_len: Option<u64>,
}

impl DecodedRequest {
    pub fn param(&self, name: &str) -> Option<&Value> {
        self.params.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }
}

/// Decode a request frame *without* its u16 length prefix.
pub fn decode_request(buf: &[u8]) -> Result<DecodedRequest, DecodeError> {
    let mut r = Reader { buf, pos: 0, strings: Vec::new() };
    let c = r.byte()?;
    let data_len = if c & 0x80 != 0 { Some(r.uint_le(8)?) } else { None };
    let cmd = r.take(usize::from(c & 0x7f))?;
    let command = String::from_utf8(cmd.to_vec()).map_err(|_| DecodeError::BadRequest("command not UTF-8"))?;
    let n = r.byte()?;
    let mut params = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
        let t = r.byte()?;
        let name = r.take(usize::from(t & 0x3f))?;
        let name = String::from_utf8(name.to_vec()).map_err(|_| DecodeError::BadRequest("param name not UTF-8"))?;
        let v = match t >> 6 {
            ptype::STR => {
                let len = r.uint_le(4)? as usize;
                Value::bytes(r.take(len)?)
            }
            ptype::NUM => Value::Num(r.uint_le(8)?),
            ptype::BOOL => Value::Bool(r.byte()? != 0),
            _ => return Err(DecodeError::BadRequest("bad param type")),
        };
        params.push((name, v));
    }
    if r.pos != buf.len() {
        return Err(DecodeError::BadRequest("trailing bytes in request"));
    }
    Ok(DecodedRequest { command, params, data_len })
}
