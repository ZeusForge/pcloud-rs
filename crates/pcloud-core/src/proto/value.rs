use crate::error::{Error, Result};
use std::fmt;
use std::sync::Arc;

/// A decoded binapi value. Strings are shared (`Arc`) so repeated-string
/// references cannot amplify memory use.
///
/// `Debug` never prints string contents (responses can contain auth tokens).
#[derive(Clone, PartialEq)]
pub enum Value {
    Str(Arc<[u8]>),
    Num(u64),
    Bool(bool),
    Array(Vec<Value>),
    Hash(Vec<(Arc<[u8]>, Value)>),
    /// Out-of-band data payload of the given length follows the response frame.
    Data(u64),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Str(s) => write!(f, "Str(<{} bytes>)", s.len()),
            Value::Num(n) => write!(f, "Num({n})"),
            Value::Bool(b) => write!(f, "Bool({b})"),
            Value::Array(a) => f.debug_list().entries(a.iter()).finish(),
            Value::Hash(h) => {
                let mut m = f.debug_map();
                for (k, v) in h {
                    m.entry(&String::from_utf8_lossy(k), v);
                }
                m.finish()
            }
            Value::Data(n) => write!(f, "Data({n})"),
        }
    }
}

impl Value {
    pub fn str(s: &str) -> Value {
        Value::Str(Arc::from(s.as_bytes()))
    }
    pub fn bytes(b: &[u8]) -> Value {
        Value::Str(Arc::from(b))
    }
    /// Build a hash from (key, value) pairs.
    pub fn hash<K: AsRef<str>>(pairs: impl IntoIterator<Item = (K, Value)>) -> Value {
        Value::Hash(pairs.into_iter().map(|(k, v)| (Arc::from(k.as_ref().as_bytes()), v)).collect())
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Hash(h) => h.iter().find(|(k, _)| &**k == key.as_bytes()).map(|(_, v)| v),
            _ => None,
        }
    }

    fn missing(key: &str, want: &str) -> Error {
        Error::Protocol(format!("missing or non-{want} field `{key}`"))
    }

    pub fn as_num(&self) -> Option<u64> {
        match self {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Num(n) => Some(*n != 0),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn num(&self, key: &str) -> Result<u64> {
        self.get(key).and_then(Value::as_num).ok_or_else(|| Self::missing(key, "number"))
    }
    pub fn opt_num(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(Value::as_num)
    }
    pub fn bool_or(&self, key: &str, default: bool) -> bool {
        self.get(key).and_then(Value::as_bool).unwrap_or(default)
    }
    pub fn string(&self, key: &str) -> Result<&str> {
        self.get(key).and_then(Value::as_str).ok_or_else(|| Self::missing(key, "string"))
    }
    pub fn opt_string(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Value::as_str)
    }
    pub fn raw(&self, key: &str) -> Result<&[u8]> {
        self.get(key).and_then(Value::as_bytes).ok_or_else(|| Self::missing(key, "string"))
    }
    pub fn array(&self, key: &str) -> Result<&[Value]> {
        self.get(key).and_then(Value::as_array).ok_or_else(|| Self::missing(key, "array"))
    }
    pub fn hash_field(&self, key: &str) -> Result<&Value> {
        match self.get(key) {
            Some(v @ Value::Hash(_)) => Ok(v),
            _ => Err(Self::missing(key, "hash")),
        }
    }

    /// The `result` code of a response hash.
    pub fn result_code(&self) -> Result<u64> {
        self.num("result")
    }

    /// Turn a non-zero `result` into [`Error::Api`].
    pub fn check(self) -> Result<Value> {
        let code = self.result_code()?;
        if code == 0 {
            Ok(self)
        } else {
            let message = self.opt_string("error").unwrap_or("").to_string();
            Err(Error::Api { code, message })
        }
    }
}
