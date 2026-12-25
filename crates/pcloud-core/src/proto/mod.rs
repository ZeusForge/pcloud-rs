//! pCloud binary API ("binapi") wire format. Source of truth: papi.c / papi.h.

mod decode;
mod encode;
mod value;

pub use decode::{decode_request, decode_value, DecodeError, DecodedRequest, MAX_DEPTH};
pub use encode::{encode_value, Param, Request, MAX_FRAME};
pub use value::Value;

/// Response type tags (papi.c:36-63).
pub mod tag {
    pub const STR1: u8 = 0;
    pub const STR4: u8 = 3;
    pub const RSTR1: u8 = 4;
    pub const RSTR4: u8 = 7;
    pub const NUM1: u8 = 8;
    pub const NUM8: u8 = 15;
    pub const HASH: u8 = 16;
    pub const ARRAY: u8 = 17;
    pub const BFALSE: u8 = 18;
    pub const BTRUE: u8 = 19;
    pub const DATA: u8 = 20;
    pub const SHORT_STR_BASE: u8 = 100;
    pub const SHORT_STR_CNT: u8 = 50;
    pub const SHORT_RSTR_BASE: u8 = 150;
    pub const SHORT_RSTR_CNT: u8 = 50;
    pub const SMALL_NUM_BASE: u8 = 200;
    pub const SMALL_NUM_CNT: u8 = 20;
    pub const END: u8 = 255;
}

/// Request parameter types (papi.h:36-38).
pub mod ptype {
    pub const STR: u8 = 0;
    pub const NUM: u8 = 1;
    pub const BOOL: u8 = 2;
}
