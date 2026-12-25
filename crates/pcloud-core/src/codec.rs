//! pCloud's base32 and base64 variants, matching plibs.c exactly.
//!
//! * base32: RFC 4648 alphabet `A-Z2-7`, no padding; the decoder accepts
//!   uppercase only and drops trailing partial bits (plibs.c:193-258).
//! * base64: encoder uses the URL-safe alphabet (`-`, `_`) without padding;
//!   the decoder accepts both alphabets and skips `\t \n \r ' '` and `=`
//!   (plibs.c:79-104, 260-329).

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buff: u32 = 0;
    let mut bits: u32 = 0;
    let mut it = data.iter();
    let mut remaining = data.len();
    while remaining > 0 {
        if bits < 5 {
            // `remaining > 0` guarantees a next byte
            let b = *it.next().unwrap_or(&0);
            buff = (buff << 8) | u32::from(b);
            remaining -= 1;
            bits += 8;
        }
        bits -= 5;
        out.push(B32[(0x1f & (buff >> bits)) as usize] as char);
    }
    while bits > 0 {
        if bits < 5 {
            buff <<= 5 - bits;
            bits = 5;
        }
        bits -= 5;
        out.push(B32[(0x1f & (buff >> bits)) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8 + 1);
    let mut buff: u32 = 0;
    let mut bits: u32 = 0;
    for &ch in s.as_bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return None,
        };
        buff = (buff << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buff >> bits) as u8);
        }
        buff &= (1 << bits) - 1;
    }
    Some(out)
}

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut chunks = data.chunks_exact(3);
    for c in &mut chunks {
        out.push(B64[(c[0] >> 2) as usize] as char);
        out.push(B64[(((c[0] & 0x03) << 4) | (c[1] >> 4)) as usize] as char);
        out.push(B64[(((c[1] & 0x0f) << 2) | (c[2] >> 6)) as usize] as char);
        out.push(B64[(c[2] & 0x3f) as usize] as char);
    }
    match *chunks.remainder() {
        [a] => {
            out.push(B64[(a >> 2) as usize] as char);
            out.push(B64[((a & 0x03) << 4) as usize] as char);
        }
        [a, b] => {
            out.push(B64[(a >> 2) as usize] as char);
            out.push(B64[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
            out.push(B64[((b & 0x0f) << 2) as usize] as char);
        }
        _ => {}
    }
    out
}

pub fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 1);
    let mut buff: u32 = 0;
    let mut bits: u32 = 0;
    for &ch in s {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'\t' | b'\n' | b'\r' | b' ' | b'=' => continue,
            _ => return None,
        };
        buff = (buff << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buff >> bits) as u8);
        }
        buff &= (1 << bits) - 1;
    }
    Some(out)
}

pub fn hex_encode(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| Some((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}
