//! Minimal base64 (RFC 4648) for Connect error details (standard alphabet) and WebSocket
//! subscription headers (URL-safe alphabet), without padding on encode.

use crate::{ErrorKind, Result};

#[cfg(any(test, feature = "connect"))]
const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_with_into(alphabet: &[u8; 64], input: &[u8], out: &mut String) {
    out.reserve(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let symbols = chunk.len() + 1;
        for i in 0..symbols {
            let index = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(alphabet[index as usize]));
        }
    }
}

#[cfg(any(test, feature = "connect"))]
fn encode_with(alphabet: &[u8; 64], input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    encode_with_into(alphabet, input, &mut out);
    out
}

fn decode_with(alphabet: &[u8; 64], input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    let pad = input.len() - trimmed.len();
    if pad > 2 || (pad > 0 && !input.len().is_multiple_of(4)) {
        return Err(ErrorKind::Malformed.into());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ErrorKind::Malformed.into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let value = alphabet
                .iter()
                .position(|&a| a == c)
                .ok_or(ErrorKind::Malformed)? as u32;
            n |= value << (18 - 6 * i);
        }
        let produced = chunk.len() - 1;
        // Reject non-canonical trailing bits below the last produced byte.
        if n & ((1u32 << (24 - 8 * produced)) - 1) != 0 {
            return Err(ErrorKind::Malformed.into());
        }
        for i in 0..produced {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Ok(out)
}

/// Standard-alphabet base64 without padding.
#[cfg(feature = "connect")]
pub(crate) fn encode_standard(input: &[u8]) -> String {
    encode_with(STANDARD, input)
}

/// Decode standard-alphabet base64, with or without padding.
#[cfg(feature = "connect")]
pub(crate) fn decode_standard(input: &str) -> Result<Vec<u8>> {
    decode_with(STANDARD, input)
}

/// URL-safe base64 without padding.
#[cfg(test)]
pub(crate) fn encode_url(input: &[u8]) -> String {
    encode_with(URL_SAFE, input)
}

/// Append URL-safe base64 without padding directly into `out` (avoiding intermediate copies).
pub(crate) fn encode_url_into(input: &[u8], out: &mut String) {
    encode_with_into(URL_SAFE, input, out);
}

/// Decode URL-safe base64, with or without padding.
pub(crate) fn decode_url(input: &str) -> Result<Vec<u8>> {
    decode_with(URL_SAFE, input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors_roundtrip() {
        for (raw, std_enc) in [
            (&b""[..], ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode_with(STANDARD, raw), std_enc);
            assert_eq!(decode_with(STANDARD, std_enc).unwrap(), raw);
            let padded = format!("{std_enc}{}", "=".repeat((4 - std_enc.len() % 4) % 4));
            assert_eq!(decode_with(STANDARD, &padded).unwrap(), raw);
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode_url(&encode_url(&all)).unwrap(), all);
        assert!(encode_url(&[0xfb, 0xff]).contains(['-', '_']));
        for bad in [
            "Z", "Zh", "Zm9v!", "Zg===", "=", "==", "====", "Zg=", "Zm9v=", "Zm9v==", "+/",
        ] {
            assert!(decode_url(bad).is_err(), "url: {bad}");
        }
        for bad_std in [
            "Z", "Zh", "Zm9v!", "Zg===", "=", "==", "====", "Zg=", "Zm9v=", "Zm9v==", "-_",
        ] {
            assert!(decode_with(STANDARD, bad_std).is_err(), "std: {bad_std}");
        }
    }
}
