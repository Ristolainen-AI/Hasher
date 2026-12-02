//! Standard base64 (RFC 4648 section 4): the alphabet `A-Z a-z 0-9 + /`
//! with `=` padding, for `hasher hash --base64` and for digests given in
//! base64 to `--expect` or in a sumfile.
//!
//! The decoder accepts only the canonical encoding: padded to a multiple of
//! four characters, `=` only at the end, no whitespace or line breaks, and
//! the unused low bits of the last character zero. Anything else is not
//! base64 here, so every byte string has exactly one accepted text.

/// The 64 characters, indexed by their 6-bit value.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The number of characters `encode` writes for `bytes` bytes, padding
/// included: four for every started group of three bytes.
pub(crate) fn encoded_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// Encodes `bytes` as padded standard base64.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(encoded_len(bytes.len()));
    for group in bytes.chunks(3) {
        let mut word = [0u8; 3];
        word[..group.len()].copy_from_slice(group);
        let word = u32::from(word[0]) << 16 | u32::from(word[1]) << 8 | u32::from(word[2]);
        for index in 0..4 {
            if index <= group.len() {
                let value = (word >> (18 - 6 * index)) & 0x3f;
                text.push(char::from(ALPHABET[value as usize]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// The 6-bit value of a base64 character, or `None` for any other byte,
/// `=` included.
fn value(byte: u8) -> Option<u32> {
    let value = match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// Decodes canonical padded standard base64, or returns `None` if `text` is
/// anything else (see the module documentation).
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let text = text.as_bytes();
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let groups = text.len() / 4;
    for (index, group) in text.chunks(4).enumerate() {
        // Padding may only end the last group: `xx==` or `xxx=`.
        let padding = group.iter().rev().take_while(|&&byte| byte == b'=').count();
        if padding > 2 || (padding > 0 && index + 1 != groups) {
            return None;
        }
        let mut word = 0u32;
        for &byte in &group[..4 - padding] {
            word = word << 6 | value(byte)?;
        }
        word <<= 6 * padding;
        let kept = 3 - padding;
        // The bits the padding leaves unused must be zero.
        if word & ((1 << (8 * (3 - kept))) - 1) != 0 {
            return None;
        }
        bytes.extend_from_slice(&word.to_be_bytes()[1..1 + kept]);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 section 10.
    const RFC4648: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn encodes_and_decodes_the_rfc_4648_vectors() {
        for (plain, encoded) in RFC4648 {
            assert_eq!(encode(plain.as_bytes()), encoded);
            assert_eq!(encoded_len(plain.len()), encoded.len());
            assert_eq!(decode(encoded).as_deref(), Some(plain.as_bytes()));
        }
    }

    #[test]
    fn round_trips_every_byte_and_length() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        for length in 0..=bytes.len() {
            for start in [0, bytes.len() - length] {
                let slice = &bytes[start..start + length];
                let text = encode(slice);
                assert_eq!(text.len(), encoded_len(length));
                assert_eq!(decode(&text).as_deref(), Some(slice), "{text}");
            }
        }
        assert_eq!(encode(&[0xfb, 0xff, 0xbf]), "+/+/");
    }

    #[test]
    fn rejects_non_canonical_text() {
        for text in [
            "Zg",         // missing padding
            "Zg=",        // short padding
            "Zm8",        // missing padding
            "Zm9vYg",     // missing padding
            "Zh==",       // unused bits not zero
            "Zm9=",       // unused bits not zero
            "Zg==Zm9v",   // padding in the middle
            "Z===",       // too much padding
            "====",       // padding only
            "Zm=v",       // padding inside a group
            "Zm9v ",      // whitespace
            " Zm9v",      // whitespace
            "Zm9\nv",     // line break
            "Zm9-",       // base64url
            "Zm9_",       // base64url
            "Zm9vY",      // wrong length
            "Zm9vYmFy=",  // wrong length
            "Zm9vYmFy==", // wrong length
            "Zm9*",       // not in the alphabet
            "Zm9\u{e9}",  // not ASCII
        ] {
            assert_eq!(decode(text), None, "{text:?}");
        }
    }
}
