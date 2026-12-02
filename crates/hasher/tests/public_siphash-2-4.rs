//! SipHash-2-4 against the reference implementation's 64 known-answer vectors
//! (`vectors_sip64` in `vectors.h`, vendored unmodified in
//! `tests/vectors/siphash-2-4/reference/`, CC0; see the README there), and
//! against two reference sets generated with OpenSSL 4.1.0's `SIPHASH` MAC for
//! every prefix length 0..=4160 of the project-owned pattern input: one with
//! the key 00..0f and one with the all-zero default key.
#![cfg(feature = "siphash-2-4")]

mod common;

use common::{check_with_params, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Params};

const ALGORITHM: Algorithm = Algorithm::SipHash24;
const VECTORS_H: &str = include_str!("../../../tests/vectors/siphash-2-4/reference/vectors.h");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/siphash-2-4/reference-lengths.tsv");
const REFERENCE_LENGTHS_ZERO_KEY: &str =
    include_str!("../../../tests/vectors/siphash-2-4/reference-lengths-zero-key.tsv");

/// The key of the reference vectors: bytes 00, 01, ..., 0f.
fn sequential_key() -> Vec<u8> {
    (0..16).collect()
}

/// The vectors of the C array `name` in `vectors.h`: one `{ 0x.., ... }`
/// group per vector, each `width` bytes long.
fn parse_array(text: &str, name: &str, width: usize) -> Vec<Vec<u8>> {
    let start = text
        .find(&format!("const uint8_t {name}["))
        .unwrap_or_else(|| panic!("{name} not found"));
    let body = &text[start..];
    let body = &body[body.find("= {").expect("array initializer") + 3..];
    let end = body.find("};").expect("end of array");
    body[..end]
        .split('}')
        .filter(|group| group.contains("0x"))
        .map(|group| {
            let bytes = group
                .split(',')
                .filter_map(|item| {
                    item.trim()
                        .trim_start_matches('{')
                        .trim()
                        .strip_prefix("0x")
                })
                .map(|hex| u8::from_str_radix(hex, 16).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(bytes.len(), width, "{name}: vector of the wrong width");
            bytes
        })
        .collect()
}

#[test]
fn siphash_2_4_reference_vectors_sip64() {
    let vectors = parse_array(VECTORS_H, "vectors_sip64", 8);
    assert_eq!(vectors.len(), 64);
    // The other arrays are for variants Hasher does not implement.
    assert_eq!(parse_array(VECTORS_H, "vectors_sip128", 16).len(), 64);
    assert_eq!(parse_array(VECTORS_H, "vectors_hsip32", 4).len(), 64);
    assert_eq!(parse_array(VECTORS_H, "vectors_hsip64", 8).len(), 64);
    let params = Params::new().key(&sequential_key());
    let message = (0..64).collect::<Vec<u8>>();
    for (len, expected) in vectors.iter().enumerate() {
        check_with_params(
            ALGORITHM,
            &params,
            &message[..len],
            expected,
            &[1, 3, 8],
            &format!("vectors_sip64[{len}]"),
        );
    }
    // Vector 15 is the paper's Appendix A example, 0xa129ca6149be45e5,
    // written least significant byte first.
    assert_eq!(vectors[15], decode_hex("e545be4961ca29a1"));
    assert_eq!(
        u64::from_le_bytes(vectors[15][..].try_into().unwrap()),
        0xa129_ca61_49be_45e5
    );
}

/// Checks a generated reference set through `Hasher::with_params`.
fn check_reference_lengths(params: &Params, text: &str, context: &str) {
    let cases = parse_reference_lengths(text, 16);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_with_params(
            ALGORITHM,
            params,
            &input[..*len],
            expected,
            &[7, 8, 9],
            &format!("{context}, length {len}"),
        );
    }
}

#[test]
fn siphash_2_4_reference_lengths_match_openssl() {
    check_reference_lengths(
        &Params::new().key(&sequential_key()),
        REFERENCE_LENGTHS,
        "key 00..0f",
    );
}

#[test]
fn siphash_2_4_zero_key_reference_lengths_match_openssl() {
    check_reference_lengths(
        &Params::new().key(&[0; 16]),
        REFERENCE_LENGTHS_ZERO_KEY,
        "zero key",
    );
    // No key is the zero key.
    check_reference_lengths(&Params::new(), REFERENCE_LENGTHS_ZERO_KEY, "no key");
}

#[test]
fn siphash_2_4_reference_lengths_start_with_the_reference_vectors() {
    let vectors = parse_array(VECTORS_H, "vectors_sip64", 8);
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    for (len, vector) in vectors.iter().enumerate() {
        assert_eq!(&cases[len].1, vector, "length {len}");
    }
}
