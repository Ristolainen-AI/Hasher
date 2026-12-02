//! SipHash-1-3 against two reference sets generated with OpenSSL 4.1.0's
//! `SIPHASH` MAC with `c-rounds:1` and `d-rounds:3` for every prefix length
//! 0..=4160 of the project-owned pattern input: one with the key 00..0f and
//! one with the all-zero default key. No public SipHash-1-3 vectors exist;
//! `tests/vectors/siphash-1-3/README.md` records how the sets were made and
//! the cross-checks of the zero-key set against Rust's and Python's
//! SipHash-1-3.
#![cfg(feature = "siphash-1-3")]

mod common;

use common::{check_with_params, parse_reference_lengths, pattern};
use hasher::{Algorithm, Params};

const ALGORITHM: Algorithm = Algorithm::SipHash13;
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/siphash-1-3/reference-lengths.tsv");
const REFERENCE_LENGTHS_ZERO_KEY: &str =
    include_str!("../../../tests/vectors/siphash-1-3/reference-lengths-zero-key.tsv");

/// The key of the reference implementation's vector layout: bytes 00..0f.
fn sequential_key() -> Vec<u8> {
    (0..16).collect()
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
            &[1, 7, 8, 9],
            &format!("{context}, length {len}"),
        );
    }
}

#[test]
fn siphash_1_3_reference_lengths_match_openssl() {
    check_reference_lengths(
        &Params::new().key(&sequential_key()),
        REFERENCE_LENGTHS,
        "key 00..0f",
    );
}

#[test]
fn siphash_1_3_zero_key_reference_lengths_match_openssl() {
    check_reference_lengths(
        &Params::new().key(&[0; 16]),
        REFERENCE_LENGTHS_ZERO_KEY,
        "zero key",
    );
    // No key is the zero key.
    check_reference_lengths(&Params::new(), REFERENCE_LENGTHS_ZERO_KEY, "no key");
}

/// The two sets differ at every length: the key matters, and neither file
/// holds the other's values by mistake.
#[test]
fn siphash_1_3_reference_sets_differ_at_every_length() {
    let keyed = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    let zero = parse_reference_lengths(REFERENCE_LENGTHS_ZERO_KEY, 16);
    for ((len, a), (_, b)) in keyed.iter().zip(&zero) {
        assert_ne!(a, b, "length {len}");
    }
}
