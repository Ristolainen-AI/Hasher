//! Streebog-256 against the reference set generated with Bouncy Castle's
//! `GOST3411_2012_256Digest` and cross-checked with a project-written
//! transcription of RFC 6986 (see `tests/vectors/streebog-256/README.md`).
//! The RFC 6986 examples are unit tests in `crates/hasher/src/streebog.rs`
//! and conformance tests.
#![cfg(feature = "streebog-256")]

mod common;

use common::{check_message, pattern};
use hasher::Algorithm;

const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/streebog-256/reference-lengths.tsv");

#[test]
fn streebog_256_reference_lengths_match_an_independent_implementation() {
    let cases = common::parse_reference_lengths(REFERENCE_LENGTHS, 64);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Streebog256,
            &input[..*len],
            expected,
            &[1, 63, 64],
            &format!("length {len}"),
        );
    }
}
