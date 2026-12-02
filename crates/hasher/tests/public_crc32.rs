//! CRC-32 (IEEE) against a reference set generated with Python's
//! `zlib.crc32`; see `tests/vectors/crc32/reference-lengths.tsv`.
#![cfg(feature = "crc32")]

mod common;

use common::{check_message, parse_reference_lengths, pattern};
use hasher::Algorithm;

const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/crc32/reference-lengths.tsv");

#[test]
fn crc32_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 8);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Crc32,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
