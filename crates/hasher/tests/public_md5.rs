//! MD5 against the RFC 1321 Appendix A.5 test suite and a reference set
//! generated with Python's `hashlib.md5`; see `tests/vectors/md5/`.
#![cfg(feature = "md5")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::Algorithm;

const RFC1321_A5: &str = include_str!("../../../tests/vectors/md5/rfc1321-a5.tsv");
const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/md5/reference-lengths.tsv");

#[test]
fn md5_rfc1321_test_suite() {
    let cases = RFC1321_A5
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (input, hex) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("invalid fixture line: {line:?}"));
            assert_eq!(hex.len(), 32, "invalid fixture line: {line:?}");
            (input, decode_hex(hex))
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 7);
    assert_eq!(cases[0].0, "", "the suite starts with the empty string");
    for (input, expected) in &cases {
        check_message(
            Algorithm::Md5,
            input.as_bytes(),
            expected,
            &[1],
            &format!("MD5 ({input:?})"),
        );
    }
}

#[test]
fn md5_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 32);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Md5,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
