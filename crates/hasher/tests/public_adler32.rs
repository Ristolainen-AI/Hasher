//! Adler-32 against two reference sets generated with Python's `zlib.adler32`
//! and compared with Go's `hash/adler32`; see `tests/vectors/adler32/`.
#![cfg(feature = "adler32")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher};

const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/adler32/reference-lengths.tsv");
const REFERENCE_FF_LENGTHS: &str =
    include_str!("../../../tests/vectors/adler32/reference-ff-lengths.tsv");

/// Checks one-shot, a split at half the length, 37-byte and 5,552-byte chunks
/// and `digest_reader` against `expected`.
fn check(message: &[u8], expected: &[u8], context: &str) {
    check_message(Algorithm::Adler32, message, expected, &[37, 5552], context);
    let digest = Hasher::new(Algorithm::Adler32)
        .digest_reader(message)
        .unwrap();
    assert_eq!(digest.as_bytes(), expected, "{context}, digest_reader");
}

#[test]
fn adler32_reference_lengths_match_zlib() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 8);
    assert_eq!(cases.len(), 4161);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check(&input[..*len], expected, &format!("length {len}"));
    }
}

#[test]
fn adler32_ff_lengths_across_the_deferral_bound_match_zlib() {
    let cases = REFERENCE_FF_LENGTHS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (len, hex) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("invalid fixture line: {line:?}"));
            assert_eq!(hex.len(), 8, "invalid fixture line: {line:?}");
            (len.parse::<usize>().unwrap(), decode_hex(hex))
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 6001);
    let input = vec![0xff; 6000];
    for (index, (len, expected)) in cases.iter().enumerate() {
        assert_eq!(*len, index, "lengths must be 0..=6000 in order");
        check(&input[..*len], expected, &format!("0xff length {len}"));
    }
}
