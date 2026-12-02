//! Keccak-256 against the Keccak team's known-answer files for the 256-bit
//! output, `ShortMsgKAT_256.txt` and `LongMsgKAT_256.txt` from KeccakKAT-3.zip,
//! vendored unmodified in `tests/vectors/keccak-256/kat/` (see the README
//! there), and a reference set generated with `openssl dgst -keccak-256` for
//! every prefix length 0..=4160 of the project-owned pattern input.
#![cfg(feature = "keccak-256")]

mod common;

use common::{check_message, parse_keccak_kat, parse_reference_lengths, pattern};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Keccak256;
const DIGEST_BYTES: usize = 32;
const SHORT_KAT: &str = include_str!("../../../tests/vectors/keccak-256/kat/ShortMsgKAT_256.txt");
const LONG_KAT: &str = include_str!("../../../tests/vectors/keccak-256/kat/LongMsgKAT_256.txt");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/keccak-256/reference-lengths.tsv");

#[test]
fn keccak256_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 64);
    assert_eq!(cases.len(), 4161);
    let input = pattern(4160);
    for (index, (len, expected)) in cases.iter().enumerate() {
        assert_eq!(*len, index, "lengths must be 0..=4160 in order");
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 136],
            &format!("length {len}"),
        );
    }
}

#[test]
fn keccak256_kat_short_messages() {
    let kat = parse_keccak_kat(SHORT_KAT, DIGEST_BYTES);
    // Len runs from 0 to 2047 bits; every eighth is a whole number of bytes.
    assert_eq!(kat.byte_aligned.len(), 256);
    assert_eq!(kat.skipped, 1792);
    for (index, case) in kat.byte_aligned.iter().enumerate() {
        assert_eq!(case.len_bits, 8 * index, "ShortMsgKAT case {index}");
        check_message(
            ALGORITHM,
            &case.message,
            &case.digest,
            &[1],
            &format!("ShortMsgKAT_256 Len = {}", case.len_bits),
        );
    }
}

#[test]
fn keccak256_kat_long_messages() {
    let kat = parse_keccak_kat(LONG_KAT, DIGEST_BYTES);
    assert_eq!(kat.byte_aligned.len(), 65);
    assert_eq!(kat.skipped, 448);
    for case in &kat.byte_aligned {
        check_message(
            ALGORITHM,
            &case.message,
            &case.digest,
            &[37, 136],
            &format!("LongMsgKAT_256 Len = {}", case.len_bits),
        );
    }
}
