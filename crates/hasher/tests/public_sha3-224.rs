//! SHA3-224 against the NIST CAVP SHA-3 byte-oriented test vectors (CAVS 19.0),
//! vendored unmodified in `tests/vectors/sha3-224/nist-cavp/` (see the README
//! there), and a reference set generated with Python's `hashlib.sha3_224`.
#![cfg(feature = "sha3-224")]

mod common;

use common::{
    LengthUnit, check_message, parse_message_file_with_unit, parse_monte_file_with_unit,
    parse_reference_lengths, pattern, run_sha3_monte_carlo,
};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Sha3_224;
const DIGEST_BYTES: usize = 28;
// The SHA-3 response files give `[L = 224]` in bits, unlike the SHS files.
const SHORT: &str = include_str!("../../../tests/vectors/sha3-224/nist-cavp/SHA3_224ShortMsg.rsp");
const LONG: &str = include_str!("../../../tests/vectors/sha3-224/nist-cavp/SHA3_224LongMsg.rsp");
const MONTE: &str = include_str!("../../../tests/vectors/sha3-224/nist-cavp/SHA3_224Monte.rsp");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/sha3-224/reference-lengths.tsv");

#[test]
fn sha3_224_nist_short_messages() {
    let cases = parse_message_file_with_unit(SHORT, DIGEST_BYTES, LengthUnit::Bits);
    // Every length from 0 to 144 bytes, the rate.
    assert_eq!(cases.len(), 145);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(case.message.len(), index, "ShortMsg case {index}");
        check_message(
            ALGORITHM,
            &case.message,
            &case.digest,
            &[1, 143],
            &format!("ShortMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn sha3_224_nist_long_messages() {
    let cases = parse_message_file_with_unit(LONG, DIGEST_BYTES, LengthUnit::Bits);
    assert_eq!(cases.len(), 100);
    for case in &cases {
        check_message(
            ALGORITHM,
            &case.message,
            &case.digest,
            &[61, 144, 145],
            &format!("LongMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn sha3_224_nist_monte_carlo() {
    let monte = parse_monte_file_with_unit(MONTE, DIGEST_BYTES, LengthUnit::Bits);
    assert_eq!(monte.checkpoints.len(), 100);
    run_sha3_monte_carlo(ALGORITHM, &monte);
}

#[test]
fn sha3_224_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 56);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 144],
            &format!("length {len}"),
        );
    }
}
