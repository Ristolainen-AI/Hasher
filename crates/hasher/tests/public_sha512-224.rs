//! SHA-512/224 against the NIST CAVP byte-oriented SHS test vectors (CAVS 21.1),
//! vendored unmodified in `tests/vectors/sha512-224/nist-cavp/`, and against a
//! reference set generated with Python's `hashlib`; see `tests/vectors/sha512-224/`.
#![cfg(feature = "sha512-224")]

mod common;

use common::{
    check_message, executions, hasher_with, parse_message_file, parse_monte_file,
    parse_reference_lengths, pattern, run_monte_carlo,
};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Sha512_224;
const DIGEST_BYTES: usize = 28;
const SHORT: &str =
    include_str!("../../../tests/vectors/sha512-224/nist-cavp/SHA512_224ShortMsg.rsp");
const LONG: &str =
    include_str!("../../../tests/vectors/sha512-224/nist-cavp/SHA512_224LongMsg.rsp");
const MONTE: &str = include_str!("../../../tests/vectors/sha512-224/nist-cavp/SHA512_224Monte.rsp");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/sha512-224/reference-lengths.tsv");

#[test]
fn sha512_224_nist_short_messages() {
    let cases = parse_message_file(SHORT, DIGEST_BYTES);
    assert_eq!(cases.len(), 129);
    for case in &cases {
        check_message(
            ALGORITHM,
            &case.message,
            &case.digest,
            &[1],
            &format!("ShortMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn sha512_224_nist_long_messages() {
    let cases = parse_message_file(LONG, DIGEST_BYTES);
    assert_eq!(cases.len(), 128);
    for case in &cases {
        check_message(
            ALGORITHM,
            &case.message,
            &case.digest,
            &[61],
            &format!("LongMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn sha512_224_nist_monte_carlo() {
    let monte = parse_monte_file(MONTE, DIGEST_BYTES);
    assert_eq!(monte.checkpoints.len(), 100);
    run_monte_carlo(ALGORITHM, &monte);
}

#[test]
fn sha512_224_reference_lengths_match_hashlib() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 2 * DIGEST_BYTES);
    assert_eq!(cases.len(), 4161);
    let input = pattern(4160);
    for (len, expected) in &cases {
        let message = &input[..*len];
        let context = format!("length {len}");
        check_message(ALGORITHM, message, expected, &[37, 64], &context);
        for execution in executions(ALGORITHM) {
            let digest = hasher_with(ALGORITHM, &execution)
                .digest_reader(message)
                .unwrap();
            assert_eq!(
                digest.as_bytes(),
                expected,
                "{context}, {execution:?}, digest_reader"
            );
        }
    }
}
