//! SHA-512/256 against the NIST CAVP byte-oriented SHS test vectors (CAVS 21.1),
//! vendored unmodified in `tests/vectors/sha512-256/nist-cavp/`; see the README there.
#![cfg(feature = "sha512-256")]

mod common;

use common::{check_message, parse_message_file, parse_monte_file, run_monte_carlo};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Sha512_256;
const DIGEST_BYTES: usize = 32;
const SHORT: &str =
    include_str!("../../../tests/vectors/sha512-256/nist-cavp/SHA512_256ShortMsg.rsp");
const LONG: &str =
    include_str!("../../../tests/vectors/sha512-256/nist-cavp/SHA512_256LongMsg.rsp");
const MONTE: &str = include_str!("../../../tests/vectors/sha512-256/nist-cavp/SHA512_256Monte.rsp");

#[test]
fn sha512_256_nist_short_messages() {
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
fn sha512_256_nist_long_messages() {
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
fn sha512_256_nist_monte_carlo() {
    let monte = parse_monte_file(MONTE, DIGEST_BYTES);
    assert_eq!(monte.checkpoints.len(), 100);
    run_monte_carlo(ALGORITHM, &monte);
}
