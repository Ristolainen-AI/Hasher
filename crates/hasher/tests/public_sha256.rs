//! SHA-256 against the NIST CAVP byte-oriented SHS test vectors (CAVS 11.0 and 11.1),
//! vendored unmodified in `tests/vectors/sha256/nist-cavp/`; see the README there.
#![cfg(feature = "sha256")]

mod common;

use common::{check_message, parse_message_file, parse_monte_file, run_monte_carlo};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Sha256;
const DIGEST_BYTES: usize = 32;
const SHORT: &str = include_str!("../../../tests/vectors/sha256/nist-cavp/SHA256ShortMsg.rsp");
const LONG: &str = include_str!("../../../tests/vectors/sha256/nist-cavp/SHA256LongMsg.rsp");
const MONTE: &str = include_str!("../../../tests/vectors/sha256/nist-cavp/SHA256Monte.rsp");

#[test]
fn sha256_nist_short_messages() {
    let cases = parse_message_file(SHORT, DIGEST_BYTES);
    assert_eq!(cases.len(), 65);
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
fn sha256_nist_long_messages() {
    let cases = parse_message_file(LONG, DIGEST_BYTES);
    assert_eq!(cases.len(), 64);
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
fn sha256_nist_monte_carlo() {
    let monte = parse_monte_file(MONTE, DIGEST_BYTES);
    assert_eq!(monte.checkpoints.len(), 100);
    run_monte_carlo(ALGORITHM, &monte);
}
