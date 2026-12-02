//! SHAKE256 against the NIST CAVP SHAKE byte-oriented test vectors (CAVS
//! 19.0), vendored unmodified in `tests/vectors/shake256/nist-cavp/` (see the
//! README there), and reference sets generated with Python's
//! `hashlib.shake_256` and cross-checked with OpenSSL. The parsers and the
//! Monte Carlo procedure are shared with SHAKE128 in `common`.
#![cfg(feature = "shake256")]

mod common;

use common::{check_message, check_with_params, pattern};
use hasher::{Algorithm, Params};

const ALGORITHM: Algorithm = Algorithm::Shake256;
const SHORT: &str = include_str!("../../../tests/vectors/shake256/nist-cavp/SHAKE256ShortMsg.rsp");
const LONG: &str = include_str!("../../../tests/vectors/shake256/nist-cavp/SHAKE256LongMsg.rsp");
const VARIABLE: &str =
    include_str!("../../../tests/vectors/shake256/nist-cavp/SHAKE256VariableOut.rsp");
const MONTE: &str = include_str!("../../../tests/vectors/shake256/nist-cavp/SHAKE256Monte.rsp");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/shake256/reference-lengths.tsv");
const LONG_OUTPUTS: &str =
    include_str!("../../../tests/vectors/shake256/reference-long-outputs.tsv");

/// The minimum and maximum output lengths in bytes of the Monte file, from
/// its header.
const OUTPUT_RANGE: (usize, usize) = (2, 250);

/// The minimum and maximum output lengths in bits that the VariableOut
/// header states.
const VARIABLE_HEADER_BITS: (usize, usize) = (16, 2000);

fn params(output_length: usize) -> Params {
    Params::new().output_length(output_length)
}

#[test]
fn shake256_nist_short_messages() {
    let cases = common::parse_shake_message_file(SHORT, 32);
    // Every length from 0 to 272 bytes, twice the rate.
    assert_eq!(cases.len(), 273);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(case.message.len(), index, "ShortMsg case {index}");
        check_with_params(
            ALGORITHM,
            &params(32),
            &case.message,
            &case.digest,
            &[1, 135],
            &format!("ShortMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn shake256_nist_long_messages() {
    let cases = common::parse_shake_message_file(LONG, 32);
    assert_eq!(cases.len(), 100);
    for case in &cases {
        check_with_params(
            ALGORITHM,
            &params(32),
            &case.message,
            &case.digest,
            &[61, 136, 137],
            &format!("LongMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn shake256_nist_variable_output() {
    let cases = common::parse_shake_variable_file(VARIABLE, 32, VARIABLE_HEADER_BITS);
    assert_eq!(cases.len(), 1246);
    let mut lengths = std::collections::BTreeSet::new();
    for case in &cases {
        let output_len = case.output.len();
        check_with_params(
            ALGORITHM,
            &params(output_len),
            &case.message,
            &case.output,
            &[1],
            &format!("VariableOut COUNT = {}, {output_len} bytes", case.count),
        );
        lengths.insert(output_len);
    }
    // Every whole-byte length from 2 to 250 bytes, so every output that ends
    // inside, at or just past the first 136-byte block.
    assert_eq!(lengths, (2..=250).collect());
}

/// The SHAKE Monte Carlo test of SHA3VS, as reconstructed for this project
/// (see `common::run_shake_monte_carlo` and
/// `tests/vectors/shake256/nist-cavp/README.md`).
#[test]
fn shake256_nist_monte_carlo() {
    assert_eq!(
        common::run_shake_monte_carlo(ALGORITHM, MONTE, OUTPUT_RANGE),
        100
    );
}

#[test]
fn shake256_reference_lengths_match_an_independent_implementation() {
    let cases = common::parse_reference_lengths(REFERENCE_LENGTHS, 128);
    let input = pattern(4160);
    for (len, expected) in &cases {
        // No output length set: the default of 64 bytes.
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 136],
            &format!("length {len}"),
        );
    }
}

/// The outputs of every length from 1 to 1,100 bytes, of the lengths on both
/// sides of each block boundary up to 4,096 bytes, and of a few long lengths
/// up to the 65,536-byte maximum, are prefixes of the generated 65,536-byte
/// reference output of the same input.
#[test]
fn shake256_long_outputs_match_an_independent_implementation() {
    common::check_long_outputs(
        ALGORITHM,
        LONG_OUTPUTS,
        &["empty", "pattern-136", "pattern-1000"],
        136,
    );
}
