//! SHAKE128 against the NIST CAVP SHAKE byte-oriented test vectors (CAVS
//! 19.0), vendored unmodified in `tests/vectors/shake128/nist-cavp/` (see the
//! README there), and reference sets generated with Python's
//! `hashlib.shake_128` and cross-checked with OpenSSL. The parsers and the
//! Monte Carlo procedure are shared with SHAKE256 in `common`.
#![cfg(feature = "shake128")]

mod common;

use common::{check_message, check_with_params, pattern};
use hasher::{Algorithm, Params};

const ALGORITHM: Algorithm = Algorithm::Shake128;
const SHORT: &str = include_str!("../../../tests/vectors/shake128/nist-cavp/SHAKE128ShortMsg.rsp");
const LONG: &str = include_str!("../../../tests/vectors/shake128/nist-cavp/SHAKE128LongMsg.rsp");
const VARIABLE: &str =
    include_str!("../../../tests/vectors/shake128/nist-cavp/SHAKE128VariableOut.rsp");
const MONTE: &str = include_str!("../../../tests/vectors/shake128/nist-cavp/SHAKE128Monte.rsp");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/shake128/reference-lengths.tsv");
const LONG_OUTPUTS: &str =
    include_str!("../../../tests/vectors/shake128/reference-long-outputs.tsv");

/// The minimum and maximum output lengths in bytes of the Monte file, from
/// its header.
const OUTPUT_RANGE: (usize, usize) = (16, 140);

/// The minimum and maximum output lengths in bits that the VariableOut
/// header states. The VariableOut header gives a minimum of
/// 125 bits, but its shortest output is 128 bits (16 bytes).
const VARIABLE_HEADER_BITS: (usize, usize) = (125, 1120);

fn params(output_length: usize) -> Params {
    Params::new().output_length(output_length)
}

#[test]
fn shake128_nist_short_messages() {
    let cases = common::parse_shake_message_file(SHORT, 16);
    // Every length from 0 to 336 bytes, twice the rate.
    assert_eq!(cases.len(), 337);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(case.message.len(), index, "ShortMsg case {index}");
        check_with_params(
            ALGORITHM,
            &params(16),
            &case.message,
            &case.digest,
            &[1, 167],
            &format!("ShortMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn shake128_nist_long_messages() {
    let cases = common::parse_shake_message_file(LONG, 16);
    assert_eq!(cases.len(), 100);
    for case in &cases {
        check_with_params(
            ALGORITHM,
            &params(16),
            &case.message,
            &case.digest,
            &[61, 168, 169],
            &format!("LongMsg Len = {}", case.len_bits),
        );
    }
}

#[test]
fn shake128_nist_variable_output() {
    let cases = common::parse_shake_variable_file(VARIABLE, 16, VARIABLE_HEADER_BITS);
    assert_eq!(cases.len(), 1126);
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
    // Every whole-byte length from 16 to 140 bytes. All of them end inside
    // the first 168-byte block; the conformance tests and the long-output
    // reference set cover the block boundaries.
    assert_eq!(lengths, (16..=140).collect());
}

/// The SHAKE Monte Carlo test of SHA3VS, as reconstructed for this project
/// (see `common::run_shake_monte_carlo` and
/// `tests/vectors/shake128/nist-cavp/README.md`).
#[test]
fn shake128_nist_monte_carlo() {
    assert_eq!(
        common::run_shake_monte_carlo(ALGORITHM, MONTE, OUTPUT_RANGE),
        100
    );
}

#[test]
fn shake128_reference_lengths_match_an_independent_implementation() {
    let cases = common::parse_reference_lengths(REFERENCE_LENGTHS, 64);
    let input = pattern(4160);
    for (len, expected) in &cases {
        // No output length set: the default of 32 bytes.
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 168],
            &format!("length {len}"),
        );
    }
}

/// The outputs of every length from 1 to 1,100 bytes, of the lengths on both
/// sides of each block boundary up to 4,096 bytes, and of a few long lengths
/// up to the 65,536-byte maximum, are prefixes of the generated 65,536-byte
/// reference output of the same input.
#[test]
fn shake128_long_outputs_match_an_independent_implementation() {
    common::check_long_outputs(
        ALGORITHM,
        LONG_OUTPUTS,
        &["empty", "pattern-168", "pattern-1000"],
        168,
    );
}
