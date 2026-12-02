//! CRC-32C against the RFC 3720 Appendix B.4 examples and a reference set
//! generated with the ARMv8 CRC32CB instruction; see `tests/vectors/crc32c/`.
#![cfg(feature = "crc32c")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::Algorithm;

const RFC3720_B4: &str = include_str!("../../../tests/vectors/crc32c/rfc3720-b4.tsv");
const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/crc32c/reference-lengths.tsv");

#[test]
fn crc32c_rfc3720_examples() {
    let cases = RFC3720_B4
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, message, crc] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            assert_eq!(crc.len(), 8, "invalid fixture line: {line:?}");
            (name, decode_hex(message), decode_hex(crc))
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 4);
    for (name, message, expected) in &cases {
        assert_eq!(message.len(), 32, "{name}");
        check_message(Algorithm::Crc32c, message, expected, &[1], name);
    }
}

#[test]
fn crc32c_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 8);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Crc32c,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
