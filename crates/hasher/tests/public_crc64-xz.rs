//! CRC-64/XZ against the CRC RevEng check value, the golden table of Go's
//! `hash/crc64` package, and a reference set read back from the CRC-64
//! check field of `.xz` files written by XZ Utils; see
//! `tests/vectors/crc64-xz/` and `docs/crc64-xz.md`.
#![cfg(feature = "crc64-xz")]

mod common;

use common::{
    check_message, decode_hex, executions, hasher_with, parse_reference_lengths, pattern,
};
use hasher::Algorithm;

const CASES: &str = include_str!("../../../tests/vectors/crc64-xz/cases.tsv");
const GO_GOLDEN: &str = include_str!("../../../tests/vectors/crc64-xz/go-golden.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/crc64-xz/reference-lengths.tsv");

/// The `(name, message, crc)` rows of a `name input digest source` file.
fn rows(text: &str) -> Vec<(&str, Vec<u8>, Vec<u8>)> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, input, crc, source] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            assert_eq!(crc.len(), 16, "invalid fixture line: {line:?}");
            assert!(!source.is_empty(), "missing source: {line:?}");
            (name, decode_hex(input), decode_hex(crc))
        })
        .collect()
}

fn check_rows(rows: &[(&str, Vec<u8>, Vec<u8>)]) {
    for (name, message, expected) in rows {
        check_message(Algorithm::Crc64Xz, message, expected, &[1, 5], name);
        for execution in executions(Algorithm::Crc64Xz) {
            let digest = hasher_with(Algorithm::Crc64Xz, &execution)
                .digest_reader(&message[..])
                .unwrap();
            assert_eq!(
                digest.as_bytes(),
                &expected[..],
                "{name}, {execution:?}, digest_reader"
            );
        }
    }
}

#[test]
fn crc64_xz_catalogue_and_xz_values() {
    let cases = rows(CASES);
    assert_eq!(cases.len(), 4);
    assert_eq!(cases[1].0, "123456789");
    check_rows(&cases);
}

#[test]
fn crc64_xz_go_golden_table() {
    let cases = rows(GO_GOLDEN);
    // The 32 strings of the table, the empty one first.
    assert_eq!(cases.len(), 32);
    assert!(cases[0].1.is_empty());
    check_rows(&cases);
}

#[test]
fn crc64_xz_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Crc64Xz,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
