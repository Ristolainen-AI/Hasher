//! CRC-64/NVME against the CRC RevEng check value, the NVM Express 64b CRC
//! test cases, the AWS SDK for Rust `CRC64NVME` test value, and a reference
//! set generated with the `crc` and `crc64fast-nvme` crates; see
//! `tests/vectors/crc64-nvme/`.
#![cfg(feature = "crc64-nvme")]

mod common;

use common::{
    check_message, decode_hex, executions, hasher_with, parse_reference_lengths, pattern,
};
use hasher::Algorithm;

const PUBLISHED: &str = include_str!("../../../tests/vectors/crc64-nvme/published.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/crc64-nvme/reference-lengths.tsv");

/// Builds a message from the `input` and `length` columns of `published.tsv`.
fn published_message(input: &str, len: usize) -> Vec<u8> {
    let message = if let Some(hex) = input.strip_prefix("hex:") {
        decode_hex(hex)
    } else if let Some(byte) = input.strip_prefix("fill:") {
        vec![u8::from_str_radix(byte, 16).unwrap(); len]
    } else if input == "increment" {
        (0..len).map(|i| (i % 256) as u8).collect()
    } else if input == "decrement" {
        (0..len).map(|i| 255 - (i % 256) as u8).collect()
    } else {
        panic!("unknown input form {input:?}");
    };
    assert_eq!(message.len(), len, "{input}");
    message
}

#[test]
fn crc64_nvme_published_vectors() {
    let cases = PUBLISHED
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, input, len, crc, source] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            assert_eq!(crc.len(), 16, "invalid fixture line: {line:?}");
            assert!(!source.is_empty(), "missing source: {line:?}");
            (
                name,
                published_message(input, len.parse().unwrap()),
                decode_hex(crc),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 6);
    for (name, message, expected) in &cases {
        check_message(Algorithm::Crc64Nvme, message, expected, &[1, 512], name);
        for execution in executions(Algorithm::Crc64Nvme) {
            let digest = hasher_with(Algorithm::Crc64Nvme, &execution)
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
fn crc64_nvme_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Crc64Nvme,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
