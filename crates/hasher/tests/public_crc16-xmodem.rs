//! CRC-16/XMODEM against the CRC RevEng check value and codewords, and a
//! reference set generated with Python's `binascii.crc_hqx` and cross-checked
//! with Perl's `Digest::CRC`; see `tests/vectors/crc16-xmodem/` and
//! `docs/crc16-xmodem.md`.
#![cfg(feature = "crc16-xmodem")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher, hash_bytes};

const CASES: &str = include_str!("../../../tests/vectors/crc16-xmodem/cases.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/crc16-xmodem/reference-lengths.tsv");

/// The `(name, message, crc)` rows of a `name input digest source` file.
fn rows(text: &str) -> Vec<(&str, Vec<u8>, Vec<u8>)> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, input, crc, source] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            assert_eq!(crc.len(), 4, "invalid fixture line: {line:?}");
            assert!(!source.is_empty(), "missing source: {line:?}");
            (name, decode_hex(input), decode_hex(crc))
        })
        .collect()
}

#[test]
fn crc16_xmodem_catalogue_and_reference_values() {
    let cases = rows(CASES);
    assert_eq!(cases.len(), 8);
    assert_eq!(cases[1].0, "123456789");
    for (name, message, expected) in &cases {
        check_message(Algorithm::Crc16Xmodem, message, expected, &[1, 5], name);
        let digest = Hasher::new(Algorithm::Crc16Xmodem)
            .digest_reader(&message[..])
            .unwrap();
        assert_eq!(digest.as_bytes(), &expected[..], "{name}, digest_reader");
    }
}

/// The catalogue quotes each codeword as the message followed by the CRC,
/// high byte first; the CRC of a whole codeword is the residue, 0.
#[test]
fn crc16_xmodem_catalogue_codewords_leave_the_residue() {
    for codeword in ["541a71", "4361744d6f757365393837363534333231e556"] {
        let codeword = decode_hex(codeword);
        let (message, crc) = codeword.split_at(codeword.len() - 2);
        assert_eq!(
            hash_bytes(Algorithm::Crc16Xmodem, message)
                .unwrap()
                .as_bytes(),
            crc
        );
        assert_eq!(
            hash_bytes(Algorithm::Crc16Xmodem, &codeword)
                .unwrap()
                .to_hex(),
            "0000"
        );
    }
}

#[test]
fn crc16_xmodem_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 4);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Crc16Xmodem,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
