//! CRC-16/MODBUS against the CRC RevEng check value and a reference set
//! generated with Perl's `Digest::CRC` and cross-checked with a
//! project-written bitwise script; see `tests/vectors/crc16-modbus/` and
//! `docs/crc16-modbus.md`.
#![cfg(feature = "crc16-modbus")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher, hash_bytes};

const CASES: &str = include_str!("../../../tests/vectors/crc16-modbus/cases.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/crc16-modbus/reference-lengths.tsv");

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
fn crc16_modbus_catalogue_and_reference_values() {
    let cases = rows(CASES);
    assert_eq!(cases.len(), 7);
    assert_eq!(cases[1].0, "123456789");
    for (name, message, expected) in &cases {
        check_message(Algorithm::Crc16Modbus, message, expected, &[1, 5], name);
        let digest = Hasher::new(Algorithm::Crc16Modbus)
            .digest_reader(&message[..])
            .unwrap();
        assert_eq!(digest.as_bytes(), &expected[..], "{name}, digest_reader");
    }
}

/// Modbus RTU sends the CRC low byte first; the CRC of a frame followed by
/// its CRC in that order is the catalogue residue, 0.
#[test]
fn crc16_modbus_frame_with_its_crc_low_byte_first_leaves_the_residue() {
    for (name, message, crc) in rows(CASES) {
        let mut frame = message.clone();
        frame.extend([crc[1], crc[0]]);
        assert_eq!(
            hash_bytes(Algorithm::Crc16Modbus, &frame).unwrap().to_hex(),
            "0000",
            "{name}"
        );
    }
}

#[test]
fn crc16_modbus_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 4);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::Crc16Modbus,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
