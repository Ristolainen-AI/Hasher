//! BLAKE2b-512 against the official BLAKE2 known-answer tests, vendored unmodified
//! as `tests/vectors/blake2b-512/blake2-kat.json` (see the README there), and a
//! reference set generated with Python's `hashlib.blake2b`.
#![cfg(feature = "blake2b-512")]

mod common;

use common::{
    Blake2KatCase, check_message, decode_hex, parse_blake2_kat, parse_reference_lengths, pattern,
};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Blake2b512;
const KAT: &str = include_str!("../../../tests/vectors/blake2b-512/blake2-kat.json");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/blake2b-512/reference-lengths.tsv");

#[test]
fn blake2b512_official_unkeyed_known_answer_tests() {
    let cases = parse_blake2_kat(KAT);
    assert_eq!(cases.len(), 3072, "records in blake2-kat.json");
    let (unkeyed, keyed): (Vec<&Blake2KatCase>, Vec<&Blake2KatCase>) = cases
        .iter()
        .filter(|case| case.hash == "blake2b")
        .partition(|case| case.key.is_empty());
    // Keyed BLAKE2b (a MAC) is out of scope; those cases are skipped.
    assert_eq!(keyed.len(), 256);
    assert_eq!(unkeyed.len(), 256);
    for (index, case) in unkeyed.iter().enumerate() {
        let message = decode_hex(case.input);
        let expected = decode_hex(case.out);
        // The suite hashes the prefixes 0..=255 of the bytes 0x00, 0x01, 0x02, ...
        assert_eq!(message.len(), index, "case {index}");
        assert!(message.iter().enumerate().all(|(i, &byte)| byte == i as u8));
        assert_eq!(expected.len(), 64, "case {index}");
        check_message(
            ALGORITHM,
            &message,
            &expected,
            &[1, 127, 128],
            &format!("blake2-kat.json unkeyed blake2b, {index}-byte input"),
        );
    }
}

#[test]
fn blake2b512_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 128);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 128],
            &format!("length {len}"),
        );
    }
}
