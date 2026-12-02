//! BLAKE2sp-256 against the official BLAKE2 known-answer tests, the unkeyed
//! `blake2sp` records of `tests/vectors/blake2b-512/blake2-kat.json` (vendored
//! there once for the whole BLAKE2 family; see the README there and in
//! `tests/vectors/blake2sp-256/`), and a reference set of the digests 7-Zip
//! 25.01 printed, which the project's composition of Python's `hashlib.blake2s`
//! tree parameters reproduces; see `docs/blake2sp-256.md`.
#![cfg(feature = "blake2sp-256")]

mod common;

use common::{
    Blake2KatCase, check_message, decode_hex, parse_blake2_kat, parse_reference_lengths, pattern,
};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Blake2sp256;
const KAT: &str = include_str!("../../../tests/vectors/blake2b-512/blake2-kat.json");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/blake2sp-256/reference-lengths.tsv");

#[test]
fn blake2sp256_official_unkeyed_known_answer_tests() {
    let cases = parse_blake2_kat(KAT);
    assert_eq!(cases.len(), 3072, "records in blake2-kat.json");
    let (unkeyed, keyed): (Vec<&Blake2KatCase>, Vec<&Blake2KatCase>) = cases
        .iter()
        .filter(|case| case.hash == "blake2sp")
        .partition(|case| case.key.is_empty());
    // Keyed BLAKE2sp (a MAC) is out of scope; those cases are skipped.
    assert_eq!(keyed.len(), 256);
    assert_eq!(unkeyed.len(), 256);
    for (index, case) in unkeyed.iter().enumerate() {
        let message = decode_hex(case.input);
        let expected = decode_hex(case.out);
        // The suite hashes the prefixes 0..=255 of the bytes 0x00, 0x01, 0x02, ...
        assert_eq!(message.len(), index, "case {index}");
        assert!(message.iter().enumerate().all(|(i, &byte)| byte == i as u8));
        assert_eq!(expected.len(), 32, "case {index}");
        check_message(
            ALGORITHM,
            &message,
            &expected,
            &[1, 63, 64],
            &format!("blake2-kat.json unkeyed blake2sp, {index}-byte input"),
        );
    }
}

#[test]
fn blake2sp256_reference_lengths_match_7zip() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 64);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 64, 512],
            &format!("length {len}"),
        );
    }
}
