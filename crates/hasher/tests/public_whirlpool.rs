//! Whirlpool against the test vectors of the reference package by Barreto
//! and Rijmen, vendored in `tests/vectors/whirlpool/reference/` (the ISO/IEC
//! 10118-3 examples and the NESSIE test-vector file), the ISO examples pinned
//! in `tests/vectors/whirlpool/cases.tsv`, and a reference set generated with
//! the OpenSSL command-line tool and cross-checked with LibreSSL; see
//! `docs/whirlpool.md`.
#![cfg(feature = "whirlpool")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, hash_bytes};

const ALGORITHM: Algorithm = Algorithm::Whirlpool;

const CASES: &str = include_str!("../../../tests/vectors/whirlpool/cases.tsv");
const ISO: &str = include_str!("../../../tests/vectors/whirlpool/reference/iso-test-vectors.txt");
const NESSIE: &str =
    include_str!("../../../tests/vectors/whirlpool/reference/nessie-test-vectors.txt");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/whirlpool/reference-lengths.tsv");

/// The data strings of the nine ISO/IEC 10118-3 examples, in the order of
/// `iso-test-vectors.txt`, which describes them in words.
fn iso_messages() -> Vec<Vec<u8>> {
    vec![
        b"".to_vec(),
        b"a".to_vec(),
        b"abc".to_vec(),
        b"message digest".to_vec(),
        b"abcdefghijklmnopqrstuvwxyz".to_vec(),
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".to_vec(),
        b"1234567890".repeat(8),
        b"abcdbcdecdefdefgefghfghighijhijk".to_vec(),
        vec![b'a'; 1_000_000],
    ]
}

/// The hash-codes of `iso-test-vectors.txt`: each is printed as two lines of
/// four groups of 16 hex digits after "The hash-code is the following
/// 512-bit string."
fn iso_digests() -> Vec<Vec<u8>> {
    let mut digests = Vec::new();
    let mut lines = ISO.lines();
    while let Some(line) = lines.next() {
        if !line.starts_with("The hash-code is") {
            continue;
        }
        let hex = lines
            .by_ref()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .concat()
            .replace(' ', "")
            .to_lowercase();
        assert_eq!(hex.len(), 128, "{hex:?}");
        digests.push(decode_hex(&hex));
    }
    digests
}

#[test]
fn whirlpool_iso_test_vectors_file() {
    let digests = iso_digests();
    let messages = iso_messages();
    assert_eq!(digests.len(), 9);
    for (index, (message, digest)) in messages.iter().zip(&digests).enumerate() {
        let chunks: &[usize] = if message.len() > 100_000 {
            &[4093]
        } else {
            &[1, 7, 63]
        };
        check_message(
            ALGORITHM,
            message,
            digest,
            chunks,
            &format!("ISO example {}", index + 1),
        );
    }
}

#[test]
fn whirlpool_cases_file_matches_the_iso_examples() {
    let digests = iso_digests();
    let messages = iso_messages();
    let mut names = Vec::new();
    for (index, line) in CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .enumerate()
    {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, recipe, input, digest, _source] = fields.as_slice() else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 128, "invalid fixture line: {line:?}");
        let input = match *recipe {
            "hex" => decode_hex(input),
            "repeat-1000000" => decode_hex(input).repeat(1_000_000),
            recipe => panic!("unknown fixture recipe: {recipe}"),
        };
        assert_eq!(input, messages[index], "{name}");
        assert_eq!(decode_hex(digest), digests[index], "{name}");
        assert_eq!(
            hash_bytes(ALGORITHM, &input).unwrap().as_bytes(),
            decode_hex(digest),
            "{name}"
        );
        names.push(*name);
    }
    assert_eq!(names.len(), 9, "{names:?}");
    assert_eq!(names[0], "empty");
    assert_eq!(names[8], "million-a");
}

/// The NESSIE file hashes strings of `L` zero bits for `L` from 0 to 1023
/// and the 512 strings of 512 bits with a single 1 bit. `Hasher` takes
/// bytes, so the 128 zero strings whose length is a whole number of bytes
/// and all 512 single-bit strings are checked; the 896 others are counted.
#[test]
fn whirlpool_nessie_test_vectors_file() {
    let mut zero_strings = 0;
    let mut checked_zero_strings = 0;
    let mut one_bit_strings = 0;
    for line in NESSIE.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("L =") {
            let (len, digest) = rest.split_once(':').unwrap();
            let bits = len.trim().parse::<usize>().unwrap();
            assert_eq!(bits, zero_strings, "the lengths must be 0..1024 in order");
            zero_strings += 1;
            if bits % 8 != 0 {
                continue;
            }
            check_message(
                ALGORITHM,
                &vec![0; bits / 8],
                &decode_hex(&digest.trim().to_lowercase()),
                &[1, 7],
                &format!("{bits} zero bits"),
            );
            checked_zero_strings += 1;
        } else if let Some(rest) = line.strip_prefix("S =") {
            let (input, digest) = rest.split_once(':').unwrap();
            let input = decode_hex(&input.trim().to_lowercase());
            assert_eq!(input.len(), 64);
            // String i sets bit i, counted from the most significant bit of
            // the first byte.
            let mut expected_input = [0u8; 64];
            expected_input[one_bit_strings / 8] = 0x80 >> (one_bit_strings % 8);
            assert_eq!(input, expected_input, "string {one_bit_strings}");
            check_message(
                ALGORITHM,
                &input,
                &decode_hex(&digest.trim().to_lowercase()),
                &[7],
                &format!("single 1 bit at {one_bit_strings}"),
            );
            one_bit_strings += 1;
        }
    }
    assert_eq!(zero_strings, 1024);
    assert_eq!(checked_zero_strings, 128);
    assert_eq!(one_bit_strings, 512);
}

/// The last line of the NESSIE file: starting from 64 zero bytes, the
/// digest of the previous digest, 100,000,000 times. It takes minutes in a
/// release build, so it is ignored by default; run it with
/// `cargo test --release --locked -p hasher-lib --test public_whirlpool -- --ignored`.
#[test]
#[ignore]
fn whirlpool_nessie_iterated_digest() {
    let line = NESSIE
        .lines()
        .find(|line| line.starts_with("Iterated message digest computation (100000000 times): "))
        .unwrap();
    let (_, expected) = line.split_once(": ").unwrap();
    let expected = decode_hex(&expected.trim().to_lowercase());
    let mut digest = [0u8; 64];
    for _ in 0..100_000_000 {
        let next = hash_bytes(ALGORITHM, &digest).unwrap();
        digest.copy_from_slice(next.as_bytes());
    }
    assert_eq!(digest.as_slice(), expected.as_slice());
}

#[test]
fn whirlpool_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 128);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}
