//! The POSIX `cksum` CRC against reference sets generated with the macOS
//! `/usr/bin/cksum` and cross-checked with Perl's Digest::CRC; see
//! `tests/vectors/crc32-cksum/`. POSIX publishes no test vectors.
#![cfg(feature = "crc32-cksum")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher, hash_bytes};

const CASES: &str = include_str!("../../../tests/vectors/crc32-cksum/cases.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/crc32-cksum/reference-lengths.tsv");
const REFERENCE_BOUNDARIES: &str =
    include_str!("../../../tests/vectors/crc32-cksum/reference-boundaries.tsv");

#[test]
fn crc32_cksum_named_cases_match_the_system_cksum() {
    let mut count = 0;
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, message, digest, _source] = fields[..] else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 8, "{name}");
        check_message(
            Algorithm::Crc32Cksum,
            &decode_hex(message),
            &decode_hex(digest),
            &[1, 3],
            name,
        );
        count += 1;
    }
    assert_eq!(count, 9);
}

#[test]
fn crc32_cksum_reference_lengths_match_the_system_cksum() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 8);
    assert_eq!(cases.len(), 4161);
    let input = pattern(4160);
    for (index, (len, expected)) in cases.iter().enumerate() {
        assert_eq!(*len, index, "lengths must be 0..=4160 in order");
        check_message(
            Algorithm::Crc32Cksum,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}

/// The lengths where the number of length octets grows from one to two,
/// two to three and three to four, through one update, two updates split at
/// every octet boundary below the length, and a reader with uneven reads.
#[test]
fn crc32_cksum_length_octet_boundaries_match_the_system_cksum() {
    let cases = REFERENCE_BOUNDARIES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [recipe, len, digest] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            assert_eq!(recipe, "pattern251", "unknown recipe in {line:?}");
            (len.parse::<usize>().unwrap(), digest)
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 9);
    let longest = cases.iter().map(|&(len, _)| len).max().unwrap();
    let input = pattern(longest);
    for &(len, expected) in &cases {
        let message = &input[..len];
        let digest = hash_bytes(Algorithm::Crc32Cksum, message).unwrap();
        assert_eq!(digest.to_hex(), expected, "{len}, one-shot");
        for split in [1, 255, 256, 65_535, 65_536, 16_777_215, 16_777_216] {
            if split > len {
                continue;
            }
            let mut hasher = Hasher::new(Algorithm::Crc32Cksum);
            hasher.update(&message[..split]).unwrap();
            hasher.update(&message[split..]).unwrap();
            assert_eq!(hasher.finalize().to_hex(), expected, "{len}, split {split}");
        }
        let reader = common::LimitedReader::new(message, 100_003, 5);
        let digest = Hasher::new(Algorithm::Crc32Cksum)
            .digest_reader(reader)
            .unwrap();
        assert_eq!(digest.to_hex(), expected, "{len}, reader");
    }
}
