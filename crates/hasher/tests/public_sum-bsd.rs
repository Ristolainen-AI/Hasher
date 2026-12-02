//! The BSD `sum` checksum against reference sets generated with the macOS
//! `/usr/bin/cksum -o 1` and `/usr/bin/sum` and cross-checked with a Python
//! transcription of the GNU coreutils loop; see `tests/vectors/sum-bsd/`.
//! No published test-vector suite exists.
#![cfg(feature = "sum-bsd")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher, hash_bytes};

const CASES: &str = include_str!("../../../tests/vectors/sum-bsd/cases.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/sum-bsd/reference-lengths.tsv");
const REFERENCE_LARGE: &str = include_str!("../../../tests/vectors/sum-bsd/reference-large.tsv");

#[test]
fn sum_bsd_named_cases_match_the_system_tool() {
    let mut count = 0;
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, message, digest, _source] = fields[..] else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 4, "{name}");
        check_message(
            Algorithm::SumBsd,
            &decode_hex(message),
            &decode_hex(digest),
            &[1, 3],
            name,
        );
        count += 1;
    }
    assert_eq!(count, 10);
}

#[test]
fn sum_bsd_reference_lengths_match_the_system_tool() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 4);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::SumBsd,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}

/// Multi-megabyte inputs, among them byte sums at and above 2^32 (which the
/// rotating 16-bit checksum does not care about, but the System V sum does),
/// through one update, a split, chunks of 1 MiB + 1 and a reader with uneven
/// reads.
#[test]
fn sum_bsd_large_inputs_match_the_system_tool() {
    let cases = REFERENCE_LARGE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [recipe, len, digest, _byte_sum] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            (recipe, len.parse::<usize>().unwrap(), digest)
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 6);
    let longest = |wanted: &str| {
        cases
            .iter()
            .filter(|&&(recipe, _, _)| recipe == wanted)
            .map(|&(_, len, _)| len)
            .max()
            .unwrap()
    };
    let ff = vec![0xff; longest("ff")];
    let pattern251 = pattern(longest("pattern251"));
    for &(recipe, len, expected) in &cases {
        let message = match recipe {
            "ff" => &ff[..len],
            "pattern251" => &pattern251[..len],
            recipe => panic!("unknown recipe {recipe:?}"),
        };
        let context = format!("{recipe} {len}");
        let digest = hash_bytes(Algorithm::SumBsd, message).unwrap();
        assert_eq!(digest.to_hex(), expected, "{context}, one-shot");
        let mut hasher = Hasher::new(Algorithm::SumBsd);
        hasher.update(&message[..len / 3]).unwrap();
        hasher.update(&message[len / 3..]).unwrap();
        assert_eq!(hasher.finalize().to_hex(), expected, "{context}, split");
        let mut hasher = Hasher::new(Algorithm::SumBsd);
        for chunk in message.chunks(1024 * 1024 + 1) {
            hasher.update(chunk).unwrap();
        }
        assert_eq!(hasher.finalize().to_hex(), expected, "{context}, chunks");
        let reader = common::LimitedReader::new(message, 100_003, 5);
        let digest = Hasher::new(Algorithm::SumBsd)
            .digest_reader(reader)
            .unwrap();
        assert_eq!(digest.to_hex(), expected, "{context}, reader");
    }
}
