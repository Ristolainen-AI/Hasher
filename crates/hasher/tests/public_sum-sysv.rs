//! The System V `sum` checksum against reference sets generated with the
//! macOS `/usr/bin/cksum -o 2` and cross-checked with a Python transcription
//! of the GNU coreutils formula and Perl's `unpack("%32W*")`; see
//! `tests/vectors/sum-sysv/`.
//! No published test-vector suite exists.
#![cfg(feature = "sum-sysv")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher, hash_bytes};

const CASES: &str = include_str!("../../../tests/vectors/sum-sysv/cases.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/sum-sysv/reference-lengths.tsv");
const REFERENCE_LARGE: &str = include_str!("../../../tests/vectors/sum-sysv/reference-large.tsv");

#[test]
fn sum_sysv_named_cases_match_the_system_tool() {
    let mut count = 0;
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, message, digest, _source] = fields[..] else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 4, "{name}");
        check_message(
            Algorithm::SumSysv,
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
fn sum_sysv_reference_lengths_match_the_system_tool() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 4);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            Algorithm::SumSysv,
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}

/// Multi-megabyte inputs, among them byte sums of exactly 2^32 - 1 and above
/// 2^32, where the sum wraps modulo 2^32 as in GNU coreutils and FreeBSD,
/// through one update, a split, chunks of 1 MiB + 1 and a reader with uneven
/// reads.
#[test]
fn sum_sysv_large_inputs_match_the_system_tool() {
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
        let digest = hash_bytes(Algorithm::SumSysv, message).unwrap();
        assert_eq!(digest.to_hex(), expected, "{context}, one-shot");
        let mut hasher = Hasher::new(Algorithm::SumSysv);
        hasher.update(&message[..len / 3]).unwrap();
        hasher.update(&message[len / 3..]).unwrap();
        assert_eq!(hasher.finalize().to_hex(), expected, "{context}, split");
        let mut hasher = Hasher::new(Algorithm::SumSysv);
        for chunk in message.chunks(1024 * 1024 + 1) {
            hasher.update(chunk).unwrap();
        }
        assert_eq!(hasher.finalize().to_hex(), expected, "{context}, chunks");
        let reader = common::LimitedReader::new(message, 100_003, 5);
        let digest = Hasher::new(Algorithm::SumSysv)
            .digest_reader(reader)
            .unwrap();
        assert_eq!(digest.to_hex(), expected, "{context}, reader");
    }
}

/// 20,000,000 bytes of 0xff sum to 5,100,000,000, above 2^32. GNU coreutils
/// and the macOS `cksum -o 2` keep the sum modulo 2^32 (805,032,704), which
/// folds to 764 (`02fc`); folding the full sum would give 765.
#[test]
fn sum_sysv_byte_sum_wraps_modulo_two_to_the_32() {
    let line = REFERENCE_LARGE
        .lines()
        .find(|line| line.starts_with("ff\t20000000\t"))
        .unwrap();
    assert_eq!(line, "ff\t20000000\t02fc\t5100000000");
    let digest = hash_bytes(Algorithm::SumSysv, &vec![0xff; 20_000_000]).unwrap();
    assert_eq!(digest.to_hex(), "02fc");
    let full: u64 = 5_100_000_000;
    let wrapped = full % (1 << 32);
    let fold = |s: u64| {
        let r = (s & 0xffff) + (s >> 16);
        let r = (r & 0xffff) + (r >> 16);
        (r & 0xffff) + (r >> 16)
    };
    assert_eq!(fold(wrapped), 764);
    assert_eq!(fold(full), 765);
}
