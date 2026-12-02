//! KT128 against the test vectors of RFC 9861 section 5, quoted in
//! `tests/vectors/kt128/rfc9861-kt128.tsv` (see the README there), and the
//! reference set generated with Bouncy Castle's `Kangaroo.KangarooTwelve`.
//! Only the vectors with the empty customization string go through the
//! public API, which has no customization string; the unit tests in
//! `crates/hasher/src/kt128.rs` run all of them.
#![cfg(feature = "kt128")]

mod common;

use common::{check_message, check_with_params, decode_hex, pattern};
use hasher::{Algorithm, Hasher, Params};

const ALGORITHM: Algorithm = Algorithm::Kt128;
const RFC: &str = include_str!("../../../tests/vectors/kt128/rfc9861-kt128.tsv");
const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/kt128/reference-lengths.tsv");

/// A recipe of the RFC file: `empty`, `ptn(n)` or `ff*n`.
fn input(recipe: &str) -> Vec<u8> {
    if recipe == "empty" {
        Vec::new()
    } else if let Some(n) = recipe.strip_prefix("ptn(") {
        pattern(n.trim_end_matches(')').parse().unwrap())
    } else if let Some(n) = recipe.strip_prefix("ff*") {
        vec![0xff; n.parse().unwrap()]
    } else {
        panic!("unknown recipe {recipe}")
    }
}

/// The 12 KT128 vectors of RFC 9861 with the empty customization string,
/// through `Hasher::with_params` with their output length (32, 64 and
/// 10,032 bytes, of which the RFC gives the last 32), with one update, a split
/// at half the length, chunked updates and `digest_reader`, and those of 32
/// bytes also through `hash_bytes` with the default length.
#[test]
fn kt128_rfc9861_vectors() {
    let mut count = 0;
    for line in RFC.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [message, custom, len, part, expected, _source] = fields[..] else {
            panic!("bad line {line:?}");
        };
        if custom != "empty" {
            continue;
        }
        let message = input(message);
        let len: usize = len.parse().unwrap();
        let expected = decode_hex(expected);
        let context = line.to_owned();
        let chunks: &[usize] = if message.len() > 100_000 {
            &[65_536]
        } else {
            &[1, 167, 168, 8191, 8192, 8193]
        };
        if part == "all" {
            check_with_params(
                ALGORITHM,
                &Params::new().output_length(len),
                &message,
                &expected,
                chunks,
                &context,
            );
            if len == 32 {
                check_message(ALGORITHM, &message, &expected, &[], &context);
            }
        } else {
            assert_eq!(part, "last");
            for split in [0, message.len() / 2, message.len()] {
                let mut state =
                    Hasher::with_params(ALGORITHM, &Params::new().output_length(len)).unwrap();
                state.update(&message[..split]).unwrap();
                state.update(&message[split..]).unwrap();
                let digest = state.finalize();
                assert_eq!(digest.as_bytes().len(), len, "{context}");
                assert_eq!(
                    &digest.as_bytes()[len - expected.len()..],
                    &expected[..],
                    "{context}, split at {split}"
                );
            }
        }
        count += 1;
    }
    assert_eq!(count, 12);
}

#[test]
fn kt128_reference_lengths_match_an_independent_implementation() {
    let cases = common::parse_reference_lengths(REFERENCE_LENGTHS, 64);
    let input = pattern(4160);
    for (len, expected) in &cases {
        // No output length set: the default of 32 bytes.
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 168],
            &format!("length {len}"),
        );
    }
}
