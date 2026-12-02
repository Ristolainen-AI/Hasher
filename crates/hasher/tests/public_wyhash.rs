//! wyhash against the public material listed in `docs/wyhash.md`: SMHasher's
//! verification procedure with the value it publishes for wyhash v4.2, and
//! two reference sets generated with a project-written transcription of
//! `wyhash.h`, which hash4j's version 4.0 implementation, given the 4.2
//! secret, confirms at every length that is not a multiple of 48
//! (`tests/vectors/wyhash/`).
#![cfg(feature = "wyhash")]

mod common;

use common::{
    check_digest_reader_matches_update, check_seed_zero_is_the_default, check_with_params,
    decode_hex, pattern,
};
use hasher::{Algorithm, Hasher, Params};

const ALGORITHM: Algorithm = Algorithm::Wyhash;

const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/wyhash/reference-lengths.tsv");
const REFERENCE_LENGTHS_SEEDED: &str =
    include_str!("../../../tests/vectors/wyhash/reference-lengths-seeded.tsv");

/// SMHasher's `VerificationTest`: hash the keys `{}`, `{0}`, `{0, 1}`, ...,
/// `{0, 1, ..., 254}` (lengths 0 to 255) with seed `256 - length`, write the
/// results one after another as native, little-endian, 8-byte values
/// (`wyhash_test` stores the `uint64_t`), hash that buffer with seed 0, and
/// read the first four bytes of its little-endian result as a `u32`. The
/// digest is big-endian, so each result is reversed first.
fn smhasher_verification(chunks: Option<usize>) -> u32 {
    let hash = |key: &[u8], seed: u64| {
        let mut state = Hasher::with_params(ALGORITHM, &Params::new().seed(seed)).unwrap();
        match chunks {
            None => state.update(key).unwrap(),
            Some(size) => {
                for chunk in key.chunks(size) {
                    state.update(chunk).unwrap();
                }
            }
        }
        u64::from_be_bytes(state.finalize().as_bytes().try_into().unwrap())
    };
    let key = (0..=255u8).collect::<Vec<_>>();
    let mut hashes = Vec::new();
    for len in 0..256 {
        hashes.extend_from_slice(&hash(&key[..len], 256 - len as u64).to_le_bytes());
    }
    let last = hash(&hashes, 0).to_le_bytes();
    u32::from_le_bytes(last[..4].try_into().unwrap())
}

#[test]
fn wyhash_smhasher_verification_value() {
    // The value rurban/smhasher's `main.cpp` lists for `wyhash`
    // ("wyhash v4.2 (64-bit)").
    assert_eq!(smhasher_verification(None), 0x9DAE_7DD3);
    for size in [1, 7, 16, 48, 49] {
        assert_eq!(
            smhasher_verification(Some(size)),
            0x9DAE_7DD3,
            "{size}-byte updates"
        );
    }
}

/// The `(length, digest, source)` lines of a reference set, lengths 0 to
/// 4,160 in order; the source is `hash4j` or `script`, and `script` exactly
/// at the positive multiples of 48.
fn parse(text: &str) -> Vec<(usize, Vec<u8>)> {
    let cases = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [len, hex, source] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            let len = len.parse::<usize>().unwrap();
            assert_eq!(hex.len(), 16, "invalid fixture line: {line:?}");
            let only_script = len > 0 && len.is_multiple_of(48);
            assert_eq!(
                source,
                if only_script { "script" } else { "hash4j" },
                "{line:?}"
            );
            (len, decode_hex(hex))
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 4161);
    for (index, (len, _)) in cases.iter().enumerate() {
        assert_eq!(*len, index, "lengths must be 0..=4160 in order");
    }
    cases
}

fn check_reference_set(text: &str, seed: u64) {
    let input = pattern(4160);
    let params = Params::new().seed(seed);
    for (len, expected) in parse(text) {
        check_with_params(
            ALGORITHM,
            &params,
            &input[..len],
            &expected,
            &[37, 48],
            &format!("seed {seed:#x}, length {len}"),
        );
    }
}

#[test]
fn wyhash_reference_lengths_seed_zero() {
    check_reference_set(REFERENCE_LENGTHS, 0);
}

#[test]
fn wyhash_reference_lengths_seeded() {
    check_reference_set(REFERENCE_LENGTHS_SEEDED, 0x0123_4567_89ab_cdef);
}

#[test]
fn wyhash_seed_zero_is_the_default() {
    check_seed_zero_is_the_default(ALGORITHM);
}

#[test]
fn wyhash_digest_reader_matches_update_and_finalize() {
    check_digest_reader_matches_update(ALGORITHM);
}
