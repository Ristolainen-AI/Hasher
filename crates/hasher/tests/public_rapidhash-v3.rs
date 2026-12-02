//! rapidhash V3 against the public material listed in `docs/rapidhash-v3.md`:
//! SMHasher's verification procedure with the value it publishes for
//! "rapidhash v3", and two reference sets generated with hash4j's
//! `Hashing.rapidhashV3(seed)`, which a project-written transcription of
//! `rapidhash.h` reproduces at every line (`tests/vectors/rapidhash-v3/`).
#![cfg(feature = "rapidhash-v3")]

mod common;

use common::{
    check_digest_reader_matches_update, check_seed_zero_is_the_default,
    check_seeded_reference_lengths, check_with_params, parse_reference_lengths, pattern,
};
use hasher::{Algorithm, Hasher, Params};

const ALGORITHM: Algorithm = Algorithm::RapidhashV3;

const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/rapidhash-v3/reference-lengths.tsv");
const REFERENCE_LENGTHS_SEEDED: &str =
    include_str!("../../../tests/vectors/rapidhash-v3/reference-lengths-seeded.tsv");

/// SMHasher's `VerificationTest`: hash the keys `{}`, `{0}`, `{0, 1}`, ...,
/// `{0, 1, ..., 254}` (lengths 0 to 255) with seed `256 - length`, write the
/// results one after another as native, little-endian, 8-byte values
/// (`rapidhash_test` stores the `uint64_t`), hash that buffer with seed 0, and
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
fn rapidhash_v3_smhasher_verification_value() {
    // The value rurban/smhasher's `main.cpp` lists for `rapidhash`
    // ("rapidhash v3").
    assert_eq!(smhasher_verification(None), 0x1FDC_65EE);
    for size in [1, 7, 16, 112, 113] {
        assert_eq!(
            smhasher_verification(Some(size)),
            0x1FDC_65EE,
            "{size}-byte updates"
        );
    }
}

#[test]
fn rapidhash_v3_reference_lengths_seed_zero() {
    check_seeded_reference_lengths(ALGORITHM, 0, REFERENCE_LENGTHS, 16);
}

#[test]
fn rapidhash_v3_reference_lengths_seeded() {
    check_seeded_reference_lengths(
        ALGORITHM,
        0x0123_4567_89ab_cdef,
        REFERENCE_LENGTHS_SEEDED,
        16,
    );
}

/// The seed-0 set again in updates of the sizes around the 16-byte steps and
/// the 112-byte block, so a block that ends an update, or the input, is held
/// back at every length.
#[test]
fn rapidhash_v3_reference_lengths_in_block_sized_updates() {
    let input = pattern(4160);
    for (len, expected) in parse_reference_lengths(REFERENCE_LENGTHS, 16) {
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &input[..len],
            &expected,
            &[1, 16, 17, 111, 112, 113, 224],
            &format!("length {len}"),
        );
    }
}

#[test]
fn rapidhash_v3_seed_zero_is_the_default() {
    check_seed_zero_is_the_default(ALGORITHM);
}

#[test]
fn rapidhash_v3_digest_reader_matches_update_and_finalize() {
    check_digest_reader_matches_update(ALGORITHM);
}
