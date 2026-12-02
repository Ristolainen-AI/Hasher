//! MurmurHash3 x86_32 against SMHasher's verification procedure, the public
//! check that the SMHasher suite runs for every hash function it lists, with
//! the published verification value of `MurmurHash3_x86_32`; see
//! `docs/murmur3-x86-32.md`. The procedure needs no tool on this machine.
#![cfg(feature = "murmur3-x86-32")]

mod common;

use hasher::{Algorithm, Hasher, Params};

const ALGORITHM: Algorithm = Algorithm::Murmur3X86_32;

const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/murmur3-x86-32/reference-lengths.tsv");
const REFERENCE_LENGTHS_SEED_9747B28C: &str =
    include_str!("../../../tests/vectors/murmur3-x86-32/reference-lengths-seed-9747b28c.tsv");

/// SMHasher's `VerificationTest`: hash the keys `{}`, `{0}`, `{0, 1}`, ...,
/// `{0, 1, ..., 254}` (lengths 0 to 255) with seed `256 - length`, write the
/// output bytes one after another, hash that buffer with seed 0, and read the
/// first four output bytes as a little-endian `u32`.
fn smhasher_verification(algorithm: Algorithm, chunks: Option<usize>) -> u32 {
    let hash = |key: &[u8], seed: u64| {
        let mut state = Hasher::with_params(algorithm, &Params::new().seed(seed)).unwrap();
        match chunks {
            None => state.update(key).unwrap(),
            Some(size) => {
                for chunk in key.chunks(size) {
                    state.update(chunk).unwrap();
                }
            }
        }
        state.finalize()
    };
    let key = (0..=255u8).collect::<Vec<_>>();
    let mut hashes = Vec::new();
    for len in 0..256 {
        hashes.extend_from_slice(hash(&key[..len], 256 - len as u64).as_bytes());
    }
    let last = hash(&hashes, 0);
    u32::from_le_bytes(last.as_bytes()[..4].try_into().unwrap())
}

#[test]
fn murmur3_x86_32_smhasher_verification_value() {
    // The value SMHasher's `main.cpp` lists for `MurmurHash3_x86_32`.
    assert_eq!(smhasher_verification(ALGORITHM, None), 0xB0F5_7EE3);
    // Fed in pieces that cross every block boundary differently.
    for size in [1, 3, 5] {
        assert_eq!(
            smhasher_verification(ALGORITHM, Some(size)),
            0xB0F5_7EE3,
            "{size}-byte updates"
        );
    }
}

#[test]
fn murmur3_x86_32_digest_reader_matches_update_and_finalize() {
    common::check_digest_reader_matches_update_with_seed(ALGORITHM, 0x9747_b28c);
}

#[test]
fn murmur3_x86_32_seed_0_equals_the_default() {
    common::check_seed_zero_is_the_default(ALGORITHM);
}

#[test]
fn murmur3_x86_32_reference_lengths_match_commons_codec() {
    common::check_seeded_reference_lengths(ALGORITHM, 0, REFERENCE_LENGTHS, 8);
}

#[test]
fn murmur3_x86_32_seed_9747b28c_reference_lengths_match_commons_codec() {
    common::check_seeded_reference_lengths(
        ALGORITHM,
        0x9747_b28c,
        REFERENCE_LENGTHS_SEED_9747B28C,
        8,
    );
}
