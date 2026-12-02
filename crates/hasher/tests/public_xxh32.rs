//! XXH32 with a seed against a reference set generated with the official
//! BSD-2-Clause `xxhash.h` 0.8.5 (see the header of the file and
//! `docs/xxh32.md`). The seed-0 reference set is checked in `conformance.rs`.
//! The upstream sanity vectors are GPL-2.0-only and are not vendored.
#![cfg(feature = "xxh32")]

mod common;

use common::{
    check_digest_reader_matches_update_with_seed, check_long_seeded, check_seed_classes,
    check_seed_zero_is_the_default, check_seeded_reference_lengths,
};
use hasher::{Algorithm, Parameter};

const ALGORITHM: Algorithm = Algorithm::Xxh32;

const SEEDED_REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/xxh32/reference-lengths-seed-9e3779b1.tsv");

#[test]
fn xxh32_seeded_reference_lengths_match_the_reference_library() {
    // Exactly the lengths 0..=4160 in order with seed 0x9E3779B1: 4,161 cases.
    check_seeded_reference_lengths(ALGORITHM, 0x9E37_79B1, SEEDED_REFERENCE_LENGTHS, 8);
}

#[test]
fn xxh32_seeds_1_and_max_cross_every_size_class() {
    // From the reference `XXH32(buffer, length, seed)`, at the lengths of `SEED_CLASS_LENGTHS`.
    check_seed_classes(
        ALGORITHM,
        1,
        &[
            "0b2cb792", "02db596b", "b5a3bb4a", "63b0d19b", "f75f026c", "1fbeba61", "c65a436e",
            "ce2e6190", "7670439d", "b53f60a3", "9c66d90f", "d09395ba", "e2ef95ad", "9f70789a",
            "ee8d2afe",
        ],
    );
    check_seed_classes(
        ALGORITHM,
        u64::from(u32::MAX),
        &[
            "9061da9d", "36705d21", "4d0256f6", "3a55ddb8", "3fd2297d", "179802a8", "19bb218d",
            "e6cb4d35", "4d77d9e6", "9cddd661", "5979b0b8", "877b2c77", "0773d8dd", "70b7499b",
            "9790a950",
        ],
    );
}

#[test]
fn xxh32_seed_0_equals_the_default() {
    check_seed_zero_is_the_default(ALGORITHM);
}

#[test]
fn xxh32_digest_reader_matches_update_and_finalize() {
    check_digest_reader_matches_update_with_seed(ALGORITHM, 0x89ab_cdef);
}

#[test]
fn xxh32_accepts_exactly_the_seed() {
    assert_eq!(ALGORITHM.parameters(), [Parameter::Seed]);
}

#[test]
fn xxh32_long_seeded_inputs_match_the_reference_library() {
    // From the reference `XXH32` over the pattern input.
    check_long_seeded(
        ALGORITHM,
        &[
            (1, 65_549, "df2f37f0"),
            (1, 1_000_003, "604b3890"),
            (0x9E37_79B1, 65_549, "ee85ab81"),
            (0x9E37_79B1, 1_000_003, "d089a3c8"),
            (0xFFFF_FFFF, 65_549, "4df7b5a1"),
            (0xFFFF_FFFF, 1_000_003, "579b5877"),
        ],
    );
}
