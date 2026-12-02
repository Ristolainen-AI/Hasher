//! XXH64 with a seed against a reference set generated with the official
//! BSD-2-Clause `xxhash.h` 0.8.5 (see the header of the file and
//! `docs/xxh64.md`). The seed-0 reference set is checked in `conformance.rs`.
//! The upstream sanity vectors are GPL-2.0-only and are not vendored.
#![cfg(feature = "xxh64")]

mod common;

use common::{
    check_digest_reader_matches_update, check_long_seeded, check_seed_classes,
    check_seed_zero_is_the_default, check_seeded_reference_lengths,
};
use hasher::{Algorithm, Parameter};

const ALGORITHM: Algorithm = Algorithm::Xxh64;

const SEEDED_REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/xxh64/reference-lengths-seed-9e3779b185ebca8d.tsv");

#[test]
fn xxh64_seeded_reference_lengths_match_the_reference_library() {
    // Exactly the lengths 0..=4160 in order with seed 0x9E3779B185EBCA8D: 4,161 cases.
    check_seeded_reference_lengths(
        ALGORITHM,
        0x9E37_79B1_85EB_CA8D,
        SEEDED_REFERENCE_LENGTHS,
        16,
    );
}

#[test]
fn xxh64_seeds_1_and_max_cross_every_size_class() {
    // From the reference `XXH64(buffer, length, seed)`, at the lengths of `SEED_CLASS_LENGTHS`.
    check_seed_classes(
        ALGORITHM,
        1,
        &[
            "d5afba1336a3be4b",
            "771917c7f6ee2451",
            "a2168d89c582b451",
            "94506f8c7e5870a9",
            "9d2b7c7354fe4e23",
            "3d785c4fd0f41ca4",
            "dd4230f47b0d28c1",
            "6a05d383b6f521b7",
            "a7d750918d16582d",
            "57987895dfa0172d",
            "6dc45bf410668092",
            "3934c7a8741f6d60",
            "21586f3ba290499b",
            "338a374b381d1b68",
            "db299a1f75b119e6",
        ],
    );
    check_seed_classes(
        ALGORITHM,
        u64::MAX,
        &[
            "298f4c84b24f5380",
            "8ba3328805e37c90",
            "2766da80af982d5d",
            "50ee1d0d77c6ca04",
            "367a57c649c7a5ac",
            "79b2f5587c1c0431",
            "b261c2ef4316cc29",
            "7a88f65a252d7f1f",
            "348f2b41ed158c9e",
            "e6ffd5e25e4e7dc9",
            "4a772890765cb81f",
            "05651eebb4cf0f8a",
            "4c9d2211f735e535",
            "d58762b730f7c1d7",
            "89d5438673162490",
        ],
    );
}

#[test]
fn xxh64_seed_0_equals_the_default() {
    check_seed_zero_is_the_default(ALGORITHM);
}

#[test]
fn xxh64_digest_reader_matches_update_and_finalize() {
    check_digest_reader_matches_update(ALGORITHM);
}

#[test]
fn xxh64_accepts_exactly_the_seed() {
    assert_eq!(ALGORITHM.parameters(), [Parameter::Seed]);
}

#[test]
fn xxh64_long_seeded_inputs_match_the_reference_library() {
    // From the reference `XXH64` over the pattern input.
    check_long_seeded(
        ALGORITHM,
        &[
            (1, 65_549, "34cac78219eaa203"),
            (1, 1_000_003, "5a10330819ab4e3a"),
            (0x9E37_79B1_85EB_CA8D, 65_549, "3c88b2a171253d8c"),
            (0x9E37_79B1_85EB_CA8D, 1_000_003, "1204792a4351a0b7"),
        ],
    );
}
