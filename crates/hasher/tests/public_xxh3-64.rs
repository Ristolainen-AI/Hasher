//! XXH3-64 against reference sets generated with the official BSD-2-Clause
//! `xxhash.h` 0.8.5, one with seed 0 and one with seed 0x9E3779B185EBCA8D
//! (see the headers of the files and `docs/xxh3-64.md`). The upstream sanity
//! vectors are GPL-2.0-only and are not vendored.
#![cfg(feature = "xxh3-64")]

mod common;

use common::{
    check_digest_reader_matches_update, check_long_seeded, check_message, check_seed_classes,
    check_seed_zero_is_the_default, check_seeded_reference_lengths, parse_reference_lengths,
    pattern,
};
use hasher::{Algorithm, Parameter};

const ALGORITHM: Algorithm = Algorithm::Xxh3_64;
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/xxh3-64/reference-lengths.tsv");

#[test]
fn xxh3_64_reference_lengths_match_the_reference_library() {
    // Asserts exactly the lengths 0..=4160 in order: 4,161 cases.
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    assert_eq!(cases.len(), 4161);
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

const SEEDED_REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/xxh3-64/reference-lengths-seed-9e3779b185ebca8d.tsv");

#[test]
fn xxh3_64_seeded_reference_lengths_match_the_reference_library() {
    // Exactly the lengths 0..=4160 in order with seed 0x9E3779B185EBCA8D: 4,161 cases.
    check_seeded_reference_lengths(
        ALGORITHM,
        0x9E37_79B1_85EB_CA8D,
        SEEDED_REFERENCE_LENGTHS,
        16,
    );
}

#[test]
fn xxh3_64_seeds_1_and_max_cross_every_size_class() {
    // From the reference `XXH3_64bits_withSeed`, at the lengths of `SEED_CLASS_LENGTHS`.
    check_seed_classes(
        ALGORITHM,
        1,
        &[
            "4dc5b0cc826f6703",
            "5eaac1f7b17ef730",
            "3b3b85a968c7f81d",
            "94e67b47eb6fcc90",
            "e7241ac1fdcd24bb",
            "d010a1fb14096c63",
            "e2d1e4053a219356",
            "c44e866040ed1467",
            "c04e68f839ddd006",
            "88ee72694368e67d",
            "31a14c358e824be4",
            "da735d4f53476cb5",
            "4a13b381a01c4d2a",
            "62bba1783af9af7c",
            "15a6b456e8dcf716",
        ],
    );
    check_seed_classes(
        ALGORITHM,
        u64::MAX,
        &[
            "4c093276ae47a555",
            "77b2df5ff42aab88",
            "8fecb24e5f5c2208",
            "aa8f0efb0ac36941",
            "45eee6adde1382ae",
            "38bbdbee4e2aec8a",
            "c6b0c8183df9cfb1",
            "3b81616daebc9078",
            "71fff67b6b8ce45a",
            "57535c385e347ecd",
            "11bd15de7afb35d0",
            "b1f001885dc89e7c",
            "9b140e4be1e12caf",
            "2dccb13b7fe830bd",
            "039eb698c0de41cb",
        ],
    );
}

#[test]
fn xxh3_64_seed_0_equals_the_default() {
    check_seed_zero_is_the_default(ALGORITHM);
}

#[test]
fn xxh3_64_digest_reader_matches_update_and_finalize() {
    check_digest_reader_matches_update(ALGORITHM);
}

#[test]
fn xxh3_64_accepts_exactly_the_seed() {
    assert_eq!(ALGORITHM.parameters(), [Parameter::Seed]);
}

#[test]
fn xxh3_64_long_seeded_inputs_match_the_reference_library() {
    // From the reference `XXH3_64bits_withSeed` over the pattern input.
    check_long_seeded(
        ALGORITHM,
        &[
            (1, 65_549, "6972c842aee43905"),
            (1, 1_000_003, "801fd583a5c84d3a"),
            (0x9E37_79B1_85EB_CA8D, 65_549, "c044be4a30deb75f"),
            (0x9E37_79B1_85EB_CA8D, 1_000_003, "41118f217803d56c"),
        ],
    );
}
