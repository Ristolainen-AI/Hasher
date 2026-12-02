//! XXH3-128 against reference sets generated with the official BSD-2-Clause
//! `xxhash.h` 0.8.5, one with seed 0 and one with seed 0x9E3779B185EBCA8D
//! (see the headers of the files and `docs/xxh3-128.md`). The upstream sanity
//! vectors are GPL-2.0-only and are not vendored.
#![cfg(feature = "xxh3-128")]

mod common;

use common::{
    check_digest_reader_matches_update, check_long_seeded, check_message, check_seed_classes,
    check_seed_zero_is_the_default, check_seeded_reference_lengths, parse_reference_lengths,
    pattern,
};
use hasher::{Algorithm, Parameter};

const ALGORITHM: Algorithm = Algorithm::Xxh3_128;
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/xxh3-128/reference-lengths.tsv");

#[test]
fn xxh3_128_reference_lengths_match_the_reference_library() {
    // Asserts exactly the lengths 0..=4160 in order: 4,161 cases.
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 32);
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
    include_str!("../../../tests/vectors/xxh3-128/reference-lengths-seed-9e3779b185ebca8d.tsv");

#[test]
fn xxh3_128_seeded_reference_lengths_match_the_reference_library() {
    // Exactly the lengths 0..=4160 in order with seed 0x9E3779B185EBCA8D: 4,161 cases.
    check_seeded_reference_lengths(
        ALGORITHM,
        0x9E37_79B1_85EB_CA8D,
        SEEDED_REFERENCE_LENGTHS,
        32,
    );
}

#[test]
fn xxh3_128_seeds_1_and_max_cross_every_size_class() {
    // From the reference `XXH3_128bits_withSeed`, at the lengths of `SEED_CLASS_LENGTHS`.
    check_seed_classes(
        ALGORITHM,
        1,
        &[
            "d9265cc53bb2b9ae6131b78f753823cd",
            "3b3052d680068ad35eaac1f7b17ef730",
            "d6a483b0e8df5a823b3b85a968c7f81d",
            "40c1bef3514a3cee9816b1d21afd35f4",
            "03114f959f17bd17f601f34e0e1165cc",
            "595f59ab2e58c0e98e34f85e5ee3517b",
            "3c251c8355f8060c97e4c109f0fac8c6",
            "78a37aa5d297f88f9936e863e075a409",
            "b3eec4a2404abf177d46e4a22265e03f",
            "c7898f5bd89033a016f0c5ae68a0d634",
            "e56fed73d92c8ab1df63dacb5e824c67",
            "55b1f41464ef8ee8da735d4f53476cb5",
            "92f4103197e602064a13b381a01c4d2a",
            "092ffa6fdf8b1fa962bba1783af9af7c",
            "cb20cead0129739515a6b456e8dcf716",
        ],
    );
    check_seed_classes(
        ALGORITHM,
        u64::MAX,
        &[
            "5334ec22748b5fcd2d10110a247d19dd",
            "4084b473dcc29b5977b2df5ff42aab88",
            "9dc29e26b838d9a48fecb24e5f5c2208",
            "3f8ccc6ca6e5a293a708e6083db51760",
            "5384d37618c5cacffc4c4f57f161795b",
            "87a6f9c5e8d276e8319de0cb7ae55e6f",
            "044df9c7a9e0c082652c1a33d94d6d99",
            "17c7b437f6a79da6193a927b32cfc801",
            "96e77a7d42a5239f92c0c952425c1130",
            "05f2a94d235a9baf63dd7f764ad1cd33",
            "ba860b4f19a30b59983092413c4ab9a7",
            "076e03dab3f4b344b1f001885dc89e7c",
            "d28d12d059cb2a4c9b140e4be1e12caf",
            "2dde21c28df6570b2dccb13b7fe830bd",
            "ce9dda8c0995fe48039eb698c0de41cb",
        ],
    );
}

#[test]
fn xxh3_128_seed_0_equals_the_default() {
    check_seed_zero_is_the_default(ALGORITHM);
}

#[test]
fn xxh3_128_digest_reader_matches_update_and_finalize() {
    check_digest_reader_matches_update(ALGORITHM);
}

#[test]
fn xxh3_128_accepts_exactly_the_seed() {
    assert_eq!(ALGORITHM.parameters(), [Parameter::Seed]);
}

#[test]
fn xxh3_128_long_seeded_inputs_match_the_reference_library() {
    // From the reference `XXH3_128bits_withSeed` over the pattern input.
    check_long_seeded(
        ALGORITHM,
        &[
            (1, 65_549, "5aa548033087848d6972c842aee43905"),
            (1, 1_000_003, "4b1480e81f416609801fd583a5c84d3a"),
            (
                0x9E37_79B1_85EB_CA8D,
                65_549,
                "af0d9455527099a5c044be4a30deb75f",
            ),
            (
                0x9E37_79B1_85EB_CA8D,
                1_000_003,
                "a6361c7e588be5d641118f217803d56c",
            ),
        ],
    );
}
