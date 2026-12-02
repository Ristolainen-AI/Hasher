//! XXH3-128 against reference sets generated with the official BSD-2-Clause
//! `xxhash.h` 0.8.5, one with seed 0 and one with seed 0x9E3779B185EBCA8D
//! (see the headers of the files and `docs/xxh3-128.md`). The upstream sanity
//! vectors are GPL-2.0-only and are not vendored. The custom-secret sets
//! come from the project's own generator over the same header.
#![cfg(feature = "xxh3-128")]

mod common;

use common::{check_digest, check_with_params, decode_hex};
use common::{
    check_digest_reader_matches_update, check_long_seeded, check_message, check_seed_classes,
    check_seed_zero_is_the_default, check_seeded_reference_lengths, parse_reference_lengths,
    pattern,
};
use hasher::{Algorithm, Execution, Hasher, ParamError, Parameter, Params, hash_bytes};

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
fn xxh3_128_accepts_exactly_the_seed_and_the_key() {
    assert_eq!(ALGORITHM.parameters(), [Parameter::Seed, Parameter::Key]);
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

// Custom secrets (`Params::key`), against reference sets generated with
// `tests/vectors/xxh3-64/generate-secret-reference.c` and xxhash.h 0.8.5
// (`XXH3_128bits_withSecret`); see the headers of the files.

const SECRET_REFERENCE_136: &str =
    include_str!("../../../tests/vectors/xxh3-128/reference-lengths-secret-136.tsv");
const SECRET_REFERENCE_192: &str =
    include_str!("../../../tests/vectors/xxh3-128/reference-lengths-secret-192.tsv");
const SECRET_REFERENCE_257: &str =
    include_str!("../../../tests/vectors/xxh3-128/reference-lengths-secret-257.tsv");
const SECRET_REFERENCE_4096: &str =
    include_str!("../../../tests/vectors/xxh3-128/reference-lengths-secret-4096.tsv");

/// The default secret of the specification, section "Seed and Secret".
const DEFAULT_SECRET: [u8; 192] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

/// The project-owned secret of the custom-secret reference sets: byte i is
/// (37 i + 11) mod 256.
fn custom_secret(len: usize) -> Vec<u8> {
    (0..len).map(|i| (37 * i + 11) as u8).collect()
}

/// The rows of a custom-secret reference set, in file order.
fn parse_secret_reference(text: &str) -> Vec<(usize, Vec<u8>)> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (len, hex) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("invalid fixture line: {line:?}"));
            assert_eq!(hex.len(), 32, "invalid fixture line: {line:?}");
            (len.parse().unwrap(), decode_hex(hex))
        })
        .collect()
}

/// Checks every row of a custom-secret reference set with a secret of
/// `secret_len` bytes: through `check_with_params` (every execution, one
/// update, a split at half, 37-byte chunks and `digest_reader`), in two
/// updates split at each offset around the size classes and the block
/// boundaries, byte at a time up to 300 bytes, and with `Execution::simd`
/// requested, which must give the same digest. Returns the number of rows.
fn check_secret_reference(text: &str, secret_len: usize) -> usize {
    let cases = parse_secret_reference(text);
    let secret = custom_secret(secret_len);
    let params = Params::new().key(&secret);
    let block = 64 * ((secret_len - 64) / 8);
    let longest = cases.iter().map(|(len, _)| *len).max().unwrap();
    let input = pattern(longest);
    let simd = Execution::new().simd(true);
    for (len, expected) in &cases {
        let message = &input[..*len];
        let context = format!("secret of {secret_len} bytes, length {len}");
        check_with_params(ALGORITHM, &params, message, expected, &[37], &context);
        let hasher =
            |execution: &Execution| Hasher::with_execution(ALGORITHM, &params, execution).unwrap();
        let splits = [
            1,
            16,
            17,
            63,
            64,
            65,
            128,
            129,
            240,
            241,
            256,
            block - 1,
            block,
            block + 1,
            2 * block + 7,
            len.saturating_sub(1),
        ];
        for split in splits.into_iter().filter(|split| split < len) {
            let mut state = hasher(&Execution::new());
            state.update(&message[..split]).unwrap();
            state.update(&message[split..]).unwrap();
            check_digest(
                state.finalize(),
                ALGORITHM,
                expected,
                &format!("{context}, split at {split}"),
            );
        }
        if *len <= 300 {
            let mut state = hasher(&Execution::new());
            for byte in message.chunks(1) {
                state.update(byte).unwrap();
            }
            check_digest(
                state.finalize(),
                ALGORITHM,
                expected,
                &format!("{context}, byte at a time"),
            );
        }
        let mut state = hasher(&simd);
        state.update(message).unwrap();
        check_digest(
            state.finalize(),
            ALGORITHM,
            expected,
            &format!("{context}, simd requested"),
        );
    }
    cases.len()
}

#[test]
fn xxh3_128_secret_136_reference_lengths_match_the_reference_library() {
    // Every length 0 to 3 blocks of 576 bytes plus 129.
    assert_eq!(check_secret_reference(SECRET_REFERENCE_136, 136), 1858);
}

#[test]
fn xxh3_128_secret_192_reference_lengths_match_the_reference_library() {
    // Every length 0 to 3 blocks of 1,024 bytes plus 129.
    assert_eq!(check_secret_reference(SECRET_REFERENCE_192, 192), 3202);
}

#[test]
fn xxh3_128_secret_257_reference_lengths_match_the_reference_library() {
    // Every length 0 to 3 blocks of 1,536 bytes plus 129; 257 is not a
    // multiple of 8.
    assert_eq!(check_secret_reference(SECRET_REFERENCE_257, 257), 4738);
}

#[test]
fn xxh3_128_secret_4096_reference_lengths_match_the_reference_library() {
    // Sample lengths up to 100,000 bytes; a block is 32,256 bytes.
    assert_eq!(check_secret_reference(SECRET_REFERENCE_4096, 4096), 19);
}

#[test]
fn xxh3_128_default_secret_as_key_equals_seed_0() {
    let params = Params::new().key(&DEFAULT_SECRET);
    let input = pattern(5000);
    let lengths = (0..=600).chain([1023, 1024, 1025, 2048, 3000, 4096, 4097, 5000]);
    for len in lengths {
        let expected = hash_bytes(ALGORITHM, &input[..len]).unwrap();
        check_with_params(
            ALGORITHM,
            &params,
            &input[..len],
            expected.as_bytes(),
            &[37],
            &format!("default secret as key, length {len}"),
        );
    }
}

#[test]
fn xxh3_128_rejects_keys_outside_136_to_4096_bytes() {
    for actual in [0, 16, 135, 4097, 8192] {
        let error = Hasher::with_params(ALGORITHM, &Params::new().key(&vec![1; actual])).err();
        assert_eq!(
            error,
            Some(ParamError::InvalidKeyLength {
                algorithm: ALGORITHM,
                min: 136,
                max: 4096,
                actual,
            }),
            "key of {actual} bytes"
        );
    }
    let error = Hasher::with_params(ALGORITHM, &Params::new().key(&[0; 135]))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "xxh3-128 takes a key of 136 to 4096 bytes, not 135"
    );
    for len in [136, 4096] {
        assert!(Hasher::with_params(ALGORITHM, &Params::new().key(&vec![1; len])).is_ok());
    }
}

#[test]
fn xxh3_128_rejects_a_seed_with_a_key() {
    for seed in [0, 1, u64::MAX] {
        let params = Params::new().seed(seed).key(&custom_secret(192));
        let error = Hasher::with_params(ALGORITHM, &params).err().unwrap();
        assert_eq!(
            error,
            ParamError::ExclusiveParameters {
                algorithm: ALGORITHM,
                first: Parameter::Seed,
                second: Parameter::Key,
            },
            "seed {seed}"
        );
        assert_eq!(error.algorithm(), ALGORITHM);
        assert_eq!(error.parameter(), Parameter::Key);
        assert_eq!(
            error.to_string(),
            "xxh3-128 takes either seed or key, not both"
        );
    }
    // Checked before the key length.
    let params = Params::new().seed(0).key(&[0; 16]);
    assert!(matches!(
        Hasher::with_params(ALGORITHM, &params),
        Err(ParamError::ExclusiveParameters { .. })
    ));
}

#[test]
fn xxh3_128_params_debug_hides_the_secret() {
    let params = Params::new().key(&custom_secret(192));
    let debug = format!("{params:?}");
    assert!(debug.contains("<192 bytes redacted>"), "{debug}");
    assert!(!debug.contains("11, 48"), "{debug}");
    assert!(!debug.contains("0b30"), "{debug}");
}

#[cfg(feature = "xxh64")]
#[test]
fn xxh3_128_key_on_an_algorithm_without_one_is_still_unsupported() {
    let params = Params::new().key(&custom_secret(192));
    assert_eq!(
        Hasher::with_params(Algorithm::Xxh64, &params).err(),
        Some(ParamError::Unsupported {
            algorithm: Algorithm::Xxh64,
            parameter: Parameter::Key,
        })
    );
}
