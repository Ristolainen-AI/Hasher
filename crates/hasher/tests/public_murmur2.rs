//! MurmurHash2 against the public material listed in `docs/murmur2.md`:
//! SMHasher's verification procedure with the published value of
//! `MurmurHash2`, the values and the checksum of Apache Kafka's
//! `UtilsTest.testMurmur2` and `testMurmur2Checksum`, and two reference sets
//! generated with Apache Commons Codec (`tests/vectors/murmur2/`).
#![cfg(feature = "murmur2")]

mod common;

use common::{
    check_digest_reader_matches_update_with_seed, check_seed_zero_is_the_default,
    check_seeded_reference_lengths, check_with_params, decode_hex,
};
use hasher::{Algorithm, Hasher, Params};

const ALGORITHM: Algorithm = Algorithm::Murmur2;

/// The seed Kafka's `Utils.murmur2` fixes.
const KAFKA_SEED: u64 = 0x9747_b28c;

const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/murmur2/reference-lengths.tsv");
const REFERENCE_LENGTHS_KAFKA_SEED: &str =
    include_str!("../../../tests/vectors/murmur2/reference-lengths-seed-9747b28c.tsv");
const KAFKA_UTILSTEST: &str = include_str!("../../../tests/vectors/murmur2/kafka-utilstest.tsv");

/// The 32-bit result as an integer: the digest is its little-endian bytes.
fn murmur2(input: &[u8], seed: u64) -> u32 {
    let mut state = Hasher::with_params(ALGORITHM, &Params::new().seed(seed)).unwrap();
    state.update(input).unwrap();
    u32::from_le_bytes(state.finalize().as_bytes().try_into().unwrap())
}

/// SMHasher's `VerificationTest`: hash the keys `{}`, `{0}`, `{0, 1}`, ...,
/// `{0, 1, ..., 254}` (lengths 0 to 255) with seed `256 - length`, write the
/// output bytes one after another (`MurmurHash2_test` stores the result in
/// native order, little-endian on x86), hash that buffer with seed 0, and
/// read the first four output bytes as a little-endian `u32`.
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
fn murmur2_smhasher_verification_value() {
    // The value SMHasher's `main.cpp` lists for `MurmurHash2` ("Murmur2").
    assert_eq!(smhasher_verification(None), 0x2786_4C1E);
    for size in [1, 3, 5] {
        assert_eq!(
            smhasher_verification(Some(size)),
            0x2786_4C1E,
            "{size}-byte updates"
        );
    }
}

#[test]
fn murmur2_kafka_utilstest_values() {
    let mut count = 0;
    for line in KAFKA_UTILSTEST
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [input, int, seed, digest] = fields[..] else {
            panic!("invalid fixture line: {line:?}");
        };
        let seed = seed.parse::<u64>().unwrap();
        assert_eq!(seed, KAFKA_SEED);
        let int = int.parse::<i32>().unwrap();
        // Kafka's signed int is the 32-bit result; the digest is its bytes
        // little-endian.
        assert_eq!(murmur2(input.as_bytes(), seed), int as u32, "{input}");
        assert_eq!(decode_hex(digest), (int as u32).to_le_bytes(), "{input}");
        check_with_params(
            ALGORITHM,
            &Params::new().seed(seed),
            input.as_bytes(),
            &decode_hex(digest),
            &[1, 3, 4, 5],
            input,
        );
        count += 1;
    }
    assert_eq!(count, 6);
}

/// Java's `SplittableRandom` with a fixed seed: `nextLong` is the
/// `mix64` of the seed advanced by the golden gamma, and `nextBytes` fills
/// whole 8-byte words low byte first, then the rest from one more word.
struct SplittableRandom {
    seed: u64,
}

impl SplittableRandom {
    fn next_long(&mut self) -> u64 {
        self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bytes(&mut self, bytes: &mut [u8]) {
        let mut words = bytes.chunks_exact_mut(8);
        for word in &mut words {
            word.copy_from_slice(&self.next_long().to_le_bytes());
        }
        let rest = words.into_remainder();
        if !rest.is_empty() {
            let word = self.next_long().to_le_bytes();
            rest.copy_from_slice(&word[..rest.len()]);
        }
    }
}

#[test]
fn murmur2_kafka_checksum_over_lengths_0_to_1000() {
    // Kafka's `testMurmur2Checksum`: 100 random inputs of every length 0 to
    // 1,000 from `new SplittableRandom(0)`, the unsigned results summed.
    let mut random = SplittableRandom { seed: 0 };
    let mut checksum = 0u64;
    for len in 0..=1000 {
        let mut data = vec![0; len];
        for _ in 0..100 {
            random.next_bytes(&mut data);
            checksum += u64::from(murmur2(&data, KAFKA_SEED));
        }
    }
    assert_eq!(checksum, 0xc3b8_cf7c_99fc);
}

#[test]
fn murmur2_reference_lengths_match_commons_codec() {
    check_seeded_reference_lengths(ALGORITHM, 0, REFERENCE_LENGTHS, 8);
}

#[test]
fn murmur2_kafka_seed_reference_lengths_match_commons_codec() {
    check_seeded_reference_lengths(ALGORITHM, KAFKA_SEED, REFERENCE_LENGTHS_KAFKA_SEED, 8);
}

#[test]
fn murmur2_digest_reader_matches_update_and_finalize() {
    check_digest_reader_matches_update_with_seed(ALGORITHM, KAFKA_SEED);
}

#[test]
fn murmur2_seed_0_equals_the_default() {
    check_seed_zero_is_the_default(ALGORITHM);
}
