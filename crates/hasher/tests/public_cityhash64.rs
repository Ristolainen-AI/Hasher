//! CityHash64 against the public material listed in `docs/cityhash64.md`:
//! every CityHash64, CityHash64WithSeed and CityHash64WithSeeds value of the `testdata` table of
//! CityHash v1.1.1 `city-test.cc`, with that test's data generation
//! reimplemented, and a
//! reference set generated with the Kotlin compiler's CityHash64 port
//! (`tests/vectors/cityhash64/`).
#![cfg(feature = "cityhash64")]

mod common;

use common::{check_with_params, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher, Params};

const ALGORITHM: Algorithm = Algorithm::CityHash64;

/// `kSeed0` of `city-test.cc`, the seed of its `CityHash64WithSeed` column
/// and the first seed of its `CityHash64WithSeeds` column.
const CITY_TEST_SEED: u64 = 1_234_567;

/// `kSeed1 = k0` of `city-test.cc`, the second seed of its
/// `CityHash64WithSeeds` column.
const CITY_TEST_SEED1: u64 = 0xc3a5_c85c_97cb_3127;

const CITY_TEST: &str = include_str!("../../../tests/vectors/cityhash64/city-test.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/cityhash64/reference-lengths.tsv");

/// `setup()` of `city-test.cc`: `kDataSize` (1 MiB) pseudorandom bytes.
fn city_test_data() -> Vec<u8> {
    const K0: u64 = 0xc3a5_c85c_97cb_3127;
    let (mut a, mut b) = (9_u64, 777_u64);
    (0..1 << 20)
        .map(|i: u64| {
            a = a.wrapping_add(b);
            b = b.wrapping_add(a);
            a = (a ^ (a >> 41)).wrapping_mul(K0);
            b = (b ^ (b >> 41)).wrapping_mul(K0).wrapping_add(i);
            (b >> 37) as u8
        })
        .collect()
}

#[test]
fn cityhash64_city_test_table() {
    let data = city_test_data();
    let mut rows = 0;
    for line in CITY_TEST.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [offset, len, expected, expected_seeded, expected_two_seeds] = fields[..] else {
            panic!("invalid fixture line: {line:?}");
        };
        let (offset, len) = (
            offset.parse::<usize>().unwrap(),
            len.parse::<usize>().unwrap(),
        );
        // `main()`: row i hashes `data + i * i` for `i` bytes, the last row
        // the whole buffer.
        if rows < 299 {
            assert_eq!((offset, len), (rows * rows, rows), "row {rows}");
        } else {
            assert_eq!((offset, len), (0, 1 << 20), "row {rows}");
        }
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &data[offset..offset + len],
            &decode_hex(expected),
            &[1, 63, 64, 65],
            &format!("row {rows}, offset {offset}, length {len}"),
        );
        // `CityHash64WithSeed(data + offset, len, kSeed0)`.
        check_with_params(
            ALGORITHM,
            &Params::new().seed(CITY_TEST_SEED),
            &data[offset..offset + len],
            &decode_hex(expected_seeded),
            &[1, 63, 64, 65],
            &format!("seed {CITY_TEST_SEED}, row {rows}, offset {offset}, length {len}"),
        );
        // `CityHash64WithSeeds(data + offset, len, kSeed0, kSeed1)`: the
        // library's `seed0` is `kSeed0` and its seed `kSeed1`.
        check_with_params(
            ALGORITHM,
            &Params::new().seed0(CITY_TEST_SEED).seed(CITY_TEST_SEED1),
            &data[offset..offset + len],
            &decode_hex(expected_two_seeds),
            &[1, 63, 64, 65],
            &format!(
                "seed0 {CITY_TEST_SEED}, seed {CITY_TEST_SEED1:#x}, row {rows}, offset {offset}, length {len}"
            ),
        );
        rows += 1;
    }
    assert_eq!(rows, 300);
}

#[test]
fn cityhash64_reference_lengths_match_the_kotlin_port() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &input[..*len],
            expected,
            &[37],
            &format!("length {len}"),
        );
    }
}

#[test]
fn cityhash64_digest_reader_matches_update_and_finalize() {
    let input = pattern(241);
    for len in [0, 1, 16, 17, 32, 33, 64, 65, 240, 241] {
        let mut state = Hasher::new(ALGORITHM);
        state.update(&input[..len]).unwrap();
        let expected = state.finalize();
        let digest = Hasher::new(ALGORITHM).digest_reader(&input[..len]).unwrap();
        assert_eq!(digest, expected, "length {len}");
    }
    common::check_digest_reader_matches_update(ALGORITHM);
}
