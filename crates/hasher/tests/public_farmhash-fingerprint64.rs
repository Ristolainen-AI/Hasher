//! FarmHash Fingerprint64 against the public material listed in
//! `docs/farmhash-fingerprint64.md`: every `farmhashna::Hash64` value of the
//! `farmhashnaTest` self-test of FarmHash 1.1 `farmhash.cc`, with that
//! test's data generation and row order reimplemented, the three
//! `FARM_FINGERPRINT` examples of the BigQuery documentation, and a
//! reference set generated with Guava's and hash4j's FarmHash ports
//! (`tests/vectors/farmhash-fingerprint64/`).
#![cfg(feature = "farmhash-fingerprint64")]

mod common;

use common::{check_with_params, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Hasher, Params};

const ALGORITHM: Algorithm = Algorithm::FarmHashFingerprint64;

const FARMHASH_TEST: &str =
    include_str!("../../../tests/vectors/farmhash-fingerprint64/farmhash-test.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/farmhash-fingerprint64/reference-lengths.tsv");

/// `Setup()` of `farmhash.cc`'s self-test: `kDataSize` (1 MiB) pseudorandom
/// bytes, the same generator as CityHash's `city-test.cc`.
fn farmhash_test_data() -> Vec<u8> {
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

/// The `(offset, length)` of every `Test` call in `farmhashnaTest::RunTest`.
fn farmhash_test_rows() -> Vec<(usize, usize)> {
    const DATA_SIZE: usize = 1 << 20;
    let mut rows = (0..299).map(|i| (i * i, i)).collect::<Vec<_>>();
    let mut i = 299;
    while i < DATA_SIZE {
        rows.push((0, i));
        i += i / 7;
    }
    rows.push((0, DATA_SIZE));
    rows
}

#[test]
fn farmhash_fingerprint64_farmhashna_self_test_table() {
    let data = farmhash_test_data();
    let rows = farmhash_test_rows();
    assert_eq!(rows.len(), 362);
    let lines = FARMHASH_TEST
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), rows.len());
    for (row, (line, &(offset, len))) in lines.iter().zip(&rows).enumerate() {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [file_offset, file_len, expected] = fields[..] else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(
            (
                file_offset.parse::<usize>().unwrap(),
                file_len.parse::<usize>().unwrap()
            ),
            (offset, len),
            "row {row}"
        );
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &data[offset..offset + len],
            &decode_hex(expected),
            &[1, 63, 64, 65],
            &format!("row {row}, offset {offset}, length {len}"),
        );
    }
}

#[test]
fn farmhash_fingerprint64_bigquery_farm_fingerprint_examples() {
    // The example of `FARM_FINGERPRINT` in the BigQuery documentation:
    // `FARM_FINGERPRINT(CONCAT(CAST(x AS STRING), y, CAST(z AS STRING)))`,
    // a signed INT64 holding the same 64 bits.
    for (input, signed) in [
        ("1footrue", -1_541_654_101_129_638_711_i64),
        ("2applefalse", 2_794_438_866_806_483_259),
        ("3true", -4_880_158_226_897_771_312),
    ] {
        let digest = hasher::hash_bytes(ALGORITHM, input.as_bytes()).unwrap();
        let bytes: [u8; 8] = digest.as_bytes().try_into().unwrap();
        assert_eq!(i64::from_be_bytes(bytes), signed, "{input:?}");
    }
}

#[test]
fn farmhash_fingerprint64_reference_lengths_match_guava_and_hash4j() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &input[..*len],
            expected,
            &[37, 64],
            &format!("length {len}"),
        );
    }
}

#[test]
fn farmhash_fingerprint64_digest_reader_matches_update_and_finalize() {
    let input = pattern(257);
    for len in [0, 1, 16, 17, 32, 33, 64, 65, 128, 129, 192, 193, 256, 257] {
        let mut state = Hasher::new(ALGORITHM);
        state.update(&input[..len]).unwrap();
        let expected = state.finalize();
        let digest = Hasher::new(ALGORITHM).digest_reader(&input[..len]).unwrap();
        assert_eq!(digest, expected, "length {len}");
    }
    common::check_reader_boundaries(ALGORITHM, &Params::new());
}
