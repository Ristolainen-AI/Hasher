//! FNV-1a 64 against the test values of RFC 9923 section 8.3, vendored with
//! the code component's notice in `tests/vectors/fnv1a-64/rfc9923.tsv`, and
//! against a reference set generated with Go's `hash/fnv` and checked with a
//! Python implementation; see `docs/fnv1a-64.md`.
#![cfg(feature = "fnv1a-64")]

mod common;

use common::{check_with_params, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Params};

const ALGORITHM: Algorithm = Algorithm::Fnv1a64;

const RFC9923: &str = include_str!("../../../tests/vectors/fnv1a-64/rfc9923.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/fnv1a-64/reference-lengths.tsv");

#[test]
fn fnv1a_64_rfc9923_test_values() {
    let mut names = Vec::new();
    for line in RFC9923.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, input, digest] = fields.as_slice() else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 16, "invalid fixture line: {line:?}");
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &decode_hex(input),
            &decode_hex(digest),
            &[1, 2, 3],
            name,
        );
        names.push(*name);
    }
    // The four strings of `teststring[]`, each without and with its NUL.
    assert_eq!(names.len(), 8, "{names:?}");
}

#[test]
fn fnv1a_64_reference_lengths_match_go_hash_fnv() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 16);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &input[..*len],
            expected,
            &[1, 7, 8, 9, 37],
            &format!("length {len}"),
        );
    }
}
