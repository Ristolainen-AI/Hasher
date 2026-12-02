//! MD4 against the RFC 1320 appendix A.5 test suite, pinned in
//! `tests/vectors/md4/cases.tsv`, and against a reference set generated with
//! the OpenSSL command-line tool and cross-checked with LibreSSL; see
//! `docs/md4.md`.
#![cfg(feature = "md4")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Md4;

const CASES: &str = include_str!("../../../tests/vectors/md4/cases.tsv");
const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/md4/reference-lengths.tsv");

#[test]
fn md4_rfc_test_suite_file() {
    let mut names = Vec::new();
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, recipe, input, digest, _source] = fields.as_slice() else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 32, "invalid fixture line: {line:?}");
        let input = match *recipe {
            "hex" => decode_hex(input),
            recipe => panic!("unknown fixture recipe: {recipe}"),
        };
        check_message(ALGORITHM, &input, &decode_hex(digest), &[1, 7], name);
        names.push(*name);
    }
    // The seven values of the RFC's test suite, in its order.
    assert_eq!(names.len(), 7, "{names:?}");
    assert_eq!(names[0], "empty");
    assert_eq!(names[6], "digits-8");
}

#[test]
fn md4_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 32);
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
