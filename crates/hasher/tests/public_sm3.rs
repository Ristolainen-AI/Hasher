//! SM3 against the two examples of GB/T 32905-2016 (Appendix A of the
//! Internet-Draft draft-sca-cfrg-sm3-02), pinned in
//! `tests/vectors/sm3/cases.tsv`, and against a reference set generated with
//! Python's `hashlib.new("sm3")` and cross-checked with the OpenSSL
//! command-line tool; see `docs/sm3.md`.
#![cfg(feature = "sm3")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Sm3;

const CASES: &str = include_str!("../../../tests/vectors/sm3/cases.tsv");
const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/sm3/reference-lengths.tsv");

#[test]
fn sm3_cases_file() {
    let mut names = Vec::new();
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, recipe, input, digest, _source] = fields.as_slice() else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 64, "invalid fixture line: {line:?}");
        let input = match *recipe {
            "hex" => decode_hex(input),
            "repeat-a" => vec![b'a'; input.parse().unwrap()],
            recipe => panic!("unknown fixture recipe: {recipe}"),
        };
        check_message(ALGORITHM, &input, &decode_hex(digest), &[1, 7], name);
        names.push(*name);
    }
    assert_eq!(
        names[..2],
        ["abc", "abcd-16"],
        "the standard's examples come first"
    );
    assert_eq!(names.len(), 7, "{names:?}");
}

#[test]
fn sm3_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 64);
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
