//! RIPEMD-160 against the test values published on the authors' RIPEMD-160
//! page, pinned in `tests/vectors/ripemd160/cases.tsv`, and against a
//! reference set generated with Python's `hashlib.new("ripemd160")` and
//! cross-checked with the OpenSSL command-line tool; see `docs/ripemd160.md`.
#![cfg(feature = "ripemd160")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Ripemd160;

const CASES: &str = include_str!("../../../tests/vectors/ripemd160/cases.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/ripemd160/reference-lengths.tsv");

#[test]
fn ripemd160_published_values_file() {
    let mut names = Vec::new();
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, recipe, input, digest, _source] = fields.as_slice() else {
            panic!("invalid fixture line: {line:?}");
        };
        assert_eq!(digest.len(), 40, "invalid fixture line: {line:?}");
        let input = match *recipe {
            "hex" => decode_hex(input),
            "repeat-a" => vec![b'a'; input.parse().unwrap()],
            recipe => panic!("unknown fixture recipe: {recipe}"),
        };
        check_message(ALGORITHM, &input, &decode_hex(digest), &[1, 7], name);
        names.push(*name);
    }
    // The nine values of the page, in its order.
    assert_eq!(names.len(), 9, "{names:?}");
    assert_eq!(names[0], "empty");
    assert_eq!(names[8], "million-a");
}

#[test]
fn ripemd160_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 40);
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
