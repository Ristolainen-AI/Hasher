//! QuickXorHash against the public material listed in `docs/quickxorhash.md`:
//! all 70 rows of rclone's test table, and a reference set generated with a
//! project-written transcription of Microsoft's C# reference
//! (`tests/vectors/quickxorhash/`).
#![cfg(feature = "quickxorhash")]

mod common;

use common::{check_with_params, decode_hex, parse_reference_lengths, pattern};
use hasher::{Algorithm, Params};

const ALGORITHM: Algorithm = Algorithm::QuickXorHash;

const RCLONE: &str = include_str!("../../../tests/vectors/quickxorhash/rclone-test-vectors.tsv");
const REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/quickxorhash/reference-lengths.tsv");

/// Standard base64 with padding, as rclone's table and OneDrive write it.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from(group[0]) << 16 | u32::from(group[1]) << 8 | u32::from(group[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * index)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn quickxorhash_base64_helper() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
}

#[test]
fn quickxorhash_rclone_test_vectors() {
    let mut rows = 0;
    for line in RCLONE.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [size, input, expected_base64, expected_hex] = fields[..] else {
            panic!("invalid fixture line: {line:?}");
        };
        let input = decode_hex(input);
        assert_eq!(input.len(), size.parse::<usize>().unwrap(), "{line:?}");
        let expected = decode_hex(expected_hex);
        assert_eq!(base64(&expected), expected_base64, "{line:?}");
        // rclone's TestQuickXorHashByBlock block sizes.
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &input,
            &expected,
            &[1, 2, 4, 7, 8, 16, 32, 64, 128, 256, 512],
            &format!("rclone row of {size} bytes"),
        );
        rows += 1;
    }
    assert_eq!(rows, 70);
}

#[test]
fn quickxorhash_reference_lengths() {
    let input = pattern(4160);
    for (len, expected) in parse_reference_lengths(REFERENCE_LENGTHS, 40) {
        check_with_params(
            ALGORITHM,
            &Params::new(),
            &input[..len],
            &expected,
            &[37, 159, 160, 161],
            &format!("length {len}"),
        );
    }
}

#[test]
fn quickxorhash_digest_reader_matches_update_and_finalize() {
    let input = pattern(241);
    for len in [0, 1, 160, 241] {
        let mut state = hasher::Hasher::new(ALGORITHM);
        state.update(&input[..len]).unwrap();
        let expected = state.finalize();
        let digest = hasher::Hasher::new(ALGORITHM)
            .digest_reader(&input[..len])
            .unwrap();
        assert_eq!(digest, expected, "length {len}");
    }
    common::check_reader_boundaries(ALGORITHM, &Params::new());
}
