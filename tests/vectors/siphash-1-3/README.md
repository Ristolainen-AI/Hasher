# SipHash-1-3 reference sets

No public known-answer vectors for SipHash-1-3 were found. The reference implementation ([veorq/SipHash](https://github.com/veorq/SipHash), CC0 1.0, with MIT and Apache-2.0 alternatives) ships vectors only for SipHash-2-4 and HalfSipHash-2-4; its `siphash.c` takes the round counts as the macros `cROUNDS` and `dROUNDS`, so it could generate SipHash-1-3 values, but fetching it was not possible in the environment where these sets were made (network access was denied). The sets here were therefore generated with a different implementation independent of this code, and cross-checked against two more.

## Files

| File | Key | Inputs | Read by |
| --- | --- | --- | --- |
| `reference-lengths.tsv` | `000102030405060708090a0b0c0d0e0f` | every prefix length 0 to 4,160 of the pattern input | `crates/hasher/tests/public_siphash_1_3.rs` |
| `reference-lengths-zero-key.tsv` | all zero (the default) | the same | `crates/hasher/tests/public_siphash_1_3.rs`, with an explicit zero key and with no key |
| `cases.tsv` | zero, 00..0f, ff ee .. 00 | `abc`, the empty input, the pattern input at 65,600, 1,000,003 and 1,048,576 bytes, one million `a` | no test; a reference copy of the values inline in `crates/hasher/tests/conformance.rs` |

The pattern input is byte `i` = `i % 251`. Below length 251 it equals `00 01 02 ...`, so lengths 0 to 63 of `reference-lengths.tsv` have the layout of the reference `vectors.h` (key 00..0f, message of the first `n` bytes of `00 01 02 ...`). Digests are the 8 bytes of the 64-bit result in little-endian order, as the reference implementation and OpenSSL write them.

## Generation

Generated on 2026-12-01 on macOS (arm64) with OpenSSL 4.1.0 (Apache-2.0), whose `SIPHASH` MAC takes the round counts as the parameters `c-rounds` and `d-rounds`. For every input, a Python 3.14.8 script wrote the bytes to a file and ran

```sh
openssl mac -macopt hexkey:<32 hex digits> -macopt size:8 -macopt c-rounds:1 -macopt d-rounds:3 -in <file> SIPHASH
```

and folded the upper-case hex output to lower case. As a sanity check of the parameters, the same command without the two round options prints `a50720aa53fabc5d` for `abc` and key 00..0f, the SipHash-2-4 value in `tests/vectors/siphash-2-4/cases.tsv`; with them it prints `eb4681afe824ce6f`.

## Cross-checks at generation time

- **Rust's standard library.** `std::collections::hash_map::DefaultHasher::new()` is SipHash-1-3 with the zero key in Rust 1.99.0 (the standard library documents the algorithm as unspecified, so no committed test relies on it). `write(prefix)` followed by `finish()`, written little-endian, equals all 4,161 lines of `reference-lengths-zero-key.tsv`, and the zero-key values for 1,048,576 pattern bytes and one million `a`.
- **Python.** CPython 3.14.8 hashes `bytes` with SipHash-1-3 (`sys.hash_info.algorithm` is `siphash13`), and with `PYTHONHASHSEED=0` its key is all zero. `hash(prefix)`, read as an unsigned 64-bit value, equals the zero-key line for every length 1 to 4,160 (CPython returns 0 for the empty input and maps -1 to -2; neither case occurred).

The key 00..0f values rest on OpenSSL alone; the round function and padding they exercise are the ones the zero-key cross-checks confirm.

The inputs and these files are original to this project; no upstream test data is included.
