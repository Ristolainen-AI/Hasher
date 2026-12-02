# Adler-32 implementation

**Specification:** [RFC 1950, *ZLIB Compressed Data Format Specification version 3.3*, May 1996](https://www.rfc-editor.org/rfc/rfc1950)

This module implements Adler-32 as RFC 1950 defines it in section 2.2 (the `ADLER32` field), section 8.2 and the sample code of section 9. Every zlib stream ends with the Adler-32 of its uncompressed data, stored most significant byte first. PNG image data is a zlib stream, so each PNG carries one too. Select it in the CLI with `--algorithm adler32` or `adler-32`. The feature and the canonical name are both `adler32`.

Adler-32 detects accidental corruption only. It is not cryptographic: anyone can construct different data with the same checksum. It is also weak for short inputs. With fewer than a few hundred bytes, `s1` cannot grow past a small part of its 16-bit range, so most of the possible checksum values cannot occur.

## Implementation

`Adler32` in `adler32.rs` holds the two sums of RFC 1950 as `u32` values. `new` sets `s1` to 1 and `s2` to 0. For each byte, `update` adds the byte to `s1` and then adds `s1` to `s2`. Both sums are taken modulo 65521, the largest prime below 65536, as the RFC specifies.

The reduction is deferred, as zlib does it. `update` splits its input into runs of at most `MAX_RUN = 5552` bytes. It adds the bytes of a run without reducing, then reduces both sums modulo 65521 at the end of the run. At the start of a run both sums are at most 65520. After `n` bytes of at most 255, `s1` is at most `65520 + 255n` and `s2` is at most `65520 + 65520n + 255n(n+1)/2`. For `n = 5552` that bound is 4,294,690,200, which is below `u32::MAX` (4,294,967,295). For `n = 5553` it is 4,296,171,735, which is above it. So no addition can overflow, and the result equals reducing after every byte, because reduction modulo a constant commutes with addition. The unit test `max_run_is_the_largest_length_that_cannot_overflow` checks both sides of this bound in `u64` arithmetic. `worst_case_run_from_maximal_sums_does_not_overflow` starts from sums of 65520 and adds 5,552 bytes of `0xff`. Debug builds check arithmetic overflow, so an overflow there would panic.

The sums carry all state between updates, so chunk boundaries do not change the checksum. There is no length limit, and `Hasher::update` always returns `Ok(())`.

Parallel hashing. `Algorithm::supports_parallel` is true for Adler-32, so `Hasher::digest_reader_parallel` can hash one stream on several threads through the segment engine in `segment.rs` (see [blake3.md](blake3.md) for the engine and the 1 MiB threshold). The sums of a block combine. If a block of `n` bytes gives the sums `(a, b)` when started from `s1 = 0` and `s2 = 0`, then after the block `s1' = s1 + a` and `s2' = s2 + n · s1 + b`, both modulo 65521, because every byte of the block adds the old `s1` to `s2` once. A worker computes `Adler32::partial(segment)`, the reduced `(a, b)` of a 256 KiB segment; the calling thread folds the partials in input order with `combine((a, b), n)`, which reduces `n` modulo 65521 first and computes in `u64`, so no term overflows. The last segment goes through `update`, and the digest does not depend on the thread count. The measurements are in [benchmarks.md](benchmarks.md) ("One large input (CRCs and Adler-32)").

`finalize` returns `s2 * 65536 + s1` as a `u32`, with `s2` in the high 16 bits. `Hasher::finalize` writes it with `to_be_bytes()`, so the digest is the four bytes in the order RFC 1950 stores them in the zlib trailer. It prints as 8 hex digits, including leading zeroes. Empty input gives `00000001`.

## Verification

Run `cargo test --workspace --locked`, or `cargo test --locked -p hasher-lib --test conformance adler32_` for the library conformance tests alone, `cargo test --locked -p hasher-lib --test public_adler32` for the reference sets, `cargo test --locked -p hasher-lib adler32::` for the unit tests, and `cargo test --locked -p hasher-cli --test cli adler32_` for the CLI tests.

Every expected value in the tests was computed with `zlib.adler32` of Python 3.14.8, whose `zlib` module reports zlib 1.2.12, on arm64 macOS on 2026-11-25. Each value was then compared with `hash/adler32` of Go 1.27.1, a separate Go implementation, which gave the same result. No value comes from this implementation.

The conformance tests in `conformance.rs` cover the following, with the expected values written inline:

- empty input gives `00000001`, through `hash_bytes`, through a `Hasher` with no update and with one empty update;
- `a` gives `00620062`, `abc` `024d0127` and `Wikipedia` `11e60398`, with every two-way split, byte-at-a-time updates, and `hash_reader` with a reader that returns at most 13 bytes and is interrupted twice;
- the project-owned pattern where byte `i` is `i % 251`, at lengths 1, 2, 255, 256, 5,551, 5,552, 5,553, 65,520, 65,521 and 65,522;
- 1,000,000 bytes of `0xff` give `3843e1be`, and 1,000,000 bytes of ASCII `a` give `15d870f9`;
- the 1,000,000 bytes of `0xff` split at 1, 5,551, 5,552, 5,553, 65,535 and 65,536, fed in 37-byte chunks, and read through `hash_reader` from a slice, each equal to `3843e1be`, and the first 70,000 of those bytes read through the short, interrupted reader, giving `2a286e81`.

Every test asserts `as_bytes().len() == 4` and `algorithm()`. [`tests/vectors/adler32/cases.tsv`](../tests/vectors/adler32/cases.tsv) is a reference copy of the named vectors with their sources. No test reads it.

Generated reference sets. [`crates/hasher/tests/public_adler32.rs`](../crates/hasher/tests/public_adler32.rs) loads two files with `include_str!`. Each was written by a Python script from `zlib.adler32`, and every value in it was compared with Go's `hash/adler32.Checksum`. All 10,162 values agreed. The inputs are original to this project, and the files contain no upstream test data.

- [`tests/vectors/adler32/reference-lengths.tsv`](../tests/vectors/adler32/reference-lengths.tsv) holds the checksum of every prefix length from 0 to 4,160 of the pattern where byte `i` is `i % 251`: 4,161 lines of `<length>` and 8 hex digits after a `#` header. The test `adler32_reference_lengths_match_zlib` checks that the file lists exactly those lengths in order.
- [`tests/vectors/adler32/reference-ff-lengths.tsv`](../tests/vectors/adler32/reference-ff-lengths.tsv) holds the checksum of every length from 0 to 6,000 of an input of `0xff` bytes: 6,001 lines. It crosses 5,552 bytes, zlib's deferral bound and this module's `MAX_RUN`, so a run that is too long or a reduction that comes too late changes a value. The test `adler32_ff_lengths_across_the_deferral_bound_match_zlib` checks that the file lists exactly lengths 0 to 6,000 in order.

Both tests compare `hash_bytes`, a split at half the length, 37-byte and 5,552-byte chunk updates, and `digest_reader` with each value.

Public test material that was looked for:

- RFC 1950 contains no test vectors. Its section 9 gives sample C code and no example input with a checksum.
- zlib's own test program, `test/example.c` of zlib 1.3.1, does not test Adler-32 against fixed values. It only compares the Adler-32 of a preset dictionary that it computes itself. Nothing was taken from it.
- Go's `hash/adler32` test table, `golden` in `src/hash/adler32/adler32_test.go` of Go 1.27.1, has 43 cases. They include strings, runs of 5,548 to 5,555 `0xff` bytes followed by a digit, and 100,000-byte runs of `0x00` and `a`. The table is under Go's BSD-style licence, which requires that copies carry its copyright notice, so it is not vendored. Its cases were run once from a scratch script outside this repository. The script fed each input to `hasher hash -a adler32` built from this tree and compared the result with the table and with Python's `zlib.adler32`. All 43 cases passed. The guide quotes only the facts above. The values of `a` and `abc` in `cases.tsv` also appear in that table.

`adler32_reader_crosses_the_stack_and_heap_buffer_edges` in `conformance.rs` reads the pattern input through `digest_reader` on both sides of each edge of the two-stage reader buffer: the 32 KiB stack buffer (32,767 to 32,769 bytes), the switch to the 256 KiB heap buffer after the second full stack read (65,535 to 65,537) and the first full heap buffer (327,679 to 327,681). Each length is read through a slice, which fills every buffer; the shorter ones also through a reader of at most 13 bytes per read, and the longest through a reader of at most 40,000 bytes, both interrupted now and then. Each digest is compared with one `update` of the same input, the path the vectors above verify, so the test adds no expected values. The helper is `check_reader_boundaries` in `crates/hasher/tests/common/mod.rs`.

Combining tests. The unit test `combine_equals_sequential_update` in `adler32.rs` splits inputs of up to 20,000 bytes (a pseudo-random one and one of `0xff` bytes) at points around 5,552 and combines blocks of 1 to 65,521 bytes in order, comparing each with `update`; `combine_from_maximal_sums_and_huge_lengths_does_not_overflow` starts from sums of 65520 with a length of `u64::MAX`, and checks that a block of zeros with a length of 65521 + 10 gives the sums of 10 zero bytes, since a block adds `n · s1` modulo 65521. The unit tests in the `parallel` module of `lib.rs` run the parallel path with segments from 1 byte to 64 KiB, thresholds and thread counts on both sides of each edge, short and interrupted reads, prior updates, read errors and the spawn rules, and `tests/vectors/adler32/reference-lengths.tsv`, read with `include_str!`, through 64-byte segments, and through 7-byte segments up to length 300. The conformance test `adler32_digest_reader_parallel_matches_hash_bytes` uses the real 1 MiB threshold and 256 KiB segments with inputs up to 3 MiB and one byte and 1 to 9 threads, and the CLI test `adler32_one_large_file_is_identical_for_every_job_count` requires the same output as `--jobs 1` and the digest of `hash_bytes` for a 3 MiB and one byte file with `--jobs` 1, 2, 3, 5, 8, 32 and the default.
