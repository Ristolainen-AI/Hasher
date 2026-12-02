# POSIX `cksum` CRC implementation

**Specification:** IEEE Std 1003.1-2024 (POSIX.1-2024, The Open Group Base Specifications Issue 8), Shell and Utilities volume, the `cksum` utility, DESCRIPTION section: [pubs.opengroup.org/onlinepubs/9799919799/utilities/cksum.html](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/cksum.html)

This is the checksum that the POSIX `cksum` utility prints when it is given no options. Feature and CLI name `crc32-cksum`, aliases `cksum` and `crc32-posix`, class `checksum`, 32 bits. It is not cryptographic.

**Output format.** `cksum` prints the checksum as a decimal number, followed by the byte count and the file name. `hasher` prints the same 32-bit number in hexadecimal, as 8 lowercase digits of the big-endian value including leading zeroes, and it does not print the byte count. For `123456789`, `cksum` prints `930766865 9` and `hasher hash -a cksum` prints `377a6011`. For the empty input they print `4294967295 0` and `ffffffff`. To convert, run `printf '%08x\n' 930766865`.

## Algorithm

The specification defines the value as follows. The input bits form the coefficients of a polynomial M(x), with the most significant bit of the first octet as the highest coefficient. M(x) is followed by the length of the input in octets, written in the smallest number of octets that can represent it, least significant octet first. The result is multiplied by x^32 and divided modulo 2 by the generator G(x) = x^32 + x^26 + x^23 + x^22 + x^16 + x^12 + x^11 + x^10 + x^8 + x^7 + x^5 + x^4 + x^2 + x + 1 (`0x04C11DB7` without the x^32 term). The 32-bit remainder is complemented. In CRC catalogue terms this is CRC-32/CKSUM (alias CRC-32/POSIX: width 32, poly `0x04c11db7`, init 0, refin and refout false, xorout `0xffffffff`) applied to the data followed by the length octets. The empty input has no length octets, so its value is the complement of a zero register, `ffffffff`.

What this checksum is not:
- It is not CRC-32 (IEEE, `crc32`), which uses the same polynomial but is reflected and starts from all ones (`cbf43926` for `123456789`).
- It is not CRC-32C (`e3069283`).
- It is not the catalogue's CRC-32/CKSUM check value `765e7680`, which is the same CRC without the length octets.

Because the register starts at zero, leading zero bits do not change it. One zero byte (data `00`, length octet `01`) and 256 zero bytes (length octets `00 01`) therefore give the same value, 4215202376 = `fb3ee248`. The system `cksum` prints the same value for both. This is a property of the specification, not a defect of this implementation.

## Implementation

[`crates/hasher/src/crc32_cksum.rs`](../crates/hasher/src/crc32_cksum.rs) holds `Crc32Cksum` with two fields: `register: u32` and `length: u64`, the number of data bytes.

- **`new`** sets both fields to zero.
- **`update`** adds the slice length to `length` with `checked_add`. It then feeds the bytes through `crc::update32_msb` with `TABLES`, the slicing-by-8 tables that `crc::tables32_msb(POLYNOMIAL)` builds at compile time.
- **Length limit.** The length is part of the checksum, so an input of more than 2^64 − 1 bytes is rejected with `UpdateError::InputTooLong` and the state is left unchanged. This is the only CRC in the crate whose `update` returns `Result<(), UpdateError>`. POSIX itself sets no limit.
- **`finalize`** feeds the `8 - length.leading_zeros() / 8` low octets of `length.to_le_bytes()` through the same loop (none for 0, one for up to 255, two from 256, and so on), then complements the register. `Hasher::finalize` writes the result with `to_be_bytes()`.

The MSB-first engine lives in [`crc.rs`](../crates/hasher/src/crc.rs) beside the reflected one, gated on `crc32-cksum`. In it, bit `i` of the register is the coefficient of `x^i`.
- `T[0][i]` is the register after the byte `i` is fed into a zero register: `i << 24`, then eight steps of left shift and conditional XOR with the polynomial. `T[k][i]` is `T[k-1][i]` fed one more zero byte: `(prev << 8) ^ T[0][prev >> 24]`.
- `update32_msb` reads eight input bytes big-endian as one `u64`, XORs the register into its upper 32 bits, and replaces the register with the XOR of eight lookups: `T[7]` for the first byte through `T[0]` for the last. The remaining bytes go through `T[0]` one at a time.
- The test-only `update_msb_first` is the bitwise reference.
- The reflected functions and their gates are unchanged.

The table loop runs at the speed of the portable CRC-32 loop. This was measured with `cargo run --release --locked -p hasher-lib --example throughput -- crc32-cksum crc32` on one Apple-silicon Mac on 2026-11-25, in memory:

| Algorithm | 4 KiB | 1 MiB | 64 MiB |
| --- | --- | --- | --- |
| crc32-cksum | 2,474.5 MiB/s | 2,460.3 MiB/s | 2,479.5 MiB/s |
| crc32 (portable table loop) | 2,359.8 MiB/s | 2,334.1 MiB/s | 2,322.8 MiB/s |

There is no accelerated back end: `Algorithm::Crc32Cksum.accelerated()` is false, and `--simd` is accepted and changes nothing. The AArch64 CRC32 instructions are reflected and do not apply here.

**Parallel hashing.** `Algorithm::supports_parallel` is true, so `Hasher::digest_reader_parallel` hashes one stream on several threads through the segment engine, as for CRC-32 (see [crc32.md](crc32.md)). The data part is linear: from register `r`, a block `B` of `n` bytes leaves `mul(r, x^(8n) mod P) XOR crc0(B)`. Here the arithmetic is in the non-reflected domain: `mul_mod32_msb` and `x_pow_8n_mod32_msb`.
- A worker computes `Crc32Cksum::partial(segment)`, the register from zero.
- `lib.rs:crc32_cksum_parallel` merges the partials in input order with `combine(partial, factor, len)`. A merge updates the register and also adds `len` to the byte count; it returns `UpdateError::InputTooLong`, leaving the state unchanged, if the count would overflow.
- The factor is computed once per segment length.
- The function calls `segment::run` directly instead of `combine_parallel`, because both its merge and its `update` can fail.
- The length octets and the complement are applied only in `finalize`, after every segment has been merged. So the digest equals the sequential one for every thread count.

## Verification

Run `cargo test --locked -p hasher-lib --no-default-features --features crc32-cksum` and `cargo test --locked -p hasher-cli --test cli crc32cksum_`. The library tests use the prefix `crc32_cksum_`. The CLI tests use `crc32cksum_`, so that the `crc32_` filter of the CRC-32 CLI tests and of `scripts/test-results.py` does not select them.

**Public test material.** POSIX defines the algorithm but publishes no test vectors. The CRC RevEng catalogue gives only the check value `765e7680` of CRC-32/CKSUM without the length, which a test asserts this digest is not. GNU coreutils' test suite has `cksum` cases, but it is GPL-licensed and was not vendored. Every reference value below was therefore generated with tools on this machine, from project-owned inputs:

- [`tests/vectors/crc32-cksum/reference-lengths.tsv`](../tests/vectors/crc32-cksum/reference-lengths.tsv) holds every prefix length from 0 to 4,160 of the input where byte `i` is `i % 251`: 4,161 lines of length and 8 hex digits.
- [`tests/vectors/crc32-cksum/reference-boundaries.tsv`](../tests/vectors/crc32-cksum/reference-boundaries.tsv) holds the recipe `pattern251`, the length and the value for 255 to 257, 65,535 to 65,537 and 16,777,215 to 16,777,217 bytes. At these lengths the number of length octets grows to two, three and four. The inputs are rebuilt from the recipe, so the file stays small.
- [`tests/vectors/crc32-cksum/cases.tsv`](../tests/vectors/crc32-cksum/cases.tsv) holds nine named inputs.

How the values were generated:
- **Primary source:** the macOS 27.2.1 (build 26B131) `/usr/bin/cksum`, the FreeBSD `cksum` whose man page (dated April 28, 1995) states the POSIX algorithm for the default mode, run with no options.
- **Commands:** a Python 3.14 script ran `subprocess.run(["/usr/bin/cksum"], input=prefix)` for each prefix and streamed the large inputs to the tool's stdin in blocks of 4,096 pattern periods. It converted the decimal first field with `format(value, "08x")` and checked that the second field equals the length.
- **Second source:** every line of all three files was cross-checked against Perl 5.34 `Digest::CRC` 0.22 (`width => 32, poly => 0x04C11DB7, init => 0, refin => 0, refout => 0, xorout => 0xffffffff`) over the input followed by its length octets. All 4,179 values matched. That second check is an independent CRC engine, but the length octets were appended by the checking script, so for the length encoding the system `cksum` is the only reference.

Which tests load which file:
- `crates/hasher/tests/public_crc32-cksum.rs` loads all three files with `include_str!`. It checks one-shot, half-split and chunked updates; for the boundary lengths it also checks splits at each octet boundary and a short, interrupted reader.
- The unit test `reference_lengths_through_both_implementations` in `crc32_cksum.rs` loads `reference-lengths.tsv` and checks it through the tables and the bitwise definition.
- `combining_reference_lengths_through_small_segments` in `lib.rs` loads the same file and runs it through the parallel path with 64-byte and 7-byte segments.

Other tests:
- **Unit tests** in `crc32_cksum.rs`:
  - every table entry against the bitwise loop;
  - the table loop against the bitwise loop for lengths 0 to 300 from four registers, on random inputs up to 65,543 bytes and at every split of a 100-byte input;
  - `mul_mod32_msb` commutative and distributive, with `x · x^31 = P`;
  - the combine identity and exponent rules through `crc::tests::check_combine`, plus full-width starting registers;
  - `combine` against `update` at several splits, including the byte count;
  - the length octets against the bitwise definition;
  - overflow rejection by `update` and `combine` with the state unchanged, and the eight length octets of a count of `u64::MAX`.
- **Conformance tests:**
  - `crc32_cksum_empty_input_and_check_string_match_cksum`;
  - `crc32_cksum_is_not_another_crc32_variant`, against `765e7680`, CRC-32 and CRC-32C;
  - `crc32_cksum_strings_cover_all_two_way_splits_and_byte_updates`;
  - `crc32_cksum_zero_runs_follow_the_length_octets`;
  - `crc32_cksum_large_input_splits_chunks_and_readers`;
  - `crc32_cksum_reader_crosses_the_stack_and_heap_buffer_edges`;
  - `crc32_cksum_digest_reader_parallel_matches_hash_bytes`, with 1, 2, 4 and 9 threads around 1 MiB and at 3 MiB + 1.
- **Parallel unit tests:** the `parallel` module of `lib.rs` runs the algorithm with every segment size, threshold, thread count, read pattern, prior update and read error that it uses for the other combining checksums.
- **CLI tests:**
  - `crc32cksum_hashes_files_and_stdin`, with all three names and a value with a leading zero;
  - `crc32cksum_check_verifies_hash_output`;
  - `crc32cksum_with_a_seed_is_a_usage_error`;
  - `crc32cksum_one_large_file_is_identical_for_every_job_count`;
  - `crc32cksum_simd_output_equals_plain_output`;
  - the `hasher list` row.
