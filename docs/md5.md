# MD5 implementation

**Specification:** [RFC 1321, *The MD5 Message-Digest Algorithm*, R. Rivest, April 1992](https://www.rfc-editor.org/rfc/rfc1321)

This implementation follows Ronald Rivest, *The MD5 Message-Digest Algorithm*, RFC 1321 (April 1992), especially sections 3.1–3.5 and Appendix A.5. [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321)

## Implementation

`Md5::new` initializes four 32-bit words. `update` counts message length modulo 2^64 bits, fills 64-byte blocks, and processes each complete block. `compress` decodes sixteen little-endian words and performs the 64 prescribed steps across four rounds. The F, G, H, and I Boolean functions select the per-round message index. Each step adds the round constant and message word modulo 2^32, rotates by the prescribed amount, and updates the four-word state.

`finalize` appends `0x80`, zero padding, and the original bit length as a little-endian 64-bit integer. Messages with 56 or more buffered bytes require two final blocks. It serializes the final four words little-endian into 16 bytes. The common digest type emits 32 lowercase hexadecimal digits. Select it with `--algorithm md5`.

MD5 is retained for compatibility with existing checksums. It is cryptographically broken and must not be selected for security-sensitive integrity or authentication. The implementation is portable sequential safe Rust with no hash dependencies.

## Verification

Run `cargo test --workspace --locked`. Tests use RFC 1321 Appendix A.5 vectors and a million-`a` case, which is not an RFC vector and was confirmed with Python's `hashlib.md5`, and cover padding lengths 55–57 and block lengths 63–65 and 127–129. CLI tests check file and stdin selection. The vectors are in [`tests/vectors/md5/cases.tsv`](../tests/vectors/md5/cases.tsv).

Public test material. [`crates/hasher/tests/public_md5.rs`](../crates/hasher/tests/public_md5.rs) runs two vector files with `include_str!`; run it alone with `cargo test --locked -p hasher-lib --test public_md5`.

- [`tests/vectors/md5/rfc1321-a5.tsv`](../tests/vectors/md5/rfc1321-a5.tsv) holds the seven string and digest pairs of [RFC 1321 Appendix A.5, "Test suite"](https://www.rfc-editor.org/rfc/rfc1321#appendix-A.5), copied from the RFC text and each confirmed with Python's `hashlib.md5`. The seventh input is eight repetitions of `1234567890` (80 bytes). The test `md5_rfc1321_test_suite` checks each with `hash_bytes`, split at half its length, and byte at a time.
- [`tests/vectors/md5/reference-lengths.tsv`](../tests/vectors/md5/reference-lengths.tsv) holds the digest of every prefix length from 0 to 4,160 of the project-owned input where byte `i` is `i % 251`: 4,161 lines of `<length>` and 32 hex digits after a `#` header. It was generated on 2026-11-25 with Python 3.14.8 `hashlib.md5` (backed by OpenSSL 3.5.9), and lengths 0, 1, 55, 56, 57, 63, 64, 65, 250, 251, 252, 1000, 4095, 4096 and 4160 were cross-checked with the macOS `md5 -q` tool. The inputs and the file are original to this project. The test `md5_reference_lengths_match_an_independent_implementation` checks that the file lists exactly lengths 0 to 4,160 in order, and compares `hash_bytes`, a split at half the length, and 37-byte chunk updates with each digest, which covers every padding position across 65 blocks.

Found but not used: OpenSSL's `test/recipes/30-test_evp_data/evpmd_md.txt` has ten MD5 records under the Apache License 2.0. They are not vendored, because they add little to the RFC suite and the reference set above and would bring a second licence into the repository.

`md5_reader_crosses_the_stack_and_heap_buffer_edges` in `conformance.rs` reads the pattern input through `digest_reader` on both sides of each edge of the two-stage reader buffer: the 32 KiB stack buffer (32,767 to 32,769 bytes), the switch to the 256 KiB heap buffer after the second full stack read (65,535 to 65,537) and the first full heap buffer (327,679 to 327,681). Each length is read through a slice, which fills every buffer; the shorter ones also through a reader of at most 13 bytes per read, and the longest through a reader of at most 40,000 bytes, both interrupted now and then. Each digest is compared with one `update` of the same input, the path the vectors above verify, so the test adds no expected values. The helper is `check_reader_boundaries` in `crates/hasher/tests/common/mod.rs`.
