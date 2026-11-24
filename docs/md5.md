# MD5 implementation

This implementation follows Ronald Rivest, *The MD5 Message-Digest Algorithm*, RFC 1321 (April 1992), especially sections 3.1–3.5 and Appendix A.5. [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321)

## Implementation

`Md5::new` initializes four 32-bit words. `update` counts message length modulo 2^64 bits, fills 64-byte blocks, and processes each complete block. `compress` decodes sixteen little-endian words and performs the 64 prescribed steps across four rounds. The F, G, H, and I Boolean functions select the per-round message index. Each step adds the round constant and message word modulo 2^32, rotates by the prescribed amount, and updates the four-word state.

`finalize` appends `0x80`, zero padding, and the original bit length as a little-endian 64-bit integer. Messages with 56 or more buffered bytes require two final blocks. It serializes the final four words little-endian into 16 bytes. The common digest type emits 32 lowercase hexadecimal digits. Select it with `--algorithm md5`.

MD5 is retained for compatibility with existing checksums. It is cryptographically broken and must not be selected for security-sensitive integrity or authentication. The implementation is portable sequential safe Rust with no hash dependencies.

## Verification

Run `cargo test --workspace --locked`. Tests use RFC 1321 Appendix A.5 vectors, including the million-`a` case in the fixture table, and cover padding lengths 55–57 and block lengths 63–65 and 127–129. CLI tests check file and stdin selection. The vectors are in [`tests/vectors/md5/cases.tsv`](../tests/vectors/md5/cases.tsv).
