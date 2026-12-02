# NIST CAVP SHAKE128 test vectors

These are the SHAKE128 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) SHA-3 test vectors for the extendable-output functions with byte-oriented messages, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip>, files `SHAKE128*.rsp` at the archive root
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>, the CAVP Secure Hashing page (its SHA-3 XOF test vectors for byte-oriented messages)
- **Version:** CAVS 19.0, "SHAKE3AllBytesGT", generated 28 January 2016, as stated in each file's header
- **Retrieved:** 2026-11-26. SHA-256 of the downloaded archive: `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7`, the same archive the SHAKE256 files came from; its four SHAKE256 files are byte for byte the ones in `tests/vectors/shake256/nist-cavp/`.
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHAKE128ShortMsg.rsp` | 135243 | 337 messages, 0 to 336 bytes, 16-byte output | `c7384e3f84247d90e6b0af9ac618a968bb65f5dcbe9c2ee7e8a66475c551764b` |
| `SHAKE128LongMsg.rsp` | 1747365 | 100 messages, 337 to 17068 bytes, 16-byte output | `826b319c265448f5268c7e36f432de31315dd8155eaa038ba76d1acd0d03736f` |
| `SHAKE128VariableOut.rsp` | 269703 | 1126 messages of 16 bytes, outputs of 16 to 140 bytes | `56ac04dd47c8063bdd08fd7744aef55c22c22946d722012460703bcae0b2583f` |
| `SHAKE128Monte.rsp` | 20135 | 1 seed of 16 bytes, 100 checkpoints, outputs of 16 to 140 bytes | `78b0e751fd8c8eb455ec8f98debb2f2c2e39f04f5241850e190326238baf83dc` |

Lengths in these files are in bits. Every message and output length is a whole number of bytes; the one exception is the VariableOut header, which states a minimum output length of 125 bits, while its shortest output is 128 bits.

**Cross-check.** Every record of the ShortMsg, LongMsg and VariableOut files (1,563 records) was also computed with Python 3.14.8 `hashlib.shake_128`, and every tenth record (156) with `openssl dgst -shake128 -xoflen <bytes>` (OpenSSL 4.1.0); all agree with the files.

**Monte Carlo procedure.** The procedure is the one reconstructed for SHAKE256 and described in [`tests/vectors/shake256/nist-cavp/README.md`](../../shake256/nist-cavp/README.md) (the SHA3VS document itself was not retrieved for this project), with this file's minimum and maximum output lengths: `min` = 16 and `max` = 140 bytes (128 and 1120 bits in the header). The first output length is `max`; each of the 1,000 iterations per checkpoint hashes the leftmost 16 bytes of the previous output, padded with zero bytes when that output is shorter, and then sets the next output length to `min + (r mod (max - min + 1))`, where `r` is the rightmost 16 bits of the new output read as a big-endian integer. It matches all 100 checkpoints of `SHAKE128Monte.rsp`, first with Python's `hashlib.shake_128` and then through Hasher. Since `min` is 16 here, the zero padding never applies to SHAKE128.

The files are read with `include_str!` by [`crates/hasher/tests/public_shake128.rs`](../../../../crates/hasher/tests/public_shake128.rs), through the parsers and the Monte Carlo routine shared with SHAKE256 in `crates/hasher/tests/common/mod.rs`. Run them with `cargo test --locked -p hasher-lib --test public_shake128`.
