# NIST CAVP SHA-512/224 test vectors

These are the SHA-512/224 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented Secure Hash Standard test vectors, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>, file `shabytetestvectors/SHA512_224*.rsp`, the same archive the SHA-256, SHA-512, SHA-384, SHA-224 and SHA-512/256 files came from
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>
- **Version:** CAVS 21.1 (all three files generated 10 July 2017), as stated in each file's header
- **Retrieved:** 2026-11-26, the archive downloaded for SHA-512/256; the three files were extracted from it unchanged on 2026-11-27. SHA-256 of the archive: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`, the same archive as recorded for the other SHA-2 files
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.4 of [*The Secure Hash Algorithm Validation System (SHAVS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf).
- **Cross-check:** every message record and all 100 Monte Carlo checkpoints were recomputed with Python 3.14.8 `hashlib.new("sha512_224")` (OpenSSL 3.5.9) and matched; 20 message records chosen at random were also recomputed with OpenSSL 4.1.0 `openssl dgst -sha512-224` and matched.

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA512_224ShortMsg.rsp` | 27536 | 129 messages, 0 to 128 bytes | `9b11fb25ff08d8c708e098a22d013c5d38c068d1e398eb573d2055c053bffe75` |
| `SHA512_224LongMsg.rsp` | 1678653 | 128 messages, 227 to 12800 bytes | `fb578ff1f68713e7dbcfac052bd641a948002b15c7dccb008e5ef1dba9f8a47d` |
| `SHA512_224Monte.rsp` | 7951 | 1 seed, 100 checkpoints | `91564691e14d32fc9dda7fb58cc8ae12914dc4ff3e260fd0b88e441c6962dd2f` |

The archive also holds `SHA512_224Monte.txt`, the intermediate values of the Monte Carlo run, which is not vendored: the checkpoints in the `.rsp` file are what the test compares.

The files are read with `include_str!` by [`crates/hasher/tests/public_sha512-224.rs`](../../../../crates/hasher/tests/public_sha512-224.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha512-224`.
