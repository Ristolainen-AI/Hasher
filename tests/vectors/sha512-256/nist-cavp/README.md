# NIST CAVP SHA-512/256 test vectors

These are the SHA-512/256 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented Secure Hash Standard test vectors, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>, file `shabytetestvectors/SHA512_256*.rsp`, the same archive the SHA-256, SHA-512, SHA-384 and SHA-224 files came from
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>
- **Version:** CAVS 21.1 (all three files generated 10 July 2017), as stated in each file's header
- **Retrieved:** 2026-11-26. SHA-256 of the downloaded archive: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`, the same archive as recorded for the other SHA-2 files
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.4 of [*The Secure Hash Algorithm Validation System (SHAVS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf).
- **Cross-check:** every message record and all 100 Monte Carlo checkpoints were recomputed with Python 3.14.8 `hashlib.new("sha512_256")` (OpenSSL 3.5.9) and matched; 20 message records chosen at random were also recomputed with OpenSSL 4.1.0 `openssl dgst -sha512-256` and matched.

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA512_256ShortMsg.rsp` | 28568 | 129 messages, 0 to 128 bytes | `d8d5008b73f90cb92a8f8d4d9af745809ceef47af4cbeb2ee245cc6b153f5223` |
| `SHA512_256LongMsg.rsp` | 1679677 | 128 messages, 227 to 12800 bytes | `d2454ce8dfcd7ea9b9ffbe44d35564ca82d2d6744fb4b36f5e056c6064fb0792` |
| `SHA512_256Monte.rsp` | 8759 | 1 seed, 100 checkpoints | `f84e3c0296202e06a5c9654df94f89b62906fcf16f7e1a640c28d838353b0a42` |

The archive also holds `SHA512_256Monte.txt`, the intermediate values of the Monte Carlo run, which is not vendored: the checkpoints in the `.rsp` file are what the test compares.

The files are read with `include_str!` by [`crates/hasher/tests/public_sha512-256.rs`](../../../../crates/hasher/tests/public_sha512-256.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha512-256`.
