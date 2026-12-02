# NIST CAVP SHA-1 test vectors

These are the SHA-1 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented Secure Hash Standard test vectors, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>, file `shabytetestvectors/SHA1*.rsp`
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>
- **Version:** CAVS 11.0 (`SHA1ShortMsg.rsp` and `SHA1LongMsg.rsp`, generated 15 March 2011) and CAVS 11.1 (`SHA1Monte.rsp`, generated 11 May 2011), as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.4 of [*The Secure Hash Algorithm Validation System (SHAVS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf).

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA1ShortMsg.rsp` | 8735 | 65 messages, 0 to 64 bytes | `be0991ddc5372932d55804b11713c9140d10435ef4b316a0773e3506eec79cda` |
| `SHA1LongMsg.rsp` | 424667 | 64 messages, 163 to 6400 bytes | `c765dbc1609e9046b12f60a5285a88128dab4315080c94ce9f2a57a7b0b980be` |
| `SHA1Monte.rsp` | 6321 | 1 seed, 100 checkpoints | `d458fa7e39095b4e292a75b0cd224f90b72dc801a63ad2c0d75b8f10d745ab6d` |

The files are read with `include_str!` by [`crates/hasher/tests/public_sha1.rs`](../../../../crates/hasher/tests/public_sha1.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha1`.
