# NIST CAVP SHA-512 test vectors

These are the SHA-512 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented Secure Hash Standard test vectors, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>, file `shabytetestvectors/SHA512*.rsp`
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>
- **Version:** CAVS 11.0 (`SHA512ShortMsg.rsp` and `SHA512LongMsg.rsp`, generated 15 March 2011) and CAVS 11.1 (`SHA512Monte.rsp`, generated 11 May 2011), as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.4 of [*The Secure Hash Algorithm Validation System (SHAVS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf).

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA512ShortMsg.rsp` | 36800 | 129 messages, 0 to 128 bytes | `e53a36c03609e5a3e3cc4b6e117a499db7864c23ec825c6cec99503a45f40764` |
| `SHA512LongMsg.rsp` | 1687845 | 128 messages, 227 to 12800 bytes | `b1f3f05d5c209777954d49521d7ea1349447c36a0c52849e044bc397a27dd410` |
| `SHA512Monte.rsp` | 15215 | 1 seed, 100 checkpoints | `8ca78659286c2f01667a98fc7accd32fc171ae7b24ac00f1a8ce6b77770247fa` |

The files are read with `include_str!` by [`crates/hasher/tests/public_sha512.rs`](../../../../crates/hasher/tests/public_sha512.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha512`.
