# NIST CAVP SHA-256 test vectors

These are the SHA-256 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented Secure Hash Standard test vectors, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>, file `shabytetestvectors/SHA256*.rsp`
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>
- **Version:** CAVS 11.0 (`SHA256ShortMsg.rsp` and `SHA256LongMsg.rsp`, generated 15 March 2011) and CAVS 11.1 (`SHA256Monte.rsp`, generated 11 May 2011), as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.4 of [*The Secure Hash Algorithm Validation System (SHAVS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf).

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA256ShortMsg.rsp` | 10299 | 65 messages, 0 to 64 bytes | `75e1cb83994638481808e225b9eb0c1ebd0c232d952ac42b61abce6363be283c` |
| `SHA256LongMsg.rsp` | 426209 | 64 messages, 163 to 6400 bytes | `6fac36f37360bcf74ffcf4465c18e30d6d5a04cc90885b901fc3130c16060974` |
| `SHA256Monte.rsp` | 8751 | 1 seed, 100 checkpoints | `29ea30c6bb4b84e425fb8c1d731c6bb852dac935825f2bd1143e5d3c4f10bfb9` |

The files are read with `include_str!` by [`crates/hasher/tests/public_sha256.rs`](../../../../crates/hasher/tests/public_sha256.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha256`.
