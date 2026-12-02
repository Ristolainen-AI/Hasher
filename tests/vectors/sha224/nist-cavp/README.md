# NIST CAVP SHA-224 test vectors

These are the SHA-224 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented Secure Hash Standard test vectors, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>, file `shabytetestvectors/SHA224*.rsp`
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>
- **Version:** CAVS 11.0 (`SHA224ShortMsg.rsp` and `SHA224LongMsg.rsp`, generated 15 March 2011) and CAVS 11.1 (`SHA224Monte.rsp`, generated 11 May 2011), as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.4 of [*The Secure Hash Algorithm Validation System (SHAVS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf).

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA224ShortMsg.rsp` | 9780 | 65 messages, 0 to 64 bytes | `0dad6656c08f77252f6ccb789e42284fd61fc53bba30e83162800aa3d2aa939f` |
| `SHA224LongMsg.rsp` | 425697 | 64 messages, 163 to 6400 bytes | `d37115e5d2286dde969c5e1b2275cd83ecb066366d7a38bb6b2b3adb4a88de89` |
| `SHA224Monte.rsp` | 7943 | 1 seed, 100 checkpoints | `7854d388666ea3eb01bdaca37dc8ae0bc39d30f8731d9a5487cbd61de47d1d59` |

The files are read with `include_str!` by [`crates/hasher/tests/public_sha224.rs`](../../../../crates/hasher/tests/public_sha224.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha224`.
