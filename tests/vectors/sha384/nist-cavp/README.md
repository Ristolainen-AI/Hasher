# NIST CAVP SHA-384 test vectors

These are the SHA-384 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented Secure Hash Standard test vectors, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>, file `shabytetestvectors/SHA384*.rsp`
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>
- **Version:** CAVS 11.0 (`SHA384ShortMsg.rsp` and `SHA384LongMsg.rsp`, generated 15 March 2011) and CAVS 11.1 (`SHA384Monte.rsp`, generated 11 May 2011), as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.4 of [*The Secure Hash Algorithm Validation System (SHAVS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf).

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA384ShortMsg.rsp` | 32672 | 129 messages, 0 to 128 bytes | `7ea7bcf00fadc20949fae63703e40681ddf288fea808471cb3cbc95f3ec16811` |
| `SHA384LongMsg.rsp` | 1683749 | 128 messages, 227 to 12800 bytes | `536171765a4278c000ac3c9913edb2eed0ca7ccd5a10b72ed79fdfe7901a6d6a` |
| `SHA384Monte.rsp` | 11983 | 1 seed, 100 checkpoints | `4270099431ff52ee1686dc472351e681c26c507433df8f107c7de203b771424e` |

The files are read with `include_str!` by [`crates/hasher/tests/public_sha384.rs`](../../../../crates/hasher/tests/public_sha384.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha384`.
