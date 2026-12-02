# NIST CAVP SHA3-256 test vectors

These are the SHA3-256 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) SHA-3 test vectors for hashing byte-oriented messages, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip>, files `SHA3_256*.rsp` at the archive root
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>, as "SHA-3 Hash Function Tests for Hashing Byte-Oriented Messages"
- **Version:** CAVS 19.0, "SHA3AllBytes1-28-16", generated 28 January 2016, as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.2.3 of [*The Secure Hash Algorithm 3 Validation System (SHA3VS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha3vs.pdf): each of the 1,000 iterations per checkpoint hashes the previous digest alone, unlike the three-digest message of the SHA-2 procedure.

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA3_256ShortMsg.rsp` | 31406 | 137 messages, 0 to 136 bytes | `e75b1ded16e9862eaaef9ad9b89402b9832f86fe818292634b2e54dc6b3540ff` |
| `SHA3_256LongMsg.rsp` | 1420540 | 100 messages, 273 to 13836 bytes | `741b75d093aeb1de3536681b5e7e65090a5eca8015eb75c5f9be0feda47660d5` |
| `SHA3_256Monte.rsp` | 8801 | 1 seed, 100 checkpoints | `0b387d75eb7bb96070007ae570601675d4527f50295f41c9d0fbc6c03ec48ca4` |

The `[L = 256]` header of these files gives the digest length in bits, where the SHA-1 and SHA-2 files give it in bytes. The archive also holds the SHA3-224, SHA3-384 and SHA3-512 files. The SHA3-512 files are vendored in [`../../sha3-512/nist-cavp/`](../../sha3-512/nist-cavp/README.md), the SHA3-384 files in [`../../sha3-384/nist-cavp/`](../../sha3-384/nist-cavp/README.md) and the SHA3-224 files in [`../../sha3-224/nist-cavp/`](../../sha3-224/nist-cavp/README.md).

The files are read with `include_str!` by [`crates/hasher/tests/public_sha3-256.rs`](../../../../crates/hasher/tests/public_sha3-256.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha3-256`.
