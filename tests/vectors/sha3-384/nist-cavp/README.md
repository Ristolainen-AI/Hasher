# NIST CAVP SHA3-384 test vectors

These are the SHA3-384 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) SHA-3 test vectors for hashing byte-oriented messages, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip>, files `SHA3_384*.rsp` at the archive root
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>, as "SHA-3 Hash Function Tests for Hashing Byte-Oriented Messages"
- **Version:** CAVS 19.0, "SHA3AllBytes1-28-16", generated 28 January 2016, as stated in each file's header
- **Retrieved:** 2026-11-26. SHA-256 of the downloaded archive: `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`, the same archive the SHA3-256 and SHA3-512 files come from (see [`../../sha3-256/nist-cavp/README.md`](../../sha3-256/nist-cavp/README.md))
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.2.3 of [*The Secure Hash Algorithm 3 Validation System (SHA3VS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha3vs.pdf): each of the 1,000 iterations per checkpoint hashes the previous digest alone, unlike the three-digest message of the SHA-2 procedure.

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA3_384ShortMsg.rsp` | 24098 | 105 messages, 0 to 104 bytes | `0e15aa35474c85084a0a1682c28ae9d4ebde61daa130ea0b408f51a1e9ec3150` |
| `SHA3_384LongMsg.rsp` | 1094128 | 100 messages, 209 to 10604 bytes | `d7e1e35d90c46617869b7819a8c1ebc113f583dd4de63f6ee2f97f0d98f80531` |
| `SHA3_384Monte.rsp` | 12033 | 1 seed, 100 checkpoints | `1de2e1a352d4f53412bd2236c39125da802ec3f4f89f65cef1837e7e3ff6a5c9` |

The `[L = 384]` header of these files gives the digest length in bits, where the SHA-1 and SHA-2 files give it in bytes. The archive also holds the SHA3-224 files, vendored in [`../../sha3-224/nist-cavp/`](../../sha3-224/nist-cavp/README.md).

The files are read with `include_str!` by [`crates/hasher/tests/public_sha3-384.rs`](../../../../crates/hasher/tests/public_sha3-384.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha3-384`.
