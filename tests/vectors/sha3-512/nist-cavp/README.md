# NIST CAVP SHA3-512 test vectors

These are the SHA3-512 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) SHA-3 test vectors for hashing byte-oriented messages, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip>, files `SHA3_512*.rsp` at the archive root
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>, as "SHA-3 Hash Function Tests for Hashing Byte-Oriented Messages"
- **Version:** CAVS 19.0, "SHA3AllBytes1-28-16", generated 28 January 2016, as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`, the same archive the SHA3-256 files come from (see [`../../sha3-256/nist-cavp/README.md`](../../sha3-256/nist-cavp/README.md))
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.2.3 of [*The Secure Hash Algorithm 3 Validation System (SHA3VS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha3vs.pdf): each of the 1,000 iterations per checkpoint hashes the previous digest alone, unlike the three-digest message of the SHA-2 procedure.

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA3_512ShortMsg.rsp` | 16802 | 73 messages, 0 to 72 bytes | `f73a39d8091d58c9225cfad8e6d8cfa3e8d67532c7029bf376baef0d0d86d5b6` |
| `SHA3_512LongMsg.rsp` | 767722 | 100 messages, 145 to 7372 bytes | `142aab2fc0fd41809b1efdf48819e4f863985fb8d5cb30694acf7c8e7080d20e` |
| `SHA3_512Monte.rsp` | 15265 | 1 seed, 100 checkpoints | `2e07ae80620d566a77f4c3cb2d5b465454100b3984e7e661030c942db9804c89` |

The `[L = 512]` header of these files gives the digest length in bits, where the SHA-1 and SHA-2 files give it in bytes. The archive also holds the SHA3-224 and SHA3-384 files. They are vendored in [`../../sha3-384/nist-cavp/`](../../sha3-384/nist-cavp/README.md) and [`../../sha3-224/nist-cavp/`](../../sha3-224/nist-cavp/README.md).

The files are read with `include_str!` by [`crates/hasher/tests/public_sha3-512.rs`](../../../../crates/hasher/tests/public_sha3-512.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha3-512`.
