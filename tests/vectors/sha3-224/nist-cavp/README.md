# NIST CAVP SHA3-224 test vectors

These are the SHA3-224 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) SHA-3 test vectors for hashing byte-oriented messages, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip>, files `SHA3_224*.rsp` at the archive root
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>, as "SHA-3 Hash Function Tests for Hashing Byte-Oriented Messages"
- **Version:** CAVS 19.0, "SHA3AllBytes1-28-16", generated 28 January 2016, as stated in each file's header
- **Retrieved:** 2026-11-26. SHA-256 of the downloaded archive: `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`, the same archive the SHA3-256, SHA3-384 and SHA3-512 files come from (see [`../../sha3-256/nist-cavp/README.md`](../../sha3-256/nist-cavp/README.md))
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".
- **Procedure:** the Monte Carlo test follows section 6.2.3 of [*The Secure Hash Algorithm 3 Validation System (SHA3VS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha3vs.pdf): each of the 1,000 iterations per checkpoint hashes the previous digest alone, unlike the three-digest message of the SHA-2 procedure.

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHA3_224ShortMsg.rsp` | 33306 | 145 messages, 0 to 144 bytes | `c2c57e8090b270a7ca154602803c8a30859e737ca65729701df02080dd6c75fd` |
| `SHA3_224LongMsg.rsp` | 1502146 | 100 messages, 289 to 14644 bytes | `8b70888c4b0936ec4232e14b448a06b3b5d2461c25de3da84e9e270d957efc0f` |
| `SHA3_224Monte.rsp` | 7925 | 1 seed, 100 checkpoints | `d6b61e4fabc9b5f12770b2a6060915086b4f8814ef0ba594bbc1ef56f7a993c3` |

The `[L = 224]` header of these files gives the digest length in bits, where the SHA-1 and SHA-2 files give it in bytes. With these, every SHA-3 hash file of the archive is vendored, each width in its own directory.

The files are read with `include_str!` by [`crates/hasher/tests/public_sha3-224.rs`](../../../../crates/hasher/tests/public_sha3-224.rs). Run them with `cargo test --locked -p hasher-lib --test public_sha3-224`.
