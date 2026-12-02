# NIST CAVP SHAKE256 test vectors

These are the SHAKE256 response files from the NIST Cryptographic Algorithm Validation Program (CAVP) SHA-3 test vectors for the extendable-output functions with byte-oriented messages, vendored unmodified (byte for byte, CRLF line endings kept).

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip>, files `SHAKE256*.rsp` at the archive root
- **Linked from:** <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>, the CAVP Secure Hashing page (its SHA-3 XOF test vectors for byte-oriented messages)
- **Version:** CAVS 19.0, "SHAKE3AllBytesGT", generated 28 January 2016, as stated in each file's header
- **Retrieved:** 2026-11-25. SHA-256 of the downloaded archive: `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7`
- **Terms:** NIST, [Copyrights, Disclaimers and Fair Use](https://www.nist.gov/oism/copyrights): "information presented on NIST sites are considered public information" and "may be distributed or copied".

| File | Bytes | Cases | SHA-256 |
|---|---:|---|---|
| `SHAKE256ShortMsg.rsp` | 100843 | 273 messages, 0 to 272 bytes, 32-byte output | `a21dd9180a0f0139fa8d4056919f8194ddaca2f36dc5aafa70723682099d64f5` |
| `SHAKE256LongMsg.rsp` | 1420945 | 100 messages, 273 to 13836 bytes, 32-byte output | `f7881838fa013853993bf7e0814de0ab53ee93a4dbc2b7bce5bed7cc81e6985f` |
| `SHAKE256VariableOut.rsp` | 458545 | 1246 messages of 32 bytes, outputs of 2 to 250 bytes | `90fb72336900b22284477b76d0868fc2822ae42a114079c6c8a7fbda12eb52ca` |
| `SHAKE256Monte.rsp` | 31170 | 1 seed of 16 bytes, 100 checkpoints, outputs of 2 to 250 bytes | `95e5929344f4309e70f16e42620bd393d7a69b3f2577231ff5adcda1b395c6c8` |

Lengths in these files are in bits; every one is a whole number of bytes. The archive also holds the four SHAKE128 files, vendored in [`tests/vectors/shake128/nist-cavp/`](../../shake128/nist-cavp/README.md).

**Cross-check.** Every record of the ShortMsg, LongMsg and VariableOut files (1,619 records) was also computed with Python 3.14.8 `hashlib.shake_256`, and every tenth record (163) with `openssl dgst -shake256 -xoflen <bytes>` (OpenSSL 4.1.0); all agree with the files.

**Monte Carlo procedure.** The SHAKE Monte Carlo test is described in [*The Secure Hash Algorithm 3 Validation System (SHA3VS)*](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha3vs.pdf). That document was not retrieved for this project, so the procedure the test runs was written from its published description and confirmed against all 100 checkpoints of `SHAKE256Monte.rsp`, first with Python's `hashlib.shake_256` and then through Hasher. With the minimum and maximum output lengths of the header in bytes (`min` = 2, `max` = 250), the first output length is `max`; each of the 1,000 iterations per checkpoint hashes the leftmost 16 bytes of the previous output (the seed `Msg` for the first), padded with zero bytes when that output is shorter, and then sets the next output length to `min + (r mod (max - min + 1))`, where `r` is the rightmost 16 bits of the new output read as a big-endian integer. A checkpoint's `Output` is the output of its 1,000th iteration and its `Outputlen` the length that output was squeezed to; the next checkpoint continues from both. The zero padding matters: without it the first checkpoint already disagrees.

The files are read with `include_str!` by [`crates/hasher/tests/public_shake256.rs`](../../../../crates/hasher/tests/public_shake256.rs), through the parsers and the Monte Carlo routine (`run_shake_monte_carlo`) shared with SHAKE128 in `crates/hasher/tests/common/mod.rs`. Run them with `cargo test --locked -p hasher-lib --test public_shake256`.
