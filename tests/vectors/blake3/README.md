# BLAKE3 test material

This directory holds one vendored upstream file and two project-owned files.

## Vendored: official BLAKE3 test vectors

`test_vectors.json` is the test vector file from the official BLAKE3 repository, vendored unmodified (byte for byte, LF line endings).

- **Source:** <https://github.com/BLAKE3-team/BLAKE3/blob/657284b1fa4c4378aa7422b4450dcb5c2c9052fc/test_vectors/test_vectors.json>, downloaded from <https://raw.githubusercontent.com/BLAKE3-team/BLAKE3/657284b1fa4c4378aa7422b4450dcb5c2c9052fc/test_vectors/test_vectors.json>
- **Commit:** `657284b1fa4c4378aa7422b4450dcb5c2c9052fc` (the head of the `master` branch on the retrieval date, committed 2026-11-12)
- **Retrieved:** 2026-11-25
- **Licence:** the repository's `README.md` states that the work is released into the public domain with [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) and is alternatively licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) or Apache 2.0 with LLVM exceptions; the texts are the repository's `LICENSE_CC0`, `LICENSE_A2` and `LICENSE_A2LLVM`. This copy is used under CC0 1.0.

| File | Bytes | SHA-256 |
|---|---:|---|
| `test_vectors.json` | 31922 | `dcb91ea8accc77e6d6e632af7cdc1a99a9f3ae78cf648da595c7d064db32f624` |

The file is a JSON object with the fields `_comment`, `key`, `context_string` and `cases`. Its `_comment` defines the inputs: "The input in each case is filled with a repeating sequence of 251 bytes: 0, 1, 2, ..., 249, 250, 0, 1, ..., and so on." Each of the 35 cases gives an `input_len` (0 to 8, 63 to 65, 127 to 129, 1023 to 1025, 2048, 2049, 3072, 3073, 4096, 4097, 5120, 5121, 6144, 6145, 7168, 7169, 8192, 8193, 16384, 31744 and 102400) and three 131-byte extended outputs as hex: `hash`, `keyed_hash` and `derive_key`. The comment says that implementations should check that the first 32 bytes of each output match their default-length output.

The test reads the input rule (the period 251) from `_comment`, regenerates each input, and compares Hasher's 32-byte BLAKE3 digest with the first 32 bytes of `hash` for all 35 cases. It skips the 35 `keyed_hash` and 35 `derive_key` outputs (70 in total), because Hasher implements only the unkeyed hash mode, and it does not check the output bytes beyond the first 32, because Hasher has no extended output.

## Project-owned files

- `reference-lengths.tsv`: the BLAKE3 digest of every prefix length 0 to 4,160 of the input where byte `i` is `(i % 251) as u8`, 4,161 lines of `<length>` and 64 hex digits after a `#` header. It was generated on 2026-11-25 with the official BLAKE3 C implementation from commit `657284b1fa4c4378aa7422b4450dcb5c2c9052fc` of the same repository, built from its portable code only (`c/blake3.c`, `c/blake3_dispatch.c` and `c/blake3_portable.c`, with the SIMD back ends disabled) into a small program that calls `blake3_hasher_update` and `blake3_hasher_finalize` with `BLAKE3_OUT_LEN`. Every line was cross-checked with `reference_impl/reference_impl.rs` from the same commit. The inputs and the file are original to this project.
- `cases.tsv`: the named vectors that `crates/hasher/tests/conformance.rs` writes inline, with their sources. No test reads it.

SHA-256 of `reference-lengths.tsv`: `46abd1b58157bbe91bd6081ca68f35b7f544897cddf343b1325109f463d842ae`.

`test_vectors.json` and `reference-lengths.tsv` are read with `include_str!` by [`crates/hasher/tests/public_blake3.rs`](../../../crates/hasher/tests/public_blake3.rs). Run them with `cargo test --locked -p hasher-lib --test public_blake3`.
