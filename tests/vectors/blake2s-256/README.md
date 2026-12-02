# BLAKE2s-256 test material

This directory holds two project-owned files. The upstream known-answer tests that the BLAKE2s-256 tests also run are not copied here: they are in the BLAKE2 reference file that is already vendored once for the whole BLAKE2 family.

## Upstream: official BLAKE2 known-answer tests

[`../blake2b-512/blake2-kat.json`](../blake2b-512/blake2-kat.json) is the known-answer test file from the BLAKE2 reference implementation repository, vendored unmodified for BLAKE2b-512. Its source, commit (`ed1974ea83433eba7b2d95c5dcd9ac33cb847913`), retrieval date, licence (used under CC0 1.0) and SHA-256 are recorded in [`../blake2b-512/README.md`](../blake2b-512/README.md). The same file holds the BLAKE2s cases, so it is not vendored a second time; its SHA-256 was checked again on 2026-11-26 and is unchanged (`5031ac14800798ae15cee79c04d65e326a575f2c968c7e2846a79bd07a1c0e61`). Nothing was downloaded for BLAKE2s-256.

The BLAKE2s-256 test uses the 256 records with `"hash": "blake2s"` and an empty `key`: unkeyed BLAKE2s with a 32-byte output, for the prefixes of length 0 to 255 of the bytes `00 01 02 ...`. It skips the 256 keyed `blake2s` records (keyed BLAKE2s is a MAC, which Hasher does not offer) and the records of the other variants.

## Project-owned files

- `reference-lengths.tsv`: the BLAKE2s-256 digest of every prefix length 0 to 4,160 of the input where byte `i` is `(i % 251) as u8`, 4,161 lines of `<length>` and 64 hex digits after a `#` header. It was generated on 2026-11-26 with Python 3.14.8 `hashlib.blake2s` (the CPython built-in `_blake2` module), as `hashlib.blake2s(data[:length], digest_size=32).hexdigest()`, and every line was cross-checked with `openssl dgst -blake2s256` from OpenSSL 4.1.0, which gave the same digest for every length. The inputs and the file are original to this project.
- `cases.tsv`: the named vectors that `crates/hasher/tests/conformance.rs` writes inline, with their sources. No test reads it.

SHA-256 of `reference-lengths.tsv`: `68b1f908bbfbcc94a5183f9992b81bcf6f0a41f4ea31e3b88eca08744ab2c17f`.

`../blake2b-512/blake2-kat.json` and `reference-lengths.tsv` are read with `include_str!` by [`crates/hasher/tests/public_blake2s-256.rs`](../../../crates/hasher/tests/public_blake2s-256.rs). Run them with `cargo test --locked -p hasher-lib --test public_blake2s-256`.
