# BLAKE2b-512 test material

This directory holds one vendored upstream file and two project-owned files.

## Vendored: official BLAKE2 known-answer tests

`blake2-kat.json` is the known-answer test file from the BLAKE2 reference implementation repository, vendored unmodified (byte for byte, LF line endings).

- **Source:** <https://github.com/BLAKE2/BLAKE2/blob/ed1974ea83433eba7b2d95c5dcd9ac33cb847913/testvectors/blake2-kat.json>, downloaded from <https://raw.githubusercontent.com/BLAKE2/BLAKE2/ed1974ea83433eba7b2d95c5dcd9ac33cb847913/testvectors/blake2-kat.json>
- **Commit:** `ed1974ea83433eba7b2d95c5dcd9ac33cb847913` (the head of the `master` branch on the retrieval date, committed 2023-02-12)
- **Retrieved:** 2026-11-25
- **Licence:** the repository's `README.md` states that all code is triple-licensed under [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/), the [OpenSSL Licence](https://www.openssl.org/source/license.html) or the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0), at the user's choice; the repository's `COPYING` file is the CC0 1.0 text. This copy is used under CC0 1.0.

| File | Bytes | SHA-256 |
|---|---:|---|
| `blake2-kat.json` | 1873923 | `5031ac14800798ae15cee79c04d65e326a575f2c968c7e2846a79bd07a1c0e61` |

The file is a JSON array of 3,072 records, each with the fields `hash`, `in`, `key` and `out` as hex strings. The `in` values are the prefixes of length 0 to 255 of the bytes `00 01 02 ...`. The test uses the 256 records with `"hash": "blake2b"` and an empty `key`: unkeyed BLAKE2b with a 64-byte output, the algorithm Hasher implements. It skips the other 2,816 records: 256 keyed `blake2b` records (keyed BLAKE2b is a MAC, which Hasher does not offer), and 2,560 records for `blake2s`, `blake2bp`, `blake2sp`, `blake2xb` and `blake2xs`, which are different algorithms. The 256 unkeyed `blake2s` records are run by the BLAKE2s-256 test instead, from this same copy; see [`../blake2s-256/README.md`](../blake2s-256/README.md).

The same repository's `testvectors/blake2b-kat.txt` (SHA-256 `82fcb3cabe8ff6e1452849e3b2a26a3631f1e2b51beb62ffb537892d2b3e364f` at the same commit) holds only the 256 keyed BLAKE2b cases, so it is not vendored.

## Project-owned files

- `reference-lengths.tsv`: the BLAKE2b-512 digest of every prefix length 0 to 4,160 of the input where byte `i` is `(i % 251) as u8`, 4,161 lines of `<length>` and 128 hex digits after a `#` header. It was generated on 2026-11-25 with Python 3.14.8 `hashlib.blake2b` (the CPython built-in `_blake2` module), as `hashlib.blake2b(data[:length], digest_size=64).hexdigest()`, and every line was cross-checked with `openssl dgst -blake2b512` from OpenSSL 4.1.0. The inputs and the file are original to this project.
- `cases.tsv`: the named vectors that `crates/hasher/tests/conformance.rs` writes inline, with their sources. No test reads it.

SHA-256 of `reference-lengths.tsv`: `2143fc4e318984de511adf5e382534eb5fcb41db1aff92bd0064e232cad0b05f`.

`blake2-kat.json` and `reference-lengths.tsv` are read with `include_str!` by [`crates/hasher/tests/public_blake2b-512.rs`](../../../crates/hasher/tests/public_blake2b-512.rs). Run them with `cargo test --locked -p hasher-lib --test public_blake2b-512`. [`crates/hasher/tests/public_blake2s-256.rs`](../../../crates/hasher/tests/public_blake2s-256.rs) also reads `blake2-kat.json`, for its `blake2s` records. The JSON parser both tests use is `parse_blake2_kat` in `crates/hasher/tests/common/mod.rs`.
