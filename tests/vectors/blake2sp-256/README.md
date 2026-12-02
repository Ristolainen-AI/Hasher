# BLAKE2sp-256 test material

This directory holds three project-owned files. The upstream known-answer tests that the BLAKE2sp-256 tests also run are not copied here: they are in the BLAKE2 reference file that is already vendored once for the whole BLAKE2 family.

## Upstream: official BLAKE2 known-answer tests

[`../blake2b-512/blake2-kat.json`](../blake2b-512/blake2-kat.json) is the known-answer test file from the BLAKE2 reference implementation repository, vendored unmodified for BLAKE2b-512. Its source, commit (`ed1974ea83433eba7b2d95c5dcd9ac33cb847913`), retrieval date, licence (used under CC0 1.0) and SHA-256 are recorded in [`../blake2b-512/README.md`](../blake2b-512/README.md). It holds the BLAKE2sp cases as well, so it is not vendored a second time; its SHA-256 was checked again on 2026-11-27 and is unchanged (`5031ac14800798ae15cee79c04d65e326a575f2c968c7e2846a79bd07a1c0e61`). Nothing was downloaded for BLAKE2sp-256.

The BLAKE2sp-256 test uses the 256 records with `"hash": "blake2sp"` and an empty `key`, for the prefixes of length 0 to 255 of the bytes `00 01 02 ...`. It skips the 256 keyed `blake2sp` records. Those inputs are shorter than four 64-byte blocks, so no leaf receives a second block in them.

## Project-owned files

- `reference-lengths.tsv`: the BLAKE2sp-256 digest of every prefix length 0 to 4,160 of the input where byte `i` is `(i % 251) as u8`, 4,161 lines of `<length>` and 64 hex digits after a `#` header. The digests are those 7-Zip 25.01 printed for these inputs: on 2026-11-27, 7-Zip 25.01 (arm64, the Debian `7zip` package, run by hand in a Linux container) was run as `7z h -scrcBLAKE2sp <dir>` over a directory of 4,161 files, each holding one prefix length 0 to 4,160 of the input, and every digest equals the line for that length. 7-Zip is an implementation independent of this project. It is not installed on this machine, and no test runs it. The inputs and the file are original to this project.
- `blake2sp-reference.py`: the cross-check, a short project-written Python script that computes BLAKE2sp-256 by dealing the input in 64-byte blocks to eight leaves and composing leaves and root with `hashlib.blake2s` and its tree parameters (`fanout=8`, `depth=2`, `leaf_size=0`, `node_offset`, `node_depth`, `inner_size=32`, `last_node`). CPython's BLAKE2s supplies the compression function and the parameter block; the tree layout is the script's own reading of the BLAKE2 paper section 2.10 and `blake2sp-ref.c`, so it is not independent of `crates/hasher/src/blake2sp.rs` in that respect. Its `blake2sp(data)` function reproduces every line of `reference-lengths.tsv` under Python 3.14.8 (the CPython built-in `_blake2` module); it generated the set first, on 2026-11-27, and was re-run against it the same day after the 7-Zip comparison, with zero differences. Run as `python3 blake2sp-reference.py ../blake2b-512/blake2-kat.json`, it reproduces all 256 unkeyed `blake2sp` known-answer records.
- `cases.tsv`: the named vectors that the conformance and CLI tests write inline, with their sources. No test reads it.

SHA-256 of `reference-lengths.tsv`: `23bebde2755b5b584eeadbc39e30c9ff4dbcd982ad0921d6453d3dede5685494` (the data lines are unchanged since the set was first generated; only the `#` header was relabelled on 2026-11-27).

`../blake2b-512/blake2-kat.json` and `reference-lengths.tsv` are read with `include_str!` by [`crates/hasher/tests/public_blake2sp-256.rs`](../../../crates/hasher/tests/public_blake2sp-256.rs). Run them with `cargo test --locked -p hasher-lib --test public_blake2sp-256`.
