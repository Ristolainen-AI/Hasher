# Streebog-256 test material

## Upstream

[RFC 6986](https://www.rfc-editor.org/rfc/rfc6986), "GOST R 34.11-2012: Hash Function" (August 2013), section 10 gives two examples, M1 and M2, for both hash-code lengths. Their messages and 256-bit (and 512-bit) hash codes are written inline, in the RFC's own notation, in the unit test `streebog_256_rfc6986_examples_for_both_lengths` in `crates/hasher/src/streebog.rs`, and the 256-bit values, reversed into Hasher's byte order, in `crates/hasher/tests/conformance.rs`. No file is vendored from the RFC. The Linux kernel's `crypto/testmgr.h` `streebog256` templates are GPL-2.0 and were not used.

## Project-owned files

- `Streebog256Reference.java`: a project-written driver that calls Bouncy Castle's `GOST3411_2012_256Digest` (bcprov-jdk18on 1.80.2, the MIT-style Bouncy Castle licence), an implementation independent of this project, from `bcprov-jdk18on-1.80.2.jar` (SHA-256 `b33227f07dce264daf1aac2e798ef109a4901f31abedac53635746dd93679d3b`) in the local Gradle cache, under Java 25.0.4.1. It reproduces the empty-input value `3f539a21...8d9ce1bb` and M1's `9d151eef...e57b5500`. Modes: none (the reference set), `named` (the named values of `cases.tsv`) and `file PATH`.
- `streebog_reference.py`: a project-written plain-Python transcription of RFC 6986 sections 6 to 9, computing S, P and L literally on the 512-bit state as an integer (not the Rust code's tables). It is not independent of the Rust implementation's author. `python3 -I streebog_reference.py rfc` prints the RFC examples M1 and M2 for both lengths in the RFC's notation (all four equal the RFC) and the empty-input value; `lengths` prints the reference set.
- `reference-lengths.tsv`: the hash code of every prefix length 0 to 4,160 of the pattern input (byte `i` = `i % 251`), 4,161 `length<TAB>digest` lines after a `#` header, from the Java driver on 2026-11-27. Every line was printed identically by the Python script. The inputs and the file are original to this project.
- `cases.tsv`: the named values that the conformance and CLI tests write inline, with their sources. No test reads it.

SHA-256 of `reference-lengths.tsv`: `3473dca3fd076730f0d538e4ff071de22b937df54e9330d6d224a78e475ea6e2`.

The reference set is read with `include_str!` by [`crates/hasher/tests/public_streebog-256.rs`](../../../crates/hasher/tests/public_streebog-256.rs). Run it with `cargo test --locked -p hasher-lib --test public_streebog-256`.
