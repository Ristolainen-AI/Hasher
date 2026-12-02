# rapidhash V3 test material

## Upstream

The rapidhash repository ([Nicoshev/rapidhash](https://github.com/Nicoshev/rapidhash), tag `rapidhash_v3`, commit `bc4b4baa48a15ff52ff4725e1ccdcda62815221c`; master `1ae7842f59f25929a338e5a76e3fa350673e48e1`, MIT) publishes no expected values: it has no test file and its README lists none. Nothing is vendored from it.

SMHasher's published verification value for rapidhash v3, `0x1FDC65EE` ([rurban/smhasher 857c81fb5291a9f2d7e20304f92d7f0b4898ef3e](https://github.com/rurban/smhasher/blob/857c81fb5291a9f2d7e20304f92d7f0b4898ef3e/main.cpp), `main.cpp` SHA-256 `0dd7c6f8915eabc108ba5a326dd5693753de35aa2add7221ad2b727b4a47f31c`), is written inline in [`crates/hasher/tests/public_rapidhash-v3.rs`](../../../crates/hasher/tests/public_rapidhash-v3.rs), which reimplements the `VerificationTest` procedure of `KeysetTest.cpp`; SMHasher's bundled `rapidhash.h` (SHA-256 `2bb48ef91819a6bf81288a7dc177e0a8fea90ec2d96a05805333e8f1b6372029`) has the same `rapidhash_internal` and secret as the tag. Only the number is used.

## Project-owned files

- `RapidhashV3Reference.java`: a project-written driver that calls hash4j's public `Hashing.rapidhashV3(seed)` (Dynatrace, Apache-2.0), an implementation independent of this project, documented as compatible with `rapidhash_withSeed` of `rapidhash.h` revision `bc4b4baa`. It was run under Java 25.0.4.1 with `intellij.libraries.hash4j.jar` of IntelliJ IDEA 2026.3 (SHA-256 `e9b4a1601fdf9693eaf106256fc0b7a7d3b77fc6c498c2b3204355619a443281`) and, with identical output, with the hash4j build in Android Studio (SHA-256 `5004d140a96bf202128ffdea6910e497ca9c45b158e864d3f317174b91750956`). Without an argument it prints every prefix length 0 to 4,160 of the pattern input (byte `i` = `i % 251`) with seeds 0 and `0x0123456789abcdef`; `smhasher` prints `1FDC65EE`; `named` prints the named values of `cases.tsv`.
- `rapidhash_v3_reference.py`: a project-written Python transcription of `rapidhash_internal` from the tag's `rapidhash.h`, with the default secret and `RAPIDHASH_FAST`. It is not independent of the Rust implementation's author. Run with `python3 -I rapidhash_v3_reference.py lengths|smhasher|named` under Python 3.14.8; its output equalled the Java driver's in all three modes.
- `reference-lengths.tsv` (seed 0) and `reference-lengths-seeded.tsv` (seed `0x0123456789abcdef`): the Java driver's output, 4,161 `length<TAB>digest` lines each after a `#` header, generated on 2026-11-27. Every line was produced identically by both hash4j builds and by the script. The inputs and the files are original to this project.
- `cases.tsv`: the named vectors that the conformance and CLI tests write inline, with their sources. No test reads it.

SHA-256 of `reference-lengths.tsv`: `5e0c922304dbb6a54037a834502fc36b535ba0117ef8b0c74888d2c7b721641d`; of `reference-lengths-seeded.tsv`: `f3d5f220dd11f8beec39e59840b321babe6fb039ae9caaf1b87b4270cb8c13d7`.

Both reference sets are read with `include_str!` by [`crates/hasher/tests/public_rapidhash-v3.rs`](../../../crates/hasher/tests/public_rapidhash-v3.rs). Run them with `cargo test --locked -p hasher-lib --test public_rapidhash-v3`.
