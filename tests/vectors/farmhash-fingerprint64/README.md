# FarmHash Fingerprint64 test material

## Upstream: Google FarmHash

- `farmhash-test.tsv`: the `farmhashna::Hash64` values (the fifth and sixth entries of each row, high and low 32 bits) of the `expected[]` table of the `farmhashnaTest` self-test in `src/farmhash.cc` of Google FarmHash 1.1, with each row's offset and length into the 1 MiB buffer that the test's `Setup()` generates: 362 rows. Source: [google/farmhash at 9d99331eb762e9ee22fd97d15a594525ad98310a](https://github.com/google/farmhash/blob/9d99331eb762e9ee22fd97d15a594525ad98310a/src/farmhash.cc), downloaded on 2026-11-27, file SHA-256 `13751fdbc92b7a08670956d5350d288b8fd30f0f1eb83e1b19059d6435a4ac51`. Copyright (c) 2014 Google, Inc., MIT licence; the licence text is in [`LICENSE-farmhash`](LICENSE-farmhash), the repository's `COPYING` at the same revision (SHA-256 `4162dd091caae234f72d3b57e138174f733e736b2430a4c51b098b17d866fcb6`). Only the two unseeded `Hash64` entries of each row were extracted; the seeded `Hash64WithSeeds` and `Hash64WithSeed` entries were not. `Setup()` and the row order of `RunTest()` are reimplemented in the test. The C++ code was neither vendored, compiled nor run.

## Project-owned files

- `FarmHashFingerprint64Reference.java`: a short project-written driver that calls two FarmHash ports independent of this project and of each other, Guava 33.4.6 `com.google.common.hash.Hashing.farmHashFingerprint64()` (Apache-2.0; `guava-33.4.6-jre.jar` of the Gradle 9.3.1 distribution already on this machine, SHA-256 `958a035b74ff6c7d0cdff9c384524b645eb618f7117b60e1ee915f9cffd0e716`) and hash4j `com.dynatrace.hash4j.hashing.Hashing.farmHashNa()` (Apache-2.0; `intellij.libraries.hash4j.jar` of IntelliJ IDEA 2026.3, SHA-256 `e9b4a1601fdf9693eaf106256fc0b7a7d3b77fc6c498c2b3204355619a443281`), and prints a value only where they agree. With `farmhash-test.tsv` as its argument it checks every upstream row against both (both reproduced all 362); with `named` it prints the named values of `cases.tsv`; without an argument it prints every prefix length 0 to 4,160 of the pattern input.
- `reference-lengths.tsv`: its output without an argument, 4,161 lines after a `#` header, generated on 2026-11-27 under Java 25.0.4.1. The inputs and the file are original to this project.
- `cases.tsv`: the named vectors that the conformance, public and CLI tests write inline, with their sources, including the three `FARM_FINGERPRINT` examples of the BigQuery documentation. No test reads it.

SHA-256 of `farmhash-test.tsv`: `8f25c3e1ae262607cc897ab724c3a69ef3c825c6dbc917b1a11c4e7fa25ce508`; of `reference-lengths.tsv`: `e6ba06edfa47941468eb299d487df8480a9fde06418709d2ec4a2ae711a7ff1e`.

`farmhash-test.tsv` and `reference-lengths.tsv` are read with `include_str!` by [`crates/hasher/tests/public_farmhash-fingerprint64.rs`](../../../crates/hasher/tests/public_farmhash-fingerprint64.rs). Run them with `cargo test --locked -p hasher-lib --test public_farmhash-fingerprint64`.
