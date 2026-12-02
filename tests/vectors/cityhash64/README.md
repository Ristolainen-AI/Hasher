# CityHash64 test material

## Upstream: Google CityHash

- `city-test.tsv`: the CityHash64 column (`expected[0]`), the CityHash64WithSeed column (`expected[1]`, seed `kSeed0 = 1234567`) and the CityHash64WithSeeds column (`expected[2]`, seeds `kSeed0 = 1234567` and `kSeed1 = k0 = 0xc3a5c85c97cb3127`) of the 300-row `testdata` table in `src/city-test.cc` of Google CityHash v1.1.1, with each row's offset and length into the 1 MiB buffer that the test's `setup()` generates. Source: [google/cityhash at f5dc54147fcce12cefd16548c8e760d68ac04226](https://github.com/google/cityhash/blob/f5dc54147fcce12cefd16548c8e760d68ac04226/src/city-test.cc), downloaded on 2026-11-27 for the first column, again on 2026-12-01 for the second and on 2026-12-02 for the third, file SHA-256 `88393413944a7341536f9368666da86ac8c6b446485e867358efc85600e70ee1`. Copyright (c) 2011 Google, Inc., MIT licence; the licence text is in [`LICENSE-cityhash`](LICENSE-cityhash), the repository's `COPYING` at the same revision (SHA-256 `3ed00dd93c75655599456c83cba2f69c6824fd53f24fc24206ba27b65057709d`). Only the first three columns were extracted; `setup()` and the row layout of `main()` are reimplemented in the test. The C++ code was neither vendored, compiled nor run.

## Project-owned files

- `CityHash64Reference.java`: a short project-written driver that calls the CityHash v1.1 port in the Kotlin compiler 2.2.21 (`org.jetbrains.kotlin.backend.common.serialization.CityHashKt.cityHash64`, Apache-2.0), from the jar already installed on this machine in the Gradle 9.3.1 distribution (`kotlin-compiler-embeddable-2.2.21.jar`, SHA-256 `9588fa696ac5507af764fd5660df6894185e12704ec1bc3f5cb772af4987f295`, with `kotlin-stdlib-2.2.21.jar`), and prints every prefix length 0 to 4,160 of the pattern input. The port is independent of this project; before it was used it reproduced all 300 values of `city-test.tsv`.
- `reference-lengths.tsv`: its output, 4,161 lines after a `#` header, generated on 2026-11-27 under Java 25.0.4.1. The inputs and the file are original to this project.
- `cases.tsv`: the named vectors that the conformance and CLI tests write inline, with their sources. No test reads it.

SHA-256 of `city-test.tsv`: `1b9db5a53f5f5a6c1a5e44a11388debf0384ddf1f2766649f8d46de6d660a3e4`; of `reference-lengths.tsv`: `bc946b70de2b58b0411bca7dfd3c40a93ce1192a7ee6f82e156e3eb4046ff561`.

`city-test.tsv` and `reference-lengths.tsv` are read with `include_str!` by [`crates/hasher/tests/public_cityhash64.rs`](../../../crates/hasher/tests/public_cityhash64.rs). Run them with `cargo test --locked -p hasher-lib --test public_cityhash64`.
