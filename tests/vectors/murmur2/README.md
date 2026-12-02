# MurmurHash2 test material

## Upstream: Apache Kafka

- `kafka-utilstest.tsv`: the six strings of `UtilsTest.testMurmur2` in Apache Kafka (`clients/src/test/java/org/apache/kafka/common/utils/UtilsTest.java`) with their expected `Utils.murmur2` values, Kafka's seed `0x9747b28c`, and the digest as Hasher prints it. Source: [apache/kafka at 18bc66cac9081b3916fa3dd76f69355835421c24](https://github.com/apache/kafka/blob/18bc66cac9081b3916fa3dd76f69355835421c24/clients/src/test/java/org/apache/kafka/common/utils/UtilsTest.java), downloaded on 2026-11-27, file SHA-256 `fa2e2c9dff972c75988021e27a0dd776ad26c1db9e695cb260de3c116814612a`. Copyright The Apache Software Foundation, Apache License 2.0; the licence and the notice are in [`LICENSE-kafka`](LICENSE-kafka) and [`NOTICE-kafka`](NOTICE-kafka), copied from the repository root at the same revision. Only the input strings and the expected values were extracted; the digest column is derived from them. The Kafka code was neither vendored nor run.
- The same file's `testMurmur2Checksum` value `0xc3b8cf7c99fc` is written inline in `crates/hasher/tests/public_murmur2.rs`, which reimplements the input generation (Java's `SplittableRandom` with seed 0).

The SMHasher verification value of `MurmurHash2`, `0x27864C1E` (SMHasher `main.cpp`, public domain), is written inline in the same test.

## Project-owned files

- `Murmur2Reference.java`: a short project-written driver that calls Apache Commons Codec 1.17.1 `MurmurHash2.hash32(data, length, seed)` (Apache-2.0), the jar already installed on this machine in the Gradle cache (SHA-256 `f9f6cb103f2ddc3c99a9d80ada2ae7bf0685111fd6bffccb72033d1da4e6ff23`), and prints every prefix length 0 to 4,160 of the pattern input. Commons Codec is an implementation independent of this project; before it was used it reproduced the SMHasher verification value and the six Kafka values.
- `reference-lengths.tsv` and `reference-lengths-seed-9747b28c.tsv`: its output for seeds 0 and `0x9747b28c`, 4,161 lines each after a `#` header, generated on 2026-11-27 under Java 25.0.4.1. The inputs and the files are original to this project.
- `cases.tsv`: the named vectors that the conformance and CLI tests write inline, with their sources. No test reads it.

SHA-256 of `reference-lengths.tsv`: `28f96ace6949ec40e8e88da5080e6d60d8e76c43ded01c7b8766236370ed9377`; of `reference-lengths-seed-9747b28c.tsv`: `538a0b7f6305f79d97fc727f737b92191163c7fa0cdfdcb8369149e39c2953db`.

`kafka-utilstest.tsv` and both reference sets are read with `include_str!` by [`crates/hasher/tests/public_murmur2.rs`](../../../crates/hasher/tests/public_murmur2.rs). Run them with `cargo test --locked -p hasher-lib --test public_murmur2`.
