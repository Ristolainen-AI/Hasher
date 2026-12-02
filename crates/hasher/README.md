# hasher

## Overview

The `hasher` library crate: streaming hash and checksum functions with no dependencies. The Cargo package is named `hasher-lib`, because `hasher` is taken on crates.io, and the library (crate) name is `hasher`: a dependent declares `hasher = { package = "hasher-lib", version = "0.3" }` or `hasher-lib = "0.3"` and writes `use hasher::...` either way. `Cargo.toml` inherits version, edition, license, `rust-version` and `repository` from the workspace, sets its own `description`, and excludes `tests/` from the published package, because the conformance suite reads fixtures from the repository's top-level `tests/vectors/`.

Each algorithm is behind a Cargo feature named after its canonical name (`sha256`, `sha512`, `md5`, `sha1`, `crc32`, `crc32c`, `sha384`, `xxh64`, `blake2b-512`, `sha3-256`, `blake3`, `xxh3-64`, `xxh3-128`, `crc64-nvme`, `adler32`, `sha224`, `sha3-512`, `keccak-256`, `siphash-2-4`, `shake256`, `crc32-cksum`, `shake128`, `sha512-256`, `xxh32`, `fnv1a-64`, `fnv1a-32`, `murmur3-x86-32`, `murmur3-x64-128`, `sm3`, `ripemd160`, `blake2s-256`, `sha3-384`, `sha3-224`, `md4`, `crc64-xz`, `whirlpool`, `sum-bsd`, `sum-sysv`, `crc16-xmodem`, `crc16-modbus`, `sha512-224`, `blake2sp-256`, `murmur2`, `cityhash64`, `farmhash-fingerprint64`, `wyhash`, `rapidhash-v3`, `quickxorhash`, `kt128`, `streebog-256`, `siphash-1-3`). `all` enables every algorithm and `default` enables `all`. The feature `simd` compiles in the accelerated back ends of `src/simd/`; it is off by default, is not part of `all`, implies no algorithm and adds no dependency. `[package.metadata.docs.rs]` builds the docs with all features and `--cfg docsrs`, and `[lints.rust]` declares that cfg for the `unexpected_cfgs` lint.

## Subdirectories & Boundaries

- src: [./src/README.md](./src/README.md) - Public API (`Algorithm`, `Hasher`, `Params`, `Parameter`, `ParamError`, `Execution`, `Digest`, `UpdateError`, `hash_bytes`, `hash_reader`, `simd_compiled`) and the private per-algorithm modules.
- src/simd: [./src/simd/README.md](./src/simd/README.md) - The accelerated back ends for AArch64 and x86-64 and their capability tokens, compiled only with the `simd` feature; the only modules that may contain `unsafe`.
- examples: [./examples/README.md](./examples/README.md) - The `throughput` example, an in-memory throughput benchmark over the public API.
- tests: integration tests only (`conformance.rs`, `simd.rs`, one `public_<algorithm>.rs` per vendored suite or reference set, and the shared helpers in `common/`); no contract file.

## Verification

- Run: `cargo test --locked -p hasher-lib`, and with the back ends: `cargo test --locked -p hasher-lib --features simd`.
