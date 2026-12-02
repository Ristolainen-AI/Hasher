# hasher

## Overview

The `hasher` library crate: streaming hash and checksum functions with no dependencies. `Cargo.toml` inherits version, edition, license and `rust-version` from the workspace and excludes `tests/` from the published package, because the conformance suite reads fixtures from the repository's top-level `tests/vectors/`.

Each algorithm is behind a Cargo feature named after its canonical name (`sha256`, `sha512`, `md5`, `sha1`, `crc32`, `crc32c`, `sha384`, `xxh64`, `blake2b-512`, `sha3-256`, `blake3`, `xxh3-64`, `xxh3-128`, `crc64-nvme`, `adler32`, `sha224`, `sha3-512`, `keccak-256`, `siphash-2-4`, `shake256`, `crc32-cksum`, `shake128`, `sha512-256`, `xxh32`, `fnv1a-64`, `fnv1a-32`, `murmur3-x86-32`, `murmur3-x64-128`, `sm3`, `ripemd160`, `blake2s-256`, `sha3-384`, `sha3-224`, `md4`, `crc64-xz`, `whirlpool`, `sum-bsd`, `sum-sysv`, `crc16-xmodem`, `crc16-modbus`, `sha512-224`, `blake2sp-256`, `murmur2`, `cityhash64`, `farmhash-fingerprint64`, `wyhash`, `rapidhash-v3`, `quickxorhash`, `kt128`, `streebog-256`, `siphash-1-3`). `all` enables every algorithm and `default` enables `all`. `[package.metadata.docs.rs]` builds the docs with all features and `--cfg docsrs`, and `[lints.rust]` declares that cfg for the `unexpected_cfgs` lint.

## Subdirectories & Boundaries

- src: [./src/README.md](./src/README.md) - Public API (`Algorithm`, `Hasher`, `Params`, `Parameter`, `ParamError`, `Digest`, `UpdateError`, `hash_bytes`, `hash_reader`) and the private per-algorithm modules.
- tests: integration tests only (`conformance.rs`); no contract file.
