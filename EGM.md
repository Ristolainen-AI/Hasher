# Hasher Blueprint

## System Overview

Hasher is a Cargo workspace of two crates. The `hasher` library implements each algorithm in a private module and exposes them through one `Hasher` type selected by the `Algorithm` enum. The `hasher-cli` crate builds the `hasher` binary, which parses its command line with `clap` and calls the library's `Hasher::with_execution` and `Hasher::digest_reader_parallel` once per input, on the main thread or, for several files, on one Rayon thread pool limited by `--jobs`. For BLAKE3, CRC-32, CRC-32C, CRC-64/NVME, CRC-64/XZ, Adler-32 and the POSIX `cksum` CRC (not the CRC-16s) the library may hash one large input on several scoped threads of its own, within the same budget. Its `benchmark` command reads no input: it hashes one in-memory buffer repeatedly and reports the throughput. With the library's `simd` feature, accelerated back ends for AArch64 and x86-64 are compiled in and run only when a caller asks for them.

The repository root holds no source code. [README.md](./README.md) is the user-facing introduction, [AGENTS.md](./AGENTS.md) the contributor guide, and this file the index of the directory contracts.

## Subdirectories & System Boundaries

- crates: [./crates/README.md](./crates/README.md) - The workspace members: the `hasher` library ([crate](./crates/hasher/README.md), [source contract](./crates/hasher/src/README.md), [accelerated back ends](./crates/hasher/src/simd/README.md), [`throughput` example](./crates/hasher/examples/README.md)) and the `hasher` binary ([crate](./crates/hasher-cli/README.md), [source contract](./crates/hasher-cli/src/README.md)).
- scripts: [./scripts/README.md](./scripts/README.md) - Three stand-alone developer tools, run by hand and not part of the Cargo build or CI: `bench.py` (throughput measurements), `test-in-containers.sh` (the test suite in Linux containers on seven platforms) and `test-results.py` (regenerates `docs/test-results/`).
- docs, tests/vectors: documentation and test vectors only; no contract file.

## Global Invariants

- `hasher-cli` sets `#![forbid(unsafe_code)]`. The library forbids `unsafe` code without its `simd` feature; with it, `unsafe` is denied everywhere except the back-end modules in `crates/hasher/src/simd/`, which hold eleven `unsafe` blocks, one per back-end entry point, each the call into the CPU instructions after a runtime CPU check, and which run only when acceleration is requested.
- The `hasher` library has no dependencies, and `hasher-cli` depends only on `hasher`, `clap` and `rayon`. CI fails if the library's dependency graph grows.
- `Algorithm::default()` is `Sha256`, and the CLI selects `sha256` when `--algorithm` is absent.
- A digest never depends on the thread count or on whether an accelerated back end ran, and the stdout and stderr of `hash` and `check` are byte for byte independent of `--jobs` (`benchmark` adds a column pair per `--jobs` count and measures rates that vary from run to run).
- The library refuses to compile with `simd` on big-endian AArch64 (`compile_error!`), and `--simd` is a usage error in a CLI built without its `simd` feature.
- The binary exits 0 on success, 1 when an input cannot be read or a digest does not match, and 2 for a usage error.
- `rust-toolchain.toml` pins Rust 1.100.0, and the manifests declare `rust-version = "1.87"`.
- Digests are printed as lowercase hex, two digits per byte, or with `hash --base64` as padded standard base64.
- `scripts/test-results.py` reads each algorithm's display name from the "Algorithms" table of the root `README.md` by column position (the second cell, in rows whose third cell is the backticked `--algorithm` name), and `scripts/bench.py` parses the output of `hasher list` and of the `throughput` example; changing those formats breaks the scripts.

## Global Side Effects

- The library reads only from the `io::Read` handed to `hash_reader`, `Hasher::digest_reader` or `Hasher::digest_reader_parallel`. Only `digest_reader_parallel` starts threads, and it joins them before it returns.
- The binary opens the named files read-only, reads stdin, and writes stdout and stderr. It writes no files and makes no network calls. `hash` starts one pool of worker threads for the invocation when `--jobs` is above 1, there is more than one file operand and no `--expect`; `check` builds its pool, with `--jobs` above 1, for the first window of two or more digest lines; `--expect` never starts one. With `blake3`, `crc32`, `crc32c`, `crc64-nvme`, `crc64-xz`, `adler32` or `crc32-cksum` and `--jobs` above 1, the library may also start threads while it hashes an input longer than 1 MiB; they exit before that input's result is written. `benchmark` opens no file and reads no stdin; it allocates one buffer of `--size` MiB (1 to 1024, default 64), calls the library on it repeatedly, and starts library threads through `digest_reader_parallel` for its `--jobs` cells.
- The scripts write outside the code: `bench.py` builds release binaries, creates and deletes a temporary directory of input files and writes a JSON file when asked; `test-in-containers.sh` creates Docker images and volumes that it does not remove and needs network access; `test-results.py` overwrites the pages under `docs/test-results/`.

## System Verification

- Run: `cargo test --workspace --locked`
