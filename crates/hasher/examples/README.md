# hasher examples

## Overview

Cargo examples of the `hasher` library crate. The one example, `throughput.rs`, measures the in-memory throughput of the algorithms compiled into the library through the public API only (`Algorithm`, `Execution`, `Hasher`, `Params`, `simd_compiled`). The repository guidelines name it, with `scripts/bench.py`, as a source for performance claims.

## Interface

`throughput.rs` is a binary (`fn main() -> ExitCode`); it exports no symbols. Its command line:

- `cargo run --release --locked -p hasher-lib --example throughput -- [OPTIONS] [ALGORITHM]...`
- `ALGORITHM`: a canonical name as `Algorithm::name()` returns it, matched against `Algorithm::all()`; none means every algorithm compiled in. A name given twice is measured twice.
- `--sizes N,N,...`: input sizes in bytes (`DEFAULT_SIZES`: 64, 4096, 1048576 and 67108864). 0 is accepted, and its rows print 0.0 MiB/s.
- `--piece N`: bytes per `Hasher::update` call (`DEFAULT_PIECE`: 65536).
- `--best-of N`: measurements per size (`DEFAULT_BEST_OF`: 5).
- `--min-time S`: seconds per measurement (`DEFAULT_MIN_TIME`: 0.2).
- `--simd`: builds every hasher with `Hasher::with_execution` and `Execution::new().simd(true)`.

Output on stdout is tab-separated with the header line `algorithm`, `bytes`, `seconds`, `mib_per_s`, then one line per algorithm and size: the best seconds per hash (`{:.4e}`) and MiB/s (`{:.1}`).

Exit status: 0 on success, 2 for an argument error, with `throughput: <message>` on stderr.

## Invariants

- `#![forbid(unsafe_code)]`.
- The input is deterministic: byte `i` is `i % 251`. One buffer of the largest size is built, and each size hashes a prefix of it.
- Without `--simd` each hash is `Hasher::new`, then `Hasher::update` in pieces, then `Hasher::finalize`, so the small sizes time the constructor callers normally use.
- A measurement doubles its repetition count until one run lasts at least the minimum time (or the count reaches 2^40), then reports the best of `--best-of` runs of that count.
- `--piece` and `--best-of` must be at least 1, and `--min-time` a value that `Duration::try_from_secs_f64` accepts (finite, not negative and not too large for a `Duration`); an unknown or disabled algorithm name, an unparsable value and a missing value are errors.
- `--simd` in a build without the library's `simd` feature is not an error: it prints a notice on stderr, once for each `--simd` given, and measures the portable code.

## Side Effects

- Allocates one buffer of the largest requested size (64 MiB by default).
- Writes the table to stdout and diagnostics to stderr. It reads no file and times no I/O.
- Panics if `Hasher::update` fails (`expect("benchmark input fits every algorithm")`), or, with `--simd`, if `Hasher::with_execution` fails (`expect("no parameter is set")`; no parameter is set, so it cannot).

## Verification

- Run: `cargo build --locked -p hasher-lib --examples` (the example has no tests; `cargo test --locked -p hasher-lib` also builds it)
- A short run: `cargo run --release --locked -p hasher-lib --example throughput -- --sizes 4096 --min-time 0.01 sha256`
- With the back ends: `cargo run --release --locked -p hasher-lib --features simd --example throughput -- --simd sha256`
