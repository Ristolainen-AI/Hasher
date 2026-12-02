# scripts

## Overview

Three stand-alone developer tools for the Hasher workspace. None is part of
the Cargo build, of either crate, or of CI; each is run by hand from a
checkout and finds the repository root from its own location, so the working
directory does not matter.

| Script | Role | Guide |
| --- | --- | --- |
| `bench.py` | Measures in-memory and end-to-end throughput; saves a run as JSON and compares a later run against it. | [docs/benchmarks.md](../docs/benchmarks.md) |
| `test-in-containers.sh` | Runs the test suite in Linux Docker containers on seven platforms and prints one summary table. | [docs/containers.md](../docs/containers.md) |
| `test-results.py` | Runs each algorithm's tests and regenerates the pages under `docs/test-results/`. | [docs/test-results/README.md](../docs/test-results/README.md) (generated index) |

The two Python scripts use only the Python standard library and need Python 3
and the pinned Rust toolchain. The shell script needs Bash, a reachable
Docker daemon and, on the host, `column`, `cksum`, `awk`, `sed`, `date` and
`tr`.

## Interface

### `bench.py`

```sh
python3 scripts/bench.py [--json FILE] [--compare FILE] [--cases LIST]
                         [--algorithms LIST] [--large-mib N] [--small-count N]
                         [--small-kib N] [--runs N] [--statistic best|median]
                         [--hasher-args STRING] [--example-args STRING] [--no-build]
```

- `--cases`: comma-separated subset of `CASES` = `memory`, `large`, `small`,
  `read` (default: all four). An unknown case is an argparse usage error.
  - `memory`: the output of the library's `throughput` example
    (`measure_memory`), one row per algorithm and size.
  - `large`: `hasher hash -a <name> large.bin`, the whole process timed
    (`time_cli`).
  - `small`: `hasher hash -a <name>` over every small file in one invocation.
  - `read`: a plain read of the large file in 1 MiB pieces (`read_all`), with
    algorithm `-`.
- `--algorithms`: comma-separated canonical names; default is every name
  printed by `hasher list` (`algorithm_names`). An unknown name is a usage
  error.
- `--large-mib` (default 256), `--small-count` (default 2000), `--small-kib`
  (default 16): input sizes.
- `--runs` (default 3, at least 1) and `--statistic` (`best`, the default, or
  `median`): apply to the `large`, `small` and `read` cases (`timed`).
- `--hasher-args`, `--example-args`: one string each, split with
  `shlex.split` and passed to `hasher hash` and to the example.
- `--no-build`: use `target/release/hasher` and
  `target/release/examples/throughput` under the repository root instead of
  building.
- `--json FILE`: write `{environment, settings, results}`. Each result row
  (`row`) is `{case, algorithm, bytes, files, seconds, mib_per_s}`.
  `environment` holds `date`, `git_revision`, `git_dirty`, `rustc`, `os`,
  `architecture`, `logical_cpus` and `python`.
- `--compare FILE`: add a `ratio` column, this run's MiB/s over the saved
  run's for the row with the same `(case, algorithm, bytes, files)`
  (`row_key`), or `-` when the saved file has no such row or either side's
  `mib_per_s` is missing or zero.
- Output: the table on stdout; progress, the elapsed time and the comparison
  note on stderr.

### `test-in-containers.sh`

```sh
scripts/test-in-containers.sh [--platform P]... [--level quick|standard|full]
                              [--opt-level 0|1|2|3|auto] [--time-limit MIN]
                              [--keep-going | --fail-fast] [--logs DIR]
                              [--image IMAGE] [--list] [-h | --help]
```

- Platforms (`PLATFORMS`, in run order): `linux/arm64`, `linux/amd64`,
  `linux/386`, `linux/arm/v7`, `linux/s390x` (big-endian), `linux/ppc64le`,
  `linux/riscv64`. `--platform` is repeatable and accepts the name with or
  without the `linux/` prefix.
- `--level` (default `standard`):
  - `quick`: the environment step and the library tests with default features.
  - `standard`: `quick`, plus the library tests with `--features simd` and
    with `--no-default-features`, the CLI tests with and without default
    features, `cargo build -p hasher-cli`, `hasher algorithms` and
    `hasher benchmark --size 1 --min-time 0`.
  - `full`: `standard`, plus `cargo fmt --check`, workspace clippy, library
    clippy with no features, and clippy and tests for every library feature
    alone and with `,simd`. A platform that runs under QEMU runs `standard`
    instead and is reported as `standard (full refused under QEMU)`.
- `--opt-level`: sets `CARGO_PROFILE_DEV_OPT_LEVEL` and
  `CARGO_PROFILE_TEST_OPT_LEVEL`; `auto` (default) is 0 on native and Rosetta
  platforms and 1 under QEMU.
- `--time-limit MIN` (default 40, 0 for none): a per-platform deadline; a
  platform that reaches it is `SKIPPED (time limit ...)`.
- `--keep-going` (default) or `--fail-fast` (stop at the first failing step;
  the remaining platforms are `SKIPPED (fail-fast)`).
- `--logs DIR`: per-platform logs `<platform-slug>.log`; default
  `${TMPDIR:-/tmp}/hasher-containers-<timestamp>`.
- `--image IMAGE`: base image; default `rust:<channel>-slim` with the channel
  read from `rust-toolchain.toml` (`toolchain_version`).
- `--list`: print the platform table (bits, endianness, native or emulated on
  this Docker host) and exit 0.
- Output: one progress line per step, then a summary table with the columns
  `PLATFORM`, `BITS`, `ENDIAN`, `MODE` (`native`, `rosetta` or `qemu`),
  `LEVEL`, `RESULT`, `DURATION` and `ACCELERATED` (the number of rows of
  `hasher algorithms` whose last column is `yes`). `MODE` is `-` for a
  platform skipped before its mode was detected. Besides `PASS` and the
  `SKIPPED` values above, `RESULT` can be `FAIL (N of M steps)`,
  `SKIPPED (no image: see log)` or `SKIPPED (cannot start a container)`.
- Exit status: 0 only if every selected platform is `PASS`; 1 if any failed
  or was skipped; 2 for a usage error, a missing `docker` program, an
  unreachable Docker daemon or a `channel` that cannot be read from
  `rust-toolchain.toml`.

### `test-results.py`

```sh
python3 scripts/test-results.py
```

- Takes no arguments.
- For every algorithm feature of the `hasher` package (`algorithm_features`:
  every feature in `cargo metadata` except `default`, `all` and `simd`, in the
  order of `all`) it runs
  `cargo test --locked -p hasher-lib --no-default-features --features <name>` and
  `cargo test --locked -p hasher-cli --test cli <prefix>`.
- Writes `docs/test-results/<name>.md` per feature (`write_page`) and the
  index `docs/test-results/README.md` (`write_index`), sorted by display name.
- Exit status (`main`): 1 if any page's status is not `passed`, 0 otherwise.
  It exits with a message instead if `cargo metadata` or listing the CLI tests
  fails.

## Invariants

- `bench.py` refuses to run when its temporary directory resolves to a path
  inside the repository (`main`: "set TMPDIR elsewhere"), so benchmark inputs
  are never created in the working tree.
- `bench.py` input files hold the pattern byte `i` = `i % 251`, continuous
  across writes (`PATTERN`, `write_pattern`), and are read once before any
  measurement to warm the page cache.
- `bench.py` matches rows for `--compare` on `(case, algorithm, bytes, files)`
  (`row_key`); a run with other sizes or file counts gets `-`, not a ratio.
- `bench.py` parses the `throughput` example's stdout as a header line
  followed by tab-separated lines of four fields, name, size, seconds and one
  more (`measure_memory`), and `hasher list` as a header line followed by
  lines whose first word is the canonical name (`algorithm_names`). A change
  to either output format must keep these parsers working.
- `bench.py --no-build` builds its paths without an `.exe` suffix, unlike the
  build path (`build`), which adds one on Windows.
- `test-in-containers.sh` mounts the repository read-only at `/src`
  (`in_container`) and sets `CARGO_TARGET_DIR=/target`, a Docker volume, so it
  writes nothing in the repository.
- `test-in-containers.sh` checks for Docker before `--list`, so `--list` also
  needs a reachable daemon; only `-h`/`--help` and usage errors work without
  one.
- `test-in-containers.sh` reads the feature list for the `full` level from the
  single-line `all = [...]` entry of `crates/hasher/Cargo.toml`
  (`library_features`) and the toolchain from the `channel = "..."` line of
  `rust-toolchain.toml`; both `sed` patterns assume that layout.
- `test-in-containers.sh` runs the CLI tests with `RUST_TEST_THREADS=1` on
  emulated `linux/amd64` and `linux/386` (`run_platform`; the reason is in
  [docs/containers.md](../docs/containers.md)).
- `test-in-containers.sh` tags the derived image with the platform, the base
  image and the `cksum` of `rust-toolchain.toml` (`P_TAG`), so a change to
  either makes a new image and an existing one is reused.
- `test-results.py` never writes a run as passing when it failed to build,
  exited non-zero, printed no `test result` line, reported counts that differ
  from the parsed test lines, or did not run the expected target
  (`run_suite`: `unittests src/lib.rs` for the library, `tests/cli.rs` for the
  CLI).
- `test-results.py` derives the CLI test prefix from the feature name
  (`cli_prefix`): hyphens turned into underscores, or removed, plus `_`; the
  first form that some CLI test name starts with wins, and a feature with
  neither gets a recorded problem and no CLI run.
- `test-results.py` takes display names from the root `README.md` table rows
  whose third cell is a backticked `--algorithm` name, the display name being
  the second cell (`display_names`); a feature without such a row is shown
  under its feature name. The table's header row matches too, mapping
  `--algorithm` to `Algorithm`, which is harmless. Changing the column order
  of that table breaks it.
- The pages under `docs/test-results/` are generated; they are not edited by
  hand.

## Side Effects

- `bench.py`: runs `cargo build --release --locked` for `hasher-cli` and for
  the `throughput` example (unless `--no-build`), writing to the Cargo target
  directory; creates a `hasher-bench-` temporary directory, with one large file
  (256 MiB by default) when `--cases` includes `large` or `read` and the small
  files (2000 of 16 KiB by default) when it includes `small`, and deletes it
  on exit; spawns `hasher`, the example, `cargo metadata`, `git`
  and `rustc`; writes the `--json` file when asked. It sets
  `sys.dont_write_bytecode` and runs `git` with `GIT_OPTIONAL_LOCKS=0`.
- `test-in-containers.sh`: pulls the base image when the derived image tag is
  absent, and creates Docker resources named `hasher-*`, which it does not
  remove: images `hasher-test:<platform>--<base>--<n>`, the volume
  `hasher-cargo-registry` and one volume `hasher-target-<platform>` per
  platform, where `<platform>` is the slug (`linux-arm64`), `<base>` the base
  image with `/`, `:` and `@` replaced by `-`, and `<n>` the `cksum` of
  `rust-toolchain.toml`. It removes its temporary
  `hasher-prepare-<platform>-<pid>` container. The image preparation
  runs `rustup toolchain install` in the container and the cargo steps
  download crates, so it needs network access. It creates the log directory
  and writes one log per platform there, plus a hidden `.<platform>.step`
  scratch file per step, which it deletes after the step.
- `test-results.py`: runs `cargo metadata` and
  `cargo test --locked -p hasher-cli --test cli -- --list` once, then two
  `cargo test` commands per algorithm feature (only the library one for a
  feature with no CLI prefix) in the repository root, writing to the Cargo target directory; creates
  `docs/test-results/` if needed and overwrites `<name>.md` for every feature
  and `README.md` there; reads the root `README.md` and the files under
  `tests/vectors/<name>/`; spawns `git` and `rustc` for the environment block.
  It does not delete the page of a feature that no longer exists.

## Verification

The scripts have no test suite of their own. Cheap smoke checks:

- Run: `python3 scripts/bench.py --help`
- Run: `scripts/test-in-containers.sh --list` (needs a running Docker daemon)
- Run: `python3 scripts/test-results.py` (runs every algorithm's tests and
  rewrites `docs/test-results/`; exits 1 on any failure)

The workspace they exercise is verified with:

- Run: `cargo test --workspace --locked`
