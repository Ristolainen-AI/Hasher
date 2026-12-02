# Testing in Linux containers

[`scripts/test-in-containers.sh`](../scripts/test-in-containers.sh) runs the test suite inside Docker containers for each Linux platform that Docker on the host can start, one platform after another, and prints one summary table. It needs only Docker and the standard tools of a Unix shell (bash 3.2 or later, so the macOS system shell works). It exits 0 only if every selected platform passed, 1 if any platform failed or was skipped, and 2 for a usage error or when Docker is not installed or its daemon is not running.

## Coverage

| Platform | Word size | Endianness | On an arm64 Mac |
|---|---|---|---|
| `linux/arm64` | 64 | little | native |
| `linux/amd64` | 64 | little | Rosetta (when the Docker VM enables it), otherwise QEMU |
| `linux/386` | 32 | little | QEMU |
| `linux/arm/v7` | 32 | little | QEMU |
| `linux/s390x` | 64 | big | QEMU |
| `linux/ppc64le` | 64 | little | QEMU |
| `linux/riscv64` | 64 | little | QEMU |

`--list` prints this table for the current host: a platform is native when it matches the Docker server's architecture (and `linux/386` is native on an x86-64 host). At run time the script tells Rosetta from QEMU by the CPU model the container reports (`VirtualApple` under Rosetta) and records the mode in the summary.

The script does not cover:

- **Windows and macOS.** Docker runs Linux containers only, so Windows and macOS builds are tested only by CI (`.github/workflows/ci.yml`) and on a developer's own machine. macOS on Intel is not tested by this script at all.
- **x86-64 instruction-set extensions.** Under Rosetta, the `linux/amd64` container reports SSE4.2, AES and PCLMULQDQ but neither AVX2 nor SHA-NI. The x86-64 back ends, CRC-32C with SSE4.2, CRC-32, CRC-64/NVME and CRC-64/XZ with PCLMULQDQ and BLAKE3, XXH3-64 and XXH3-128 with SSE2, execute there, so the summary's accelerated count on `linux/amd64` is 7; Rosetta timings are not valid measurements of them. Code that needs AVX2 or SHA-NI would mostly not execute there; it falls back to the portable code, as on any CPU without the instructions.
- **Real hardware for the emulated platforms.** QEMU emulates the instruction set, not the timing, so emulated runs find portability bugs (word size, endianness, alignment, overflow) but say nothing about speed. They are also slow; see the timings below.
- **CPU features under QEMU.** The `/proc/cpuinfo` line in the log is not always the emulated CPU's: QEMU supplies its own for some targets, and for others the container sees the host's file, so the `linux/386` container lists the arm64 host's AArch64 features. The library has AArch64 and x86-64 back ends: `linux/arm64` runs the AArch64 ones and `linux/amd64` (under Rosetta) the four x86-64 ones (CRC-32, CRC-32C, CRC-64/NVME, CRC-64/XZ); on every other platform, 32-bit `linux/386` included, `--features simd` compiles them out and the tests exercise the portable code.
- **The 4 GiB stream test**, which stays `#[ignore]`d as in a plain `cargo test`.

## Running it

```sh
scripts/test-in-containers.sh --list                        # platforms, word size, endianness, native or emulated
scripts/test-in-containers.sh --level quick                 # every platform, library tests only
scripts/test-in-containers.sh                               # every platform, level standard
scripts/test-in-containers.sh --platform s390x --platform arm/v7
scripts/test-in-containers.sh --level full --platform arm64 --platform amd64
```

Options:

- `--platform P` (repeatable) selects platforms, by full name (`linux/s390x`) or without the `linux/` prefix. Default: all seven.
- `--level quick|standard|full`, default `standard`; see Levels.
- `--opt-level 0|1|2|3|auto` sets the optimisation level of Cargo's `dev` and `test` profiles through `CARGO_PROFILE_DEV_OPT_LEVEL` and `CARGO_PROFILE_TEST_OPT_LEVEL`. Debug assertions and overflow checks stay on at every level, so the tests check the same things as a plain `cargo test`. `auto` (the default) is 0 on native and Rosetta platforms and 1 under QEMU; see Timings for why.
- `--time-limit MIN` (default 40, 0 for none) stops a platform when its run passes MIN minutes and reports it as `SKIPPED (time limit)`. The running step is stopped with coreutils `timeout` inside the container.
- `--keep-going` (default) runs every step of every platform after a failure; `--fail-fast` stops at the first failing step and reports the remaining platforms as `SKIPPED (fail-fast)`.
- `--logs DIR` sets the log directory; by default it is a new `hasher-containers-<date>-<time>` directory under `$TMPDIR` (or `/tmp`), printed at the start.
- `--image IMAGE` replaces the base image; the default is `rust:<version>-slim`, with the version read from `rust-toolchain.toml`. The official `rust:1.100.0-slim` image is published for all seven platforms.

## How it works

For each platform the script:

1. Makes the image `hasher-test:<platform>--<base image>--<checksum of rust-toolchain.toml>` once, by running the base image with `rust-toolchain.toml` mounted and `rustup toolchain install` in its directory, then `docker commit`. That installs the pinned toolchain and its `rustfmt` and `clippy` components, so later runs download nothing from rustup. An existing image of that name is reused.
2. Starts one container per step, with the repository mounted read-only at `/src`, `CARGO_TARGET_DIR=/target` on the per-platform volume `hasher-target-<platform>` (such as `hasher-target-linux-arm-v7`), and the shared volume `hasher-cargo-registry` at `/usr/local/cargo/registry`. Every Cargo command passes `--locked`, so `Cargo.lock` is read, not written, and every `cargo test` passes `--no-fail-fast`, so a failing test binary does not hide the results of the others. The repository is never written. Cargo downloads `clap` and `rayon` into the registry volume the first time, so the first run needs network access. Builds are incremental across runs.
3. Records the environment (`uname -a`, the CPU model and feature line from `/proc/cpuinfo`, the logical CPU count, `rustc -vV` and `cargo -V`), then runs the steps of the level.

Platforms run one after another; each build already uses every CPU the container has.

## Levels

- `quick`: `cargo test --locked -p hasher-lib` (the library, default features).
- `standard`: `quick`, then `cargo test --locked -p hasher-lib --features simd`, `cargo test --locked -p hasher-lib --no-default-features`, `cargo test --locked -p hasher-cli`, `cargo test --locked -p hasher-cli --no-default-features`, `cargo build --locked -p hasher-cli`, `hasher algorithms` (its table goes into the log, and the summary counts the rows whose `SIMD` column reads `yes`), and `hasher benchmark --size 1 --min-time 0`, which hashes 1 MiB with every algorithm through every back end and thread count available and exits 1 if their digests disagree, a cheap cross-back-end check.
- `full`: `standard`, then `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo clippy` of the library with no features, and for each feature in the library's `all` list one step that runs `cargo clippy ... -- -D warnings` and `cargo test` with that feature alone and with `<feature>,simd`, as CI does. `full` is meant for the native and Rosetta platforms; on a QEMU platform the script runs the `standard` steps, prints that the rest was not run, and reports the level as `standard (full refused under QEMU)`.

## Timings

Measured on 2026-11-26 on an arm64 Mac (Apple silicon), Docker from OrbStack (linux/arm64, Rosetta enabled for linux/amd64), image `rust:1.100.0-slim`, at level `standard`, with incremental builds reused from earlier runs. Durations are run times of the test steps, compiling included, and say nothing about hashing speed.

| Platform | Mode | Result | Duration |
|---|---|---|---|
| `linux/arm64` | native | PASS | 4m23s |
| `linux/amd64` | Rosetta | SKIPPED (time limit 40m; see Known problems) | 40m00s |
| `linux/386` | QEMU | PASS | 10m11s |
| `linux/arm/v7` | QEMU | PASS | 11m41s |
| `linux/s390x` | QEMU | PASS | 11m00s |
| `linux/ppc64le` | QEMU | PASS | 8m05s |
| `linux/riscv64` | QEMU | PASS | 8m44s |
| all seven | | | 1h34m05s |

In that run `linux/amd64` passed every step up to `cli tests (default features)` (38s), then `cli tests (--no-default-features)` stalled for 34m26s until the time limit. Of three `linux/amd64`-only re-runs with a 15-minute limit, the first stalled in `library tests (--no-default-features)` the second passed in 6m01s, with the step that stalled first taking 32s, and the third passed in 6m40s. A `--level full` run of `linux/arm64` and `linux/amd64` afterwards passed in 10m12s and 24m27s.

The run was repeated on 2026-11-27 on the same machine with all 50 algorithms, at level `standard`: `linux/arm64` passed in 8m19s (14 accelerated algorithms), `linux/386` in 16m56s, `linux/arm/v7` in 16m14s, `linux/s390x` in 16m27s, `linux/ppc64le` in 10m58s and `linux/riscv64` in 11m37s. `linux/amd64` stalled under Rosetta in `cli tests (--no-default-features)` until its 60-minute limit, stalled again in a re-run in `cli tests (default features)`, and passed every step in a second re-run in 9m30s. This was the first run on 32-bit and big-endian targets of the 19 algorithms added after BLAKE2s-256 and of the input-buffer limits of `murmur2` and `cityhash64`. `--level full` was not repeated.

On 2026-11-30 the run was repeated on the same machine after `UpdateError` and base64 digests were added, at level `standard` with a 30-minute limit, before the CLI tests ran on one thread on the x86 guests: `linux/arm64` passed in 7m16s (14 accelerated algorithms), `linux/arm/v7` in 13m39s, `linux/s390x` in 12m54s, `linux/ppc64le` in 10m16s and `linux/riscv64` in 11m46s. `linux/amd64` stalled in `cli tests (default features)` and passed on a re-run in 10m10s. `linux/386` stalled in the CLI tests in both runs (once with, once without default features) after passing its three library test steps; its CLI tests then passed on one test thread, run by hand, so its `hasher algorithms` and `hasher benchmark` steps did not run on that code. A `--level full` run of `linux/arm64` passed in 17m10s with all 50 features; `linux/amd64` at `full` stalled in `cli tests (--no-default-features)`. See Known problems. With the CLI tests on one test thread, `linux/amd64` then passed at `full` in 47m49s (CLI test steps 5m40s and 4m15s, all 50 features) and `linux/386` at `standard` in 13m35s (4m22s and 3m15s), one run each.

On 2026-12-01, with the x86-64 back ends for CRC-32C (SSE4.2) and CRC-64/NVME and CRC-64/XZ (PCLMULQDQ) added, `linux/amd64` under Rosetta passed `--level full` in 44m35s with 3 accelerated algorithms (crc32c, crc64-nvme, crc64-xz).

Later on 2026-12-01, with the x86-64 back ends for CRC-32 (PCLMULQDQ) and for XXH3-64, XXH3-128 and BLAKE3 (SSE2) added, `linux/arm64` passed `--level full` in 17m06s (14 accelerated algorithms) and `linux/386` passed `--level standard` in 19m06s (none). `linux/amd64` under Rosetta reported 7 accelerated algorithms and passed every `standard` step, fmt, clippy and the per-feature steps of the first 22 features, then the `sha512-256` step stalled for 58m55s until the 90-minute limit, with `Compiling hasher` as the last line of the log: a stall in a compiler process, not in a test (see Known problems). The 28 per-feature steps it did not reach were then run by hand in the same container, each with a 10-minute limit and one retry, and all passed; the first attempt of `fnv1a-64` did not, for a reason that was not captured, and its second did.

The first run of the script, before the fixes below, passed on `linux/arm64` and failed on the six emulated platforms in two ways, both fixed:

- The MD5 conformance test compares against the system `md5 -q` and is meant to skip that comparison where the tool is missing. Under QEMU and Rosetta, spawning a missing program succeeds and the child exits with status 127, so the test compared against empty output (QEMU) or hit a broken pipe writing its stdin (Rosetta). It now compares only when the tool ran successfully and printed a 32-hex-digit digest.
- On 32-bit targets, `--output-length 18446744073709551615` reported `the length must be at most 4294967295` instead of the algorithm's range message, because the value was parsed into a `usize`. It is now parsed into a `u64`, so the accepted text and every message are the same on every word size.

Both fixes are confirmed by the PASS rows above, including the 32-bit `linux/386` and `linux/arm/v7`.

The opt-level default under QEMU comes from `quick` on `linux/s390x`: at opt-level 0 the library compiled in 54 seconds, and its tests had run for 14m36s, with three of the smallest test binaries still to go, when the run was stopped; the SHA-3, SHAKE and Keccak Monte Carlo tests alone took over 8 minutes. At opt-level 1 the library compiled in 3m39s and all its tests ran in about one minute. On the native platform opt-level 0 is kept so the run matches a plain `cargo test`; there the library tests at opt-level 0 took between 1m32s and 3m37s across runs, most of it in tests that spawn many threads, whose time varies with scheduling.

## Known problems

- **Intermittent stalls on the emulated x86 guests.** On `linux/amd64` under Rosetta and on `linux/386` under QEMU, a test step sometimes stops making progress and runs until the time limit. Nearly every stall was in the CLI tests, which start the `hasher` binary from many test threads at once; one was in `Doc-tests hasher` of `library tests (--no-default-features)` (`running 3 tests`, then nothing for 10m30s), a build with no algorithm feature, where Rust's doc-test runner also starts child processes. The stalled tests differ from run to run. On 2026-11-30 the process table of a stalled `linux/386` container showed ten `hasher` children, all exited and waiting to be collected (zombies), under a test program of 18 threads that never collected them, unchanged two and a half minutes later: `hasher` had finished every time, and the test program under emulation was the part that stopped. With one test thread (`RUST_TEST_THREADS=1`) the `linux/386` CLI tests passed with and without default features in 4m11s and 3m10s. So on these two guests, when they are emulated, the script runs the two CLI test steps on one test thread, and the log says so. The other four emulated platforms and native `linux/arm64` have never stalled. Whether the fault is in the emulators or in how the test program waits for its children under them is not diagnosed, and the library test steps, which keep their threads, can still stall in the doc tests, and on 2026-12-01 a per-feature step on `linux/amd64` stalled while compiling, so the test program is not the only process affected; when that happens, re-run the platform with `--platform`, optionally with a shorter `--time-limit`.
- **Intermittent crashes and stalls in the threaded library tests on `linux/s390x`.** On 2026-12-02 (Docker 29.8.2 in OrbStack, the Apple M4 Max of the other runs) the unit tests `tests::parallel::` of the library, which start threads through `digest_reader_parallel`, sometimes ended with `qemu: uncaught target signal 11 (Segmentation fault)` or stopped making progress until the time limit, with and without `simd`. Run alone, eight rounds each, they failed in 7 of 16 rounds at revision `e4bcdf6` and in 5 of 16 with the later changes, so the fault is older than those changes; a round that passes takes 18 seconds. No `unsafe` block is compiled on s390x, which has no back end, so the crash does not come from the library's own code; the cause was not found, and QEMU's user-mode emulation of threads is the suspect. In the level `standard` run of that day the platform was `SKIPPED (time limit 40m)` in `library tests (--features simd)` after `library tests (default features)` had passed; the remaining steps were then run by hand in the same image, repeating a step only after a crash or a stall, and all passed (`library tests (--features simd)` on its second attempt, the others on the first). The script does not retry.

## Reading the output

The terminal shows one line per step with its result and duration, and for a failed step the failing test names, panic messages and compiler errors (at most 12 lines). The summary table has one row per platform: platform, word size, endianness, mode (`native`, `rosetta` or `qemu`), level, result (`PASS`, `FAIL (n of m steps)`, or `SKIPPED` with the reason), duration, and the number of algorithms whose `SIMD` column in `hasher algorithms` reads `yes` (`-` when that step did not run).

Each platform's log, `<logs>/<platform with / replaced by ->.log` (such as `linux-arm-v7.log`), holds the full output of every step. Each step starts with `===== step: <name>` and ends with `===== exit status <n> after <duration>`, and the log ends with `===== result: ...`. To find a failure, search for `FAILED`, `panicked at` or `error`.

## Clearing the Docker resources

The script creates only resources whose names start with `hasher-`:

```sh
docker volume ls --filter name=hasher-                       # the registry and target volumes
docker image ls hasher-test                                  # the derived images
docker volume rm $(docker volume ls -q --filter name=hasher-)
docker image rm $(docker image ls -q hasher-test)
```

Removing a target volume makes that platform's next run build from scratch; removing `hasher-cargo-registry` makes Cargo download the dependencies again. The base `rust:<version>-slim` images are pulled by Docker as usual and are removed with `docker image rm rust:<version>-slim`.
