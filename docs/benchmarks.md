# Benchmarks

Hasher's throughput is measured with two tools, both in the repository and both using only the standard libraries of Rust and Python:

- [`crates/hasher/examples/throughput.rs`](../crates/hasher/examples/throughput.rs), a Cargo example of the library. For each algorithm compiled in, or those named on its command line, it hashes an in-memory buffer (byte `i` is `i % 251`) with `Hasher::new`, `Hasher::update` in 64 KiB pieces and `Hasher::finalize`. The default sizes are 64 bytes, 4 KiB, 1 MiB and 64 MiB. Each measurement repeats the hash until it has run for at least 0.2 seconds, and the best of 5 measurements is reported. The output is tab-separated: `algorithm`, `bytes`, `seconds` (per hash) and `mib_per_s`. Small sizes include the cost of `new` and `finalize`; no I/O is timed.
- [`scripts/bench.py`](../scripts/bench.py), the end-to-end harness. It builds the release CLI and the example, writes its input files to a temporary directory outside the repository (a 256 MiB file, and 2,000 files of 16 KiB, both of the same pattern), reads them once so they are in the page cache, then measures:
  - `memory`: the example's numbers, as above;
  - `large`: `hasher hash -a <name> large.bin`, the whole process including start-up, best of 3;
  - `small`: `hasher hash -a <name>` over all 2,000 small files in one invocation, best of 3;
  - `read`: a plain read of the large file in 1 MiB pieces from Python, as the I/O ceiling.

  It prints a table and deletes its temporary files when it exits.

MiB/s is `bytes / seconds / 2^20` throughout.

## Running it

From the repository root, with Python 3 and the pinned Rust toolchain:

```sh
cargo run --release --locked -p hasher-lib --example throughput                 # in-memory only, every algorithm
cargo run --release --locked -p hasher-lib --example throughput -- xxh3-64 sha256 --sizes 4096,1048576
python3 scripts/bench.py                                                      # everything, table only
python3 scripts/bench.py --json docs/benchmarks/baseline-<revision>.json      # save a run
python3 scripts/bench.py --compare docs/benchmarks/baseline-3879635.json      # ratio per row against a saved run
python3 scripts/bench.py --cases large --algorithms xxh3-64,blake2b-512,sha256
python3 scripts/bench.py --hasher-args="--jobs 4"                             # extra options for `hasher hash`
python3 scripts/bench.py --hasher-args="--jobs 1 --simd"                      # the accelerated back ends
cargo run --release --locked -p hasher-lib --features simd --example throughput -- sha256 sha224 --simd
python3 scripts/bench.py --statistic median                                   # median of the runs instead of the best
```

Write `--hasher-args` and `--example-args` with `=` when the value starts with `--`, as above: `--hasher-args "--simd"` makes Python's `argparse` read `--simd` as an option of `bench.py` and fail. The example's `--simd` needs the library's `simd` feature, hence `--features simd`; without it the example warns and runs the portable code.

`--json FILE` writes the rows and an environment block: the date, git revision and whether the tree was dirty, the `rustc` version, OS, architecture, logical CPU count (`os.cpu_count()`) and Python version. `--compare FILE` adds a `ratio` column, this run's MiB/s divided by the saved run's, so a value above 1 is faster; rows are matched on case, algorithm, size and file count. Other options: `--large-mib`, `--small-count` and `--small-kib` change the input sizes, `--runs` the best-of count for the CLI and read cases, `--statistic median` reports the median of those runs instead of the best (the default, `best`, keeps the meaning of saved runs for `--compare`; `--json` records the choice under `settings.statistic`), `--example-args` passes options to the example, and `--no-build` uses the binaries already in `target/release`. A full run took about 3 minutes on the machine below, most of it in the `memory` case. Compare runs only from the same machine, with the same sizes, and with nothing else busy. To gauge the noise, two full runs of the same tree (an earlier, heap-only build of the read buffer), compared with `--compare`, against the baseline gave ratios of 0.996 to 1.032 for the `large` and `read` rows, 0.939 to 1.093 for the `small` rows, and 0.976 to 1.139 for the `memory` rows (the outliers being the CRCs and the 64-byte sizes); treat differences smaller than that as noise.

## Machine

The revisions this page and the files in `docs/benchmarks/` name, such as `3879635` and `e4bcdf6`, are commits of the history before the release `v0.2.0`, which combined that history into one commit. They are not in the repository; each names the state of the code a run measured. The revision `1e13e27` of "Release 0.2.0" below is in the repository: it is the commit the tag `v0.2.0` points at.

The numbers below come from one run on one machine: an arm64 Mac with 16 logical CPUs, macOS 27.2.1, `rustc 1.100.0 (0ef1bc386 2026-11-09)`, Python 3.14.8, on 2026-11-25, at revision `3879635` with this change in the working tree (the two-stage read buffer). Every input file was in the page cache, so the end-to-end numbers measure the CPU and the read path, not the disk. They are not a statement about other machines: repeat them on x86-64 and with a cold cache before choosing thresholds from them. The raw results are in [`benchmarks/baseline-3879635.json`](benchmarks/baseline-3879635.json); later steps compare against that file with `--compare`.

## Baseline

Single-threaded MiB/s. The first four columns are in-memory (`memory`); the last two are end-to-end `hasher hash` runs (`large` and `small`). The plain read of the 256 MiB file ran at 25,337 MiB/s. The CRC rows were measured with the old bitwise loop and are superseded by "Table-driven CRCs" under "One core" below; the table stays as the baseline that `--compare` runs refer to.

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| adler32 | 2,322 | 3,708 | 3,749 | 3,723 | 3,114 | 913 |
| blake2b-512 | 528 | 1,427 | 1,441 | 1,439 | 1,340 | 634 |
| blake3 | 463 | 1,048 | 1,056 | 1,059 | 998 | 543 |
| crc32 | 182 | 168 | 168 | 168 | 166 | 146 |
| crc32c | 267 | 285 | 284 | 285 | 279 | 223 |
| crc64-nvme | 176 | 172 | 172 | 171 | 170 | 148 |
| keccak-256 | 277 | 985 | 1,016 | 1,018 | 968 | 534 |
| md5 | 174 | 350 | 357 | 353 | 345 | 269 |
| sha1 | 194 | 428 | 435 | 434 | 422 | 305 |
| sha224 | 184 | 403 | 412 | 412 | 397 | 296 |
| sha256 | 184 | 404 | 413 | 412 | 401 | 297 |
| sha3-256 | 267 | 985 | 1,016 | 1,017 | 966 | 525 |
| sha3-512 | 277 | 537 | 542 | 542 | 527 | 362 |
| sha384 | 252 | 556 | 580 | 579 | 567 | 367 |
| sha512 | 253 | 554 | 578 | 577 | 572 | 369 |
| xxh3-128 | 1,532 | 20,300 | 25,277 | 25,091 | 10,615 | 1,099 |
| xxh3-64 | 1,756 | 20,556 | 25,253 | 25,081 | 10,696 | 1,146 |
| xxh64 | 2,718 | 21,648 | 23,730 | 23,672 | 11,022 | 1,145 |

What the table shows:

- Every algorithm except the xxHash family runs end to end within about 17% of its in-memory speed, so it is limited by the CPU, not by reading.
- The xxHash family hashes at about 25,000 MiB/s in memory, about the speed of the plain read, but end to end reaches about 10,600 to 11,000 MiB/s, because one thread alternates between reading and hashing.
- The small-files case, 32,000,000 bytes in 2,000 files, is dominated by per-file cost for the fast algorithms: about 27 ms for xxh3-64, or roughly 14 µs per file, against about 1.3 ms of hashing at the in-memory speed. That is the case the `--jobs` scheduler targets.

## Release 0.2.0

One full run of `python3 scripts/bench.py --json docs/benchmarks/baseline-1e13e27.json` with the default settings, on 2026-12-02, on a clean checkout of the tag `v0.2.0` (revision `1e13e27`): the same arm64 Mac with 16 logical CPUs, macOS 27.2.1, `rustc 1.100.0 (0ef1bc386 2026-11-09)`, Python 3.14.8, every input file in the page cache. The raw results are in [`benchmarks/baseline-1e13e27.json`](benchmarks/baseline-1e13e27.json), and it is the run to give `--compare` for a change made after the release. It covers all 51 algorithms. The plain read of the 256 MiB file ran at 19,424 MiB/s.

MiB/s. The first four columns are in-memory (`memory`), single-threaded, portable code: the `throughput` example was run without `--simd`. The last two are end-to-end `hasher hash` runs (`large` and `small`) with no extra options, so `--jobs` had its default, 16 on this machine, and `--simd` was off: the 2,000 small files were hashed on the file scheduler's thread pool, and `blake3`, `crc32`, `crc32c`, `crc64-nvme`, `crc64-xz`, `adler32` and `crc32-cksum` hashed the large file on several threads. These two columns are therefore not comparable with the single-threaded "Baseline" table above.

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| adler32 | 1,555 | 3,461 | 3,486 | 3,496 | 12,402 | 1,077 |
| blake2b-512 | 489 | 1,376 | 1,395 | 1,396 | 1,265 | 1,005 |
| blake2s-256 | 565 | 779 | 784 | 785 | 745 | 1,044 |
| blake2sp-256 | 58 | 756 | 816 | 814 | 768 | 1,047 |
| blake3 | 441 | 1,036 | 1,041 | 1,041 | 8,490 | 1,046 |
| cityhash64 | 1,576 | 9,205 | 10,029 | 6,173 | 4,508 | 1,030 |
| crc16-modbus | 445 | 492 | 498 | 498 | 473 | 1,105 |
| crc16-xmodem | 408 | 444 | 443 | 444 | 430 | 1,082 |
| crc32 | 1,552 | 2,286 | 2,300 | 2,295 | 12,140 | 1,082 |
| crc32-cksum | 1,580 | 2,418 | 2,436 | 2,421 | 12,444 | 1,063 |
| crc32c | 1,527 | 2,284 | 2,299 | 2,295 | 12,617 | 1,081 |
| crc64-nvme | 1,506 | 2,263 | 2,261 | 2,244 | 12,297 | 1,086 |
| crc64-xz | 1,495 | 2,236 | 2,262 | 2,256 | 12,308 | 1,049 |
| farmhash-fingerprint64 | 1,979 | 19,596 | 23,806 | 23,733 | 9,253 | 1,044 |
| fnv1a-32 | 768 | 930 | 936 | 929 | 872 | 1,090 |
| fnv1a-64 | 779 | 922 | 929 | 932 | 876 | 1,070 |
| keccak-256 | 242 | 951 | 980 | 987 | 924 | 1,044 |
| kt128 | 285 | 2,106 | 2,199 | 2,205 | 1,906 | 1,038 |
| md4 | 430 | 1,019 | 1,042 | 1,046 | 965 | 1,073 |
| md5 | 162 | 329 | 335 | 335 | 328 | 1,053 |
| murmur2 | 1,369 | 3,488 | 3,526 | 2,933 | 2,470 | 1,074 |
| murmur3-x64-128 | 1,530 | 7,057 | 7,384 | 7,372 | 4,899 | 1,013 |
| murmur3-x86-32 | 1,592 | 2,931 | 2,981 | 2,980 | 2,480 | 1,060 |
| quickxorhash | 338 | 19,255 | 100,246 | 82,071 | 12,964 | 999 |
| rapidhash-v3 | 1,949 | 42,427 | 59,948 | 57,751 | 12,274 | 1,024 |
| ripemd160 | 190 | 401 | 408 | 409 | 395 | 1,030 |
| sha1 | 183 | 416 | 421 | 427 | 410 | 1,047 |
| sha224 | 171 | 386 | 396 | 393 | 384 | 1,019 |
| sha256 | 172 | 388 | 396 | 394 | 383 | 1,010 |
| sha3-224 | 254 | 1,006 | 1,047 | 1,043 | 979 | 1,063 |
| sha3-256 | 247 | 955 | 988 | 990 | 925 | 1,072 |
| sha3-384 | 250 | 739 | 756 | 752 | 719 | 1,034 |
| sha3-512 | 245 | 517 | 523 | 502 | 506 | 1,024 |
| sha384 | 213 | 463 | 490 | 486 | 544 | 1,026 |
| sha512 | 214 | 524 | 520 | 521 | 540 | 998 |
| sha512-224 | 212 | 553 | 533 | 531 | 553 | 1,045 |
| sha512-256 | 219 | 481 | 536 | 511 | 546 | 1,052 |
| shake128 | 254 | 1,150 | 1,208 | 1,182 | 1,129 | 1,054 |
| shake256 | 245 | 928 | 977 | 976 | 928 | 1,017 |
| siphash-1-3 | 1,922 | 5,004 | 5,198 | 5,185 | 3,841 | 1,026 |
| siphash-2-4 | 1,429 | 2,771 | 2,867 | 2,857 | 2,381 | 1,041 |
| sm3 | 144 | 321 | 326 | 324 | 312 | 977 |
| streebog-256 | 83 | 327 | 344 | 349 | 342 | 1,005 |
| sum-bsd | 977 | 1,200 | 1,209 | 1,215 | 1,109 | 1,081 |
| sum-sysv | 3,053 | 58,745 | 78,833 | 74,447 | 12,778 | 1,046 |
| whirlpool | 103 | 219 | 222 | 220 | 217 | 881 |
| wyhash | 2,152 | 27,880 | 33,098 | 32,832 | 10,283 | 1,018 |
| xxh3-128 | 1,297 | 18,826 | 24,288 | 24,033 | 9,352 | 971 |
| xxh3-64 | 1,427 | 18,953 | 24,153 | 24,057 | 9,369 | 1,072 |
| xxh32 | 2,167 | 5,307 | 5,442 | 5,417 | 3,941 | 1,071 |
| xxh64 | 2,200 | 20,250 | 22,701 | 22,711 | 9,150 | 1,036 |

## Read-buffer size

`Hasher::digest_reader` (`crates/hasher/src/lib.rs`) reads through a two-stage buffer: a 32 KiB array on the stack (`STACK_READ_BUFFER_SIZE`) until the reads have returned more than 32 KiB in total, then a 256 KiB heap buffer (`READ_BUFFER_SIZE`) for the rest of the stream. Before this change it used only the 32 KiB stack array. The heap size was chosen first, with single-buffer builds: each size below was built into its own release binary, with one heap buffer of that size for the whole stream, and the binaries were run in turn, three rounds, with `python3 scripts/bench.py --no-build --cases large --algorithms xxh3-64,blake2b-512,sha256` (256 MiB file, best of 3 per run). The table gives the median MiB/s of the three runs, with the lowest and highest in brackets.

| Buffer | xxh3-64 | blake2b-512 | sha256 |
| --- | ---: | ---: | ---: |
| 32 KiB, stack (before) | 9,604 (9,444–9,612) | 1,299 (1,287–1,301) | 394 (387–395) |
| 32 KiB, heap | 9,651 (9,587–9,689) | 1,302 (1,302–1,302) | 395 (393–398) |
| 64 KiB, heap | 9,989 (9,823–10,142) | 1,308 (1,281–1,315) | 392 (390–395) |
| 128 KiB, heap | 10,303 (10,210–10,387) | 1,318 (1,309–1,326) | 395 (394–399) |
| 256 KiB, heap | 10,540 (10,186–10,588) | 1,318 (1,307–1,320) | 392 (391–394) |
| 512 KiB, heap | 10,675 (10,601–10,741) | 1,315 (1,305–1,323) | 395 (394–396) |
| 1 MiB, heap | 10,716 (10,674–10,730) | 1,320 (1,316–1,323) | 395 (391–395) |

Three more rounds of the stack 32 KiB, 128 KiB, 256 KiB, 512 KiB and 1 MiB binaries gave xxh3-64 medians of 9,593, 9,935, 10,641, 10,687 and 10,738 MiB/s.

**Choice of the heap size: 256 KiB.** For xxh3-64 each doubling up to 256 KiB gains 2 to 4%, and 128 KiB is clearly below 256 KiB in both sets of rounds. Above 256 KiB the remaining gain to 1 MiB is 1 to 2%, smaller than the spread between runs of the same binary. BLAKE2b-512 gains 1 to 2%, and SHA-256 does not change, as expected for an algorithm that is far slower than reading. A heap buffer of the same 32 KiB size performs as the stack one does.

**Why two stages.** A 256 KiB buffer does not belong on the stack, because worker threads will call `digest_reader` with small stacks. On the heap, though, allocating it for every input cost about 5% on the small-files case: a few microseconds per file. So the reader starts with the old 32 KiB stack buffer and allocates the heap buffer only once the input has shown itself to be longer than that. The rule counts bytes read, not reads, so a reader that returns short counts still switches after 32 KiB and never allocates for a shorter input. A 32 KiB input never allocates. A file, whose reads fill the buffer, gets two stack reads and then 256 KiB reads.

The three builds below were run in turn, five rounds, with `python3 scripts/bench.py --no-build --cases large,small --algorithms xxh3-64,blake2b-512,sha256`. The table gives the median MiB/s, with the lowest and highest in brackets.

| Build | Case | xxh3-64 | blake2b-512 | sha256 |
| --- | --- | ---: | ---: | ---: |
| 32 KiB stack only (before) | 256 MiB file | 9,633 (9,611–9,675) | 1,305 (1,293–1,310) | 392 (390–394) |
| 256 KiB heap only | 256 MiB file | 10,509 (10,461–10,678) | 1,320 (1,313–1,333) | 398 (393–400) |
| two-stage (chosen) | 256 MiB file | 10,574 (10,525–10,584) | 1,334 (1,329–1,336) | 400 (399–400) |
| 32 KiB stack only (before) | 2,000 × 16 KiB | 1,080 (1,054–1,112) | 612 (600–617) | 295 (292–296) |
| 256 KiB heap only | 2,000 × 16 KiB | 1,013 (999–1,052) | 593 (584–595) | 290 (287–291) |
| two-stage (chosen) | 2,000 × 16 KiB | 1,083 (1,067–1,106) | 618 (617–624) | 295 (292–297) |

The two-stage buffer keeps the large-file gain (xxh3-64 +10% over the old buffer, the same as the heap-only build within noise), and the small-files case is back at the old speed within noise.

## File scheduler

`hasher hash --jobs N` hashes several files at once on one Rayon pool of `min(N, files)` threads, in argument-order windows of at most four files per thread (`crates/hasher-cli/src/schedule.rs`). The numbers below were measured on the machine described above (arm64 macOS 27.2.1, 16 logical CPUs, `rustc 1.100.0`), on 2026-11-25, at revision `d0c150e` with the first version of the scheduler in the working tree. The current code, which hands non-regular files back to the calling thread, performs the same within noise; see "Non-regular files" below. Every input file was in the page cache, so they measure the CPU, the read path and the scheduler, not the disk.

Each cell is one `scripts/bench.py` run with `--no-build --cases small --algorithms sha256,blake3,crc32,xxh3-64 --runs 3 --statistic median`, the median of three runs of the whole `hasher hash` process, with `--hasher-args "--jobs N"` (none for the default, which is 16 on this machine). The first table uses the default sizes, `--small-count 2000 --small-kib 16`; the second `--small-count 32 --small-kib 32768`. The whole matrix was run twice, one round after the other. The tables give MiB/s from the first round and, in brackets, the speed-up over `--jobs 1` in the first and in the second round. Between the two rounds the same configuration differed by up to about 11% in MiB/s (crc32 at `--jobs 1`: 166 and 148 MiB/s on the large files), and by up to 15% in the 2,000-file xxh3-64 row, whose runs take about 25 ms (1,228 and 1,044 MiB/s at `--jobs 1`); the speed-ups differ by up to 0.2 between rounds in that row and by at most 0.9 in the others. Treat smaller differences as noise.

#### 2,000 files of 16 KiB (31.25 MiB)

| Algorithm | `--jobs 1` | `--jobs 2` | `--jobs 4` | `--jobs 8` | `--jobs 16` | default (16) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sha256 | 315 | 537 (1.71×, 1.70×) | 829 (2.63×, 2.77×) | 1,126 (3.58×, 3.68×) | 1,203 (3.82×, 4.07×) | 1,219 (3.87×, 4.15×) |
| blake3 | 568 | 848 (1.49×, 1.50×) | 1,229 (2.16×, 2.29×) | 1,405 (2.47×, 2.61×) | 1,299 (2.29×, 2.48×) | 1,287 (2.27×, 2.46×) |
| crc32 | 148 | 263 (1.78×, 1.85×) | 447 (3.03×, 3.18×) | 718 (4.86×, 5.09×) | 960 (6.50×, 6.92×) | 949 (6.43×, 6.89×) |
| xxh3-64 | 1,228 | 1,352 (1.10×, 1.24×) | 1,825 (1.49×, 1.58×) | 1,686 (1.37×, 1.53×) | 1,301 (1.06×, 1.26×) | 1,320 (1.08×, 1.27×) |

#### 32 files of 32 MiB (1 GiB)

| Algorithm | `--jobs 1` | `--jobs 2` | `--jobs 4` | `--jobs 8` | `--jobs 16` | default (16) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sha256 | 406 | 794 (1.96×, 1.97×) | 1,528 (3.77×, 3.83×) | 3,017 (7.44×, 7.65×) | 4,564 (11.25×, 11.27×) | 4,673 (11.52×, 11.35×) |
| blake3 | 1,025 | 1,968 (1.92×, 1.97×) | 3,880 (3.79×, 3.86×) | 7,548 (7.36×, 7.61×) | 10,922 (10.65×, 10.59×) | 11,404 (11.13×, 10.74×) |
| crc32 | 166 | 324 (1.95×, 1.97×) | 583 (3.51×, 3.89×) | 1,148 (6.91×, 7.78×) | 2,033 (12.24×, 13.02×) | 1,953 (11.76×, 12.93×) |
| xxh3-64 | 11,800 | 22,138 (1.88×, 1.87×) | 39,246 (3.33×, 3.37×) | 65,207 (5.53×, 5.80×) | 79,237 (6.72×, 6.67×) | 79,659 (6.75×, 6.90×) |

What the tables show:

- With 32 files of 32 MiB, every algorithm scales with the job count. SHA-256, BLAKE3 and CRC-32 reach 10.6 to 13.0 times their `--jobs 1` speed at 16 jobs, 6.9 to 7.8 times at 8 jobs and 3.5 to 3.9 times at 4. XXH3-64 reaches about 6.7 times, about 79,000 MiB/s, at 16 jobs: one gibibyte then takes about 13 ms, so the start-up of the process and of the pool and the memory bandwidth for copying out of the page cache take a large share, and the gain from 8 to 16 jobs is small.
- With 2,000 files of 16 KiB, the slower algorithms still gain: CRC-32 6.5 to 6.9 times and SHA-256 3.8 to 4.1 times at 16 jobs. BLAKE3 peaks at 8 jobs (2.5 to 2.6 times) and is slightly slower at 16.
- XXH3-64 does not scale on the 2,000 small files. Hashing the 31.25 MiB takes about 1.3 ms at its in-memory speed; the rest of the roughly 25 ms is spent opening, reading and closing 2,000 files, which does not get faster with more threads on this machine. The best result is about 1.5 times at 4 jobs, and at 16 jobs, the default, the gain is only 1.1 to 1.3 times. XXH3-128 and XXH64 are expected to behave the same way but were not measured.
- The default (no `--jobs`) performs like `--jobs 16`, as it should on 16 logical CPUs.

### `--jobs 1` against the sequential code

`--jobs 1` runs every input on the calling thread and builds no pool. To check that it is not slower than the code before the scheduler, the release binary of revision `d0c150e` without the change (built from `git archive HEAD` in a temporary directory) and the new binary were measured in turn, five rounds of three runs each: `scripts/bench.py --no-build --cases small,large --algorithms sha256,blake3,crc32,xxh3-64 --runs 3 --statistic median`, for the old binary, the new one with `--jobs 1`, and the new one with the default. The table gives the median over the five rounds of new MiB/s divided by old MiB/s, with the lowest and highest round in brackets.

| Algorithm | 2,000 × 16 KiB, `--jobs 1` | 256 MiB file, `--jobs 1` | 256 MiB file, default |
| --- | ---: | ---: | ---: |
| sha256 | 1.008 (0.949–1.016) | 1.001 (0.990–1.008) | 1.000 (0.996–1.008) |
| blake3 | 0.994 (0.983–1.206) | 0.998 (0.992–1.003) | 0.997 (0.988–1.003) |
| crc32 | 1.005 (1.001–1.052) | 1.003 (0.984–1.004) | 1.002 (0.997–1.005) |
| xxh3-64 | 1.012 (0.953–1.078) | 0.997 (0.984–1.013) | 1.000 (0.988–1.003) |

Every median is within 1.2% of 1 and inside the spread between rounds, so `--jobs 1` is as fast as the sequential code within noise. A single file runs on the calling thread whatever `--jobs` says, so the default gives the same speed on the 256 MiB file.

### Non-regular files

A FIFO, a pipe or a character device such as `/dev/stdin` must not be read by two threads, and must be read in input order. Two ways of ensuring this were measured.

1. **`stat` by path before scheduling (replaced).** The calling thread called `fs::metadata` on every operand and sent only regular files to the pool. Against the first scheduler version, five interleaved rounds of `scripts/bench.py --no-build --cases small --algorithms sha256,blake3,crc32,xxh3-64 --runs 3 --statistic median` on 2,000 files of 16 KiB gave median ratios of 0.990 to 1.005 at `--jobs 1`, where no metadata was read, but 0.876 to 0.906 at the default (16). That is a 9 to 12% loss: 2,000 `stat` calls of about 1.5 µs each, made in sequence before any file was hashed. A build with the check forced off confirmed the cause. On the 600,000-line sumfile below, `check` at the default took 6.7 s instead of 5.6 s.
2. **`fstat` of the open handle on the worker (current).** Every file operand goes to the pool. The worker opens it and checks the open handle with `File::metadata`. It hashes a regular file, and hands any other handle back unread, so the calling thread reads it in order. Stdin is never sent to a worker. On a sequential executor the `fstat` is skipped. Measured against the first scheduler version (no check at all), five interleaved rounds of `scripts/bench.py --no-build --cases small --algorithms sha256,xxh3-64 --runs 3 --statistic median`, with the default sizes and with `--small-count 32 --small-kib 32768`. The table gives median MiB/s over the rounds and the median ratio of current to first, with the lowest and highest round in brackets.

| Case | `--jobs` | Algorithm | First version | Current | Ratio |
| --- | --- | --- | ---: | ---: | ---: |
| 2,000 × 16 KiB | 1 | sha256 | 286 | 293 | 1.000 (0.992–1.043) |
| 2,000 × 16 KiB | 1 | xxh3-64 | 1,083 | 1,095 | 1.030 (0.970–1.053) |
| 2,000 × 16 KiB | default | sha256 | 1,196 | 1,176 | 0.984 (0.970–1.000) |
| 2,000 × 16 KiB | default | xxh3-64 | 1,310 | 1,298 | 0.995 (0.981–1.001) |
| 32 × 32 MiB | 1 | sha256 | 397 | 396 | 0.997 (0.990–1.006) |
| 32 × 32 MiB | 1 | xxh3-64 | 11,501 | 11,591 | 1.005 (1.000–1.023) |
| 32 × 32 MiB | default | sha256 | 4,501 | 4,556 | 1.019 (0.994–1.041) |
| 32 × 32 MiB | default | xxh3-64 | 78,290 | 77,630 | 0.994 (0.981–1.006) |

Every median ratio is within the spread between rounds, so the handle check costs nothing measurable. An intermediate build that also ran the `fstat` with one job was about 4% slower on the 600,000-line `check` at `--jobs 1` (5.5 to 5.7 s against 5.3 s), which is why a sequential executor skips it.

### Memory of `check`

`check` reads one sumfile at a time and parses its lines lazily as the scheduler pulls them. Peak resident memory (three rounds for the current code, two for the others) was measured with Python's `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` around one `hasher check -q` run of a sumfile of 600,000 lines (43,800,000 bytes, 41.8 MiB) naming 1,000 small files, with the release binaries of revision `d0c150e` (no scheduler), of the first scheduler version (which parsed every sumfile into owned entries before hashing), and of the current code. Two rounds gave the same values within 0.1 MiB:

| Binary | `--jobs 1` | default (16) |
| --- | ---: | ---: |
| `d0c150e`, no scheduler | 44.4 MiB (no `--jobs` option) | – |
| first scheduler version | 142.0 MiB | 143.6 MiB |
| current | 44.5 MiB | 46.0–46.2 MiB |

With the current code, peak memory is the size of the sumfile plus about 3 MiB, as before the scheduler. This sumfile names 1,000 files of at most 96 bytes, 600 times each. Its run time is dominated by opening and closing files and does not improve with more jobs. Over three rounds the current code took 5.30 to 5.52 s at `--jobs 1` and 5.63 to 5.68 s at the default, against 5.31 to 5.33 s and 5.60 to 5.67 s for the first version. The replaced path `stat` build took 6.7 s at the default.

## One large input (BLAKE3)

`Hasher::digest_reader_parallel` (`crates/hasher/src/lib.rs`, with the engine in `crates/hasher/src/segment.rs`) hashes one BLAKE3 stream on up to `max_threads` worker threads, and `hasher hash` gives a single input all `--jobs` threads. The library hashes the first 1 MiB (`PARALLEL_THRESHOLD`) on the calling thread, then reads 256 KiB segments (`PARALLEL_SEGMENT_SIZE`) on the calling thread and hands every segment but the last to a worker. A later measurement of both constants kept them ("Parallel threshold and segment size on AArch64" below); the numbers in this section were not used to choose them. This section is the record of the change that first hashed one BLAKE3 input on several threads, when BLAKE3 was the only algorithm with a parallel path. The CRCs and Adler-32 joined it later, together with the faster single-thread code of "One core"; their numbers, and BLAKE3's on that tree, are in "One large input (CRCs and Adler-32)" below.

The numbers were measured on 2026-11-25 with the release build, at revision `c009f43` with the parallel BLAKE3 change in the working tree, on a Mac16,6: arm64 macOS 27.2.1, 16 logical CPUs (12 performance cores and 4 efficiency cores), `rustc 1.100.0`. The "Machine" section above names an arm64 Mac with 16 logical CPUs and macOS 27.2.1 but not the model or the core types, so these numbers come from the same kind of machine and are not claimed to come from the same one. Every input file was in the page cache. Each row is the best of 3 runs of the whole `hasher hash` process (the default `--runs 3 --statistic best`):

```sh
python3 scripts/bench.py --cases large --algorithms blake3 --hasher-args "--jobs N" --json docs/benchmarks/blake3-parallel-jobs<N>.json
python3 scripts/bench.py --cases large --algorithms blake3                      # the default, no --jobs
```

#### BLAKE3, one 256 MiB file

| `--jobs` | MiB/s | Seconds | Speed-up over `--jobs 1` |
| --- | ---: | ---: | ---: |
| 1 | 1,014.7 | 0.2523 | 1.00 |
| 2 | 1,916.3 | 0.1336 | 1.89 |
| 4 | 3,416.2 | 0.07494 | 3.37 |
| 8 | 6,344.1 | 0.04035 | 6.25 |
| 16 | 8,883.1 | 0.02882 | 8.76 |
| default (16) | 8,829.2 | 0.02899 | 8.70 |

A plain read of the same file ran at 24,609 MiB/s in the same session. The raw results for `--jobs` 1, 2, 4, 8 and 16 are in [`benchmarks/blake3-parallel-jobs1.json`](benchmarks/blake3-parallel-jobs1.json), [`-jobs2`](benchmarks/blake3-parallel-jobs2.json), [`-jobs4`](benchmarks/blake3-parallel-jobs4.json), [`-jobs8`](benchmarks/blake3-parallel-jobs8.json) and [`-jobs16`](benchmarks/blake3-parallel-jobs16.json).

Other cases from the same session, with the same settings:

- Algorithms that cannot split their input are not affected by the job count. On the 256 MiB file, `sha256` ran at 407.6 MiB/s with `--jobs 1` and 405.2 MiB/s with `--jobs 8`, and `xxh3-64` at 10,827.9 and 10,741.0 MiB/s (`--cases large --algorithms sha256,xxh3-64`).
- BLAKE3 on 2,000 files of 16 KiB (`--cases small --algorithms blake3`) ran at 533.0 MiB/s with `--jobs 1` and 1,251.0 MiB/s with the default. With a pool of 16 file threads every input gets one library thread, and a 16 KiB input is below the threshold anyway, so this is the file scheduler's gain alone.

### `--jobs 1` against the baseline

`--jobs 1` passes a budget of 1 to the library, which is exactly `digest_reader`. A full run with `--hasher-args "--jobs 1"` (every case and every algorithm) was compared with `--compare docs/benchmarks/baseline-3879635.json`; the ratio is this run's MiB/s divided by the baseline's. No row was below 0.95. The rows above 1.05 were all in the `small` case: xxh3-128 1.067, sha512 1.055, sha384 1.052 and xxh64 1.051, inside the 0.939 to 1.093 spread for `small` rows that two runs of one tree gave (see "Running it"). The BLAKE3 rows were 0.998 (`memory`, 64 B), 1.014 (4 KiB), 1.013 (1 MiB), 1.012 (64 MiB), 1.013 (`large`) and 1.033 (`small`). So `--jobs 1` is as fast as before within noise.

What the numbers show:

- BLAKE3 on one large file scales nearly linearly to 8 threads (6.25 times at 8) and flattens from 8 to 16 (8.76 times at 16). The machine has 12 performance cores and 4 efficiency cores, so threads beyond the twelfth can only run on slower cores, and one thread does all the reading and merging. At 8,883.1 MiB/s the whole process takes 0.02882 s, start-up included, and the hashing is still below the plain read speed of 24,609 MiB/s.
- The default performs like `--jobs 16`, as it should on 16 logical CPUs.
- Not measured: x86-64, a cold cache, and inputs between 1 and 4 MiB with the current lazily spawning engine. No break-even size is claimed here; the later measurement kept the threshold and segment size ("Parallel threshold and segment size on AArch64" below).

## One core

Changes that make one thread faster ("Layer 3: one core" in `PLAN.md`), and what was learnt about measuring them. Unless stated otherwise, the numbers were measured on 2026-11-25 on the Mac16,6 described in "One large input (BLAKE3)" (arm64 macOS 27.2.1, 16 logical CPUs: 12 performance and 4 efficiency cores, `rustc 1.100.0`), at revision `d190cb5` with the slicing-by-8 CRCs and the CRCs and Adler-32 on the segment engine in the working tree, with every input file in the page cache, best of 3 runs.

### Table-driven CRCs

CRC-32, CRC-32C and CRC-64/NVME used to feed one bit at a time. They now use slicing-by-8: eight 256-entry tables per polynomial, generated at compile time by `const fn`s in `crates/hasher/src/crc.rs`, consume eight input bytes per step. A full run with `--jobs 1` (every case and every algorithm) was compared with `--compare docs/benchmarks/baseline-3879635.json`. The table gives this run's MiB/s and, in brackets, the ratio to the baseline (see "Baseline" above for the old numbers). Adler-32 and BLAKE3 are included because the same change also touched them. The raw results are in [`benchmarks/step4-jobs1.json`](benchmarks/step4-jobs1.json).

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| crc32 | 2,051.5 (11.27) | 2,516.6 (14.99) | 2,507.3 (14.93) | 2,499.7 (14.91) | 2,133.7 (12.83) | 730.0 (5.02) |
| crc32c | 2,048.6 (7.68) | 2,519.2 (8.85) | 2,502.4 (8.80) | 2,489.2 (8.73) | 2,158.4 (7.74) | 752.4 (3.38) |
| crc64-nvme | 1,707.0 (9.71) | 2,104.2 (12.25) | 2,074.8 (12.10) | 2,070.1 (12.08) | 1,837.8 (10.82) | 699.3 (4.72) |
| adler32 | 2,288.0 (0.985) | 3,707.9 (1.000) | 3,707.3 (0.989) | 3,673.9 (0.987) | 2,957.7 (0.950) | 910.5 (0.998) |
| blake3 | 448.9 (0.969) | 1,070.2 (1.021) | 1,078.7 (1.021) | 1,081.3 (1.021) | 983.0 (0.985) | 509.0 (0.937) |

The plain read of the 256 MiB file ran at 24,399.3 MiB/s (0.963). The other rows outside 0.95 to 1.05 were `memory` xxh3-128 at 4 KiB (0.867), `memory` xxh3-64 at 4 KiB (0.861), and `small` blake2b-512 (0.905), xxh64 (0.917) and keccak-256 (0.942). None of those algorithms changed; see "Differences between builds" below.

What the table shows:

- In memory the three CRCs are 7.68 to 14.99 times as fast as the bitwise loop. CRC-32 and CRC-32C now run the same table loop and reach about 2,500 MiB/s; CRC-32C's ratio is lower because its bitwise baseline was faster (285 against 168 MiB/s at 64 MiB in the Baseline table). CRC-64/NVME, with 64-bit tables, reaches 2,070.1 to 2,104.2 MiB/s from 4 KiB up.
- End to end on the 256 MiB file the CRCs gain 7.74 to 12.83 times. On the 2,000 small files they gain 3.38 to 5.02 times, because the per-file cost of opening and reading now dominates.
- Adler-32's sequential code did not change, and its rows stay within 0.95 to 1.0 of the baseline.

### BLAKE3 message permutation

After the slicing-by-8 tables and the CRC and Adler-32 parallel paths had enlarged the crate, sequential BLAKE3 became about 9% slower, although `blake3.rs` had not changed. The `throughput` example was run alternately on the release build of the parallel BLAKE3 commit (`d190cb5`) and of the enlarged tree, six rounds each: at 1 MiB the medians were 1,049 MiB/s for `d190cb5` and 959 MiB/s for the enlarged tree, with ranges that did not overlap, while SHA-256 and BLAKE2b-512 were unchanged. The slower binary contained a non-inlined instance of `core::array::try_map`, generated for `MSG_PERMUTATION.map(..)` in `compress`, the function every 64-byte block goes through. That call is now a plain loop over `MSG_PERMUTATION`. After the change, four alternating runs at 64 MiB gave 1,050 to 1,063 MiB/s against 1,015 to 1,039 MiB/s for the `d190cb5` build. The digest is unchanged; the vectors in `docs/blake3.md` verify it.

### `codegen-units = 1`, rejected

A release profile with `codegen-units = 1` was measured with `python3 scripts/bench.py --cases memory` against the default profile on the same tree. At 64 MiB (MiB/s):

| Algorithm | `codegen-units = 1` | Default profile |
| --- | ---: | ---: |
| crc32 | 2,185 | 2,500 |
| crc32c | 2,189 | 2,489 |
| keccak-256 | 943 | 1,018 |
| sha3-256 | 943 | 1,014 |
| sha3-512 | 503 | 542 |
| blake3 | 1,108 | 1,081 |

Only BLAKE3 gained, and five algorithms lost, so the setting was not adopted. `Cargo.toml` has no `[profile.release]` section.

### Differences between builds

The same code can measure differently in two builds, because the compiler places and inlines it differently. Two builds of the slicing-by-8 code that differ only in the BLAKE3 permutation loop measured CRC-64/NVME at 2,503 and 2,070 MiB/s (`memory`, 64 MiB). In the final build, XXH3-64 and XXH3-128 at 4 KiB measured 0.86 and 0.87 of the baseline, although their code did not change. Treat a difference between builds of up to about 15%, and as the CRC-64/NVME case shows sometimes more, as a layout effect unless an alternating A/B of the two builds shows otherwise.

### Constructing a hasher

Adding the `key` parameter for SipHash-2-4 gave `Params` an optional heap-allocated key. `Hasher::new` built an empty `Params` and dropped it on every call, which slowed every algorithm at the 64-byte size, where the constructor is a large share of the work. An alternating comparison with the `throughput` example at 64 bytes, five rounds, on the same arm64 Mac, against the commit before SipHash-2-4:

| Algorithm | Before SipHash-2-4 (MiB/s) | With `Params` built in `new` (MiB/s) |
| --- | ---: | ---: |
| xxh64 | 2,639 to 2,680 | 1,872 to 1,898 |
| xxh3-64 | 1,667 to 1,750 | 1,331 to 1,349 |
| xxh3-128 | 1,491 to 1,500 | 1,184 to 1,195 |
| crc32 | 2,062 to 2,351 | 2,109 to 2,127 |
| sha256 | 181 to 182 | 176 to 177 |

`Hasher::new` now passes plain values to the private `Hasher::build` and constructs no `Params`. Four further rounds after that change: xxh64 2,563 to 2,575 against 2,665 to 2,704, xxh3-64 1,634 to 1,683 against 1,568 to 1,679, xxh3-128 1,448 to 1,471 against 1,416 to 1,508, crc32 2,258 to 2,342 against 2,047 to 2,330, and sha256 177 to 180 against 180 to 181.

Read these with care. The 64-byte figures also move with the layout of the binary: a later comparison of two builds of unchanged xxh64 code, made from different directories, gave about 1,924 MiB/s for one and 2,596 MiB/s for the other, with one round of the slower build at 2,554. The change above removes real work from `Hasher::new`, but its measured effect cannot be separated cleanly from that variation.

## One large input (CRCs and Adler-32)

In the change that brought the slicing-by-8 CRCs, the CRCs and Adler-32 also joined BLAKE3 on the segment engine (`crates/hasher/src/segment.rs`). Their blocks combine, so a worker computes each 256 KiB segment's checksum from a zero register (CRCs) or from zero sums (Adler-32), and the calling thread folds the results in input order with the segment's length; no alignment is needed. The threshold, 1 MiB, and the segment size, 256 KiB, are the provisional ones chosen when BLAKE3 got its parallel path. The numbers were measured on the same machine and tree as "One core" above: one 256 MiB file, `hasher hash -a <name> --jobs N`, best of 3 runs, with `python3 scripts/bench.py --cases large --algorithms crc32,crc32c,crc64-nvme,adler32,blake3 --hasher-args "--jobs N"`. The table gives MiB/s and, in brackets, the speed-up over `--jobs 1`. The BLAKE3 row comes from this tree and is slightly higher than the earlier table in "One large input (BLAKE3)", which measured a different build. The raw results are in [`benchmarks/step4-large-jobs1.json`](benchmarks/step4-large-jobs1.json), [`-jobs2`](benchmarks/step4-large-jobs2.json), [`-jobs4`](benchmarks/step4-large-jobs4.json), [`-jobs8`](benchmarks/step4-large-jobs8.json) and [`-jobs16`](benchmarks/step4-large-jobs16.json).

| Algorithm | `--jobs 1` | `--jobs 2` | `--jobs 4` | `--jobs 8` | `--jobs 16` |
| --- | ---: | ---: | ---: | ---: | ---: |
| crc32 | 2,143.1 | 3,376.8 (1.58) | 5,857.3 (2.73) | 10,678.0 (4.98) | 13,753.0 (6.42) |
| crc32c | 2,184.1 | 3,348.6 (1.53) | 5,941.6 (2.72) | 10,771.0 (4.93) | 13,527.6 (6.19) |
| crc64-nvme | 1,878.8 | 3,332.4 (1.77) | 5,565.0 (2.96) | 10,301.6 (5.48) | 13,606.2 (7.24) |
| adler32 | 3,100.6 | 4,970.2 (1.60) | 8,497.6 (2.74) | 12,766.6 (4.12) | 14,965.7 (4.83) |
| blake3 | 1,022.1 | 1,947.5 (1.91) | 3,460.1 (3.39) | 6,541.2 (6.40) | 9,159.6 (8.96) |

On 2,000 files of 16 KiB (`--cases small`), `--jobs 1` and then the default gave: crc32 796.2 and 1,369.3 MiB/s, crc32c 794.6 and 1,365.3, crc64-nvme 741.9 and 1,339.8, adler32 917.2 and 1,336.4, blake3 556.3 and 1,316.3. A 16 KiB input is below the threshold, so this is the file scheduler's gain alone. The `--jobs 1` numbers differ from the `small` column of the table in "Table-driven CRCs" (for example crc32 796.2 against 730.0), which came from a separate run in the same session; that is the run-to-run spread of the `small` case.

What the numbers show:

- Two threads give 1.53 to 1.77 times for the CRCs and Adler-32, against 1.91 for BLAKE3. The likely reason, not measured, is that one thread does all the reading and merging, and at 1,878.8 to 3,100.6 MiB/s on one thread the reading is a larger share of the work than at BLAKE3's 1,022 MiB/s.
- At 16 threads the CRCs reach 6.19 to 7.24 times, 13,527.6 to 13,753.0 MiB/s, and Adler-32 4.83 times, 14,965.7 MiB/s. All stay below the plain read of 24,399.3 MiB/s measured in the same session.
- Not measured: x86-64, a cold cache, the default job count on one large file, and inputs between 1 and 4 MiB. A later measurement covered those inputs and kept the threshold and segment size ("Parallel threshold and segment size on AArch64" below).

## Accelerated back ends

The library's `simd` feature compiles in back ends with CPU-specific instructions, which run only when asked for (`Execution::simd`, or `--simd` in the CLI). The first one is SHA-256 and SHA-224 with the ARMv8 SHA-2 instructions on AArch64 (`crates/hasher/src/simd/sha256_aarch64.rs`). The numbers were measured on the Mac16,6 described in "One large input (BLAKE3)" (arm64 macOS, 16 logical CPUs: 12 performance and 4 efficiency cores), with the release build, best of 3, at revision `d190cb5` with the slicing-by-8 CRCs, the CRC and Adler-32 parallel paths and the first increment (SHA-256 and SHA-224) in the working tree. The second increment, SHA-1, CRC-32 and CRC-32C, was measured on a later tree; its numbers, including new SHA-256 and SHA-224 figures from that tree, are under "Second increment" below and supersede nothing above.

### The portable code without `--simd`

`python3 scripts/bench.py --compare docs/benchmarks/baseline-3879635.json --hasher-args="--jobs 1"`, without `--simd`, so every row runs the portable code. MiB/s, and in brackets the ratio to the baseline:

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sha256 | 177.5 (0.964) | 396.9 (0.982) | 408.4 (0.988) | 408.9 (0.992) | 397.7 (0.991) | 293.7 (0.988) |
| sha224 | 178.0 (0.967) | 400.8 (0.995) | 408.6 (0.991) | 408.2 (0.991) | 398.8 (1.003) | 295.4 (0.998) |

Every ratio is between 0.964 and 1.003; the lowest are the 64-byte rows. The CLI that `bench.py` builds has the `simd` feature, so without `--simd` the portable path pays only an `Option` check on the state before compressing; a build without the feature has no check at all (see "Two findings").

### SHA-256 and SHA-224 on AArch64

In memory, `cargo run --release --locked -p hasher-lib --features simd --example throughput -- sha256 sha224 --simd` (MiB/s):

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB |
| --- | ---: | ---: | ---: | ---: |
| sha256 | 689.7 | 2,324.2 | 2,410.1 | 2,411.1 |
| sha224 | 677.5 | 2,285.8 | 2,390.5 | 2,405.3 |

End to end, `python3 scripts/bench.py --cases large,small --algorithms sha256,sha224 --hasher-args="--jobs 1 --simd" --compare docs/benchmarks/baseline-3879635.json`, and the same with `--hasher-args="--simd"` (the default job count, 16 here). MiB/s, and for `--jobs 1` the ratio to the portable baseline in brackets. The raw results are in [`benchmarks/simd-sha2-jobs1.json`](benchmarks/simd-sha2-jobs1.json) and [`benchmarks/simd-sha2-default.json`](benchmarks/simd-sha2-default.json).

| Algorithm | 256 MiB file, `--jobs 1` | 2,000 × 16 KiB, `--jobs 1` | 256 MiB file, default | 2,000 × 16 KiB, default |
| --- | ---: | ---: | ---: | ---: |
| sha256 | 2,102.4 (5.238) | 759.6 (2.554) | 2,079.3 | 1,309.3 |
| sha224 | 2,067.9 (5.203) | 766.9 (2.592) | 2,092.1 | 1,324.1 |

What the numbers show:

- In memory the back end hashes about 2,400 MiB/s from 1 MiB up, against about 408 MiB/s for the portable code in the table above.
- End to end on the 256 MiB file it reaches 5.238 (SHA-256) and 5.203 (SHA-224) times the portable baseline. The default job count does not change a single file, because SHA-256 cannot be split.
- On the 2,000 small files the gain is 2.554 and 2.592 times with one job, because the per-file cost now dominates, and the file scheduler adds to it at the default job count.

### Update sizes

Measured with a scratch A/B program outside the repository, not with `bench.py`: SHA-256 over 64 MiB fed in updates of one size, portable against accelerated, ranges over the runs, MiB/s.

| Update size | Portable | Accelerated |
| --- | ---: | ---: |
| 1 byte | 199–207 | 327–334 |
| 3 bytes | 275–281 | 598–637 |
| 64 KiB | 401–409 | 2,326–2,407 |

Small updates gain less. The likely reason, not measured, is that most of their time goes to copying bytes into the block buffer, which both back ends do the same way.

### Two findings

- **Dispatch must compile out.** The first version chose between the back ends through a one-variant enum on every block, even in a build without the `simd` feature. That slowed 1-byte updates of portable SHA-256 in such a build from 178–184 to 111–143 MiB/s. Compiling the dispatch out when the feature is off restored it: three alternating rounds gave 199–207 MiB/s against 203–206 MiB/s for the previous commit.
- **The harness must time `Hasher::new`.** The `throughput` example briefly built every hasher with `Hasher::with_execution`, which made the 64-byte rows of the xxHash family read about 0.78 of the baseline. It now uses `Hasher::new` unless `--simd` is given. A portable run taken with that version is not kept.

### Second increment

SHA-1 got a back end with the ARMv8 SHA-1 instructions (`simd/sha1_aarch64.rs`), and CRC-32 and CRC-32C one with the ARMv8 CRC32 instructions (`simd/crc32_aarch64.rs`, a single stream of eight bytes per instruction). Measured on the same Mac16,6 (12 performance and 4 efficiency cores), release build, best of 3, at revision `b9bae3b` (the first increment) with the second increment in the working tree.

**Portable code.** `python3 scripts/bench.py --compare docs/benchmarks/baseline-3879635.json --hasher-args="--jobs 1"` (MiB/s; the baseline's CRCs are the bitwise loop, so their rows have no ratio here):

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sha1 | 195.2 (1.005) | 432.5 (1.011) | 440.1 (1.013) | 439.3 (1.012) | 424.0 (1.005) | 306.6 (1.004) |
| crc32 | 2,053.3 | 2,489.0 | 2,474.9 | 2,467.8 | 2,190.0 | 816.8 |
| crc32c | 2,046.8 | 2,506.1 | 2,480.3 | 2,476.7 | 2,191.6 | 836.6 |

No row of any algorithm was below 0.95. Outside the CRCs, the rows above 1.05 were all `small` cases: blake3 1.051, sha384 1.067, xxh64 1.070, xxh3-64 1.085 and xxh3-128 1.091. The plain read ran at 25,123.9 MiB/s (0.992). An alternating scratch A/B program, not `bench.py`, compared the portable SHA-1, CRC-32 and CRC-32C code with the previous commit at 1-byte, 3-byte and 64 KiB updates; they were within about 1%.

**In memory.** The `throughput` example built with `--features simd`, with `--simd` for the accelerated column and without it for the portable one, from the same build (MiB/s, portable → accelerated). The raw output is in [`benchmarks/simd-aarch64-portable-memory.tsv`](benchmarks/simd-aarch64-portable-memory.tsv) and [`benchmarks/simd-aarch64-memory.tsv`](benchmarks/simd-aarch64-memory.tsv).

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB |
| --- | ---: | ---: | ---: | ---: |
| sha1 | 192.5 → 513.1 | 431.4 → 1,368.4 | 440.8 → 1,410.8 | 440.0 → 1,405.3 |
| sha224 | 182.9 → 689.7 | 399.6 → 2,367.7 | 410.6 → 2,439.4 | 409.8 → 2,433.7 |
| sha256 | 182.7 → 694.0 | 400.4 → 2,332.8 | 405.9 → 2,415.4 | 406.3 → 2,425.1 |
| crc32 | 1,999.2 → 2,793.2 | 2,455.1 → 11,041.1 | 2,454.8 → 11,433.5 | 2,426.0 → 11,434.1 |
| crc32c | 2,005.8 → 2,771.6 | 2,453.4 → 11,044.8 | 2,425.2 → 11,434.2 | 2,440.7 → 11,430.9 |

**End to end.** `python3 scripts/bench.py --cases large,small --algorithms sha1,sha224,sha256,crc32,crc32c --hasher-args="--jobs 1 --simd" --compare docs/benchmarks/baseline-3879635.json` (MiB/s, and the ratio to the baseline, which is the bitwise CRC code and the portable SHA code). The raw results are in [`benchmarks/simd-aarch64-jobs1.json`](benchmarks/simd-aarch64-jobs1.json).

| Algorithm | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: |
| sha1 | 1,306.8 (3.096) | 624.9 (2.046) |
| sha224 | 2,147.2 (5.402) | 802.5 (2.713) |
| sha256 | 2,135.7 (5.321) | 804.3 (2.704) |
| crc32 | 7,245.3 (43.563) | 1,147.3 (7.881) |
| crc32c | 7,136.2 (25.595) | 1,139.7 (5.113) |

### SHA-1 on AArch64

The SHA-1 back end hashes 1,405.3 MiB/s in memory at 64 MiB against 440.0 MiB/s for the portable code from the same build, and a 256 MiB file end to end at 1,306.8 MiB/s, 3.096 times the baseline. It gains less than SHA-256 (2,425.1 MiB/s at 64 MiB in the same build). SHA-224 and SHA-256 measured within a few percent of their first-increment figures above, on a different tree.

### CRC-32 and CRC-32C on AArch64

In memory the CRC32 instructions run at about 11,430 MiB/s from 1 MiB up, against 2,425.2 to 2,454.8 MiB/s for the table loop of the same build; at 64 bytes the gain is smaller (2,793.2 against 1,999.2 MiB/s for CRC-32). End to end on the 256 MiB file one job reaches 7,245.3 (CRC-32) and 7,136.2 MiB/s (CRC-32C).

With `--simd` the worker threads of `digest_reader_parallel` use the back end for their segments, so `--jobs` adds to it. One 256 MiB file, `python3 scripts/bench.py --cases large --algorithms crc32,crc32c --hasher-args="--jobs N --simd"`, MiB/s (raw results: [`-jobs2`](benchmarks/simd-aarch64-crc-jobs2.json), [`-jobs4`](benchmarks/simd-aarch64-crc-jobs4.json), [`-jobs8`](benchmarks/simd-aarch64-crc-jobs8.json), [`-jobs16`](benchmarks/simd-aarch64-crc-jobs16.json); `--jobs 1` is the end-to-end row above):

| Algorithm | `--jobs 1` | `--jobs 2` | `--jobs 4` | `--jobs 8` | `--jobs 16` |
| --- | ---: | ---: | ---: | ---: | ---: |
| crc32 | 7,245.3 | 8,920.4 | 15,419.5 | 15,613.0 | 15,647.3 |
| crc32c | 7,136.2 | 9,436.7 | 15,664.7 | 15,968.5 | 15,914.7 |

From four jobs on the speed is flat, at 15,419.5 to 15,968.5 MiB/s. The likely reason, not measured, is that one thread with the back end already hashes at about a third of the plain-read speed (7,245.3 against 25,123.9 MiB/s), so the single thread that reads the stream and merges the partials is the limit. Interleaving several CRC streams and carry-less folding, which could make one thread faster, are not implemented.

### Third increment

SHA-512 and SHA-384 got a back end with the ARMv8.2 SHA-512 instructions (`simd/sha512_aarch64.rs`), and CRC-64/NVME one with carry-less multiplication (`PMULL`) folding (`simd/crc64_aarch64.rs`). A Keccak back end was tried and dropped (below). Measured on the same Mac16,6 (12 performance and 4 efficiency cores), release build, best of 3, at revision `8becfc0` with the third increment in the working tree.

**Portable code.** `python3 scripts/bench.py --compare docs/benchmarks/baseline-3879635.json --hasher-args="--jobs 1"` (MiB/s, ratio to the baseline; CRC-64/NVME's baseline is the bitwise loop, so its row has no ratio here):

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sha512 | 248.0 (0.980) | 544.4 (0.983) | 566.1 (0.980) | 571.0 (0.989) | 565.9 (0.990) | 364.1 (0.987) |
| sha384 | 250.8 (0.995) | 549.5 (0.988) | 571.8 (0.986) | 570.8 (0.986) | 563.2 (0.994) | 374.6 (1.022) |
| crc64-nvme | 1,699.7 | 2,071.7 | 2,120.9 | 2,111.7 | 2,012.4 | 724.5 |

The Keccak family, whose code did not change: sha3-256 953.2 MiB/s on the 256 MiB file (0.987) and 1,014.9 MiB/s in memory at 64 MiB (0.998); sha3-512 521.2 (0.989) and 540.2 (0.997); keccak-256 944.7 (0.976) and 998.6 (0.981). Rows outside 0.95 to 1.05 apart from the CRCs: `memory` blake3 at 4 KiB 1.064, 1 MiB 1.056 and 64 MiB 1.053; `memory` adler32 at 64 MiB 1.066; `large` xxh64 0.933; `small` adler32 0.918 and xxh3-64 0.920. The plain read ran at 23,412.7 MiB/s, 0.924 of the baseline, so in this run the machine itself read 8% slower; the low end-to-end rows are read as machine state, not code. An alternating scratch A/B program, not `bench.py`, compared a build without the feature with the previous commit: SHA-512 took 0.985 to 0.987 of the previous time per update, SHA3-256 0.992 to 1.000, and Keccak-256, whose code is identical, 1.007 to 1.010, which is the noise floor; CRC-64/NVME was within 1% at 1-byte, 3-byte and 64 KiB updates.

**In memory.** The `throughput` example with `--features simd`, portable → `--simd`, MiB/s. Raw output: [`benchmarks/simd-aarch64-3-portable-memory.tsv`](benchmarks/simd-aarch64-3-portable-memory.tsv) and [`benchmarks/simd-aarch64-3-memory.tsv`](benchmarks/simd-aarch64-3-memory.tsv).

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB |
| --- | ---: | ---: | ---: | ---: |
| sha512 | 247.5 → 502.4 | 553.7 → 1,592.2 | 580.8 → 1,680.0 | 580.0 → 1,694.8 |
| sha384 | 248.1 → 513.0 | 567.5 → 1,606.2 | 593.4 → 1,679.9 | 592.4 → 1,683.6 |
| crc64-nvme | 1,732.0 → 2,163.6 | 2,268.5 → 44,747.7 | 2,267.5 → 59,728.0 | 2,317.4 → 59,098.9 |

**End to end.** `python3 scripts/bench.py --cases large,small --algorithms sha512,sha384,crc64-nvme --hasher-args="--jobs 1 --simd" --compare docs/benchmarks/baseline-3879635.json` (MiB/s, ratio to the baseline; for crc64-nvme the baseline is the bitwise code). Raw results: [`benchmarks/simd-aarch64-3-jobs1.json`](benchmarks/simd-aarch64-3-jobs1.json).

| Algorithm | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: |
| sha512 | 1,495.2 (2.616) | 632.3 (1.713) |
| sha384 | 1,430.9 (2.525) | 638.9 (1.743) |
| crc64-nvme | 14,054.5 (82.724) | 1,117.5 (7.537) |

### SHA-512 and SHA-384 on AArch64

The back end hashes 1,694.8 (SHA-512) and 1,683.6 MiB/s (SHA-384) in memory at 64 MiB, against 580.0 and 592.4 MiB/s for the portable code of the same build, and a 256 MiB file end to end at 2.616 and 2.525 times the baseline.

### CRC-64/NVME on AArch64

**Fold width.** The implementer's prototype, not `bench.py`, measured the folding loop with different numbers of 128-bit accumulators, in memory, MiB/s:

| Accumulators | 1 MiB | 64 MiB | 1,000 B |
| ---: | ---: | ---: | ---: |
| 1 | 8,532 | 8,550 | 7,247 |
| 2 | 16,780 | – | – |
| 4 | 30,921 | – | – |
| 8 | 59,744 | 59,566 | 21,412 |
| 12 | 82,986 | 78,365 | 29,726 |
| 16 | 92,544 | 83,524 | 17,759 |

Eight was chosen. Sixteen was no better between 200 and 512 bytes, twelve was slower at 300 and 512 bytes, and the larger widths already exceed what file I/O delivers.

**Threads.** One 256 MiB file, `python3 scripts/bench.py --cases large --algorithms crc64-nvme --hasher-args="--jobs N --simd"`, MiB/s (raw results: [`-jobs2`](benchmarks/simd-aarch64-3-crc64-jobs2.json), [`-jobs4`](benchmarks/simd-aarch64-3-crc64-jobs4.json), [`-jobs8`](benchmarks/simd-aarch64-3-crc64-jobs8.json), [`-jobs16`](benchmarks/simd-aarch64-3-crc64-jobs16.json); `--jobs 1` is the end-to-end row above):

| `--jobs 1` | `--jobs 2` | `--jobs 4` | `--jobs 8` | `--jobs 16` |
| ---: | ---: | ---: | ---: | ---: |
| 14,054.5 | 15,282.8 | 15,553.6 | 15,310.2 | 15,788.2 |

The speed is flat. The likely reason, not measured, is that one thread with the back end already hashes faster than the data arrives, so more threads add nothing.

**A 1 GiB file.** As a check of the CLI with CRC-64/NVME, `hasher hash` on a 1 GiB random file took 0.49 s with `--jobs 1`, 0.06 s with `--jobs 1 --simd` and 0.05 s with `--simd --jobs 8` (wall time, best of 3), and all nine runs gave the same digest.

### CRC-64/XZ on AArch64

CRC-64/XZ got the CRC-64/NVME back end: the folding loop in `simd/crc64_aarch64.rs` is now generic over the CRC (a private trait whose associated constants are the polynomial, the tables and the fold constants) and monomorphised for each, so the constants stay immediates. Measured on the same Mac16,6 (12 performance and 4 efficiency cores), release build, at revision `1b5ba4b` (before) and with the change in the working tree (after).

**In memory.** The `throughput` example with `--features simd`, `crc64-xz crc64-nvme --sizes 4096,1048576,67108864`, without and with `--simd`, best of 5 per run, three rounds alternating the before and after binaries; ranges over the rounds, MiB/s. Raw output: [`benchmarks/simd-aarch64-crc64-xz-ab.tsv`](benchmarks/simd-aarch64-crc64-xz-ab.tsv).

| Row | 4 KiB | 1 MiB | 64 MiB |
| --- | ---: | ---: | ---: |
| crc64-xz portable, before | 2,298–2,340 | 2,326–2,369 | 2,325–2,356 |
| crc64-xz portable, after | 2,279–2,333 | 2,272–2,384 | 2,272–2,366 |
| crc64-xz `--simd`, after | 42,791–42,921 | 59,851–59,907 | 59,937–60,005 |
| crc64-nvme `--simd`, before | 42,325–42,916 | 59,148–60,008 | 59,788–60,086 |
| crc64-nvme `--simd`, after | 42,282–42,782 | 59,846–59,867 | 59,781–60,028 |

The portable CRC-64/XZ and the CRC-64/NVME back end are unchanged within the spread of the rounds. With `--simd`, CRC-64/XZ runs at the CRC-64/NVME speed, about 18 times (4 KiB) and 25 to 26 times (1 MiB, 64 MiB) its table loop; before, `--simd` changed nothing for it.

**End to end.** `python3 scripts/bench.py --cases large --algorithms crc64-xz,crc64-nvme --hasher-args="--jobs 1 --simd"`, one 256 MiB file, best of 3, compared with `--compare` against the run saved before the change: crc64-xz 1,999.8 → 14,217.9 MiB/s (7.110), crc64-nvme 13,139.8 → 14,198.8 MiB/s (1.081). Without `--simd` (`--cases memory,large --hasher-args="--jobs 1"`) every row was 0.973 to 1.066 of the saved run, both algorithms alike, which this machine's run-to-run spread covers. Raw results: [`before`](benchmarks/simd-aarch64-crc64-xz-before-jobs1.json) and [`after`](benchmarks/simd-aarch64-crc64-xz-after-jobs1.json) without `--simd`, [`before`](benchmarks/simd-aarch64-crc64-xz-before-simd-jobs1.json) and [`after`](benchmarks/simd-aarch64-crc64-xz-after-simd-jobs1.json) with it.

No `--jobs` figure was measured for CRC-64/XZ. The note under "Parallel thresholds" in `PLAN.md` that a back end faster than the reader gains little from threads, and in memory through a reader was slower with 2 threads than with 1, applies to it as to CRC-64/NVME.

### Keccak: tried and not shipped

A Keccak-f[1600] permutation with the ARMv8.2 SHA-3 instructions (`EOR3`, `RAX1`, `XAR`, `BCAX`) was written for SHA3-256, SHA3-512 and Keccak-256 and measured over three alternating rounds, portable → accelerated, MiB/s:

| Algorithm | 64 B | 4 KiB | 64 MiB |
| --- | ---: | ---: | ---: |
| sha3-256 | 274 → 229 (−17%) | 973 → 1,001 (+3%) | 1,006 → 1,050 (+4%) |

SHA3-512 and Keccak-256 behaved the same within 1 to 2 points. The instructions work on two 64-bit lanes per vector, but rho rotates each lane by a different amount and `XAR` applies one amount to both halves, so each lane needs its own vector. A path that is slower on short messages and a few percent faster on long ones was not shipped (`PLAN.md`, "Accelerated back ends", decision (e)); `keccak.rs`, `sha3.rs` and `keccak256.rs` are unchanged.

### Fourth increment

BLAKE3 got a NEON back end that compresses four whole chunks side by side (`simd/blake3_aarch64.rs`), and XXH3-64 and XXH3-128 one for the stripe accumulate and scramble steps (`simd/xxh3_aarch64.rs`). Measured on the same Mac16,6 (12 performance and 4 efficiency cores), release build, best of 3, at revision `0772864` with the fourth increment in the working tree.

**Portable code.** `python3 scripts/bench.py --compare docs/benchmarks/baseline-3879635.json --hasher-args="--jobs 1"`: blake3 1,020.0 MiB/s on the 256 MiB file (1.022) and 518.3 on the small files (0.954), and in memory 473, 1,086, 1,090 and 1,094 MiB/s at 64 B, 4 KiB, 1 MiB and 64 MiB (ratios 1.02 to 1.04); on the 256 MiB file xxh3-64 10,894.6 (1.019), xxh3-128 10,692.7 (1.007) and xxh64 10,693.5 (0.970). The plain read ran at 25,147.1 MiB/s (0.992). Rows outside 0.95 to 1.05 apart from the CRCs were 64-byte and small-file rows only: `memory` 64 B sha3-512 0.924, xxh3-128 0.905, xxh3-64 0.903 and xxh64 0.949; `small` keccak-256 0.912, sha3-256 0.914, sha3-512 0.941, sha384 1.084, sha512 1.079, xxh3-128 1.130, xxh3-64 1.106 and xxh64 1.070. Alternating runs of a build without the feature against the tree before each change gave BLAKE3 within noise at 4 KiB, 1 MiB and 64 MiB, and XXH3 ratios of 1.000 to 1.004.

**In memory.** The `throughput` example with `--features simd`, portable → `--simd`, MiB/s. XXH64 has no back end and is the reference row. Raw output: [`benchmarks/simd-aarch64-4-portable-memory.tsv`](benchmarks/simd-aarch64-4-portable-memory.tsv) and [`benchmarks/simd-aarch64-4-memory.tsv`](benchmarks/simd-aarch64-4-memory.tsv).

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB |
| --- | ---: | ---: | ---: | ---: |
| blake3 | 513.3 → 485.1 | 1,077.3 → 1,075.5 | 1,079.6 → 2,008.1 | 1,082.1 → 2,012.0 |
| xxh3-64 | 1,455.3 → 1,291.6 | 19,552.8 → 24,865.1 | 25,319.0 → 36,375.9 | 25,109.7 → 36,181.6 |
| xxh3-128 | 1,318.9 → 1,158.5 | 19,316.5 → 24,643.8 | 25,300.1 → 36,361.7 | 25,146.0 → 36,147.9 |
| xxh64 (no back end) | 2,429.0 → 1,913.7 | 20,977.8 → 20,288.9 | 23,743.2 → 23,834.6 | 23,709.1 → 23,740.5 |

The 64-byte column falls under `--simd` for XXH64 too, which has no back end, so that difference comes from the example building its hashers through `Hasher::with_execution` instead of `Hasher::new` when `--simd` is given, plus the 64-byte layout variance described in "Differences between builds". The back ends themselves do not run on a 64-byte input: BLAKE3's needs more than four chunks and XXH3's at least 1,024 bytes. BLAKE3's 4 KiB input is exactly four chunks, so it too stays on the portable code.

**End to end.** `python3 scripts/bench.py --cases large,small --algorithms blake3,xxh3-64,xxh3-128 --hasher-args="--jobs 1 --simd" --compare docs/benchmarks/baseline-3879635.json` (MiB/s, ratio to the baseline). Raw results: [`benchmarks/simd-aarch64-4-jobs1.json`](benchmarks/simd-aarch64-4-jobs1.json).

| Algorithm | 256 MiB file | 2,000 × 16 KiB files |
| --- | ---: | ---: |
| blake3 | 1,892.1 (1.896) | 709.9 (1.307) |
| xxh3-64 | 12,694.6 (1.187) | 1,270.8 (1.109) |
| xxh3-128 | 12,866.6 (1.212) | 1,241.5 (1.130) |

On a 1 GiB random file, `--jobs 1`, `--simd --jobs 1` and `--simd --jobs 8` gave identical digests for blake3, xxh3-64 and xxh3-128. A default `hasher benchmark` run on this machine took 41 s.

### BLAKE3 on AArch64

Alternating rounds inside one binary (the implementer's measurement, ranges) gave one thread 1,076 to 1,078 → 1,945 to 1,978 MiB/s at 1 MiB and 1,079 → 1,956 to 1,977 MiB/s at 64 MiB, 1.81 to 1.82 times. The worker threads of `digest_reader_parallel` use the back end for their subtrees, so it adds to `--jobs`. One 256 MiB file, `python3 scripts/bench.py --cases large --algorithms blake3 --hasher-args="--jobs N"` without and with `--simd`, MiB/s (raw results: portable [`-jobs2`](benchmarks/simd-aarch64-4-blake3-portable-jobs2.json), [`-jobs4`](benchmarks/simd-aarch64-4-blake3-portable-jobs4.json), [`-jobs8`](benchmarks/simd-aarch64-4-blake3-portable-jobs8.json), [`-jobs16`](benchmarks/simd-aarch64-4-blake3-portable-jobs16.json); `--simd` [`-jobs2`](benchmarks/simd-aarch64-4-blake3-simd-jobs2.json), [`-jobs4`](benchmarks/simd-aarch64-4-blake3-simd-jobs4.json), [`-jobs8`](benchmarks/simd-aarch64-4-blake3-simd-jobs8.json), [`-jobs16`](benchmarks/simd-aarch64-4-blake3-simd-jobs16.json); `--jobs 1` is from the rows above):

| | `--jobs 1` | `--jobs 2` | `--jobs 4` | `--jobs 8` | `--jobs 16` |
| --- | ---: | ---: | ---: | ---: | ---: |
| portable | 1,020.0 | 1,928.9 | 3,478.4 | 6,505.6 | 9,102.6 |
| `--simd` | 1,892.1 | 3,396.0 | 5,717.7 | 10,369.8 | 13,460.7 |

The back end lifts every column. Parent nodes are still compressed one at a time, and an eight-chunk interleave was not tried.

### XXH3 on AArch64

The portable XXH3 accumulate loop compiles to scalar code on AArch64: `umaddl` multiply-adds and no vector instructions. A first NEON prototype reached only 1.11 times, because the compiler built its vectors through general registers. The shipped version converts the secret to vectors once per call and keeps the additions of each input word into the neighbouring accumulator in separate running sums, added with their lanes swapped before each scramble and on return. Alternating rounds inside one binary (the implementer's measurement, ranges), portable → NEON, MiB/s:

| Algorithm | 4 KiB | 1 MiB | 64 MiB |
| --- | ---: | ---: | ---: |
| xxh3-64 | 19,428–19,532 → 23,139–23,451 (1.20) | 25,298–25,321 → 36,231–36,305 (1.43) | 25,105–25,153 → 36,070–36,130 (1.44) |
| xxh3-128 | 19,258–19,414 → 23,252–23,321 (1.21) | 25,301–25,330 → 36,231–36,265 (1.43) | 24,974–25,164 → 36,100–36,143 (1.44) |

End to end the gain is smaller, 1.187 and 1.212 times on the 256 MiB file; the likely reason, not measured, is that one thread alternates between reading and hashing.

### XXH3 custom secrets

Adding the custom secret (the XXH3 `key`) gave the shared `Stream` a pointer to the secret, a separate `consume_custom` for long inputs with a custom secret, and a `u32` stripe position. To check that the default-secret path did not get slower, the `throughput` example was run on 2026-12-02 on the same arm64 Mac (16 logical CPUs, macOS 27.2.1, `rustc 1.100.0`), release builds, before and after the change, without and with `--simd`, five rounds alternating the two binaries; the table gives the median of the five, MiB/s, before → after. The `simd` before side was built from the old `xxh3.rs` with the new `lib.rs`.

| Algorithm | 64 B | 4 KiB | 1 MiB |
| --- | ---: | ---: | ---: |
| xxh3-64, portable | 1,413 → 1,411 | 19,050 → 19,463 | 24,656 → 24,875 |
| xxh3-128, portable | 1,279 → 1,284 | 18,918 → 18,938 | 24,649 → 24,848 |
| xxh3-64, `--simd` | 950 → 1,067 | 22,648 → 23,438 | 35,378 → 35,365 |
| xxh3-128, `--simd` | 936 → 1,067 | 22,652 → 23,244 | 35,216 → 35,323 |

The default-secret path did not get slower. This is not claimed as a speed-up: the differences at 64 bytes with `--simd` are not explained, and the other differences are within the variation between builds described in "Differences between builds". The custom-secret path itself, which always runs the portable code, was not measured.

### CRC-32 and CRC-32C folding on AArch64

CRC-32 and CRC-32C fold with `PMULL` on AArch64: the eight-accumulator loop of CRC-64/NVME and CRC-64/XZ, now generic over the fold constants only (`simd/crc_pmull_aarch64.rs`, formerly `crc64_aarch64.rs`; the 32-bit constants come from `simd/crc_fold.rs`), folds every whole 16-byte block of an update of at least 128 bytes (`FOLD_MIN`), and the CRC32 instructions reduce the 128-bit remainder and the last 0 to 15 bytes (`Instructions` in `simd/crc32_aarch64.rs`). Shorter updates run the CRC32 instructions alone, as before. Measured on the Apple M4 Max of "Parallel threshold and segment size on AArch64" below, release builds, on 2026-12-01, the before side built from `git archive e4bcdf6` in a temporary directory and the after side from the working tree. Other work was running on the machine: the load average was 8 to 12 during these runs (it was about 85 while `baseline-e4bcdf6.json` was saved, so that file is not a clean reference), and the numbers are lower than in quieter runs above (for example 8,630.8 against 11,434.1 MiB/s for the single stream at 64 MiB).

**Fold minimum.** Builds of the `throughput` example with `--simd` and `FOLD_MIN` at 16, 64, 128, 256, 512 and never, run in alternation: from 48 to 112 bytes the fold and the CRC32 instructions were within the noise of each other (for example 1,746 to 2,071 against 1,767 to 1,980 MiB/s at 64 bytes); from 128 bytes the fold was faster (3,710 to 3,992 against 3,016 to 3,456 MiB/s at 128 bytes, 7,443 to 7,773 against 5,315 to 5,851 at 256, 12,595 to 14,141 against 7,466 to 7,528 at 512). 128 keeps every input below one stride, the 64-byte case included, on the unchanged path.

**Accelerated, one job.** `python3 scripts/bench.py --no-build --cases memory,large,small --algorithms crc32,crc32c,crc64-nvme,crc64-xz --example-args=--simd --hasher-args="--jobs 1 --simd"`, the example built with `--features simd`, saved before the change and compared with `--compare` after it. MiB/s, before → after (ratio). Raw results: [`before`](benchmarks/simd-aarch64-crc32-pmull-before-simd-jobs1.json), [`after`](benchmarks/simd-aarch64-crc32-pmull-after-simd-jobs1.json).

| Algorithm | 64 B | 4 KiB | 1 MiB | 64 MiB | 256 MiB file |
| --- | ---: | ---: | ---: | ---: | ---: |
| crc32 | 1,801.2 → 2,175.1 (1.208) | 8,214.9 → 44,025.5 (5.359) | 8,688.1 → 59,644.5 (6.865) | 8,630.8 → 59,690.4 (6.916) | 5,990.8 → 11,177.0 (1.866) |
| crc32c | 1,840.9 → 2,133.1 (1.159) | 8,610.1 → 44,233.9 (5.137) | 8,517.2 → 59,680.1 (7.007) | 8,552.7 → 59,651.4 (6.975) | 5,982.4 → 10,978.5 (1.835) |
| crc64-nvme | 1,629.3 → 1,845.1 (1.132) | 35,719.2 → 42,043.8 (1.177) | 49,295.1 → 59,164.6 (1.200) | 58,872.2 → 58,325.0 (0.991) | 11,693.8 → 10,777.3 (0.922) |
| crc64-xz | 1,874.3 → 1,831.8 (0.977) | 42,264.0 → 41,517.9 (0.982) | 58,424.9 → 58,295.4 (0.998) | 59,330.7 → 55,459.3 (0.935) | 11,913.7 → 11,002.2 (0.923) |

The 64-byte rows run the same CRC32-instruction path before and after; their ratios are noise. The `small` case (2,000 files of 16 KiB) gave 0.61 to 0.91 for all four in that run, the unchanged CRC-64s included; two alternating rounds of `--cases small --algorithms crc32,crc32c,crc64-nvme --hasher-args="--jobs 1 --simd" --runs 5` then gave before 630.8 and 644.6, after 682.9 and 678.1 MiB/s for crc32 (crc32c 644.3, 638.7 → 680.5, 682.8; crc64-nvme 733.0, 679.0 → 678.0, 797.5), so no loss. The CRC-64 code changed only in where the remainder is reduced (in the safe caller instead of inside the `#[target_feature]` function), and its rows stay within the spread of about 15 % between builds that this file treats as a layout effect.

**Accelerated, 8 jobs.** `--cases large --hasher-args="--jobs 8 --simd" --runs 7`, one 256 MiB file: crc32 10,981.0 → 12,057.1 (1.098), crc32c 11,586.3 → 11,812.6 (1.020), crc64-nvme 11,430.1 → 11,004.8 (0.963), crc64-xz 11,586.7 → 11,591.0 (1.000) MiB/s. From a file the reading thread caps every accelerated CRC at about 12,000 MiB/s, as before. Raw results: [`before`](benchmarks/simd-aarch64-crc32-pmull-before-simd-jobs8.json), [`after`](benchmarks/simd-aarch64-crc32-pmull-after-simd-jobs8.json).

**Portable code.** Two alternating rounds of the `throughput` example without `--simd` (best of 5, 0.1 s) for both builds: crc32 at 64 MiB 2,075 and 2,064 before, 2,050 and 2,177 after; crc32c 2,114 and 2,176, 2,046 and 2,180; crc64-nvme 1,773 and 1,953, 1,863 and 1,953; crc64-xz 2,174 and 2,294, 1,843 and 1,947 MiB/s. The portable code did not change; crc64-xz's ratio of about 0.85 in both rounds, for unchanged code, is that layout effect. `bench.py --compare docs/benchmarks/baseline-e4bcdf6.json` for the four CRCs gave 0.73 to 0.96 in memory and 1.30 to 1.93 end to end, both directions at once because that baseline was saved under a load of about 85, so it says nothing about the change.

## Parallel threshold and segment size on AArch64

"Parallelism design" in `PLAN.md` asks for the threshold (`PARALLEL_THRESHOLD`, 1 MiB) and the segment size (`PARALLEL_SEGMENT_SIZE`, 256 KiB) of `Hasher::digest_reader_parallel` to be chosen from measurements. This is the AArch64 half; x86-64 is not measured. Both values were kept, and thresholds that depend on the selected back end were measured and rejected.

**Machine and tree.** Apple M4 Max, 16 cores (12 performance, 4 efficiency), macOS (Darwin 27.2.0), `rustc 1.100.0`, release builds, measured on 2026-12-01 at revision `1f82910` (`a621be3` plus a fixup that touches only `scripts/` and `docs/`), with nothing else heavy running.

**Method.** Three kinds of measurement, none of them in the tree:

- *In memory, through a reader.* A temporary Cargo example in `crates/hasher/examples/` builds a 256 MiB buffer (byte `i` is `i % 251`) and, for each line `algorithm simd bytes threads` read from stdin, times `Hasher::with_execution(algorithm, &Params::new(), &Execution::new().simd(simd)).digest_reader_parallel(&buffer[..bytes], threads)`. It first checks that the digest equals `Hasher::new(algorithm).digest_reader`'s, then doubles the repetitions until one measurement takes at least 0.2 s, and reports the best of 7 such measurements (the threshold sweep below: 0.15 s and best of 5). With 1 thread this is `digest_reader`, which copies the input through its read buffer, so it is slower than `update` for the fastest back ends. Built with `cargo build --release --locked -p hasher-lib --features simd --example <name>`.
- *Tuning hook (tables B and C only).* To vary the threshold and the segment size at run time, `lib.rs` temporarily had two `static AtomicU64`s and a `#[doc(hidden)] pub fn tune_parallel(threshold, segment)` that set them; `digest_reader_parallel` passed `if t == 0 { PARALLEL_THRESHOLD } else { t }` and `if s == 0 { PARALLEL_SEGMENT_SIZE } else { s as usize }` to `digest_reader_parallel_with`, and the example called `tune_parallel` per line. Table B forces the threshold to 1 byte, so it shows where parallel work pays off with no sequential prefix.
- *Threshold sweep.* A prototype of per-back-end thresholds (a private `Hasher::parallel_threshold` returning a larger value when the CRC state had its back end selected) was rebuilt with the CRC thresholds set to 1, 2, 4 and 8 MiB in turn, and the example above, without the hook, ran each build.
- *End to end.* One 256 MiB file of the same pattern, in the page cache, `target/release/hasher hash -a <name> -j N [--simd] <file>`, one warm-up run and then the best of 7 wall-clock runs of the whole process, start-up included. The before and after check used `python3 scripts/bench.py --cases large --algorithms crc64-nvme,crc64-xz,crc32,crc32c --hasher-args "--simd --jobs 8" --runs 7`, saved with `--json` and compared with `--compare`.

**Spread.** The best and the worst of the 7 measurements in a cell were usually within 1 to 2 %, at most about 7 % (CRC-64/NVME with 64 KiB segments, CRC-32 and CRC-32C with the back end at 2 to 4 threads), and up to about 12 % end to end at 12 and 16 threads. Repeating a sequential cell in a later run differed by up to about 8 % (CRC-32 with the back end at 1.5 MiB: 9,840 and 9,028 MiB/s).

### A. Thread scaling, 256 MiB, MiB/s

In memory, through a reader, default threshold and segment:

| Algorithm | 1 | 2 | 4 | 8 | 12 | 16 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| blake3 | 1,092 | 2,071 | 3,807 | 7,423 | 10,739 | 11,090 |
| blake3 `simd` | 1,952 | 3,589 | 6,810 | 12,924 | 18,627 | 19,488 |
| crc32 | 2,137 | 3,677 | 6,902 | 13,503 | 19,437 | 20,537 |
| crc32 `simd` | 8,932 | 12,611 | 23,096 | 41,921 | 51,680 | 53,278 |
| crc32c | 2,132 | 3,636 | 6,899 | 13,531 | 19,585 | 20,564 |
| crc32c `simd` | 8,903 | 14,022 | 21,751 | 41,916 | 52,053 | 53,585 |
| crc64-nvme | 1,917 | 3,438 | 6,504 | 12,769 | 18,361 | 19,375 |
| crc64-nvme `simd` | 31,694 | 26,143 | 50,330 | 52,068 | 51,817 | 52,128 |
| crc64-xz | 2,240 | 3,467 | 6,542 | 12,864 | 18,554 | 19,568 |
| crc64-xz `simd` | 31,643 | 26,021 | 50,299 | 52,370 | 52,070 | 52,020 |
| crc32-cksum | 2,390 | 3,767 | 7,158 | 14,201 | 20,197 | 21,338 |
| adler32 | 3,417 | 5,741 | 10,904 | 20,909 | 29,654 | 31,138 |

For comparison, the `throughput` example (`update` in 64 KiB pieces, no reader) with `--simd` at 256 MiB gave crc64-nvme 59,958, crc32 10,961 and blake3 1,914 MiB/s.

End to end, one file, `hasher hash -j N`:

| Algorithm | 1 | 2 | 4 | 8 | 12 | 16 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| blake3 | 1,002 | 1,853 | 3,440 | 6,419 | 8,965 | 8,831 |
| blake3 `--simd` | 1,756 | 3,152 | 5,555 | 10,151 | 11,915 | 11,887 |
| crc32 | 1,922 | 3,247 | 5,745 | 10,301 | 12,039 | 12,075 |
| crc32 `--simd` | 6,324 | 8,449 | 13,902 | 13,904 | 13,892 | 13,931 |
| crc32c | 1,928 | 3,229 | 5,775 | 10,546 | 11,789 | 11,941 |
| crc32c `--simd` | 6,360 | 8,319 | 13,773 | 13,741 | 13,839 | 13,978 |
| crc64-nvme | 1,744 | 3,074 | 5,448 | 9,939 | 12,005 | 11,949 |
| crc64-nvme `--simd` | 12,245 | 13,345 | 13,237 | 13,279 | 13,392 | 13,363 |
| crc64-xz | 2,009 | 3,103 | 5,464 | 9,987 | 11,949 | 12,034 |
| crc64-xz `--simd` | 12,228 | 13,315 | 13,333 | 13,336 | 13,396 | 13,379 |
| crc32-cksum | 2,133 | 3,354 | 5,938 | 10,595 | 12,176 | 12,154 |
| adler32 | 2,918 | 4,807 | 8,208 | 13,172 | 13,100 | 13,127 |

### B. Small inputs with the threshold forced to 1 byte

In memory, through a reader, 256 KiB segments, MiB/s with 1 / 4 / 8 threads (1 thread is `digest_reader`):

| Size | blake3 | blake3 `simd` | crc32 | crc32 `simd` | crc64-nvme | crc64-nvme `simd` | adler32 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 256 KiB | 1,047 / 1,056 / 1,051 | 1,838 / 1,736 / 1,736 | 2,106 / 2,094 / 2,096 | 8,529 / 8,396 / 8,394 | 1,896 / 1,892 / 1,894 | 25,535 / 23,804 / 23,791 | 3,343 / 3,305 / 3,311 |
| 512 KiB | 1,054 / 1,052 / 1,051 | 1,880 / 1,811 / 1,812 | 2,124 / 1,934 / 1,934 | 9,006 / 6,273 / 6,301 | 1,916 / 1,809 / 1,811 | 28,571 / 11,945 / 11,836 | 3,375 / 2,987 / 3,000 |
| 1 MiB | 1,057 / 1,298 / 1,297 | 1,904 / 2,228 / 2,236 | 2,129 / 3,229 / 3,231 | 9,151 / 8,148 / 8,088 | 1,921 / 3,031 / 3,040 | 30,384 / 13,545 / 13,775 | 3,408 / 4,630 / 4,644 |
| 2 MiB | 1,060 / 1,924 / 2,369 | 1,915 / 3,308 / 3,832 | 2,140 / 4,316 / 5,016 | 9,243 / 11,537 / 11,702 | 1,933 / 4,065 / 4,836 | 31,356 / 19,063 / 19,104 | 3,408 / 6,296 / 6,816 |
| 4 MiB | 1,060 / 2,584 / 3,456 | 1,920 / 4,429 / 5,704 | 2,141 / 5,319 / 7,156 | 9,251 / 14,951 / 16,811 | 1,919 / 5,076 / 6,866 | 31,948 / 28,143 / 27,733 | 3,422 / 7,916 / 9,986 |
| 8 MiB | 1,061 / 3,105 / 4,751 | 1,925 / 5,340 / 7,891 | 2,138 / 5,970 / 9,409 | 9,263 / 18,339 / 23,631 | 1,924 / 5,668 / 8,942 | 31,905 / 35,116 / 34,940 | 3,406 / 9,516 / 13,615 |
| 16 MiB | 1,060 / 3,446 / 5,911 | 1,925 / 5,957 / 10,038 | 2,137 / 6,366 / 11,202 | 9,200 / 20,394 / 30,642 | 1,924 / 6,060 / 10,647 | 32,015 / 41,468 / 41,605 | 3,425 / 9,887 / 16,994 |

### C. Segment size

In memory, through a reader, 256 MiB, 8 threads, default threshold, MiB/s (the BLAKE3 segment must be a power of two of at least 1 KiB, which every size here is):

| Segment | blake3 | blake3 `simd` | crc32 | crc64-nvme `simd` | adler32 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 KiB | 6,272 | 9,814 | 10,116 | 29,884 | 14,096 |
| 128 KiB | 6,980 | 11,578 | 12,229 | 47,977 | 17,960 |
| 256 KiB | 7,326 | 12,899 | 13,551 | 51,938 | 20,969 |
| 512 KiB | 7,333 | 13,464 | 14,104 | 56,476 | 22,610 |
| 1 MiB | 7,177 | 13,340 | 14,225 | 58,946 | 23,193 |
| 4 MiB | 6,351 | 11,794 | 13,499 | 63,736 | 21,914 |

### CRC-64/NVME with its back end, 4 to 64 MiB

In memory, through a reader, default threshold and segment, MiB/s:

| Size | 1 thread | 4 | 8 | 16 |
| --- | ---: | ---: | ---: | ---: |
| 4 MiB | 32,026 | 25,426 | 25,142 | 25,237 |
| 6 MiB | 31,979 | 29,738 | 29,708 | 28,933 |
| 8 MiB | 31,934 | 32,501 | 32,488 | 33,030 |
| 12 MiB | 31,921 | 37,505 | 37,402 | 37,368 |
| 16 MiB | 31,997 | 40,085 | 40,168 | 40,124 |
| 32 MiB | 32,127 | 45,232 | 45,874 | 45,773 |
| 64 MiB | 31,964 | 48,251 | 49,261 | 49,237 |

At 1.5, 2 and 3 MiB, 8 threads gave 20,178, 18,883 and 21,951 MiB/s against 31,162 to 31,741 for one; CRC-64/XZ was within 1 % of these.

### Threshold sweep

In memory, through a reader, 8 threads, back end selected, 256 KiB segments, MiB/s, with the CRC threshold rebuilt at 1, 2, 4 and 8 MiB (sequential through a reader at the same sizes: CRC-32 about 9,850, CRC-64/NVME about 31,900):

| Size | crc32 1 MiB | 2 MiB | 4 MiB | 8 MiB | crc64-nvme 1 MiB | 2 MiB | 4 MiB | 8 MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1.5 MiB | 7,513 | 9,028 | 8,828 | 8,873 | 19,969 | 30,792 | 30,837 | 30,793 |
| 2 MiB | 8,626 | 9,097 | 8,913 | 8,909 | 19,095 | 30,403 | 31,254 | 31,202 |
| 3 MiB | 11,000 | 9,029 | 8,979 | 8,955 | 22,202 | 22,019 | 31,663 | 31,642 |
| 4 MiB | 12,555 | 10,837 | 8,992 | 9,015 | 25,250 | 24,234 | 31,386 | 31,748 |
| 6 MiB | 15,869 | 13,437 | 10,323 | 9,076 | 30,426 | 28,835 | 25,074 | 31,774 |
| 8 MiB | 18,571 | 15,971 | 11,880 | 9,117 | 32,424 | 30,957 | 28,432 | 31,601 |
| 10 MiB | 20,969 | 18,525 | 13,654 | 10,174 | 35,225 | 33,906 | 31,364 | 27,917 |
| 12 MiB | 23,288 | 19,861 | 15,268 | 11,054 | 37,337 | 36,071 | 33,703 | 29,926 |
| 16 MiB | 26,303 | 22,716 | 18,066 | 13,260 | 40,319 | 39,005 | 36,836 | 33,273 |
| 24 MiB | 30,497 | 26,777 | 22,470 | 17,097 | 43,653 | 42,748 | 40,958 | 37,682 |
| 32 MiB | 33,040 | 30,032 | 24,736 | 19,855 | 45,775 | 45,127 | 43,534 | 40,630 |
| 64 MiB | 37,472 | 35,670 | 32,333 | 27,523 | 49,046 | 48,784 | 47,604 | 46,008 |
| 256 MiB | 41,990 | 41,317 | 40,140 | 37,960 | 51,874 | 51,632 | 51,483 | 51,027 |

End to end, the prototype with 2 MiB (CRC-32, CRC-32C) and 8 MiB (CRC-64) thresholds against the tree without it, `bench.py --cases large --hasher-args "--simd --jobs 8" --runs 7`, gave ratios of 1.006 (crc64-nvme), 0.994 (crc64-xz), 0.991 (crc32) and 0.986 (crc32c), within the noise.

### Conclusions

- **Thresholds kept at 1 MiB for every back end.** The threshold is a sequential prefix, not a minimum input length: the stream's length is not known, so the first threshold bytes are always hashed on the calling thread and only the rest is split. A larger value removes the loss just above 1 MiB but moves it to just above the new value and taxes every larger input: with 2 MiB, CRC-32 with its back end fell from 11,000 to 9,029 MiB/s at 3 MiB and stayed behind the 1 MiB threshold up to 256 MiB; with 8 MiB, CRC-64/NVME with its back end fell below sequential at 10 and 12 MiB (27,917 and 29,926) and was 14 % behind the 1 MiB threshold at 24 MiB. The loss it would remove exists only for a reader over memory: from a file every accelerated CRC is capped by the reading thread at about 13,400 MiB/s. Buffering the first bytes unhashed and splitting them too once more input follows was built later; it pays off for every state except the accelerated CRCs, which keep this sequential prefix ("Buffering the threshold" below).
- **Segment size kept at 256 KiB.** 512 KiB to 1 MiB was 4 to 9 % faster for the portable code, BLAKE3 and Adler-32 on 256 MiB at 8 threads (table C), and CRC-64/NVME with its back end kept gaining up to 4 MiB, but 4 MiB cost BLAKE3 9 to 13 %. Small inputs (table B) were measured only with 256 KiB segments, and a larger segment leaves fewer segments to share out between 1 and 4 MiB, so the gain is not established for them; that measurement is open.
- **Known costs of the kept values**, in memory through a reader on 8 threads: CRC-32 with its back end is slower in parallel than sequentially at 1.5 to 2 MiB (7,513 and 8,626 against about 9,850 MiB/s), and CRC-64/NVME with its back end from 1.5 to 6 MiB (19,969 to 30,426 against about 31,900), breaking even at about 8 MiB. Two threads lose for the accelerated CRC-64s in memory (26,143 against 31,694 MiB/s at 256 MiB) but win from a file (13,345 against 12,245); no special case was made for them. Below 1 MiB parallel work never beat sequential by more than the noise (table B), and from 1 MiB it did for every portable algorithm and for BLAKE3 with its back end.
- **The earlier `hasher benchmark` data point.** CRC-64/NVME in memory at 59,161 MiB/s with SIMD and 48,970 MiB/s with SIMD and 16 jobs was mostly the reader path's copy, not thread overhead: through `digest_reader` one thread reaches 31,694 MiB/s, against 59,958 for `update`, and 4 to 16 threads bring the reader path to about 52,000.

### Buffering the threshold

The mechanism now described under "Parallel thresholds" in `PLAN.md`: instead of hashing the first 1 MiB on the calling thread, `digest_reader_parallel` hashes only the first 32 to 64 KiB through the 32 KiB stack buffer, as before (two full reads for a reader that fills it), then reads the stream up to the threshold into 256 KiB heap chunks without hashing it. At EOF the chunks are hashed on the calling thread; otherwise they are handed to `segment::run`, followed by the rest of the stream, through a small chaining reader (`Prefixed` in `lib.rs`), so they are split across the workers like the rest. `segment.rs` did not change. Shipped for BLAKE3, Adler-32, the POSIX `cksum` CRC and the CRCs without their back end; a CRC with its accelerated back end selected keeps the sequential prefix.

**Machine and method.** The Apple M4 Max above, release builds, measured on 2026-12-01 and 2026-12-02 against `HEAD` `e4a9fee`. Outside load: the load average was 2.2 to 5.5 throughout (two unrelated containers had been running earlier). In memory through a reader, with a temporary example like the one above (`Hasher::with_execution(..).digest_reader_parallel(&buffer[..bytes], threads)` after a digest check, repetitions doubled to at least 0.1 s, best of 5), built once from `HEAD` and once from the working tree and copied aside; the two binaries ran in alternation, three rounds each, and the tables give the median of the three. End to end: `python3 scripts/bench.py --cases large,small --algorithms blake3,crc32,crc64-nvme,adler32 --runs 5 --no-build --hasher-args="--jobs 8"` (and `"--jobs 8 --simd"`), the before side run from a `git archive` of `HEAD`, saved with `--json` and compared with `--compare`, so its files show no revision.

**Accelerated CRCs: buffering lost.** The first build buffered up to 8 MiB for an accelerated CRC (a minimum length of 8 MiB, which table B suggests) and 1 MiB for the rest, in one `vec![0; threshold]`. CRC-64/NVME with its back end, 8 threads, MiB/s: 64 KiB 30,683 → 1,954 (the 8 MiB allocation on every call), 8 MiB 32,351 → 22,219, 64 MiB 48,959 → 45,094. With the chunks allocated as they fill, short inputs recovered (64 KiB 28,547 → 28,459), but every size at or above the buffered threshold still lost. A sweep of that threshold, same build, best of 5, two rounds agreeing within 2 %:

| Size | before (1 MiB prefix) | buffered 1 MiB | 2 MiB | 3 MiB | 4 MiB | 6 MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1.5 MiB | 19,975 | 14,073 | 28,259 | 28,215 | 28,268 | 28,487 |
| 2 MiB | 18,786 | 15,774 | 14,021 | 28,534 | 28,521 | 28,584 |
| 4 MiB | 24,992 | 23,710 | 21,700 | 18,578 | 17,047 | 28,659 |
| 6 MiB | 31,423 | 29,398 | 25,634 | 23,726 | 22,307 | 19,362 |
| 8 MiB | 33,267 | 31,653 | 29,436 | 27,526 | 25,817 | 22,924 |
| 16 MiB | 40,466 | 39,707 | 37,671 | 36,579 | 34,650 | 31,909 |
| 64 MiB | 48,986 | 49,006 | 48,130 | 47,589 | 46,792 | 45,442 |

The accelerated CRC hashes at about 30,000 MiB/s through a reader, about the speed of the copies the reading thread makes. Buffered bytes are copied twice on that thread (into the prefix, then into a segment) and no worker starts until the prefix is full, so buffering costs more than hashing them as they arrive. It removes the known loss below its threshold and adds a larger one above it, so it fails "no loss at 8 MiB and above" whatever the threshold. CRC-32 with its back end (PMULL folding) measured the same within 2 %.

**A freed buffer.** With the accelerated CRCs back on the old path, 8 threads at exactly 1 MiB measured 6 % slower (five alternating rounds: 27,338 to 27,966 against 29,116 to 29,978 MiB/s). The 256 KiB read buffer was now freed before `segment::run` allocated its first segment buffer; the allocator reused the block and `vec![0; ..]` had to zero it, where before it got fresh zero pages. Keeping the buffer alive until the call returns, as before, removed the difference (29,629 to 30,179 MiB/s).

**Result as shipped**, in memory, 8 threads, median of three alternating rounds, MiB/s before → after (ratio):

| Size | crc64-nvme `simd` | crc32 `simd` | crc32 | crc64-nvme | adler32 | blake3 | blake3 `simd` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 4 KiB | 10,988 → 13,010 (1.18) | 11,273 → 13,547 (1.20) | 1,943 → 1,972 (1.02) | 1,780 → 1,809 (1.02) | 2,916 → 3,013 (1.03) | 1,000 → 1,015 (1.02) | 999 → 1,014 (1.02) |
| 64 KiB | 28,709 → 28,528 (0.99) | 18,938 → 18,888 (1.00) | 2,040 → 2,041 (1.00) | 1,838 → 1,838 (1.00) | 3,199 → 3,197 (1.00) | 1,033 → 1,026 (0.99) | 1,706 → 1,694 (0.99) |
| 512 KiB | 27,648 → 28,396 (1.03) | 27,813 → 28,028 (1.01) | 2,132 → 2,114 (0.99) | 1,917 → 1,912 (1.00) | 3,394 → 3,375 (0.99) | 1,053 → 1,051 (1.00) | 1,895 → 1,882 (0.99) |
| 1 MiB | 29,433 → 29,840 (1.01) | 28,450 → 28,790 (1.01) | 2,127 → 3,066 (1.44) | 1,919 → 2,860 (1.49) | 3,396 → 4,265 (1.26) | 1,056 → 1,286 (1.22) | 1,915 → 2,165 (1.13) |
| 1.5 MiB | 20,154 → 20,295 (1.01) | 20,375 → 20,525 (1.01) | 2,148 → 4,144 (1.93) | 1,955 → 3,926 (2.01) | 3,368 → 5,564 (1.65) | 1,057 → 1,821 (1.72) | 1,929 → 2,991 (1.55) |
| 2 MiB | 19,317 → 18,851 (0.98) | 19,275 → 19,021 (0.99) | 2,670 → 4,766 (1.79) | 2,471 → 4,526 (1.83) | 4,075 → 6,321 (1.55) | 1,196 → 2,312 (1.93) | 2,201 → 3,692 (1.68) |
| 4 MiB | 25,301 → 25,230 (1.00) | 25,325 → 25,176 (0.99) | 4,294 → 6,835 (1.59) | 3,993 → 6,637 (1.66) | 6,382 → 9,187 (1.44) | 2,021 → 3,370 (1.67) | 3,632 → 5,389 (1.48) |
| 6 MiB | 30,370 → 30,176 (0.99) | 30,395 → 30,490 (1.00) | 5,484 → 8,278 (1.51) | 5,104 → 7,912 (1.55) | 8,201 → 11,685 (1.42) | 2,623 → 4,194 (1.60) | 4,702 → 6,760 (1.44) |
| 8 MiB | 32,836 → 32,882 (1.00) | 34,260 → 33,480 (0.98) | 6,419 → 9,193 (1.43) | 6,008 → 8,783 (1.46) | 9,478 → 13,093 (1.38) | 3,114 → 4,718 (1.52) | 5,539 → 7,747 (1.40) |
| 64 MiB | 48,895 → 49,182 (1.01) | 49,261 → 49,400 (1.00) | 12,170 → 13,157 (1.08) | 11,509 → 12,494 (1.09) | 18,756 → 20,236 (1.08) | 6,565 → 7,173 (1.09) | 11,400 → 12,358 (1.08) |

With 1 thread (`digest_reader`, unchanged; first round, both builds) at 1.5 MiB: crc64-nvme `simd` 30,669 to 32,018, crc32 `simd` 30,669 to 31,677, crc32 2,206 to 2,269, crc64-nvme 1,995 to 2,067, adler32 3,472 to 3,618, blake3 1,062 to 1,076, blake3 `simd` 1,990 to 2,044 MiB/s. The 4 KiB inputs run identical code in both builds (the stack phase), so their 2 to 20 % is layout and noise; no other cell below 1 MiB moved by more than 3 %. The accelerated CRCs keep the known loss at 1.5 to 6 MiB (20,295 at 1.5 MiB and 30,176 at 6 MiB against 30,669 to 32,018 with 1 thread); this change does not address it.

**End to end**, 8 jobs, best of 5, ratio after / before: without `--simd`, one 256 MiB file blake3 1.022, crc32 1.016, crc64-nvme 1.022, adler32 1.014, and 2,000 files of 16 KiB 0.981, 1.004, 0.988, 1.011; with `--simd`, 1.006, 1.011, 0.999, 1.020 and 0.993, 1.002, 0.980, 0.972. All are within the noise of those cases (each file in the `small` case gets one library thread, so it does not reach this code; the 256 MiB file gains only the first megabyte's worth). Raw results: [`before`](benchmarks/threshold-buffer-before-jobs8.json) and [`after`](benchmarks/threshold-buffer-after-jobs8.json), [`before --simd`](benchmarks/threshold-buffer-before-jobs8simd.json) and [`after --simd`](benchmarks/threshold-buffer-after-jobs8simd.json). Not measured: single files of 1 to 8 MiB end to end, and x86-64.
