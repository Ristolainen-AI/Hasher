# Hasher implementation plan

Build a small streaming library with a thin CLI. Start with a sequential SHA-256 implementation as the correctness and performance baseline. Then use independent files to keep cores busy. For a single large file, use Hasher’s BLAKE3 tree implementation or its CRC combination operation when it preserves the standard digest.

## Library and CLI boundaries

Use a Cargo workspace with two packages. The CLI owns argument parsing, file scheduling, and a local Rayon pool. The library uses only the Rust standard library across all production features. External crates belong in library or CLI dev-dependencies for testing, or in the CLI for argument parsing and scheduling. Both shipping packages use Hasher for every digest. CI checks the resolved normal and build dependency graph for the library with all features and reviews the CLI graph for third-party hashing implementations.

| Component | Responsibility |
| --- | --- |
| `crates/hasher` | Expose an `Algorithm` selector, incremental state with `update(&[u8])` and consuming `finalize(self)`, a byte-slice convenience function, and a fallible `Read` helper. Return a digest carrying its algorithm and exact output length. Expose bytes and lowercase hex. Keep algorithm state and intermediate values private. |
| `crates/hasher-cli` | Build the `hasher` binary. Select one algorithm per invocation, open paths, read stdin, schedule work, and render results. Support `hasher file.bin`, `hasher --algorithm sha512 file.bin`, and `hasher --jobs 1 a b`. Read stdin once when given no paths or a single `-`. Reject repeated stdin operands before starting work. |

Implement each algorithm from its published specification in a dedicated Rust module. Write the message decoding, state transitions, finalization, and digest serialization locally. Cite the public specification in the module-level Rustdoc and link to the corresponding implementation guide under `docs/`. Use explicit byte order and wrapping arithmetic wherever the specification requires modular addition. For CRCs, derive lookup and combination tables from the selected polynomial. Start with portable safe Rust and verify any optimized path against it. Production hashing must remain self-contained across build scripts, feature flags, native libraries, and subprocesses.

Keep SHA-256 as the default. Document MD5 and SHA-1 as legacy compatibility options and CRCs and XXH64 as non-cryptographic checksums. When checking for deliberate tampering, use a collision-resistant algorithm such as SHA-256 and obtain the expected digest from a trusted source.

## Execution and resource limits

- **One stream.** Open each input once and hash the bytes in read order using a reusable fixed-size buffer. Handle short reads, retry interrupted reads, and finalize only at EOF. On an I/O error, discard the partial digest. A file result describes bytes read through that handle. Applications requiring a consistent version of a changing file must supply a snapshot.
- **Many files.** Use one CLI-owned Rayon pool. Start with a worker budget of `min(available_parallelism, 32)`, falling back to one if detection fails. Accept `--jobs 1..=32` as an initial, benchmarkable limit. Treat the job count as a ceiling. With one job, run directly on the calling thread. For a batch, cap the pool size at the number of inputs and process input-order windows of at most that size using indexed parallel iteration. Each worker opens and closes its own input. After each window completes, one writer emits results in argument order. This bounds open inputs, buffers, and pending results even if the first file is slow. [Rust parallelism estimate](https://doc.rust-lang.org/std/thread/fn.available_parallelism.html) · [Rayon thread pools](https://docs.rs/rayon/latest/rayon/struct.ThreadPool.html)
- **One large BLAKE3 input.** Implement BLAKE3 compression, chunk counters, parent reduction, and root output in the library. For parallel single-input work, expose a high-level streaming operation with a worker budget. Use bounded batches and standard-library scoped threads internally. Preserve the tree shape across read boundaries and retain the final output state needed for root finalization. The CLI calls this operation directly for one input and uses sequential hashing inside its Rayon file batches. [BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf)
- **Output and failures.** Emit a digest only for a successful input. Escape filenames reversibly so embedded newlines cannot forge another record. Send diagnostics to stderr, continue independent inputs after a read error, and return a nonzero exit status if any input failed. On output failure, stop scheduling new windows and report failure. Propagate the final flush error.

### Choosing when to start workers

Choose a single level of parallelism for each invocation. For multiple inputs, schedule files across workers and stream each file on its assigned worker. For one input, start library workers only when an eligible algorithm has accumulated enough bytes for a parallel update. This rule also works for stdin and short reads. A single SHA-256 file or a small BLAKE3 input can finish entirely on the calling thread.

Determine crossover sizes during the owning algorithm commit. Compare repeated end-to-end release timings against the fastest verified in-tree single-thread implementation using the same bytes and storage conditions. Include thread startup, reads, CRC merging where applicable, and finalization. Pick the smallest tested size with a repeatable gain across adjacent sizes. Keep sequential execution as the default for workloads where measurements show no gain. Test the dispatch decision independently of timings, including that a one-job run creates no pool and a file batch uses at most one pool.

## Which hashes can use multiple cores?

Every algorithm can hash independent files concurrently. For a *single* input, choose the strategy below. CPU hash instructions, SIMD, and independent arithmetic lanes can improve throughput on one core without creating worker threads.

| Algorithms | Single-input strategy |
| --- | --- |
| BLAKE3 | Compute chunk chaining values concurrently using absolute chunk indices. Reduce them in the prescribed tree order, retaining the root output descriptor for the final compression with the ROOT flag. [BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf) |
| CRC-32/IEEE, CRC-32C | Workers can checksum independent adjacent chunks. Combine in original byte order using the matching polynomial and the **byte length of the right operand** at every merge. Start with streaming CRC. Enable the optimization in the corresponding algorithm commit only if benchmarks justify it. Use the library’s bounded scoped-thread strategy for a single input. Limit in-flight chunk buffers to the job budget. [zlib CRC-32 combination](https://zlib.net/manual.html#Checksum) · [CRC-32C combination](https://docs.rs/crc32c/latest/crc32c/fn.crc32c_combine.html) |
| MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256, BLAKE2b-512 | Successive blocks depend on the preceding state in these standard modes. Keep one ordered state per input and benchmark in-tree round optimizations against the portable code. BLAKE2bp and parallel SHA-3 constructions have their own digest definitions. [NIST hash standards](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing) · [BLAKE2 variants](https://www.blake2.net/) · [MD5 specification](https://www.rfc-editor.org/rfc/rfc1321) |
| XXH64 | Its 32-byte stripe has four independent accumulator lanes. Implement those four lanes directly and ordered tail processing. The specification provides no general operation for combining finalized XXH64 chunk hashes. [xxHash specification](https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md) |

## Test harness

Use Cargo’s integration-test runner. Keep data in a shared `tests/vectors/<algorithm>/` directory at the workspace root. Each case records a name, exact input bytes or deterministic input recipe, algorithm parameters, expected lowercase hex, and a source revision or reference-tool version. Each algorithm commit adds its own fixtures. Vendor published byte-oriented vectors or freeze outputs from an independent reference tool for custom inputs. CI reads the fixtures offline. Add reproducible differential tests against independent reference implementations as dev-dependencies where available. Use the published vectors as fixed expectations for both sequential and parallel paths.

- **Library runner.** In `crates/hasher/tests/conformance.rs`, run each case through the byte-slice API, incremental updates, and a short-reading `Read`. Assert algorithm identity, exact output width, raw bytes, and canonical hex. Use empty input, ASCII, embedded NULs, high bytes, all byte values, and multi-block data. Exercise every two-way split of short fixtures, empty updates, one-byte updates, and repeatable pseudo-random partitions of longer inputs. Include the seed and split offsets in failure output.
- **Reader and writer faults.** Script short reads, repeated interruptions followed by success, immediate failure, and failure after a valid prefix. Require the original I/O error and no digest for that input. Test output and flush failures through an injected writer. Use synchronization barriers to force out-of-order completion in scheduler tests. Assert output order, bounded open readers and pending results, and progress after a failed input.
- **CLI runner.** In `crates/hasher-cli/tests/cli.rs`, launch the built binary for each algorithm on a binary file, empty file, and piped stdin. Assert exact stdout, stderr, and exit status. Compare batches at one and several jobs. Cover unknown algorithm names, invalid job counts, repeated stdin, missing files mixed with valid ones, and escaped filenames. Check the implicit SHA-256 default against explicit selection.
- **Parallel and portability gates.** Run the same fixtures through portable and optimized in-tree implementations where supported, with one worker and several. Force both sides of any parallel threshold in tests. Run `cargo test --workspace --locked`, the library’s minimal-feature build, and the all-features workspace suite. Schedule a release-mode long-stream test using repeated buffers and frozen reference digests across the 4 GiB boundary. Record memory use separately from functional pass/fail.

## Per-algorithm implementation guides

Each algorithm commit must include its own guide at `docs/<algorithm>.md`, using the lowercase name from its commit subject (for example, `docs/sha256.md`, `docs/crc32c.md`, and `docs/blake2b-512.md`). Write the guide against the code delivered in that commit.

- **Specification used.** Record the public document’s title, publisher or authors, identifier and revision or publication date, and a stable link. For a specification maintained in a repository, link to the exact revision used. Cite the sections that define the implemented variant and its parameters. List test-vector sources separately so readers can trace both the design and its verification.
- **How the Rust code works.** Trace one input from initialization through streaming updates to the output bytes. Link to the module and name the functions responsible for buffering, block or stripe processing, tail handling or padding, finalization, and serialization as applicable. Explain the choices that affect compatibility, such as endianness, CRC polynomial and reflection settings, or BLAKE3 tree order.
- **Optimization and verification.** Describe the execution paths actually shipped, when each is selected, and why each produces the same digest across read boundaries and worker counts. Link to the fixtures and tests for the subtle cases described in the guide and give a Cargo command that runs the algorithm’s tests.

## Algorithm commits and acceptance cases

The final history has one independently buildable commit per algorithm, in README order. Include the original Rust implementation, library and CLI selection, vectors, algorithm-specific tests, the specification citation and implementation guide, and any selected fast path in that commit. Fold fixups into their owning algorithm before merge. Keep shared infrastructure in separate commits. In the table, lengths are bytes and “around” means one below, exactly at, and one above.

| Final commit subject | Required cases beyond the shared suite |
| --- | --- |
| `Added SHA256 implementation` | NIST byte vectors, 32-byte output, padding around 56 and block boundary around 64. Exercise the CLI default. |
| `Added SHA512 implementation` | NIST byte vectors, 64-byte output, padding around 112 and block boundary around 128. |
| `Added MD5 implementation` | RFC 1321 Appendix A.5 vectors, 16-byte output, padding around 56 and block boundary around 64. Compare canonical digest byte order. |
| `Added SHA1 implementation` | NIST byte vectors, 20-byte output, padding around 56 and block boundary around 64. Include the standard million-`a` vector. |
| `Added CRC32 implementation` | IEEE/gzip parameters, empty input gives zero, ASCII `123456789` gives `cbf43926`. Require eight hex digits including leading zeroes. |
| `Added CRC32C implementation` | Castagnoli parameters, empty input gives zero, ASCII `123456789` gives `e3069283`. Include a binary vector to detect accidental selection of the IEEE polynomial. |
| `Added SHA384 implementation` | NIST byte vectors, 48-byte output, padding around 112 and block boundary around 128. Check a known answer that distinguishes SHA-384 from truncated SHA-512. |
| `Added XXH64 implementation` | Seed zero, 8-byte canonical big-endian output. Cover lengths 0–65 to exercise 32-byte stripes and 8-, 4-, and 1-byte tail processing. |
| `Added BLAKE2b-512 implementation` | Upstream unkeyed sequential vectors, 64-byte output, lengths around 128 and 256 to exercise final-block handling. |
| `Added SHA3-256 implementation` | NIST SHA-3 byte vectors, 32-byte output, lengths around the 136-byte sponge rate and its double. The empty vector catches accidental Keccak-256 selection. |
| `Added BLAKE3 implementation` | Upstream unkeyed vectors, first 32 output bytes. Cover lengths around 64 and 1024, odd chunk counts, and parallel crossover boundaries. Require identical results across update partitions and worker counts. |

For each enabled CRC combine path, compare against a trusted whole-input checksum at every split of a short binary fixture. Include empty left and right chunks, unequal lengths, several ordered merge groupings, and a seeded multi-chunk case. For large lengths, exercise the actual combine API’s length type on each supported target and fall back to sequential streaming when a length cannot be represented.

Primary vector sources include the [NIST SHA validation sets](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing), [MD5 reference suite](https://www.rfc-editor.org/rfc/rfc1321#appendix-A.5), [BLAKE2 reference vectors](https://github.com/BLAKE2/BLAKE2/tree/master/testvectors), and [BLAKE3 reference vectors](https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json).

## Delivery order

1. Create the workspace, MIT license, empty fixture harness, and shared CI. Make this foundation commit independently buildable.
2. Land SHA256 as the first runnable library and sequential CLI. Document prerequisites, entry points, exact build/run/test commands, and test discovery in the README. Once this slice is green, land the shared bounded file scheduler and its regression tests in a separate infrastructure commit.
3. Land each remaining algorithm using the subjects and acceptance cases above. At every commit, run all tests for all algorithms available at that revision. Keep the algorithm history intact when merging.
4. Benchmark release builds on x86-64 and AArch64. Measure in-memory throughput, one large file, and many small files at one and several jobs. Record CPU, storage, cache state, throughput, peak memory, and open-file counts. Use those measurements when selecting the buffer size, worker limit, and any fast-path thresholds. Run formatting, Clippy, advisory and license checks, and verify packaged artifacts before release.
