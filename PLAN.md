# Hasher design and implementation guidance

This file holds the reasoning behind Hasher's design and the guidance for future work: the rules that shape the code, the decisions and their reasons, what was tried and rejected, and what is still open. [AGENTS.md](AGENTS.md) describes the current architecture, commands and conventions, and this file does not repeat it.

## Library and CLI boundaries

The workspace has two packages. The CLI owns argument parsing, file scheduling and a local Rayon pool. The library uses only the Rust standard library across all production features. External crates belong in dev-dependencies for testing, or in the CLI for argument parsing and scheduling. Both shipping packages use Hasher for every digest. CI checks the resolved dependency graph of the library with all features and reviews the CLI graph for third-party hashing implementations.

- **Library.** An `Algorithm` selector, incremental state with `update(&[u8])` and a consuming `finalize(self)`, a byte-slice convenience function and a fallible `Read` helper. A digest carries its algorithm and exact output length and exposes bytes and lowercase hex. Algorithm state and intermediate values stay private.
- **CLI.** Selects one algorithm per invocation, opens paths, reads stdin, schedules work and renders results.

Implement each algorithm from its published specification in a dedicated Rust module. Write the message decoding, state transitions, finalization and digest serialization locally. Cite the public specification in the module-level Rustdoc and link to the implementation guide under `docs/`. Use explicit byte order and wrapping arithmetic wherever the specification requires modular addition. For CRCs, derive lookup and combination tables from the selected polynomial. Start with portable safe Rust and verify any optimized path against it. Production hashing stays self-contained across build scripts, feature flags, native libraries and subprocesses.

SHA-256 is the default. MD5 and SHA-1 are documented as legacy compatibility options, and the CRCs and XXH64 as non-cryptographic checksums. To check for deliberate tampering, use a collision-resistant algorithm such as SHA-256 and obtain the expected digest from a trusted source.

Non-cryptographic hashes and the `sum` checksums are often printed as a number in a tool-specific format. Each implementation guide states the format Hasher prints and names the reference tool it matches.

## Execution and resource limits

- **One stream.** Open each input once and hash the bytes in read order using a reusable fixed-size buffer. Handle short reads, retry interrupted reads and finalize only at EOF. On an I/O error, discard the partial digest. A file result describes the bytes read through that handle; an application that needs a consistent version of a changing file supplies a snapshot.
- **Many files.** One CLI-owned Rayon pool. The job count is a ceiling. With one job, run on the calling thread. For a batch, cap the pool at the number of inputs and process input-order windows with indexed parallel iteration; one writer emits results in argument order after each window. This bounds open inputs, buffers and pending results even if the first file is slow. [Rust parallelism estimate](https://doc.rust-lang.org/std/thread/fn.available_parallelism.html) · [Rayon thread pools](https://docs.rs/rayon/latest/rayon/struct.ThreadPool.html)
- **Output and failures.** Emit a digest only for a successful input. Escape filenames reversibly so an embedded newline cannot forge another record. Send diagnostics to stderr, continue with independent inputs after a read error, and return a nonzero exit status if any input failed. On an output failure, stop scheduling new windows and report it. Propagate the final flush error.

### Choosing when to start workers

For multiple inputs, schedule files across workers and stream each file on its worker. For one input, start library workers only when an eligible algorithm has accumulated enough bytes for a parallel update. This rule also works for stdin and short reads, and a single SHA-256 file or a small BLAKE3 input finishes on the calling thread.

Determine crossover sizes when a parallel path is added. Compare repeated end-to-end release timings against the fastest verified single-thread implementation with the same bytes and storage conditions, including thread start-up, reads, merging and finalization. Pick the smallest tested size with a repeatable gain across adjacent sizes, and keep sequential execution where measurements show no gain. Test the dispatch decision independently of timings, including that a one-job run creates no pool and a file batch uses at most one.

## Which hashes can use multiple cores?

Every algorithm can hash independent files concurrently. For a single input the structure of the algorithm decides. CPU hash instructions, SIMD and independent arithmetic lanes can speed up one core without worker threads.

| Shape | Single-input strategy |
| --- | --- |
| Tree (BLAKE3) | Compute chunk chaining values concurrently using absolute chunk indices. Reduce them in the prescribed tree order and keep the root output for the final compression with the ROOT flag. [BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf) |
| Combine (CRCs, Adler-32) | Workers checksum adjacent chunks independently. Combine in byte order with the matching polynomial and the **byte length of the right operand** at every merge. [zlib CRC-32 combination](https://zlib.net/manual.html#Checksum) · [CRC-32C combination](https://docs.rs/crc32c/latest/crc32c/fn.crc32c_combine.html) |
| Chained or sponge (MD5, SHA-1, SHA-2, SHA-3, BLAKE2b, SM3 and the like) | Each block depends on the state before it. Keep one ordered state per input and benchmark round optimizations against the portable code. BLAKE2bp and parallel SHA-3 constructions have their own digest definitions. [NIST hash standards](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing) · [BLAKE2 variants](https://www.blake2.net/) |
| Lanes (XXH64 and the xxHash, Murmur and FNV families) | The stripe has independent accumulator lanes, but no operation combines finalized chunk hashes, so the input cannot be split. [xxHash specification](https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md) |

## Test harness

Cargo's integration-test runner runs the tests. Data lives in `tests/vectors/<algorithm>/` at the workspace root. Each case records a name, the exact input bytes or a deterministic input recipe, the algorithm parameters, the expected lowercase hex, and a source revision or reference-tool version. Vendor published byte-oriented vectors, or freeze outputs from an independent reference tool for custom inputs; CI reads the fixtures offline. Use the published vectors as fixed expectations for the sequential, parallel and accelerated paths. Primary sources include the [NIST SHA validation sets](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing), the [MD5 reference suite](https://www.rfc-editor.org/rfc/rfc1321#appendix-A.5), the [BLAKE2 reference vectors](https://github.com/BLAKE2/BLAKE2/tree/master/testvectors) and the [BLAKE3 reference vectors](https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json).

- **Public test material.** Before writing an algorithm's tests, look for the specification's own vectors, the reference implementation's test data and validation suites such as NIST CAVP. Vendor what the licence allows, with its source, revision and licence. Where the licence forbids copying, run the material once outside the repository and vendor an equivalent set generated from a permissively licensed reference implementation with project-owned inputs. Record in `docs/<algorithm>.md` what was found, what is used, and what is not and why.
- **Library runner.** Run each case through the byte-slice API, incremental updates and a short-reading `Read`. Assert algorithm identity, exact output width, raw bytes and canonical hex. Use empty input, ASCII, embedded NULs, high bytes, all byte values and multi-block data. Exercise every two-way split of short fixtures, empty updates, one-byte updates and repeatable pseudo-random partitions of longer inputs, and include the seed and split offsets in failure output.
- **Input recipes.** The `pattern` recipe (byte `i` is `i % 251`) is the one to use for new algorithms. The older `ascending` recipe means `i as u8`, which differs from length 252 on.
- **Reader and writer faults.** Script short reads, repeated interruptions followed by success, immediate failure, and failure after a valid prefix. Require the original I/O error and no digest for that input. Test output and flush failures through an injected writer. Use barriers to force out-of-order completion in scheduler tests, and assert output order, bounded open readers and pending results, and progress after a failed input.
- **CLI runner.** Launch the built binary for each algorithm on a binary file, an empty file and piped stdin, and assert exact stdout, stderr and exit status. Compare batches at one and several jobs. Cover unknown algorithm names, invalid job counts, repeated stdin, missing files mixed with valid ones, and escaped filenames.
- **Combine paths.** For each CRC combine path, compare against the whole-input checksum at every split of a short binary fixture, with empty left and right chunks, unequal lengths, several merge groupings and a seeded multi-chunk case. For large lengths, exercise the combine API's length type on each supported target.
- **Parallel and portability gates.** Run the same fixtures through the portable and the optimized implementations, with one worker and several, and force both sides of every parallel threshold. Keep a release-mode long-stream test across the 4 GiB boundary with frozen reference digests. Record memory use separately from pass or fail.

## Per-algorithm implementation guides

Each algorithm has a guide at `docs/<algorithm>.md`, named after its canonical CLI name, written against the code it describes.

- **Specification first.** Directly under the title, a `**Specification:**` line names the defining document and links to it. A guide without a linked specification is incomplete.
- **Specification used.** Record the document's title, publisher or authors, identifier and revision or date, and a stable link; for a specification kept in a repository, link the exact revision used. Cite the sections that define the variant and its parameters. List test-vector sources separately, so a reader can trace both the design and its verification.
- **How the Rust code works.** Trace one input from initialization through streaming updates to the output bytes. Name the functions responsible for buffering, block or stripe processing, tail handling or padding, finalization and serialization. Explain the choices that affect compatibility, such as endianness, CRC polynomial and reflection, or tree order.
- **Optimization and verification.** Describe the execution paths that exist, when each is selected, and why each gives the same digest across read boundaries and worker counts. Link the fixtures and tests for the subtle cases and give a Cargo command that runs the algorithm's tests.

## Algorithm ranking

The ranking orders hash and checksum functions by how often a user of a general-purpose hashing tool is likely to meet them. Ranks 1 to 11 are the project's first priority list, in its order, chosen before the 50-algorithm backlog was researched. Ranks 12 to 50 extend it; ranks 1 to 50 are the researched backlog, and all of them are implemented. SipHash-1-3, rank 51, was added afterwards. A later algorithm gets the next rank and a row here, with its commit name, before work on it starts. The commit name is the `<NAME>` of the commit subjects `Added <NAME> implementation` and `Tests for <NAME>`.

No authoritative usage ranking of hash functions exists, so the order is a project judgment built from three signals gathered on 2026-11-24:

- **Tool support.** Which algorithms current tools offer (see "What each tool offers"). An algorithm offered by several ranks above one offered by none.
- **Format and protocol use.** Whether a widely deployed format or protocol requires the algorithm, from the specification or official documentation linked in each row.
- **Package downloads.** crates.io downloads over 90 days and PyPI downloads over one month, for the packages that implement the algorithm. These counts are a weak signal: most come from transitive dependencies, and they were extracted from the registry APIs without a second check.

Excluded on purpose: password hashes and key-derivation functions (bcrypt, scrypt, Argon2, PBKDF2), MACs without an unkeyed mode (HMAC, Poly1305), perceptual and fuzzy hashes (ssdeep, TLSH), and in-memory hash-table hashers whose output is not specified to be stable across versions (aHash, foldhash, FxHash). The last group has some of the highest download counts of any hash crate, but a file checksum tool cannot print a value that changes between releases.

| Rank | Algorithm | Commit name | Class | Where users encounter it |
| ---: | --- | --- | --- | --- |
| 1 | SHA-256 | `SHA256` | cryptographic | First priority list. `sha2` crate: 418M downloads in 90 days. |
| 2 | SHA-512 | `SHA512` | cryptographic | First priority list. |
| 3 | MD5 | `MD5` | legacy | First priority list. `md-5` crate: 161M. |
| 4 | SHA-1 | `SHA1` | legacy | First priority list. `sha1` crate: 244M. |
| 5 | CRC-32 (IEEE) | `CRC32` | checksum | First priority list. `crc32fast` crate: 266M. GNU `cksum -a crc32b`. |
| 6 | CRC-32C | `CRC32C` | checksum | First priority list. PyPI `google-crc32c`: 171M a month. |
| 7 | SHA-384 | `SHA384` | cryptographic | First priority list. |
| 8 | XXH64 | `XXH64` | checksum | First priority list. Also offered by S3, rsync and 7-Zip. |
| 9 | BLAKE2b-512 | `BLAKE2b-512` | cryptographic | First priority list. `blake2` crate: 61M. |
| 10 | SHA3-256 | `SHA3-256` | cryptographic | First priority list. `sha3` crate: 64M. Also in 7-Zip. |
| 11 | BLAKE3 | `BLAKE3` | cryptographic | First priority list. `blake3` crate: 67M. Offered by rclone. |
| 12 | XXH3-64 | `XXH3-64` | checksum | Offered by S3, rsync and rclone. PyPI `xxhash`: 162M a month. [xxHash specification](https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md) · [rsync manual](https://download.samba.org/pub/rsync/rsync.1) |
| 13 | XXH3-128 (XXH128) | `XXH3-128` | checksum | Offered by S3, rsync and rclone. [xxHash specification](https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md) · [rclone hashsum](https://rclone.org/commands/rclone_hashsum/) |
| 14 | CRC-64/NVME | `CRC64-NVME` | checksum | The default checksum algorithm for Amazon S3 objects. [S3 object integrity](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html) |
| 15 | Adler-32 | `Adler32` | checksum | Trailer of every zlib stream. `adler2` crate: 234M. [RFC 1950](https://www.rfc-editor.org/rfc/rfc1950) |
| 16 | SHA-224 | `SHA224` | cryptographic | GNU `sha224sum` and `cksum -a sha2`. Shares the SHA-256 compression function. [GNU SHA-2 utilities](https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html) · [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| 17 | SHA3-512 | `SHA3-512` | cryptographic | GNU `cksum -a sha3` and OpenSSL. [GNU cksum](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) |
| 18 | Keccak-256 | `Keccak-256` | cryptographic | Solidity's `keccak256`, the hash used across Ethereum. It predates the final SHA-3 padding, so it differs from SHA3-256. OpenSSL lists KECCAK separately from SHA3. `tiny-keccak` crate: 70M. [Solidity reference](https://docs.soliditylang.org/en/latest/units-and-global-variables.html) · [OpenSSL default provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-default/) |
| 19 | POSIX `cksum` CRC | `CRC32-CKSUM` | checksum | What `cksum` prints with no options. It folds the input length into the CRC. [GNU cksum](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) · [POSIX cksum](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/cksum.html) |
| 20 | SHA-512/256 | `SHA512-256` | cryptographic | Truncated SHA-512 with its own initial values. [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| 21 | XXH32 | `XXH32` | checksum | Content and block checksum of the LZ4 frame format. [LZ4 frame format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Frame_format.md) |
| 22 | FNV-1a 64 | `FNV1a-64` | non-cryptographic | `fnv` crate: 248M. [RFC 9923](https://www.rfc-editor.org/rfc/rfc9923) |
| 23 | FNV-1a 32 | `FNV1a-32` | non-cryptographic | Same family and specification. [RFC 9923](https://www.rfc-editor.org/rfc/rfc9923) |
| 24 | SipHash-2-4 | `SipHash-2-4` | keyed | Python's string hash. `siphasher` crate: 221M. Takes a 128-bit key. [PEP 456](https://peps.python.org/pep-0456/) |
| 25 | MurmurHash3 x86_32 | `MurmurHash3-x86-32` | non-cryptographic | PyPI `mmh3`: 68M a month. [Reference code](https://github.com/aappleby/smhasher/blob/master/src/MurmurHash3.cpp) |
| 26 | MurmurHash3 x64_128 | `MurmurHash3-x64-128` | non-cryptographic | Cassandra's default `Murmur3Partitioner`. [Cassandra configuration](https://cassandra.apache.org/doc/latest/cassandra/managing/configuration/cass_yaml_file.html) |
| 27 | SM3 | `SM3` | cryptographic | Chinese national hash. GNU `cksum -a sm3`, OpenSSL's default provider, and the SM cipher suites for TLS 1.3. [GNU cksum](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) · [OpenSSL default provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-default/) · [RFC 8998](https://www.rfc-editor.org/rfc/rfc8998) |
| 28 | RIPEMD-160 | `RIPEMD160` | legacy | Bitcoin address hashing and OpenSSL. `ripemd` crate: 16M. [RIPEMD-160 page](https://homes.esat.kuleuven.be/~bosselae/ripemd160.html) · [OpenSSL default provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-default/) |
| 29 | BLAKE2s-256 | `BLAKE2s-256` | cryptographic | WireGuard's hash. [WireGuard protocol](https://www.wireguard.com/protocol/) · [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) |
| 30 | SHA3-384 | `SHA3-384` | cryptographic | GNU `cksum -a sha3` and OpenSSL. [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) |
| 31 | SHA3-224 | `SHA3-224` | cryptographic | GNU `cksum -a sha3` and OpenSSL. [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) |
| 32 | SHAKE256 | `SHAKE256` | cryptographic | Extendable output, so it takes an output length. In OpenSSL's default provider. [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) · [OpenSSL default provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-default/) |
| 33 | SHAKE128 | `SHAKE128` | cryptographic | As SHAKE256. [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) · [OpenSSL default provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-default/) |
| 34 | MD4 | `MD4` | legacy | Still selectable in rsync for old peers, and in OpenSSL's legacy provider. [RFC 1320](https://www.rfc-editor.org/rfc/rfc1320) · [rsync manual](https://download.samba.org/pub/rsync/rsync.1) · [OpenSSL legacy provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-legacy/) |
| 35 | CRC-64/XZ | `CRC64-XZ` | checksum | Integrity check of the `.xz` container. 7-Zip's `h` command also calculates a CRC-64; its history does not name the variant. [XZ file format](https://tukaani.org/xz/xz-file-format.txt) · [7-Zip history](https://www.7-zip.org/history.txt) |
| 36 | Whirlpool | `Whirlpool` | cryptographic | Offered by rclone and by OpenSSL's legacy provider. [rclone hashsum](https://rclone.org/commands/rclone_hashsum/) · [OpenSSL legacy provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-legacy/) |
| 37 | BSD `sum` | `SUM-BSD` | checksum | 16-bit checksum printed by `sum` and `cksum -a bsd`. GNU recommends `cksum` for new uses. [GNU sum](https://www.gnu.org/software/coreutils/manual/html_node/sum-invocation.html) |
| 38 | System V `sum` | `SUM-SYSV` | checksum | 16-bit checksum printed by `sum -s` and `cksum -a sysv`. [GNU sum](https://www.gnu.org/software/coreutils/manual/html_node/sum-invocation.html) |
| 39 | CRC-16/XMODEM | `CRC16-XMODEM` | checksum | Serial and embedded protocols. Check value `31c3`. [CRC catalogue](https://reveng.sourceforge.io/crc-catalogue/16.htm) |
| 40 | CRC-16/MODBUS | `CRC16-MODBUS` | checksum | Modbus RTU frames. Check value `4b37`. [CRC catalogue](https://reveng.sourceforge.io/crc-catalogue/16.htm) |
| 41 | SHA-512/224 | `SHA512-224` | cryptographic | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| 42 | BLAKE2sp | `BLAKE2sp-256` | cryptographic | Parallel BLAKE2s variant that 7-Zip calculates. It has its own digest definition, separate from BLAKE2s. [7-Zip history](https://www.7-zip.org/history.txt) |
| 43 | MurmurHash2 | `MurmurHash2` | non-cryptographic | Kafka's key partitioner. [Kafka source](https://github.com/apache/kafka/blob/trunk/clients/src/main/java/org/apache/kafka/clients/producer/internals/BuiltInPartitioner.java) |
| 44 | CityHash64 | `CityHash64` | non-cryptographic | `cityhash-rs` crate: 6M. The upstream repository is archived. [CityHash](https://github.com/google/cityhash) |
| 45 | FarmHash Fingerprint64 | `FarmHash-Fingerprint64` | non-cryptographic | BigQuery's `FARM_FINGERPRINT`. [BigQuery hash functions](https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/hash_functions) |
| 46 | wyhash | `wyhash` | non-cryptographic | Its README names Zig, V, Nim and Go as users. [wyhash](https://github.com/wangyi-fudan/wyhash) |
| 47 | rapidhash | `rapidhash-v3` | non-cryptographic | `rapidhash` crate: 40M. [crates.io](https://crates.io/crates/rapidhash) |
| 48 | QuickXorHash | `QuickXorHash` | checksum | The one file hash available on every OneDrive variant. [Microsoft Graph hashes](https://learn.microsoft.com/en-us/graph/api/resources/hashes?view=graph-rest-1.0) · [Algorithm](https://learn.microsoft.com/en-us/onedrive/developer/code-snippets/quickxorhash) |
| 49 | KangarooTwelve (KT128) | `KT128` | cryptographic | Listed in OpenSSL's default provider on the master branch. [RFC 9861](https://www.rfc-editor.org/rfc/rfc9861) · [OpenSSL default provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-default/) |
| 50 | Streebog-256 | `Streebog-256` | cryptographic | Russian national hash, GOST R 34.11-2012. [RFC 6986](https://www.rfc-editor.org/rfc/rfc6986) |
| 51 | SipHash-1-3 | `SipHash-1-3` | keyed | Added after the backlog. The SipHash-c-d parameters of Rust's standard `DefaultHasher` and of Python's `str` and `bytes` hash since 3.11. [SipHash paper](https://www.aumasson.jp/siphash/siphash.pdf) |

Candidates just outside the list: Ascon-Hash256, BLAKE2b-256, Fletcher-32, Streebog-512 (which could join `streebog.rs` with the IV 0^512 and no truncation), MD2, MDC-2, TurboSHAKE, Tiger, HighwayHash, ZFS `fletcher4` and Skein.

### What each tool offers

| Tool | Algorithms | Source |
| --- | --- | --- |
| Amazon S3 | CRC64NVME (default), CRC32, CRC32C, SHA1, SHA256, MD5, XXHASH64, XXHASH3, XXHASH128, SHA512 | [S3 object integrity](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html) |
| rsync `--checksum-choice` | xxh128, xxh3, xxh64, md5, md4, sha1 | [rsync manual](https://download.samba.org/pub/rsync/rsync.1) |
| rclone `hashsum` | md5, sha1, whirlpool, crc32, sha256, sha512, blake3, xxh3, xxh128, crc32c | [rclone hashsum](https://rclone.org/commands/rclone_hashsum/) |
| GNU `cksum -a` (coreutils 9.12) | sysv, bsd, crc (default), crc32b, md5, sha1, sha2, sha3, blake2b, sm3 | [GNU cksum](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) |
| OpenSSL default provider (master) | SHA1, SHA2, SHA3, KECCAK, SHAKE, CSHAKE, TurboSHAKE, KangarooTwelve, BLAKE2, SM3, MD5, MD5-SHA1, RIPEMD160 | [OpenSSL default provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-default/) |
| OpenSSL legacy provider | MD2, MD4, MDC2, WHIRLPOOL, RIPEMD160 | [OpenSSL legacy provider](https://docs.openssl.org/master/man7/OSSL_PROVIDER-legacy/) |
| 7-Zip | CRC-32, CRC-64, SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256, MD5, XXH64, BLAKE2sp | [7-Zip history](https://www.7-zip.org/history.txt) |

### Limits of this ranking

- The order within ranks 16 to 50 is the least certain. Where no tool or download signal separates two algorithms, such as the SHA-3 widths, the order is judgment.
- The OpenSSL lists name families (SHA2, SHA3, BLAKE2), not widths, and come from the master-branch documentation, so an entry may not be in a released version yet. The 7-Zip list is assembled from its changelog, not from a reference page.
- The wyhash language claims come from its own README and were not confirmed against the runtimes' source.
- Rows 39, 40 and 50 cite only a specification or catalogue. No major user was verified for the two CRC-16 variants or for Streebog-256, so they may belong lower.

### Names and aliases

Canonical CLI and feature names follow the commit name in lowercase, such as `blake2b-512`, `sha3-256` and `xxh3-128`; a slash, as in SHA-512/256, cannot appear in a feature name and becomes an alias (`sha512/256`). Do not add a bare family alias that a later variant would make ambiguous: there is no `blake2b`, because BLAKE2b-256 may follow, and no `siphash`, because SipHash-2-4 and SipHash-1-3 both exist.

## Shared code and parameters

- **Families share code.** SHA-224 reuses the SHA-256 compression function; SHA-384, SHA-512/256 and SHA-512/224 reuse SHA-512's; the SHA-3 widths, SHAKE, Keccak-256 and KangarooTwelve share the Keccak permutation. Code that two algorithms share moves to a private module compiled when either feature is on, and a later member of a family joins that module's `any(...)` list instead of copying the code.
- **Features stay additive.** No feature removes or changes another or pulls in a dependency. A build with no feature compiles, with an empty `Algorithm`, and is not refused with `compile_error!`, because a workspace may build the crate that way. A build without SHA-256 has no default algorithm. The CLI writes `features = ["all"]` out and its algorithm enum is not gated, so a missing library variant fails the CLI build, which is the intended signal. The per-feature CI loop catches a module that silently relies on another algorithm's code, and dead-code warnings that appear only in partial builds.
- **Parameters.** What changes the digest (seed, CityHash64's `seed0`, key, output length) goes in `Params`, checked against `Algorithm::parameters()`, so an unsupported parameter is an error and an out-of-range value is rejected rather than truncated. XXH3's custom secret is its key, exclusive with the seed (`ParamError::ExclusiveParameters`). Still to design: any parameter of a later algorithm, such as a BLAKE2 or BLAKE3 key.

## Parallelism design

The CLI uses Rayon for the file scheduler. The library stays dependency-free and uses scoped threads from the standard library for single-input work. `--jobs` defaults to every core the operating system reports, capped at 32, and `--jobs 1` runs on the calling thread and creates no pool.

### Layer 1: many files, in the CLI

Every algorithm benefits, because files are independent.

- One CLI-owned Rayon pool. `check` cannot count its targets before reading its sumfiles, so its pool has `jobs` threads and starts when a window first holds two digest lines.
- One writer emits a window's results after the window completes, which bounds open files, buffers and pending results.
- Only regular files are read on a worker. The worker opens the file and checks the open handle; anything else (FIFO, pipe, character device, socket) is returned unread, as the same handle, and read on the calling thread at its position. Stdin never goes to a worker. Every stream is therefore read in input order, and two threads never read one stream. Looking each path up with `std::fs::metadata` on the calling thread before scheduling was tried and cost about 10% on 2,000 small files at the default job count, so the open handle is checked instead ([docs/benchmarks.md](docs/benchmarks.md), "Non-regular files").
- `check` handles one sumfile at a time, so memory stays near the size of the largest sumfile and a later stdin sumfile is read only after the earlier verdicts are written.
- A read error on one input is reported and does not stop the others. An output error stops scheduling new windows.

### Layer 2: one large input, in the library

Only algorithms whose structure lets a segment be processed without the segments before it.

| Shape | Algorithms | Candidates | Partial result for a segment | Merge |
| --- | --- | --- | --- | --- |
| Tree | BLAKE3 | KangarooTwelve | The chaining value of a whole power-of-two subtree | Push onto the subtree stack |
| Combine | CRC-32, CRC-32C, CRC-64/NVME, Adler-32, POSIX `cksum` CRC, CRC-64/XZ | System V `sum`, BSD `sum`, CRC-16/XMODEM, CRC-16/MODBUS, QuickXorHash | The register (CRCs) or the two sums (Adler-32) that the segment gives from zero, without the initial value or final XOR | `r · x^(8n) mod P XOR partial` for a CRC, with `x^(8n) mod P` computed once per call because every dispatched segment has the same length; `s1 + a` and `s2 + n · s1 + b` modulo 65521 for Adler-32 |

The candidates, none of them done:

- **KangarooTwelve.** Its 8,192-byte leaves are independent TurboSHAKE128 computations whose 32-byte chaining values the final node absorbs in order, so a segment can be a whole number of leaves and the partial their chaining values. The leaves are also a candidate for SIMD lanes, several 12-round Keccak permutations side by side.
- **BLAKE2sp.** Its eight leaves are independent and interleaved, so it needs its own arrangement: threads that each read every eighth block, or SIMD lanes, eight BLAKE2s compressions side by side in 32-bit lanes as the BLAKE3 NEON back end does for chunks.
- **System V `sum`.** The segment sums add modulo 2^32.
- **BSD `sum`.** Combining would have to account for the rotation by the segment length; not worked out.
- **CRC-16/XMODEM and CRC-16/MODBUS.** The CRC-32 combine with a 16-bit register; `crc.rs` has no 16-bit `mul_mod` or `x_pow_8n_mod` yet.
- **QuickXorHash.** The phase sums of a segment depend only on its bytes and its starting phase, and the lengths add.

SHA-2, SHA-3, MD5, SM3 and the other chained or sponge hashes cannot be split, and neither can the xxHash, Murmur and FNV families.

One engine, `segment.rs`, serves both shapes:

- The calling thread reads fixed-size segments and hands them to workers, which return one partial each; the caller merges the partials in input order. Segments in flight are capped at one per spawned worker, buffers are recycled, and at most `workers + 1` segment buffers exist.
- A tree segment is a whole power-of-two number of chunks aligned to the chunk counter. The final segment always goes through the sequential `update`, because the last block is finalized differently (the BLAKE3 ROOT flag) and a subtree may only be pushed when more input follows. A combining checksum needs no alignment.
- Short inputs never pay for threads: the engine starts only after a threshold of input has arrived (see "Parallel thresholds"). Workers are spawned lazily, none before the first segment is handed out and one more only when every spawned worker holds an unmerged segment. If a thread cannot be spawned, no further spawn is tried and the existing workers, or the calling thread, carry on.
- Workers live for the whole read loop inside one `std::thread::scope`, because spawning per batch would cost a noticeable share of the time at these speeds.
- The digest never depends on the thread count, and `update`, `finalize`, `digest_reader`, `hash_bytes` and `hash_reader` stay sequential.

Thresholds and segment sizes are chosen from measurements on both x86-64 and AArch64. On AArch64 (an Apple M4 Max) the 1 MiB threshold and the 256 KiB segment were the best single values, and thresholds that depend on the selected back end were measured and rejected: before the threshold became a minimum input length, a larger one taxed every larger input. Segments of 512 KiB to 1 MiB were 4 to 9% faster in memory on 256 MiB at 8 threads, but small inputs were measured only at 256 KiB, so 256 KiB is kept. Still open: the x86-64 measurements, the small-input table at 512 KiB segments, and end-to-end measurements of single small files ([docs/benchmarks.md](docs/benchmarks.md), "Parallel threshold and segment size on AArch64").

### Layer 3: one core

- **CRC tables.** The CRCs are table-driven, slicing-by-8 with tables generated at compile time from each polynomial; the bitwise loops stay in the tests as the reference the tables are checked against ([docs/benchmarks.md](docs/benchmarks.md), "Table-driven CRCs").
- **Read buffer.** `digest_reader` starts with a 32 KiB stack buffer and switches to a 256 KiB heap buffer once more than 32 KiB have been read. Buffers above 256 KiB gained less than the noise, and inputs of at most 32 KiB never allocate, so the small-file case keeps its speed ([docs/benchmarks.md](docs/benchmarks.md), "Read-buffer size").
- **Layout variance.** The same code can measure differently in two builds, by up to about 15% and sometimes more. Treat such a difference as a layout effect unless an alternating A/B of the two builds shows otherwise ([docs/benchmarks.md](docs/benchmarks.md), "Differences between builds").

### Sharing the budget

`--jobs` is the single budget. Every input gets `max(1, jobs / max(1, outer threads))` inner threads for `digest_reader_parallel`. One input with a sequential plan, stdin included, gets all `jobs`; with a file pool, every input gets `jobs / threads`, so with many inputs each is in effect hashed sequentially. `check`'s pool has `jobs` threads, so its targets always get 1, also in a window with a single digest line; this keeps the rule simple, since a window's size is not known when its targets are hashed.

### Tests

- The digest is identical for every thread count and every segment size, for every eligible algorithm, against the vendored vectors.
- Both sides of each threshold are forced in tests, independent of timing.
- Scheduler tests use barriers to force out-of-order completion and assert output order, bounded open inputs, and progress after a failed input.
- A one-job run creates no pool, and a batch creates at most one.
- Table-driven CRCs are compared with the bitwise loop over the vendored sets and random inputs.

## Accelerated back ends (`--simd`)

### Why `unsafe` is needed

A crate with `#![forbid(unsafe_code)]` cannot use CPU-specific instructions on Rust 1.100.0. With the pinned toolchain on arm64, where NEON is part of the baseline, NEON intrinsics called from an ordinary function, a safe `#[target_feature(enable = "neon")]` function called from an ordinary function, and `vld1q_u32` (which takes a raw pointer) were all rejected. The compiler notes that the feature being enabled in the build configuration "does not remove the requirement to list it in `#[target_feature]`".

Rust 1.86 allowed safe functions to carry `#[target_feature]`, and Rust 1.87 made most `std::arch` intrinsics callable from safe code inside a function that enables the same features. [Rust 1.86](https://blog.rust-lang.org/2025/04/03/Rust-1.86.0/) · [Rust 1.87](https://blog.rust-lang.org/2025/05/15/Rust-1.87.0/) So the body of a back end can be safe code, and the `unsafe` shrinks to the one call into it. Pointer-based loads and stores remain `unsafe`, and portable SIMD (`std::simd`) is still nightly-only. [Tracking issue](https://github.com/rust-lang/rust/issues/86656) Not researched: guidance on auto-vectorisation, how the RustCrypto crates arrange their back ends, and safe-SIMD crates, which the no-dependency rule rules out anyway.

### Design

- **A `simd` feature in the library, off by default.** Without it the library compiles with `#![forbid(unsafe_code)]` and no intrinsics; with it, the rule becomes `deny(unsafe_code)` with an `allow` on the back-end modules only.
- **A runtime opt-in.** Compiled-in back ends run only when the caller asks through `Execution`. Without that request every digest comes from the portable code and no `unsafe` block executes.
- **The CLI enables the feature and exposes `--simd`.** Release binaries are built with `simd`; a CLI built without it rejects `--simd` as a usage error. `hasher-cli` keeps `#![forbid(unsafe_code)]`.
- **One `unsafe` call per back end,** from ordinary code into a `#[target_feature]` function, justified by a runtime CPU check, with a `SAFETY:` comment. Build vectors from values where that avoids pointer loads.
- **Execution options are separate from `Params`.** `Params` holds what changes the digest; acceleration does not change it.
- **`hasher algorithms` shows which algorithms have a back end usable on the current CPU.**

### Decisions

- **(a) The thread budget is not an execution option.** Acceleration is a property of a hasher's state, chosen once at construction, while the thread budget belongs to one read call, so it stays the `max_threads` argument of `digest_reader_parallel`.
- **(b) An unavailable back end is not a library error.** A back end that is not compiled in, an algorithm without one, or a CPU without the instructions runs the portable code with the same digest. Only a CLI built without `simd` rejects `--simd`.
- **(c) AArch64 first.** The x86-64 back ends (CRC-32C with SSE4.2; CRC-32, CRC-64/NVME and CRC-64/XZ with PCLMULQDQ; BLAKE3, XXH3-64 and XXH3-128 with SSE2) are tested natively in CI on x86-64 Linux and Windows runners, and locally under Rosetta 2, which exposes neither AVX2 nor SHA-NI; their throughput has not been measured on x86-64. 32-bit x86 has no back end.
- **(d) `rust-version` is 1.87,** the first release in which `std::arch` intrinsics can be called from safe code inside a `#[target_feature]` function.
- **(e) A slower accelerated path does not ship.** A Keccak-f[1600] permutation with the ARMv8.2 SHA-3 instructions (`EOR3`, `RAX1`, `XAR`, `BCAX`) was written and dropped. Over three alternating rounds, portable → accelerated, SHA3-256 measured 274 → 229 MiB/s at 64 B (−17%), 973 → 1,001 at 4 KiB (+3%) and 1,006 → 1,050 at 64 MiB (+4%), and SHA3-512 and Keccak-256 the same within 1 to 2 points. The instructions work on two 64-bit lanes per vector, but rho rotates each lane by a different amount and `XAR` applies one amount to both halves, so each lane needs its own vector.
- **(f) Tokens are named after the Rust target feature they prove,** and `detect()` checks every detection name the instructions need. Rust's AArch64 `sha3` stands for FEAT_SHA512 and FEAT_SHA3 together and the macro rejects `"sha512"`, so the SHA-512 token is `Sha3`. Rust's `aes` stands for FEAT_AES and FEAT_PMULL, but on Linux and Android the standard library sets `aes` from the AES capability alone, so `Aes::detect` also requires `pmull`; without that, a CPU or virtual machine with AES but no PMULL would execute `vmull_p64` and fault.

### Candidates

Expected gains are from how these instructions generally perform and are unmeasured until the benchmark harness measures them. The expectation for XXH3 with NEON ("some") proved too low, because the portable accumulate loop compiles to scalar code on AArch64.

| Algorithm | Instructions | Expectation | Status |
| --- | --- | --- | --- |
| SHA-224, SHA-256 | x86 SHA-NI | Several times faster | Not started; cannot be verified on the development machine |
| SHA-1 | x86 SHA-NI | Several times faster | Not started |
| BLAKE3 | AVX2: eight chunks at once, the usual x86-64 choice | Several times faster | Not started; needs CI or an x86-64 machine |
| BLAKE3 | Parent nodes four at a time, and an eight-chunk interleave | Unmeasured | Not started |
| XXH3-64, XXH3-128 | AVX2 | Some | Not started; needs CI or an x86-64 machine |
| CRC-32, CRC-32C | Several interleaved ARMv8 CRC32 streams | Unmeasured | Not tried; `PMULL` folding is used instead |
| KT128, BLAKE2sp-256 | Several permutations or compressions side by side in SIMD lanes | Unmeasured | Not started (see "Layer 2") |
| Every x86-64 back end | Measurement on real x86-64 hardware | — | Open |
| SHA3-256, SHA3-512, Keccak-256 | ARMv8.2 SHA-3 extension | Moderate | Tried, not shipped: decision (e) |
| MD5 | None | No gain | Not planned |

### Verification

- Every vendored vector and reference set runs through both the portable and the accelerated back end (`executions(algorithm)` in `crates/hasher/tests/common/mod.rs`), and `crates/hasher/tests/simd.rs` adds differential tests with seeded random messages in random update pieces, many of them near multiples of 1,024 and 4,096. A skipped-block bug injected into the XXH3 back end made those tests fail.
- CI lints a fixed sample of multi-feature subsets with and without `,simd`, because subsets such as `xxh64,sha256` and `blake3,xxh3-64` once failed clippy while every feature alone passed.
- The portable code stays the reference and the default.
- Gaps: nothing exercises the detection-false path on AArch64, because every token is present on the test machine; no AArch64 CPU other than Apple's has been tested; CRC-32C has no independent reference beyond its check value and the portable path; BLAKE3 chunk counters above 2^32 and CRC-64 zero-register partials at arbitrary lengths rest on in-crate unit tests; big-endian AArch64 is refused at compile time rather than supported.

## Built-in benchmark (`hasher benchmark`)

The command lets a user see what `--jobs` and `--simd` are worth on their machine without the repository, Python or a Rust toolchain. It shares the hashing code and nothing else, and no option of `hash` or `check` changes.

- **A command, not a flag,** to fit the CLI's grammar. It reads no input files and writes none.
- **In memory only.** End-to-end file cases stay with `scripts/bench.py`, which already measures one large file and many small files through the release binary.
- **The `throughput` example stays.** It is what `scripts/bench.py` drives, and it measures the library without the CLI.
- **Its numbers do not back performance claims** in the guides; they are for users to measure their own machine.
- **Rows stream.** Every rate cell reserves a five-character slot for the spread suffix, so column widths are fixed before anything is measured. Collecting the rows to size the columns to their content was tried and dropped, because a default run then showed nothing for about 41 seconds.
- **Self-check.** Every digest of the large input must equal the first, so a disagreement between back ends or thread counts exits 1 naming the algorithm.

Nothing more is planned for the command.

## Open questions

- **Parallel thresholds.** Buffering the bytes up to the threshold unhashed, so the threshold is a minimum input length, is used for every state but a CRC with its accelerated back end selected. For those, buffering made every size at or above the threshold slower, whatever the threshold, because at about 30,000 MiB/s the second copy costs as much as the hashing ([docs/benchmarks.md](docs/benchmarks.md), "Buffering the threshold"). The known cost remains: in memory through a reader on 8 threads, CRC-32 and CRC-64/NVME with their back ends are slower in parallel than sequentially from 1.5 to 6 MiB, breaking even near 8 MiB. Even with no prefix at all they lose up to 4 MiB, so the loss is thread start-up on too little work, and a fix would need a cheaper engine for few segments (for example reusing threads across calls), not a threshold. A back end faster than the reader also gains little from threads on files: there the reading thread caps every accelerated CRC at about 13,400 MiB/s on the machine measured, and in memory through a reader 2 threads were slower than 1. A real failure of the operating system to spawn a thread is only simulated in the tests (`segment.rs:FAIL_SPAWNS_AFTER`).
- **A length limit only on the parallel path.** The CRCs and Adler-32 have no length limit sequentially, but the segment engine tracks offsets with checked arithmetic, so `digest_reader_parallel` returns `InvalidData` for such a stream longer than 2^64 − 1 bytes. This is unreachable in practice.
- **BLAKE3 input limit.** Input is limited to 2^64 − 1 bytes with a byte counter, the limit the specification states. A limit on the chunk counter was requested first, but the 54-entry subtree stack is only large enough under the byte limit.

### Limits of the verification

- **`rust-version` 1.87 is verified by a type-check, not by tests.** `cargo check --all-targets` with Rust 1.87.0 was clean on aarch64 and for `x86_64-unknown-linux-gnu`; the tests run only with the pinned 1.100.0.
- **Platforms.** Linux is tested in containers on seven platforms ([docs/containers.md](docs/containers.md)); x86-64 there runs under Rosetta. CI tests x86-64 natively on Linux and Windows. macOS on Intel has not been tested: the x86-64 macOS release binary runs only under Rosetta 2. The Windows ARM64 release binary is built but never executed. One CLI test uses a file name with a trailing space, which Windows strips.
- **Keccak-256** has one generated reference (OpenSSL) and the Keccak team's known-answer files, vendored unmodified on the decision that hash outputs are facts (no licence statement accompanies them).
- **xxHash sanity vectors are not in the repository,** because the upstream suite sits in GPL-2.0-only test sources. Its seed-zero cases, and after the seed was added its seeded cases, were run once outside the repository and passed; CI runs generated `reference-lengths.tsv` sets from the BSD-2-Clause `xxhash.h` instead. Its custom-secret cases were not run; custom secrets (the XXH3 key) are covered by generated `reference-lengths-secret-<N>.tsv` sets for secrets of 136, 192, 257 and 4,096 bytes from the same header.
- **The SHAKE Monte Carlo procedure** was written from a description of SHA3VS and is confirmed only by matching all 100 checkpoints of the NIST Monte files for SHAKE256 and SHAKE128. FIPS 202 was not read from the PDF; the rotation offsets and round constants are derived in unit tests from the standard's own algorithms.
- **The SHA-3 public suites are slow in a debug build** (about 9 to 16 seconds each), because of the Monte Carlo chains on unoptimised Keccak code.
- **The one-megabyte inputs are not split at every offset;** every two-way split is applied to the short inputs only.
- **MurmurHash3 has no independent reference set** for either variant. The checks are SMHasher's verification values and widely published values, recalled rather than fetched; the other pinned digests come from this implementation after it passed. Apache Cassandra's `Murmur3Partitioner` is reported to differ from the reference for bytes of 0x80 or above; agreement with it is not claimed.
