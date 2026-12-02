# Hasher

Hasher is a command-line tool and Rust library that computes and verifies hashes and checksums. It implements 51 algorithms, from SHA-256 and BLAKE3 to CRC-32 and XXH3, each written from its public specification with no dependencies beyond the Rust standard library. MIT licensed.

- **One tool for every digest.** `hasher hash` prints the same `digest  file` lines as `sha256sum`, and `hasher check` verifies them.
- **Fast when asked.** `--jobs` hashes many files, or one large file, on several threads. `--simd` uses the CPU's SHA, CRC and vector instructions.
- **Same answer every time.** Threads and acceleration never change a digest or the order of the output.

## Usage

### Install

Each [release](https://github.com/Ristolainen-AI/Hasher/releases) has a prebuilt `hasher` binary for Linux, macOS and Windows on x86-64 and ARM64, with a `.sha256` file beside each archive and shell and PowerShell installer scripts. The Windows ARM64 binary is cross-compiled and has not been run.

```sh
gh release download --repo Ristolainen-AI/Hasher --pattern 'hasher-cli-aarch64-apple-darwin.tar.xz*'
shasum -a 256 -c hasher-cli-aarch64-apple-darwin.tar.xz.sha256
tar -xJf hasher-cli-aarch64-apple-darwin.tar.xz
```

Or build it from a checkout, with [rustup](https://rustup.rs) installed (the repository pins Rust 1.100.0):

```sh
cargo build --release --locked
target/release/hasher --version
```

### Hash files

```console
$ hasher hash file.iso
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  file.iso
$ hasher hash --algorithm blake3 file.iso
6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85  file.iso
$ hasher hash --base64 file.iso
ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=  file.iso
$ printf 'hello' | hasher hash
2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  -
```

SHA-256 is the default; `--algorithm` (`-a`) selects another by the name in the table below. With no file, `hasher hash` reads standard input.

### Verify files

```console
$ hasher hash *.iso > SHA256SUMS            # write a checksum list
$ hasher check SHA256SUMS                   # verify every file in it
file.iso: OK
$ hasher check --expect ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad file.iso
file.iso: OK
```

`check` prints `OK` or `FAILED` per file and exits with status 1 if any file fails. A digest may be hex or base64. A checksum list does not name its algorithm, so pass the same `-a` to `check` that made the list.

### Algorithm options

```sh
hasher hash -a xxh3-64 --seed 42 file.iso                                   # seeded hashes
hasher hash -a cityhash64 --seed 5 --seed0 7 file.iso                       # two-seed CityHash64WithSeeds
hasher hash -a siphash-2-4 --key 000102030405060708090a0b0c0d0e0f file.iso  # keyed hashes
hasher hash -a shake256 --output-length 16 file.iso                         # variable-length output, in bytes
```

`--key` also takes a custom secret of 136 to 4096 bytes for `xxh3-64` and `xxh3-128` in place of `--seed`; see [docs/reference.md](docs/reference.md). `hasher algorithms` lists every algorithm with its aliases, digest size and parameters, and `hasher algorithms blake3` shows one in detail.

### Go faster

```sh
hasher hash --simd large.iso          # use the CPU's SHA, CRC and vector instructions
hasher hash --jobs 8 *.iso            # at most 8 threads (default: one per CPU, up to 32)
hasher benchmark                      # measure what --simd and --jobs gain on this machine
```

### Exit status

| Status | Meaning |
| ---: | --- |
| 0 | Success |
| 1 | A file could not be read, or a digest did not match |
| 2 | Usage error |
| 141 | The output pipe was closed, as by `head` |

Every command, option, alias and message is described in [docs/reference.md](docs/reference.md), and `hasher --help` and `hasher <command> --help` print the same from the binary.

## Algorithms

The rank is the project's estimate of how often a user of a general-purpose hashing tool meets each algorithm, from published package and file checksums, tool support and storage formats. Ranks 1 to 50 are the researched backlog in [PLAN.md](PLAN.md), which gives the evidence for each; SipHash-1-3 was added afterwards. All 51 are implemented.

| Rank | Algorithm | `--algorithm` | Class | Bits | `--simd` | Threads | Docs |
| ---: | --- | --- | --- | ---: | --- | :---: | --- |
| 1 | SHA-256 | `sha256` | cryptographic | 256 | ARM64 | – | [guide](docs/sha256.md) · [tests](docs/test-results/sha256.md) |
| 2 | SHA-512 | `sha512` | cryptographic | 512 | ARM64 | – | [guide](docs/sha512.md) · [tests](docs/test-results/sha512.md) |
| 3 | MD5 | `md5` | legacy | 128 | – | – | [guide](docs/md5.md) · [tests](docs/test-results/md5.md) |
| 4 | SHA-1 | `sha1` | legacy | 160 | ARM64 | – | [guide](docs/sha1.md) · [tests](docs/test-results/sha1.md) |
| 5 | CRC-32 (IEEE) | `crc32` | checksum | 32 | ARM64 + x86-64 | ✓ | [guide](docs/crc32.md) · [tests](docs/test-results/crc32.md) |
| 6 | CRC-32C | `crc32c` | checksum | 32 | ARM64 + x86-64 | ✓ | [guide](docs/crc32c.md) · [tests](docs/test-results/crc32c.md) |
| 7 | SHA-384 | `sha384` | cryptographic | 384 | ARM64 | – | [guide](docs/sha384.md) · [tests](docs/test-results/sha384.md) |
| 8 | XXH64 | `xxh64` | checksum | 64 | – | – | [guide](docs/xxh64.md) · [tests](docs/test-results/xxh64.md) |
| 9 | BLAKE2b-512 | `blake2b-512` | cryptographic | 512 | – | – | [guide](docs/blake2b-512.md) · [tests](docs/test-results/blake2b-512.md) |
| 10 | SHA3-256 | `sha3-256` | cryptographic | 256 | – | – | [guide](docs/sha3-256.md) · [tests](docs/test-results/sha3-256.md) |
| 11 | BLAKE3 | `blake3` | cryptographic | 256 | ARM64 + x86-64 | ✓ | [guide](docs/blake3.md) · [tests](docs/test-results/blake3.md) |
| 12 | XXH3-64 | `xxh3-64` | checksum | 64 | ARM64 + x86-64 | – | [guide](docs/xxh3-64.md) · [tests](docs/test-results/xxh3-64.md) |
| 13 | XXH3-128 (XXH128) | `xxh3-128` | checksum | 128 | ARM64 + x86-64 | – | [guide](docs/xxh3-128.md) · [tests](docs/test-results/xxh3-128.md) |
| 14 | CRC-64/NVME | `crc64-nvme` | checksum | 64 | ARM64 + x86-64 | ✓ | [guide](docs/crc64-nvme.md) · [tests](docs/test-results/crc64-nvme.md) |
| 15 | Adler-32 | `adler32` | checksum | 32 | – | ✓ | [guide](docs/adler32.md) · [tests](docs/test-results/adler32.md) |
| 16 | SHA-224 | `sha224` | cryptographic | 224 | ARM64 | – | [guide](docs/sha224.md) · [tests](docs/test-results/sha224.md) |
| 17 | SHA3-512 | `sha3-512` | cryptographic | 512 | – | – | [guide](docs/sha3-512.md) · [tests](docs/test-results/sha3-512.md) |
| 18 | Keccak-256 | `keccak-256` | cryptographic | 256 | – | – | [guide](docs/keccak-256.md) · [tests](docs/test-results/keccak-256.md) |
| 19 | POSIX `cksum` CRC | `crc32-cksum` | checksum | 32 | – | ✓ | [guide](docs/crc32-cksum.md) · [tests](docs/test-results/crc32-cksum.md) |
| 20 | SHA-512/256 | `sha512-256` | cryptographic | 256 | ARM64 | – | [guide](docs/sha512-256.md) · [tests](docs/test-results/sha512-256.md) |
| 21 | XXH32 | `xxh32` | checksum | 32 | – | – | [guide](docs/xxh32.md) · [tests](docs/test-results/xxh32.md) |
| 22 | FNV-1a 64 | `fnv1a-64` | non-cryptographic | 64 | – | – | [guide](docs/fnv1a-64.md) · [tests](docs/test-results/fnv1a-64.md) |
| 23 | FNV-1a 32 | `fnv1a-32` | non-cryptographic | 32 | – | – | [guide](docs/fnv1a-32.md) · [tests](docs/test-results/fnv1a-32.md) |
| 24 | SipHash-2-4 | `siphash-2-4` | keyed | 64 | – | – | [guide](docs/siphash-2-4.md) · [tests](docs/test-results/siphash-2-4.md) |
| 25 | MurmurHash3 x86_32 | `murmur3-x86-32` | non-cryptographic | 32 | – | – | [guide](docs/murmur3-x86-32.md) · [tests](docs/test-results/murmur3-x86-32.md) |
| 26 | MurmurHash3 x64_128 | `murmur3-x64-128` | non-cryptographic | 128 | – | – | [guide](docs/murmur3-x64-128.md) · [tests](docs/test-results/murmur3-x64-128.md) |
| 27 | SM3 | `sm3` | cryptographic | 256 | – | – | [guide](docs/sm3.md) · [tests](docs/test-results/sm3.md) |
| 28 | RIPEMD-160 | `ripemd160` | legacy | 160 | – | – | [guide](docs/ripemd160.md) · [tests](docs/test-results/ripemd160.md) |
| 29 | BLAKE2s-256 | `blake2s-256` | cryptographic | 256 | – | – | [guide](docs/blake2s-256.md) · [tests](docs/test-results/blake2s-256.md) |
| 30 | SHA3-384 | `sha3-384` | cryptographic | 384 | – | – | [guide](docs/sha3-384.md) · [tests](docs/test-results/sha3-384.md) |
| 31 | SHA3-224 | `sha3-224` | cryptographic | 224 | – | – | [guide](docs/sha3-224.md) · [tests](docs/test-results/sha3-224.md) |
| 32 | SHAKE256 | `shake256` | cryptographic | 512* | – | – | [guide](docs/shake256.md) · [tests](docs/test-results/shake256.md) |
| 33 | SHAKE128 | `shake128` | cryptographic | 256* | – | – | [guide](docs/shake128.md) · [tests](docs/test-results/shake128.md) |
| 34 | MD4 | `md4` | legacy | 128 | – | – | [guide](docs/md4.md) · [tests](docs/test-results/md4.md) |
| 35 | CRC-64/XZ | `crc64-xz` | checksum | 64 | ARM64 + x86-64 | ✓ | [guide](docs/crc64-xz.md) · [tests](docs/test-results/crc64-xz.md) |
| 36 | Whirlpool | `whirlpool` | cryptographic | 512 | – | – | [guide](docs/whirlpool.md) · [tests](docs/test-results/whirlpool.md) |
| 37 | BSD `sum` | `sum-bsd` | checksum | 16 | – | – | [guide](docs/sum-bsd.md) · [tests](docs/test-results/sum-bsd.md) |
| 38 | System V `sum` | `sum-sysv` | checksum | 16 | – | – | [guide](docs/sum-sysv.md) · [tests](docs/test-results/sum-sysv.md) |
| 39 | CRC-16/XMODEM | `crc16-xmodem` | checksum | 16 | – | – | [guide](docs/crc16-xmodem.md) · [tests](docs/test-results/crc16-xmodem.md) |
| 40 | CRC-16/MODBUS | `crc16-modbus` | checksum | 16 | – | – | [guide](docs/crc16-modbus.md) · [tests](docs/test-results/crc16-modbus.md) |
| 41 | SHA-512/224 | `sha512-224` | cryptographic | 224 | ARM64 | – | [guide](docs/sha512-224.md) · [tests](docs/test-results/sha512-224.md) |
| 42 | BLAKE2sp | `blake2sp-256` | cryptographic | 256 | – | – | [guide](docs/blake2sp-256.md) · [tests](docs/test-results/blake2sp-256.md) |
| 43 | MurmurHash2 | `murmur2` | non-cryptographic | 32 | – | – | [guide](docs/murmur2.md) · [tests](docs/test-results/murmur2.md) |
| 44 | CityHash64 | `cityhash64` | non-cryptographic | 64 | – | – | [guide](docs/cityhash64.md) · [tests](docs/test-results/cityhash64.md) |
| 45 | FarmHash Fingerprint64 | `farmhash-fingerprint64` | non-cryptographic | 64 | – | – | [guide](docs/farmhash-fingerprint64.md) · [tests](docs/test-results/farmhash-fingerprint64.md) |
| 46 | wyhash | `wyhash` | non-cryptographic | 64 | – | – | [guide](docs/wyhash.md) · [tests](docs/test-results/wyhash.md) |
| 47 | rapidhash V3 | `rapidhash-v3` | non-cryptographic | 64 | – | – | [guide](docs/rapidhash-v3.md) · [tests](docs/test-results/rapidhash-v3.md) |
| 48 | QuickXorHash | `quickxorhash` | checksum | 160 | – | – | [guide](docs/quickxorhash.md) · [tests](docs/test-results/quickxorhash.md) |
| 49 | KangarooTwelve (KT128) | `kt128` | cryptographic | 256* | – | – | [guide](docs/kt128.md) · [tests](docs/test-results/kt128.md) |
| 50 | Streebog-256 | `streebog-256` | cryptographic | 256 | – | – | [guide](docs/streebog-256.md) · [tests](docs/test-results/streebog-256.md) |
| 51 | SipHash-1-3 | `siphash-1-3` | keyed | 64 | – | – | [guide](docs/siphash-1-3.md) · [tests](docs/test-results/siphash-1-3.md) |

- **Class:** `cryptographic` hashes are suitable for security use. `legacy` ones are broken for that and are here to match existing checksums. `checksum`s detect accidental corruption. `keyed` hashes need a secret key to be meaningful. `non-cryptographic` hashes are fast hashes for tables and deduplication.
- **Bits:** the digest size. A `*` marks a default that `--output-length` changes.
- **`--simd`:** the architectures with an accelerated back end.
- **Threads:** a ✓ means one large input can be hashed on several threads.
- **Docs:** the guide cites the specification and describes the implementation. The tests page lists the test vectors and results; it is generated from a test run, and [docs/test-results/](docs/test-results/README.md) is the index.

## Technical details

### Implementation

- **Two crates.** `crates/hasher` is the library and `crates/hasher-cli` builds the `hasher` binary. The library depends on nothing but the standard library; the binary adds only `clap` and `rayon`. CI fails if the library gains a dependency.
- **From the specification.** Every algorithm is implemented from its public specification and checked against published test vectors, the reference implementation's test data, or both.
- **One type.** The library exposes a single `Hasher`, selected by an `Algorithm` value, with `update`, `finalize` and `digest_reader`. The algorithm modules are private.
- **Pay for what you use.** Each algorithm is a Cargo feature named after its `--algorithm` name, so a library user can compile only the ones they need.

```rust
let digest = hasher::hash_bytes(hasher::Algorithm::Sha256, b"abc")?;
println!("{}", digest.to_hex());
```

### Parallelism and concurrency

`--jobs N` is one thread budget, used in two ways:

- **Many files.** Files are hashed on a pool of up to `N` threads. Results are printed in the order the files were given, so the output is byte for byte the same as with `--jobs 1`.
- **One large file.** BLAKE3, the 32-bit and 64-bit CRCs and Adler-32 can split one input: beyond 1 MiB it is cut into 256 KiB segments, hashed on scoped threads, and the partial results are combined in input order. The other algorithms are sequential by construction and use one thread per file.

When several files share the budget, each gets `N` divided by the pool size. `--jobs 1` starts no threads at all. The digest never depends on the thread count.

### Safe and unsafe code

- The binary forbids `unsafe` code outright.
- The library forbids it too in its default build. With the `simd` feature, `unsafe` is allowed only in the back-end modules under `crates/hasher/src/simd/`.
- Those modules hold eleven `unsafe` blocks in total, one per entry point. Each is the call into a function compiled for a CPU feature, made only after a runtime check that the CPU has it, and each carries a comment that states why it is sound.
- No `unsafe` block runs unless acceleration is requested.

### SIMD

The portable code is the reference and the default. `--simd` (in the library, `Execution::simd`) switches to an accelerated back end where one exists and the CPU supports it; otherwise the portable code runs, which is not an error.

| Architecture | Instructions | Algorithms |
| --- | --- | --- |
| ARM64 | SHA-1 and SHA-256 | SHA-1, SHA-224, SHA-256 |
| ARM64 | SHA-512 | SHA-384, SHA-512, SHA-512/224, SHA-512/256 |
| ARM64 | CRC32 and PMULL | CRC-32, CRC-32C, CRC-64/NVME, CRC-64/XZ |
| ARM64 | NEON | BLAKE3, XXH3-64, XXH3-128 |
| x86-64 | PCLMULQDQ | CRC-32, CRC-64/NVME, CRC-64/XZ |
| x86-64 | SSE4.2 | CRC-32C |
| x86-64 | SSE2 | BLAKE3, XXH3-64, XXH3-128 |

Every test vector runs through both the portable code and the back end, and differential tests compare the two on pseudo-random inputs.

### Testing and benchmarks

```sh
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

- CI runs the tests on Linux, macOS and Windows, each algorithm feature alone, and the accelerated back ends on ARM64 and x86-64.
- `scripts/test-in-containers.sh` runs them in Linux containers on seven platforms, including big-endian s390x and 32-bit x86 and ARM; see [docs/containers.md](docs/containers.md).
- Measurements, with the machine and method, are in [docs/benchmarks.md](docs/benchmarks.md). `python3 scripts/bench.py` reproduces them.

### More

- [docs/reference.md](docs/reference.md): the library API, Cargo features and the full command-line reference.
- [crates/hasher/src/README.md](crates/hasher/src/README.md) and [crates/hasher-cli/src/README.md](crates/hasher-cli/src/README.md): the contract of each crate.
- [PLAN.md](PLAN.md): the algorithm ranking with its evidence, and the design guidance for future work.
- [AGENTS.md](AGENTS.md): the guidelines for contributors and coding agents.
