# Hasher

Hasher is an MIT-licensed Rust library and command-line tool for computing hashes and checksums. The supported algorithms are SHA-256, SHA-512, MD5, SHA-1, and CRC-32 (IEEE). Its implementation follows the public specification and uses only the Rust standard library.

## Build and run

Install rustup. From this checkout it selects Rust 1.100.0 using `rust-toolchain.toml`. The crates also support Rust 1.74, which CI tests separately. Run these commands from the repository root.

```sh
cargo build --workspace --locked
cargo run --locked -p hasher-cli -- file.bin
cargo run --locked -p hasher-cli -- --algorithm sha256 first.bin second.bin
printf abc | cargo run --locked -p hasher-cli -- -
```

The library entry points are `hasher::hash_bytes`, `hasher::hash_reader`, and `hasher::Hasher` for incremental updates. The CLI defaults to SHA-256 and reads stdin when no files are supplied. Select SHA-512 with `--algorithm sha512` (or `sha-512`), or MD5 with `--algorithm md5`, or SHA-1 with `--algorithm sha1` for legacy compatibility. Select CRC-32 with `--algorithm crc32` for accidental-corruption checks. Each successful input produces one line of lowercase hex, two spaces, and the input label. Backslashes are doubled and bytes outside printable ASCII use `\\xNN` escapes over the platform's Rust OS-string encoding. Read failures go to stderr and produce exit status 1 even if later inputs succeed. Argument errors produce status 2.

## Test and lint

Run `cargo test --workspace --locked` from the repository root. Cargo finds unit tests in source modules and integration tests in each crate’s `tests/` directory. Add library conformance cases in `crates/hasher/tests/conformance.rs` and CLI integration cases in `crates/hasher-cli/tests/cli.rs`. Name algorithm-specific tests with the algorithm prefix, such as `sha256_`. Reference vectors live in `tests/vectors/<algorithm>/`.

Run `cargo fmt --all -- --check` to check formatting and `cargo clippy --workspace --all-targets --locked -- -D warnings` for lint checks. See the [SHA-256 implementation guide](docs/sha256.md) for the specification and the separate long-stream test.

## Implementation roadmap

The order below estimates how often users of a general-purpose hashing tool will encounter each digest. It gives the most weight to published file and package checksums, followed by archive and storage formats, then specialized tools. The linked sources document adoption. The ordering is a project judgment, since these ecosystems report usage differently.

| Priority | Algorithm | Where users encounter it |
| ---: | --- | --- |
| 1 | **SHA-256** | Cargo registries record the SHA-256 of each `.crate` archive. Go also uses SHA-256 for module checksums. This makes it the first implementation and the planned CLI default. [Cargo registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html#index-files) · [Go module checksums](https://go.dev/ref/mod#go-sum-files) |
| 2 | **SHA-512** | npm introduced SHA-512 integrity values for published package tarballs in npm 5. GNU also provides `sha512sum` for ordinary files. [npm publish](https://docs.npmjs.com/cli/v6/commands/npm-publish/) · [GNU checksum tools](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) |
| 3 | **MD5** | Existing `md5sum` manifests and cloud object metadata make MD5 useful for compatibility. Limit it to matching existing checksums because of known collisions. [GNU checksum tools](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) · [Cloud Storage validation](https://docs.cloud.google.com/storage/docs/data-validation) |
| 4 | **SHA-1** | Git’s traditional object format and older package metadata use SHA-1. Support it for legacy comparisons. Reproducing a Git object ID requires hashing Git’s object header along with its content. [Git hash transition](https://git-scm.com/docs/hash-function-transition) · [npm publish](https://docs.npmjs.com/cli/v6/commands/npm-publish/) |
| 5 | **CRC-32 (IEEE)** | Every gzip member carries a CRC-32 of its uncompressed bytes. This is a checksum for detecting accidental corruption. [gzip format](https://www.rfc-editor.org/rfc/rfc1952#section-2.3.1) |
| 6 | **CRC-32C (Castagnoli)** | Google Cloud Storage recommends CRC-32C for validating transfers. Give it a distinct algorithm name because its polynomial differs from gzip’s CRC-32. [Cloud Storage validation](https://docs.cloud.google.com/storage/docs/data-validation) |
| 7 | **SHA-384** | TLS 1.3 uses SHA-384 in its AES-256-GCM cipher suite. GNU’s `sha384sum` also gives CLI users a file-digest format to match. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446#section-9.1) · [GNU checksum tools](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) |
| 8 | **xxHash64 (XXH64)** | Zstandard derives its optional frame checksum from the low 32 bits of XXH64 with seed zero. The full 64-bit hash is useful for fast, non-cryptographic comparisons. [Zstandard frame format](https://www.rfc-editor.org/rfc/rfc8878#section-3.1.1) |
| 9 | **BLAKE2b-512** | GNU’s `b2sum` gives this digest an established file-checksum workflow. Start with its default 512-bit output. [GNU checksum tools](https://www.gnu.org/software/coreutils/manual/html_node/cksum-general-options.html) |
| 10 | **SHA3-256** | SQLite’s `.sha3sum` command uses SHA3-256 by default to hash database content. This gives the crate a concrete use case for its first SHA-3 variant. [SQLite CLI](https://www.sqlite.org/cli.html#cryptographic_hashes_of_database_content) |
| 11 | **BLAKE3** | The `b3sum` tool provides a reference for parallel file hashing and digest verification. Start with its default 32-byte output. [Official b3sum CLI](https://github.com/BLAKE3-team/BLAKE3/blob/master/b3sum/README.md) |

Algorithm guides are in [docs/](docs/), including [SHA-256](docs/sha256.md) and [SHA-512](docs/sha512.md), [MD5](docs/md5.md), [SHA-1](docs/sha1.md), and [CRC-32](docs/crc32.md).
