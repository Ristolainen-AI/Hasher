# hasher simd (accelerated back ends)

## Overview

The directory module `crate::simd` of the `hasher` library, compiled only with the Cargo feature `simd` (`lib.rs`: `mod simd`). It holds the accelerated back ends that use CPU-specific instructions, for AArch64 (`*_aarch64.rs`) and x86-64 (`*_x86_64.rs`); on every other architecture, 32-bit x86 included, the module is empty. These are the only modules of the crate that may contain `unsafe`: `mod.rs` declares each back-end module with `#[allow(unsafe_code)]`, while the crate root has `deny(unsafe_code)`. The portable code in the algorithm modules stays the reference and the default; a back end runs only when a caller asks for it through `Execution::simd`. Nothing here is public outside the crate.

The parent contract, [../README.md](../README.md), records how the algorithm states select and hold a back end and describes each back end's instructions in detail.

## Interface

Every item is `pub(crate)`. Capability tokens are zero-sized `Clone + Copy` types with a private field, each named after the Rust target feature it proves and created only by its `detect() -> Option<Self>`.

| File | Compiled under (besides `feature = "simd"`) | Items |
| --- | --- | --- |
| `mod.rs` | per item | The `mod` lines and the tokens `Sha2`, `Sha3`, `Aes`, `Neon` (AArch64) and `Pclmulqdq`, `Sse42`, `Sse2` (x86-64), each with `detect()` |
| `sha256_aarch64.rs` | `all(target_arch = "aarch64", any(feature = "sha256", feature = "sha224"))` | `Sha2::compress(self, state: &mut [u32; 8], blocks: &[u8])` |
| `sha1_aarch64.rs` | `all(target_arch = "aarch64", feature = "sha1")` | `Sha2::compress_sha1(self, state: &mut [u32; 5], blocks: &[u8])` |
| `sha512_aarch64.rs` | `all(target_arch = "aarch64", any(feature = "sha512", feature = "sha384", feature = "sha512-256", feature = "sha512-224"))` | `Sha3::compress_sha512(self, state: &mut [u64; 8], blocks: &[u8])` |
| `crc32_aarch64.rs` | `all(target_arch = "aarch64", any(feature = "crc32", feature = "crc32c"))` | The token `Crc` with `Crc::detect()`; `FOLD_MIN = 128`; `Instructions` (an `Option<Crc>` and an `Option<Aes>`, at least one `Some`) with `Instructions::detect()`, `crc32(self, register: u32, bytes) -> u32` (feature `crc32`) and `crc32c(self, register: u32, bytes) -> u32` (feature `crc32c`) |
| `crc_pmull_aarch64.rs` | `all(target_arch = "aarch64", any(feature = "crc64-nvme", feature = "crc64-xz", feature = "crc32", feature = "crc32c"))` | The trait `Fold` (`const FOLD`); `Aes::crc64_nvme(self, register: u64, bytes) -> u64`, `Aes::crc64_xz(self, register: u64, bytes) -> u64`, `Aes::fold_crc32(self, register: u32, bytes) -> u128`, `Aes::fold_crc32c(self, register: u32, bytes) -> u128`, each gated on its algorithm feature; `tail(bytes) -> &[u8]`, the last 0 to 15 bytes the fold leaves |
| `crc_clmul_x86_64.rs` | `all(target_arch = "x86_64", any(feature = "crc64-nvme", feature = "crc64-xz", feature = "crc32"))` | The trait `Fold` (`const FOLD`, `fn tables(register: u64, bytes) -> u64`); `Pclmulqdq::crc64_nvme`, `Pclmulqdq::crc64_xz` (`u64` register) and `Pclmulqdq::crc32` (`u32` register), each gated on its algorithm feature |
| `crc32c_x86_64.rs` | `all(target_arch = "x86_64", feature = "crc32c")` | `Sse42::crc32c(self, register: u32, bytes) -> u32` |
| `crc_fold.rs` | `any(all(any(target_arch = "aarch64", target_arch = "x86_64"), any(feature = "crc64-nvme", feature = "crc64-xz")), all(target_arch = "x86_64", feature = "crc32"), all(target_arch = "aarch64", any(feature = "crc32", feature = "crc32c")))` | `LANES = 8`, `STRIDE = 16 * LANES`; the trait `Crc64` (`POLYNOMIAL`, `TABLES`, `FOLD`) with the implementations `Nvme` and `Xz`; `CRC32_FOLD` (feature `crc32`) and `CRC32C_FOLD` (`all(target_arch = "aarch64", feature = "crc32c")`); the test-only `pub(crate) mod tests` with the helpers the CRC back-end unit tests share (`check_raw_register`, `check_boundaries`, `check_long_inputs`, `every_two_way_split_through_the_hasher` and the CRC-64 wrappers) |
| `blake3_aarch64.rs` | `all(target_arch = "aarch64", feature = "blake3")` | `Neon::blake3_chunks4(self, group: &[u8; GROUP_LEN], counter: u64) -> [[u32; 8]; 4]` |
| `blake3_x86_64.rs` | `all(target_arch = "x86_64", feature = "blake3")` | `Sse2::blake3_chunks4`, the same signature |
| `xxh3_aarch64.rs` | `all(target_arch = "aarch64", any(feature = "xxh3-64", feature = "xxh3-128"))` | `Neon::xxh3_consume(self, lanes: &mut [u64; 8], stripes_in_block: &mut usize, stripes: &[u8], secret: &[u64; SECRET_WORDS])` |
| `xxh3_x86_64.rs` | `all(target_arch = "x86_64", any(feature = "xxh3-64", feature = "xxh3-128"))` | `Sse2::xxh3_consume`, the same signature |

Token gates in `mod.rs`: `Sha2` under `all(target_arch = "aarch64", any(feature = "sha1", feature = "sha256", feature = "sha224"))`; `Sha3` and `Aes` under the gates of `sha512_aarch64.rs` and `crc_pmull_aarch64.rs`; `Neon` under `all(target_arch = "aarch64", any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128"))`; `Pclmulqdq` under the gate of `crc_clmul_x86_64.rs`; `Sse42` under `all(target_arch = "x86_64", feature = "crc32c")`; `Sse2` under `all(target_arch = "x86_64", any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128"))`.

Items the back ends read from the algorithm modules (all `pub(crate)`): `sha256::BLOCK_LEN` and `sha256::ROUND_CONSTANTS`, `sha1::BLOCK` and `sha1::ROUND_CONSTANTS`, `sha512::BLOCK` and `sha512::K`, `crc32::TABLES` and `crc32::POLYNOMIAL`, `crc32c::TABLES` and `crc32c::POLYNOMIAL`, the `POLYNOMIAL` and `TABLES` of `crc64_nvme.rs` and `crc64_xz.rs`, the table types `crc::Tables32` and `crc::Tables64`, the table loops `crc::update32` and `crc::update64`, the BLAKE3 constants `BLOCK_LEN`, `CHUNK_LEN`, `CHUNK_START`, `CHUNK_END`, `IV`, `LANES`, `GROUP_LEN` and `SCHEDULE`, and the XXH3 constants named in [../README.md](../README.md); the unit tests also read the test-only `blake3::back_end_tests`, `xxh3::back_end_tests` and `crc::tests`.

## Invariants

- Each token's `detect()` checks every detection name the back end's instructions need, not only the one that names the target feature: `Sha2::detect` checks `is_aarch64_feature_detected!("sha2")`, `Sha3::detect` `"sha3"`, `Crc::detect` `"crc"`, `Aes::detect` both `"aes"` and `"pmull"`, `Neon::detect` `"neon"`, `Pclmulqdq::detect` `is_x86_feature_detected!` for `"pclmulqdq"` and `"sse2"`, `Sse42::detect` for `"sse4.2"`, `"sse4.1"`, `"ssse3"`, `"sse3"` and `"sse2"`, and `Sse2::detect` for `"sse2"`. No other code constructs a token, so holding one is the evidence that the instructions are present.
- There is one `unsafe` block per `#[target_feature]` entry point, eleven in total: one in each of `sha256_aarch64.rs`, `sha1_aarch64.rs`, `sha512_aarch64.rs`, `crc32_aarch64.rs`, `crc_pmull_aarch64.rs`, `blake3_aarch64.rs`, `xxh3_aarch64.rs`, `crc_clmul_x86_64.rs`, `crc32c_x86_64.rs`, `blake3_x86_64.rs` and `xxh3_x86_64.rs`. `mod.rs` and `crc_fold.rs` contain none. Each block is the call from a token method into the module's `#[target_feature]` function, whose body is safe code, and carries a `// SAFETY:` comment stating why the instruction set is present.
- Vectors are built from values (`from_le_bytes` and the value-taking intrinsics), never loaded through pointers.
- The back ends build vectors from little-endian values; `lib.rs` refuses `all(feature = "simd", target_arch = "aarch64", target_endian = "big")` with a `compile_error!`.
- The CRC back ends take a register and return a register; none of them inverts it, so the same functions compute the zero-register partials of the parallel path.
- `Aes::fold_crc32`, `Aes::fold_crc32c` and the private `Aes::fold` require at least 16 bytes (`assert!(bytes.len() >= 16, ...)` in `crc_pmull_aarch64.rs`); the callers (`Aes::crc64`, `Instructions::update`) send shorter inputs to the table loop or the CRC32 instructions. `Instructions::update` folds with `PMULL` only for an update of at least `FOLD_MIN` bytes when the CPU also has the CRC32 instructions, and of at least 16 bytes when it has not.
- `Neon::blake3_chunks4` and `Sse2::blake3_chunks4` take exactly four whole chunks (`GROUP_LEN` bytes) and return their four non-root chaining values; `xxh3_consume` takes a whole number of stripes, none of them the last stripe of the input, with the default or a seed-derived secret only: a state with a caller-supplied secret (the XXH3 key) never selects a back end.
- A back end gives the same result as the portable code for every input; the digest never depends on the back end.

## Side Effects

- `detect()` calls `is_aarch64_feature_detected!` or `is_x86_feature_detected!`, which reads (and on first use fills) the standard library's cached CPU-feature table.
- The back-end functions mutate only the state passed to them (`state`, `lanes`, `stripes_in_block`) or return a value. They perform no I/O, allocate nothing, start no thread and hold no mutable static.
- `Aes::fold` panics when called with fewer than 16 bytes; no caller in the crate does so.

## Verification

- Run: `cargo test --locked -p hasher-lib --features simd`
- The AArch64 back ends compile and run only on an AArch64 host, the x86-64 ones only on an x86-64 host. Without `--features simd` this directory is not compiled.
- One algorithm's back end alone: `cargo test --locked -p hasher-lib --no-default-features --features sha256,simd`
- Differential tests against the portable code through the public API are in `crates/hasher/tests/simd.rs`.
